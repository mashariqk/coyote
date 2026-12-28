// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Encrypted file attachments and standalone vault files (`vault_blocks` 64 KiB pool).
//!
//! Files up to `12 MiB` ([`MAX_FILE_BYTES`]) are split into fixed `64 KiB` ([`FILE_BLOCK_SIZE`])
//! blocks with CSPRNG tail padding, encrypted in-place with `XChaCha20-Poly1305` (fresh 24-byte
//! `XNonce` per chunk) under the session's pinned `coyote.v2.attachment-xchacha20` [`LockedKey`],
//! and bound to `b"coyote.file.v2\0" || file_uuid_bytes || chunk_index_u32_le || is_final_chunk_u8`
//! in Associated Data alongside constant-time whole-file `SHA-384` verification.
//!
//! On disk, SQLite's `vault_blocks` table maintains [`BLOCK_BUCKET_QUANTUM`] (`16`-block) pool
//! quantization with at least [`MIN_BLOCK_CHAFF_RESERVE`] (`4`) indistinguishable CSPRNG decoy
//! blocks (`coyote.file.v2.chaff\0`) and an identity- and table-digest-bound encrypted
//! [`BlocksManifest`]. During Vault Data Folder sync, raw file bytes travel separately as
//! content-addressed `512 KiB` CAS attachment slices (`kind = 0x04`) while [`LocalFileStorage`]
//! `block_id`s remain strictly local to the device's SQLite cache.

use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384};
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    VaultError,
    crypto::{
        DerivedAeadEnvelope, POLY1305_TAG_BYTES, XCHACHA_NONCE_BYTES, XChaChaEnvelope,
        aead_open_with_subkey, aead_seal_with_subkey, bytes_to_array, xchacha_open_in_place,
        xchacha_seal_in_place,
    },
    envelope::{pad_payload, unpad_payload},
    memory::LockedKey,
    sync::HlcTimestamp,
};

/// Plaintext payload size (`64 KiB`) of every fixed-width chunk in `vault_blocks`.
pub const FILE_BLOCK_SIZE: usize = 65_536;
/// Exact `XChaCha20-Poly1305` ciphertext size (`65,552` bytes) of every `vault_blocks` row.
pub const FILE_BLOCK_CIPHERTEXT_BYTES: usize = FILE_BLOCK_SIZE + POLY1305_TAG_BYTES;
/// Maximum plaintext byte size (`12 MiB`) permitted for a single vault file or item attachment.
pub const MAX_FILE_BYTES: usize = 12 * 1024 * 1024;
/// Maximum number of `64 KiB` chunks (`192`) required to store a [`MAX_FILE_BYTES`] file.
pub const MAX_BLOCKS_PER_FILE: usize = MAX_FILE_BYTES / FILE_BLOCK_SIZE;
/// Hard ceiling (`65,536` blocks / `4 GiB`) on total `vault_blocks` rows per local vault cache.
pub const MAX_VAULT_BLOCKS: usize = 65_536;
/// Pool quantization quantum (`16` blocks) hiding individual file block counts on disk.
pub const BLOCK_BUCKET_QUANTUM: usize = 16;
/// Minimum decoy chaff blocks (`4`) maintained inside the quantized `vault_blocks` pool.
pub const MIN_BLOCK_CHAFF_RESERVE: usize = 4;
/// Maximum number of file attachments linked to a single parent `VaultRecord` item (`8`).
pub const MAX_ATTACHMENTS_PER_ITEM: usize = 8;
/// Maximum Unicode scalar count (`255`) allowed in a vault file's `filename`.
pub const MAX_FILENAME_CHARS: usize = 255;
/// Fallback MIME content type (`"application/octet-stream"`) assigned when none is specified.
pub const DEFAULT_MIME_TYPE: &str = "application/octet-stream";

/// Device-local packed Base64 list of `vault_blocks` UUIDs backing a file in the local SQLite
/// cache (stripped before exporting sync records so local `block_id`s never leave the device).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct LocalFileStorage {
    pub block_ids_base64: String,
}

impl std::fmt::Debug for LocalFileStorage {
    /// Formats [`LocalFileStorage`] showing the packed Base64 `block_ids_base64` field.
    ///
    /// # Arguments
    ///
    /// * `&self` - The [`LocalFileStorage`] descriptor to format.
    /// * `formatter` - Destination [`std::fmt::Formatter`].
    ///
    /// # Returns
    ///
    /// Returns [`std::fmt::Result`] indicating whether formatting succeeded.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("LocalFileStorage")
            .field("block_ids_base64", &self.block_ids_base64)
            .finish()
    }
}

/// Encrypted file content metadata stored inside a `RecordKind::File` [`crate::envelope::VaultRecord`],
/// tracking optional parent-item linkage, HLC clocks, exact byte length, whole-file `SHA-384`
/// content hash, and optional device-local `vault_blocks` pointers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct FileMeta {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[zeroize(skip)]
    pub parent_id: Option<Uuid>,
    pub parent_hlc: HlcTimestamp,
    pub byte_len: u32,
    #[serde(with = "sha384_base64")]
    pub sha384: [u8; 48],
    pub content_hlc: HlcTimestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_storage: Option<LocalFileStorage>,
}

/// `DEK`-encrypted manifest stored in `vault_header.wrapped_blocks_manifest` recording total
/// quantized `vault_blocks` count and the packed UUIDs of decoy chaff rows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct BlocksManifest {
    pub version: u32,
    pub total_blocks: u32,
    pub chaff_ids_base64: String,
}

/// Zeroizing metadata projection for listing or inspecting a file without decrypting its `64 KiB`
/// `vault_blocks` payload chunks.
#[derive(Debug, Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct FileSummary {
    #[zeroize(skip)]
    pub id: Uuid,
    pub revision: u64,
    pub filename: String,
    pub mime_type: String,
    pub byte_len: u32,
    pub notes: Option<String>,
    pub updated_at_unix: i64,
    pub trashed_at_unix: Option<i64>,
    #[zeroize(skip)]
    pub folder_id: Option<Uuid>,
    #[zeroize(skip)]
    pub parent_id: Option<Uuid>,
}

/// Borrowed input bundle used when storing a new standalone file or item attachment in a vault.
pub struct NewFileInput<'a> {
    pub filename: String,
    pub mime_type: String,
    pub notes: Option<String>,
    pub updated_at_unix: i64,
    pub folder_id: Option<Uuid>,
    pub parent_id: Option<Uuid>,
    pub bytes: &'a [u8],
}

/// Metadata-only update descriptor for renaming, retagging MIME/notes, or moving an existing vault
/// file without re-encrypting its underlying `64 KiB` content chunks.
pub struct FileMetadataPatch {
    pub filename: String,
    pub mime_type: String,
    pub notes: Option<String>,
    pub updated_at_unix: i64,
    pub folder_id: Option<Uuid>,
    pub parent_id: Option<Uuid>,
}

/// Reassembled, `SHA-384`-verified plaintext file bytes paired with its [`FileSummary`] and
/// zeroized automatically on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct DecryptedFile {
    pub summary: FileSummary,
    pub bytes: Zeroizing<Vec<u8>>,
}

/// Output of [`seal_file_chunks`] pairing freshly generated `vault_blocks` UUIDs and
/// `XChaCha20-Poly1305` chunk ciphertexts with the whole-file `SHA-384` digest.
pub struct SealedFileChunks {
    pub block_ids: Vec<Uuid>,
    pub envelopes: Vec<XChaChaEnvelope>,
    pub sha384: [u8; 48],
}

/// Enforces path-traversal, BiDi-spoofing, and length hygiene on vault filenames: requires
/// `1..=255` Unicode scalars and rejects control characters, BiDi overrides, `'/'`, `'\\'`, `"."`,
/// and `".."`.
///
/// # Arguments
///
/// * `name` - Candidate filename string to validate.
///
/// # Returns
///
/// Returns `Ok(())` when `name` is safe for display and export basename use, or
/// [`VaultError::Crypto`] if any character or length rule is violated.
pub fn validate_filename(name: &str) -> Result<(), VaultError> {
    if !(1..=MAX_FILENAME_CHARS).contains(&name.chars().count())
        || name
            .chars()
            .any(|character| character.is_control() || crate::envelope::is_bidi_control(character))
        || name.contains('/')
        || name.contains('\\')
        || name == "."
        || name == ".."
    {
        return Err(VaultError::Crypto("invalid vault filename"));
    }
    Ok(())
}

/// Sanitizes an untrusted filename imported from an external archive (such as `.kdbx`) by trimming
/// whitespace, replacing control characters, BiDi overrides, and path separators with `'_'`,
/// truncating to [`MAX_FILENAME_CHARS`], and falling back to `"attachment.bin"` for empty or dot
/// names.
///
/// # Arguments
///
/// * `raw` - Untrusted external attachment filename string.
///
/// # Returns
///
/// Returns a sanitized `String` guaranteed to pass [`validate_filename`].
pub fn sanitize_imported_filename(raw: &str) -> String {
    let sanitized: String = raw
        .trim()
        .chars()
        .map(|character| {
            if char::is_control(character)
                || crate::envelope::is_bidi_control(character)
                || character == '/'
                || character == '\\'
            {
                '_'
            } else {
                character
            }
        })
        .take(MAX_FILENAME_CHARS)
        .collect();
    if sanitized.is_empty() || sanitized == "." || sanitized == ".." {
        "attachment.bin".into()
    } else {
        sanitized
    }
}

/// Validates that a MIME content-type string is `1..=127` printable non-control ASCII bytes.
///
/// # Arguments
///
/// * `mime` - Candidate MIME content-type string (for example, `"application/pdf"`).
///
/// # Returns
///
/// Returns `Ok(())` when `mime` is valid printable ASCII within bounds, or [`VaultError::Crypto`]
/// otherwise.
pub fn validate_mime_type(mime: &str) -> Result<(), VaultError> {
    if !(1..=127).contains(&mime.len())
        || !mime
            .chars()
            .all(|character| character.is_ascii() && !character.is_control())
    {
        return Err(VaultError::Crypto("invalid file MIME type"));
    }
    Ok(())
}

/// Packs a slice of 16-byte [`Uuid`] values contiguously into a zeroizing byte buffer and encodes
/// it as unpadded Base64 for compact storage inside [`LocalFileStorage`] or [`BlocksManifest`].
///
/// # Arguments
///
/// * `ids` - Ordered slice of block [`Uuid`]s to pack and Base64-encode.
///
/// # Returns
///
/// Returns an unpadded Base64 `String` encoding `16 * ids.len()` raw UUID bytes.
pub fn encode_block_ids(ids: &[Uuid]) -> String {
    let mut bytes = Zeroizing::new(Vec::with_capacity(ids.len().saturating_mul(16)));
    for id in ids {
        bytes.extend_from_slice(id.as_bytes());
    }
    STANDARD_NO_PAD.encode(bytes.as_slice())
}

/// Splits a pre-validated multiple-of-16 byte slice into an ordered `Vec<Uuid>`.
///
/// # Arguments
///
/// * `decoded` - Raw packed UUID byte slice whose length is a multiple of `16`.
///
/// # Returns
///
/// Returns `Ok(Vec<Uuid>)` containing each 16-byte UUID in sequence, or
/// [`VaultError::AuthenticationFailed`] if any chunk is not 16 bytes.
fn decode_packed_ids_slice(decoded: &[u8]) -> Result<Vec<Uuid>, VaultError> {
    decoded
        .chunks(16)
        .map(|chunk| {
            let bytes = bytes_to_array::<16>(chunk)?;
            Ok(Uuid::from_bytes(bytes))
        })
        .collect()
}

/// Decodes a file's packed Base64 `block_ids_base64` string with a pre-allocation cap of
/// `MAX_BLOCKS_PER_FILE * 16` bytes (`1..=192` UUIDs).
///
/// # Arguments
///
/// * `encoded` - Packed Base64 block-ID list from [`LocalFileStorage::block_ids_base64`].
///
/// # Returns
///
/// Returns the ordered `Vec<Uuid>` of file chunks, or [`VaultError::AuthenticationFailed`] if
/// `encoded` is empty, malformed, misaligned to 16 bytes, or exceeds [`MAX_BLOCKS_PER_FILE`].
pub fn decode_file_block_ids(encoded: &str) -> Result<Vec<Uuid>, VaultError> {
    let decoded = crate::pqc::decode_base64_bounded(encoded, MAX_BLOCKS_PER_FILE * 16)
        .map_err(|_| VaultError::AuthenticationFailed)?;
    if decoded.is_empty()
        || !decoded.len().is_multiple_of(16)
        || decoded.len() > MAX_BLOCKS_PER_FILE * 16
    {
        return Err(VaultError::AuthenticationFailed);
    }
    decode_packed_ids_slice(&decoded)
}

/// Decodes [`BlocksManifest::chaff_ids_base64`] with a pre-allocation cap of
/// `MAX_VAULT_BLOCKS * 16` bytes while enforcing at least [`MIN_BLOCK_CHAFF_RESERVE`] (`4`) chaff
/// block UUIDs.
///
/// # Arguments
///
/// * `encoded` - Packed Base64 chaff-block UUID list from [`BlocksManifest`].
///
/// # Returns
///
/// Returns the `Vec<Uuid>` of decoy chaff blocks in `vault_blocks`, or
/// [`VaultError::AuthenticationFailed`] if malformed, below [`MIN_BLOCK_CHAFF_RESERVE`], or above
/// [`MAX_VAULT_BLOCKS`].
pub fn decode_manifest_block_ids(encoded: &str) -> Result<Vec<Uuid>, VaultError> {
    let decoded = crate::pqc::decode_base64_bounded(encoded, MAX_VAULT_BLOCKS * 16)
        .map_err(|_| VaultError::AuthenticationFailed)?;
    if decoded.len() < MIN_BLOCK_CHAFF_RESERVE * 16
        || !decoded.len().is_multiple_of(16)
        || decoded.len() > MAX_VAULT_BLOCKS * 16
    {
        return Err(VaultError::AuthenticationFailed);
    }
    decode_packed_ids_slice(&decoded)
}

/// Builds the mandatory v2 attachment chunk framing AAD:
/// `b"coyote.file.v2\0" || file_uuid_bytes || chunk_index_u32_le || is_final_chunk_u8`, preventing
/// cross-file chunk splicing, chunk reordering, and trailing-chunk truncation attacks.
///
/// # Arguments
///
/// * `file_id` - Logical `RecordKind::File` UUID owning this chunk.
/// * `chunk_index` - Zero-based sequential chunk index (`0..chunk_count`).
/// * `is_final_chunk` - `true` iff this chunk is the final chunk of the file (`1u8`, else `0u8`).
///
/// # Returns
///
/// Returns the 36-byte Associated Data `Vec<u8>`.
pub fn file_block_aad(file_id: &Uuid, chunk_index: u32, is_final_chunk: bool) -> Vec<u8> {
    let mut aad = Vec::with_capacity(15 + 16 + 4 + 1);
    aad.extend_from_slice(b"coyote.file.v2\0");
    aad.extend_from_slice(file_id.as_bytes());
    aad.extend_from_slice(&chunk_index.to_le_bytes());
    aad.push(u8::from(is_final_chunk));
    aad
}

/// Splits `bytes` (`0..=12 MiB`, with empty files occupying 1 CSPRNG-padded block) into `64 KiB`
/// chunks, fills unused tail bytes in the final block from the OS CSPRNG, assigns random random v4
/// `block_id`s, computes the whole-file `SHA-384` digest, and encrypts each chunk in-place under
/// `attachment_subkey` (`coyote.v2.attachment-xchacha20`) and [`file_block_aad`].
///
/// # Arguments
///
/// * `attachment_subkey` - Session `coyote.v2.attachment-xchacha20` page-pinned [`LockedKey`].
/// * `file_id` - Logical `RecordKind::File` UUID bound into every chunk's AAD.
/// * `bytes` - Raw file plaintext (`<= MAX_FILE_BYTES`).
///
/// # Returns
///
/// Returns [`SealedFileChunks`] containing the generated `block_ids`, encrypted `envelopes`, and
/// 48-byte `sha384` digest, or [`VaultError::Serialization`] if `bytes.len() > MAX_FILE_BYTES`, or
/// [`VaultError::Rng`] / [`VaultError::Crypto`] on entropy or AEAD failure.
pub fn seal_file_chunks(
    attachment_subkey: &LockedKey,
    file_id: &Uuid,
    bytes: &[u8],
) -> Result<SealedFileChunks, VaultError> {
    if bytes.len() > MAX_FILE_BYTES {
        return Err(VaultError::Serialization);
    }
    let digest = Sha384::digest(bytes);
    let sha384 = bytes_to_array::<48>(&digest)?;
    let chunk_count = bytes.len().max(1).div_ceil(FILE_BLOCK_SIZE);
    let mut block_ids = Vec::with_capacity(chunk_count);
    let mut envelopes = Vec::with_capacity(chunk_count);
    for chunk_index in 0..chunk_count {
        let mut block = Zeroizing::new(vec![0u8; FILE_BLOCK_SIZE]);
        let start = chunk_index.saturating_mul(FILE_BLOCK_SIZE);
        let end = start.saturating_add(FILE_BLOCK_SIZE).min(bytes.len());
        if let Some(source) = bytes.get(start..end) {
            if let Some(destination) = block.get_mut(..source.len()) {
                destination.copy_from_slice(source);
            }
            if let Some(tail) = block.get_mut(source.len()..) {
                getrandom::fill(tail).map_err(|_| VaultError::Rng)?;
            }
        }
        let block_id = new_uuid()?;
        let is_final_chunk = chunk_index + 1 == chunk_count;
        let buffer = std::mem::take(&mut *block);
        let envelope = xchacha_seal_in_place(
            attachment_subkey,
            buffer,
            &file_block_aad(
                file_id,
                u32::try_from(chunk_index).map_err(|_| VaultError::Serialization)?,
                is_final_chunk,
            ),
        )?;
        block_ids.push(block_id);
        envelopes.push(envelope);
    }
    Ok(SealedFileChunks {
        block_ids,
        envelopes,
        sha384,
    })
}

/// Decrypts and authenticates an ordered sequence of `64 KiB` `vault_blocks` chunks under
/// `attachment_subkey` and [`file_block_aad`], trims CSPRNG tail padding to `meta.byte_len`, and
/// verifies the reassembled file's `SHA-384` digest in constant time against `meta.sha384`.
///
/// # Arguments
///
/// * `meta` - Authenticated [`FileMeta`] supplying expected `byte_len` and `sha384`.
/// * `attachment_subkey` - Session `coyote.v2.attachment-xchacha20` page-pinned [`LockedKey`].
/// * `file_id` - Logical `RecordKind::File` UUID bound into each chunk's AAD.
/// * `blocks` - Ordered `(block_id, XChaChaEnvelope)` pairs loaded from `vault_blocks`.
///
/// # Returns
///
/// Returns the reassembled file plaintext inside a `Zeroizing<Vec<u8>>`, or
/// [`VaultError::AuthenticationFailed`] if chunk count, chunk ciphertext size, `Poly1305` tags,
/// finality flags, or the whole-file `SHA-384` digest fail verification.
pub fn open_file_chunks(
    meta: &FileMeta,
    attachment_subkey: &LockedKey,
    file_id: &Uuid,
    blocks: &[(Uuid, XChaChaEnvelope)],
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let byte_len = usize::try_from(meta.byte_len).map_err(|_| VaultError::AuthenticationFailed)?;
    if byte_len > MAX_FILE_BYTES || blocks.is_empty() {
        return Err(VaultError::AuthenticationFailed);
    }
    let expected = byte_len.max(1).div_ceil(FILE_BLOCK_SIZE);
    let mut output = Zeroizing::new(Vec::with_capacity(byte_len));
    let total_blocks = blocks.len();
    for (chunk_index, (_block_id, envelope)) in blocks.iter().enumerate() {
        if envelope.ciphertext.len() != FILE_BLOCK_CIPHERTEXT_BYTES {
            return Err(VaultError::AuthenticationFailed);
        }
        let is_final_chunk = chunk_index + 1 == total_blocks;
        let block = xchacha_open_in_place(
            attachment_subkey,
            envelope,
            &file_block_aad(
                file_id,
                u32::try_from(chunk_index).map_err(|_| VaultError::AuthenticationFailed)?,
                is_final_chunk,
            ),
        )?;
        if block.len() != FILE_BLOCK_SIZE {
            return Err(VaultError::AuthenticationFailed);
        }
        let take = byte_len.saturating_sub(output.len()).min(FILE_BLOCK_SIZE);
        let chunk = block.get(..take).ok_or(VaultError::AuthenticationFailed)?;
        output.extend_from_slice(chunk);
    }
    if blocks.len() != expected
        || output.len() != byte_len
        || !bool::from(
            Sha384::digest(output.as_slice())
                .as_slice()
                .ct_eq(&meta.sha384),
        )
    {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(output)
}

/// Generates a `64 KiB` CSPRNG decoy payload and seals it with `XChaCha20-Poly1305` under
/// `attachment_subkey` and `b"coyote.file.v2.chaff\0" || block_id` so decoy rows in `vault_blocks`
/// have the exact `24`-byte nonce and `65,552`-byte ciphertext distribution as real file chunks.
///
/// # Arguments
///
/// * `attachment_subkey` - Session `coyote.v2.attachment-xchacha20` page-pinned [`LockedKey`].
/// * `block_id` - Primary-key UUID of the chaff row in `vault_blocks`.
///
/// # Returns
///
/// Returns an [`XChaChaEnvelope`] indistinguishable in length and entropy from a real file block,
/// or [`VaultError::Rng`] / [`VaultError::Crypto`] on entropy or AEAD failure.
pub fn seal_chaff_block(
    attachment_subkey: &LockedKey,
    block_id: &Uuid,
) -> Result<XChaChaEnvelope, VaultError> {
    let mut block = Zeroizing::new(vec![0u8; FILE_BLOCK_SIZE]);
    getrandom::fill(block.as_mut_slice()).map_err(|_| VaultError::Rng)?;
    let mut aad = Vec::with_capacity(21 + 16);
    aad.extend_from_slice(b"coyote.file.v2.chaff\0");
    aad.extend_from_slice(block_id.as_bytes());
    let buffer = std::mem::take(&mut *block);
    xchacha_seal_in_place(attachment_subkey, buffer, &aad)
}

/// Serializes [`BlocksManifest`] to JSON, pads it to a 512-byte boundary, and encrypts it under a
/// single-use `HKDF-SHA384` subkey (`coyote:v1:cnsa2:blocks-manifest-subkey`) derived from `dek`,
/// binding `FORMAT_VERSION`, `identity_commitment`, and `blocks_table_commitment` into
/// `AES-256-GCM` AAD.
///
/// # Arguments
///
/// * `dek` - Vault Data Encryption Key ([`LockedKey`]).
/// * `manifest` - [`BlocksManifest`] recording total block count and packed chaff UUIDs.
/// * `identity_commitment` - 48-byte `vault_header` identity commitment preventing cross-vault
///   transplants.
/// * `blocks_table_commitment` - 48-byte [`compute_blocks_table_commitment`] `BLAKE3` commitment
///   over every row in `vault_blocks`.
///
/// # Returns
///
/// Returns the [`DerivedAeadEnvelope`] stored in `vault_header.wrapped_blocks_manifest`, or a
/// [`VaultError`] on serialization, padding, CSPRNG, or AEAD failure.
pub fn wrap_blocks_manifest(
    dek: &LockedKey,
    manifest: &BlocksManifest,
    identity_commitment: &[u8; 48],
    blocks_table_commitment: &[u8; 48],
) -> Result<DerivedAeadEnvelope, VaultError> {
    let serialized =
        Zeroizing::new(serde_json::to_vec(manifest).map_err(|_| VaultError::Serialization)?);
    let padded = pad_payload(&serialized)?;
    let mut aad = Vec::new();
    aad.extend_from_slice(b"coyote:v1:cnsa2:blocks-manifest-aad:");
    aad.extend_from_slice(&crate::storage::FORMAT_VERSION.to_le_bytes());
    aad.extend_from_slice(identity_commitment);
    aad.extend_from_slice(blocks_table_commitment);
    aead_seal_with_subkey(
        dek.expose(),
        b"coyote:v1:cnsa2:blocks-manifest-subkey",
        &padded,
        &aad,
    )
}

/// Verifies pre-AEAD 512-byte padding bounds, authenticates `envelope` against
/// `identity_commitment` and `blocks_table_commitment` under `dek`, strips ISO/IEC 7816-4 padding,
/// and deserializes [`BlocksManifest`].
///
/// # Arguments
///
/// * `dek` - Vault Data Encryption Key ([`LockedKey`]).
/// * `envelope` - Wrapped manifest [`DerivedAeadEnvelope`] from `vault_header`.
/// * `identity_commitment` - 48-byte `vault_header` identity commitment.
/// * `blocks_table_commitment` - 48-byte [`compute_blocks_table_commitment`] `BLAKE3` commitment
///   computed over `vault_blocks`.
///
/// # Returns
///
/// Returns the authenticated [`BlocksManifest`], or [`VaultError::AuthenticationFailed`] if
/// ciphertext bounds, `AES-256-GCM` tag verification (`vault_blocks` row tampering), unpadding, or
/// JSON deserialization fails.
pub fn unwrap_blocks_manifest(
    dek: &LockedKey,
    envelope: &DerivedAeadEnvelope,
    identity_commitment: &[u8; 48],
    blocks_table_commitment: &[u8; 48],
) -> Result<BlocksManifest, VaultError> {
    if !envelope
        .ciphertext
        .len()
        .checked_sub(16)
        .is_some_and(|len| {
            len >= crate::envelope::PAD_BLOCK_SIZE
                && len.is_multiple_of(crate::envelope::PAD_BLOCK_SIZE)
                && envelope.ciphertext.len() <= crate::envelope::MAX_RECORD_CIPHERTEXT_BYTES
        })
    {
        return Err(VaultError::AuthenticationFailed);
    }
    let mut aad = Vec::new();
    aad.extend_from_slice(b"coyote:v1:cnsa2:blocks-manifest-aad:");
    aad.extend_from_slice(&crate::storage::FORMAT_VERSION.to_le_bytes());
    aad.extend_from_slice(identity_commitment);
    aad.extend_from_slice(blocks_table_commitment);
    let padded = aead_open_with_subkey(
        dek.expose(),
        b"coyote:v1:cnsa2:blocks-manifest-subkey",
        envelope,
        &aad,
    )?;
    let serialized = unpad_payload(&padded)?;
    serde_json::from_slice(serialized).map_err(|_| VaultError::AuthenticationFailed)
}

/// Raw `(block_id, nonce, ciphertext)` tuple read in primary-key order from SQLite `vault_blocks`.
pub type BlockRow = (String, Vec<u8>, Vec<u8>);

/// Computes the domain-separated 32-byte `BLAKE3` digest (`"coyote.v2.block-row\0"`) for a single
/// `vault_blocks` row after enforcing exact `24`-byte `XNonce` and `65,552`-byte ciphertext widths.
///
/// # Arguments
///
/// * `block_id` - Canonical primary-key UUID of the `vault_blocks` row.
/// * `nonce` - `24`-byte `XNonce` blob stored on the row.
/// * `ciphertext` - `65,552`-byte `XChaCha20-Poly1305` ciphertext blob stored on the row.
///
/// # Returns
///
/// Returns the 32-byte per-row `BLAKE3` tag `[u8; 32]`, or [`VaultError::AuthenticationFailed`] if
/// `nonce` or `ciphertext` violates fixed `vault_blocks` dimensions.
pub fn compute_block_row_tag(
    block_id: &Uuid,
    nonce: &[u8],
    ciphertext: &[u8],
) -> Result<[u8; 32], VaultError> {
    if nonce.len() != XCHACHA_NONCE_BYTES || ciphertext.len() != FILE_BLOCK_CIPHERTEXT_BYTES {
        return Err(VaultError::AuthenticationFailed);
    }
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"coyote.v2.block-row\0");
    hasher.update(block_id.as_bytes());
    hasher.update(nonce);
    hasher.update(ciphertext);
    Ok(*hasher.finalize().as_bytes())
}

/// Folds sorted `(block_id, row_tag)` pairs in ascending `Uuid` order under `"coyote.v2.blocks-table\0"`
/// into a 48-byte `BLAKE3` XOF table commitment bound into [`BlocksManifest`] AAD, enforcing
/// [`BLOCK_BUCKET_QUANTUM`] (`16`-row) quantization within `BLOCK_BUCKET_QUANTUM..=MAX_VAULT_BLOCKS`.
///
/// # Arguments
///
/// * `row_tags` - Sorted map of `(block_id, [u8; 32])` per-row tags across all `vault_blocks` rows.
///
/// # Returns
///
/// Returns the 48-byte `BLAKE3` table commitment `[u8; 48]`, or [`VaultError::AuthenticationFailed`]
/// if total block count is out of bounds or not a multiple of [`BLOCK_BUCKET_QUANTUM`].
pub fn compute_blocks_table_commitment(
    row_tags: &std::collections::BTreeMap<Uuid, [u8; 32]>,
) -> Result<[u8; 48], VaultError> {
    let count = row_tags.len();
    if !(BLOCK_BUCKET_QUANTUM..=MAX_VAULT_BLOCKS).contains(&count)
        || !count.is_multiple_of(BLOCK_BUCKET_QUANTUM)
    {
        return Err(VaultError::AuthenticationFailed);
    }
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"coyote.v2.blocks-table\0");
    for (block_id, row_tag) in row_tags {
        hasher.update(block_id.as_bytes());
        hasher.update(row_tag);
    }
    let mut out = [0u8; 48];
    hasher.finalize_xof().fill(&mut out);
    Ok(out)
}

/// Enforces [`BLOCK_BUCKET_QUANTUM`] (`16`-row) pool quantization, canonical lowercase UUID keys,
/// and uniform `24`-byte nonce / `65,552`-byte ciphertext widths across `rows`, computing the
/// sorted per-row `BLAKE3` 48-byte table commitment bound into [`BlocksManifest`] AAD.
///
/// # Arguments
///
/// * `rows` - Slice of [`BlockRow`] tuples read from `vault_blocks`.
///
/// # Returns
///
/// Returns the 48-byte `BLAKE3` table commitment `[u8; 48]`, or
/// [`VaultError::AuthenticationFailed`] on invalid UUIDs, duplicate IDs, non-quantized counts, or
/// malformed row dimensions.
pub fn hash_block_rows(rows: &[BlockRow]) -> Result<[u8; 48], VaultError> {
    if !(BLOCK_BUCKET_QUANTUM..=MAX_VAULT_BLOCKS).contains(&rows.len())
        || !rows.len().is_multiple_of(BLOCK_BUCKET_QUANTUM)
    {
        return Err(VaultError::AuthenticationFailed);
    }
    let mut row_tags = std::collections::BTreeMap::new();
    for (raw_id, nonce, ciphertext) in rows {
        let id = Uuid::parse_str(raw_id).map_err(|_| VaultError::AuthenticationFailed)?;
        if id.to_string() != *raw_id {
            return Err(VaultError::AuthenticationFailed);
        }
        let tag = compute_block_row_tag(&id, nonce, ciphertext)?;
        if row_tags.insert(id, tag).is_some() {
            return Err(VaultError::AuthenticationFailed);
        }
    }
    compute_blocks_table_commitment(&row_tags)
}

/// Generates a random RFC 4122 version-4 [`Uuid`] directly from 16 bytes of OS CSPRNG entropy.
///
/// # Arguments
///
/// * None.
///
/// # Returns
///
/// Returns a fresh random v4 [`Uuid`], or [`VaultError::Rng`] if OS CSPRNG generation fails.
fn new_uuid() -> Result<Uuid, VaultError> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| VaultError::Rng)?;
    Ok(uuid::Builder::from_random_bytes(bytes).into_uuid())
}

/// Serde adapter encoding and size-bounded-decoding fixed 48-byte `SHA-384` digests as unpadded
/// Base64 strings.
pub mod sha384_base64 {
    use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
    use serde::{Deserializer, Serializer};

    /// Serializes a 48-byte `SHA-384` digest array as an unpadded Base64 string.
    ///
    /// # Arguments
    ///
    /// * `bytes` - Reference to the 48-byte `[u8; 48]` digest to encode.
    /// * `serializer` - Active serde [`Serializer`].
    ///
    /// # Returns
    ///
    /// Returns `Ok(S::Ok)` with the serialized Base64 string, or `S::Error` on serializer failure.
    pub fn serialize<S>(bytes: &[u8; 48], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&STANDARD_NO_PAD.encode(bytes))
    }

    /// Deserializes a size-bounded Base64 string into a fixed 48-byte `[u8; 48]` `SHA-384` array,
    /// rejecting oversized strings prior to allocation.
    ///
    /// # Arguments
    ///
    /// * `deserializer` - Active serde [`Deserializer`].
    ///
    /// # Returns
    ///
    /// Returns `Ok([u8; 48])` when the string decodes to 48 bytes, or `D::Error` if oversized,
    /// malformed Base64, or a different decoded byte length.
    pub fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 48], D::Error>
    where
        D: Deserializer<'de>,
    {
        let encoded = crate::pqc::deserialize_bounded_base64_str(deserializer, 48)?;
        let decoded = crate::pqc::decode_base64_bounded(&encoded, 48)
            .map_err(|_| serde::de::Error::custom("invalid SHA-384 Base64"))?;
        <[u8; 48]>::try_from(decoded.as_slice()).map_err(serde::de::Error::custom)
    }
}
