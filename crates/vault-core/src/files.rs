// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Encrypted file attachments and standalone vault files (`vault_blocks` 64 KiB pool).
//!
//! Files up to `12 MiB` are split into `64 KiB` blocks with CSPRNG tail padding, encrypted under a
//! dedicated per-file [`LockedKey`] (`coyote:v1:cnsa2:file-block-subkey`), and bound to a
//! whole-file `SHA-384` digest plus chunk index/count in AEAD Associated Data. On disk,
//! `vault_blocks` maintains 16-block pool quantization with authenticated decoy chaff blocks and
//! an identity-bound encrypted [`BlocksManifest`]. During Vault Data Folder sync, raw file bytes
//! travel separately as `512 KiB` CAS attachment slices (`kind = 0x04`) without ever exporting
//! local `file_key` or SQLite `block_id`s.

use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384};
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    VaultError,
    crypto::{DerivedAeadEnvelope, aead_open_with_subkey, aead_seal_with_subkey, bytes_to_array},
    envelope::{pad_payload, unpad_payload},
    memory::LockedKey,
    sync::HlcTimestamp,
};

pub const FILE_BLOCK_SIZE: usize = 65_536;
pub const FILE_BLOCK_CIPHERTEXT_BYTES: usize = FILE_BLOCK_SIZE + 16;
pub const MAX_FILE_BYTES: usize = 12 * 1024 * 1024;
pub const MAX_BLOCKS_PER_FILE: usize = MAX_FILE_BYTES / FILE_BLOCK_SIZE;
pub const MAX_VAULT_BLOCKS: usize = 65_536;
pub const BLOCK_BUCKET_QUANTUM: usize = 16;
pub const MIN_BLOCK_CHAFF_RESERVE: usize = 4;
pub const MAX_ATTACHMENTS_PER_ITEM: usize = 8;
pub const MAX_FILENAME_CHARS: usize = 255;
pub const DEFAULT_MIME_TYPE: &str = "application/octet-stream";

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct LocalFileStorage {
    pub file_key_base64: String,
    pub block_ids_base64: String,
}

impl std::fmt::Debug for LocalFileStorage {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("LocalFileStorage")
            .field("file_key_base64", &"[REDACTED]")
            .field("block_ids_base64", &self.block_ids_base64)
            .finish()
    }
}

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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct BlocksManifest {
    pub version: u32,
    pub total_blocks: u32,
    pub chaff_ids_base64: String,
}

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

pub struct NewFileInput<'a> {
    pub filename: String,
    pub mime_type: String,
    pub notes: Option<String>,
    pub updated_at_unix: i64,
    pub folder_id: Option<Uuid>,
    pub parent_id: Option<Uuid>,
    pub bytes: &'a [u8],
}

pub struct FileMetadataPatch {
    pub filename: String,
    pub mime_type: String,
    pub notes: Option<String>,
    pub updated_at_unix: i64,
    pub folder_id: Option<Uuid>,
    pub parent_id: Option<Uuid>,
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct DecryptedFile {
    pub summary: FileSummary,
    pub bytes: Zeroizing<Vec<u8>>,
}

pub struct SealedFileChunks {
    pub file_key: LockedKey,
    pub block_ids: Vec<Uuid>,
    pub envelopes: Vec<DerivedAeadEnvelope>,
    pub sha384: [u8; 48],
}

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

pub fn encode_block_ids(ids: &[Uuid]) -> String {
    let mut bytes = Vec::with_capacity(ids.len().saturating_mul(16));
    for id in ids {
        bytes.extend_from_slice(id.as_bytes());
    }
    STANDARD_NO_PAD.encode(bytes)
}

fn decode_packed_ids_slice(decoded: &[u8]) -> Result<Vec<Uuid>, VaultError> {
    decoded
        .chunks(16)
        .map(|chunk| {
            let bytes = bytes_to_array::<16>(chunk)?;
            Ok(Uuid::from_bytes(bytes))
        })
        .collect()
}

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

pub fn locked_file_key(encoded: &str) -> Result<LockedKey, VaultError> {
    let decoded = crate::pqc::decode_base64_bounded(encoded, 32)
        .map_err(|_| VaultError::AuthenticationFailed)?;
    let mut key = Zeroizing::new(bytes_to_array::<32>(&decoded)?);
    LockedKey::from_mut_array(&mut key)
}

pub fn file_block_aad(
    file_id: &Uuid,
    sha384: &[u8; 48],
    chunk_index: u32,
    chunk_count: u32,
    block_id: &Uuid,
) -> Vec<u8> {
    let mut aad = Vec::new();
    aad.extend_from_slice(b"coyote:v1:cnsa2:file-block-aad:");
    aad.extend_from_slice(&crate::storage::FORMAT_VERSION.to_le_bytes());
    aad.extend_from_slice(file_id.as_bytes());
    aad.extend_from_slice(sha384);
    aad.extend_from_slice(&chunk_index.to_le_bytes());
    aad.extend_from_slice(&chunk_count.to_le_bytes());
    aad.extend_from_slice(block_id.as_bytes());
    aad
}

pub fn seal_file_chunks(file_id: &Uuid, bytes: &[u8]) -> Result<SealedFileChunks, VaultError> {
    if bytes.len() > MAX_FILE_BYTES {
        return Err(VaultError::Serialization);
    }
    let digest = Sha384::digest(bytes);
    let sha384 = bytes_to_array::<48>(&digest)?;
    let chunk_count = bytes.len().max(1).div_ceil(FILE_BLOCK_SIZE);
    let file_key = LockedKey::generate()?;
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
        let envelope = aead_seal_with_subkey(
            file_key.expose(),
            b"coyote:v1:cnsa2:file-block-subkey",
            &block,
            &file_block_aad(
                file_id,
                &sha384,
                u32::try_from(chunk_index).map_err(|_| VaultError::Serialization)?,
                u32::try_from(chunk_count).map_err(|_| VaultError::Serialization)?,
                &block_id,
            ),
        )?;
        block_ids.push(block_id);
        envelopes.push(envelope);
    }
    Ok(SealedFileChunks {
        file_key,
        block_ids,
        envelopes,
        sha384,
    })
}

pub fn open_file_chunks(
    meta: &FileMeta,
    file_key: &LockedKey,
    file_id: &Uuid,
    blocks: &[(Uuid, DerivedAeadEnvelope)],
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let byte_len = usize::try_from(meta.byte_len).map_err(|_| VaultError::AuthenticationFailed)?;
    if byte_len > MAX_FILE_BYTES {
        return Err(VaultError::AuthenticationFailed);
    }
    let expected = byte_len.max(1).div_ceil(FILE_BLOCK_SIZE);
    if blocks.len() != expected {
        return Err(VaultError::AuthenticationFailed);
    }
    let mut output = Zeroizing::new(Vec::with_capacity(byte_len));
    for (chunk_index, (block_id, envelope)) in blocks.iter().enumerate() {
        if envelope.ciphertext.len() != FILE_BLOCK_CIPHERTEXT_BYTES {
            return Err(VaultError::AuthenticationFailed);
        }
        let block = aead_open_with_subkey(
            file_key.expose(),
            b"coyote:v1:cnsa2:file-block-subkey",
            envelope,
            &file_block_aad(
                file_id,
                &meta.sha384,
                u32::try_from(chunk_index).map_err(|_| VaultError::AuthenticationFailed)?,
                u32::try_from(expected).map_err(|_| VaultError::AuthenticationFailed)?,
                block_id,
            ),
        )?;
        if block.len() != FILE_BLOCK_SIZE {
            return Err(VaultError::AuthenticationFailed);
        }
        let take = byte_len.saturating_sub(output.len()).min(FILE_BLOCK_SIZE);
        let chunk = block.get(..take).ok_or(VaultError::AuthenticationFailed)?;
        output.extend_from_slice(chunk);
    }
    if output.len() != byte_len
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

pub fn seal_chaff_block(
    dek: &LockedKey,
    block_id: &Uuid,
) -> Result<DerivedAeadEnvelope, VaultError> {
    let mut block = Zeroizing::new(vec![0u8; FILE_BLOCK_SIZE]);
    getrandom::fill(block.as_mut_slice()).map_err(|_| VaultError::Rng)?;
    let mut aad = Vec::new();
    aad.extend_from_slice(b"coyote:v1:cnsa2:chaff-block-aad:");
    aad.extend_from_slice(&crate::storage::FORMAT_VERSION.to_le_bytes());
    aad.extend_from_slice(block_id.as_bytes());
    aead_seal_with_subkey(
        dek.expose(),
        b"coyote:v1:cnsa2:chaff-block-subkey",
        &block,
        &aad,
    )
}

pub fn wrap_blocks_manifest(
    dek: &LockedKey,
    manifest: &BlocksManifest,
    identity_commitment: &[u8; 48],
    all_blocks_sha384: &[u8; 48],
) -> Result<DerivedAeadEnvelope, VaultError> {
    let serialized =
        Zeroizing::new(serde_json::to_vec(manifest).map_err(|_| VaultError::Serialization)?);
    let padded = pad_payload(&serialized)?;
    let mut aad = Vec::new();
    aad.extend_from_slice(b"coyote:v1:cnsa2:blocks-manifest-aad:");
    aad.extend_from_slice(&crate::storage::FORMAT_VERSION.to_le_bytes());
    aad.extend_from_slice(identity_commitment);
    aad.extend_from_slice(all_blocks_sha384);
    aead_seal_with_subkey(
        dek.expose(),
        b"coyote:v1:cnsa2:blocks-manifest-subkey",
        &padded,
        &aad,
    )
}

pub fn unwrap_blocks_manifest(
    dek: &LockedKey,
    envelope: &DerivedAeadEnvelope,
    identity_commitment: &[u8; 48],
    all_blocks_sha384: &[u8; 48],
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
    aad.extend_from_slice(all_blocks_sha384);
    let padded = aead_open_with_subkey(
        dek.expose(),
        b"coyote:v1:cnsa2:blocks-manifest-subkey",
        envelope,
        &aad,
    )?;
    let serialized = unpad_payload(&padded)?;
    serde_json::from_slice(serialized).map_err(|_| VaultError::AuthenticationFailed)
}

pub type BlockRow = (String, Vec<u8>, Vec<u8>, Vec<u8>);

pub fn hash_block_rows(rows: &[BlockRow]) -> Result<[u8; 48], VaultError> {
    if rows.len() < BLOCK_BUCKET_QUANTUM || !rows.len().is_multiple_of(BLOCK_BUCKET_QUANTUM) {
        return Err(VaultError::AuthenticationFailed);
    }
    let mut hasher = Sha384::new();
    for (id, salt, nonce, ciphertext) in rows {
        if salt.len() != 32 || nonce.len() != 12 || ciphertext.len() != FILE_BLOCK_CIPHERTEXT_BYTES
        {
            return Err(VaultError::AuthenticationFailed);
        }
        for field in [id.as_bytes(), salt, nonce, ciphertext] {
            hasher.update((field.len() as u64).to_le_bytes());
            hasher.update(field);
        }
    }
    let mut output = [0u8; 48];
    output.copy_from_slice(&hasher.finalize());
    Ok(output)
}

fn new_uuid() -> Result<Uuid, VaultError> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| VaultError::Rng)?;
    Ok(uuid::Builder::from_random_bytes(bytes).into_uuid())
}

pub mod sha384_base64 {
    //! Bounded Base64 serde serializer/deserializer for 48-byte `SHA-384` digests.

    use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
    use serde::{Deserializer, Serializer};

    pub fn serialize<S>(bytes: &[u8; 48], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&STANDARD_NO_PAD.encode(bytes))
    }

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
