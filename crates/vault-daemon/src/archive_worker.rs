// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Isolated out-of-process `.1pux` and `.kdbx` archive parser worker.
//!
//! Runs untrusted third-party archive decompression, XML/JSON parsing, and external KDF opening
//! inside a short-lived `coyoted --internal-parse-archive <1pux|kdbx>` child process that holds
//! zero vault `DEK`s, session keys, or IPC keys. If a malformed archive triggers an abnormal abort,
//! panic, or timeout inside the worker, the parent `coyoted` daemon remains alive and unlocked.
//!
//! Trust boundaries and security invariants:
//! - Before spawning the child worker, Unix targets (macOS and Linux) verify that both the worker
//!   executable and its parent directory are non-symlinks owned by root or the current `euid` and
//!   free of group/world-write bits (`0o022 == 0`); Windows verifies a regular non-symlink binary.
//! - The child environment is cleared except for `SYSTEMROOT`, `WINDIR`, and `PATH`, stdio frames
//!   use binary multi-part framing (`[json_header_len: u32_le][json_metadata][raw_attachment_len: u32_le][raw_attachment_bytes]...`)
//!   capped at `256 MiB` JSON metadata + `256 MiB` raw attachments (`520 MiB` stdout ceiling) and
//!   `64 KiB` (`stderr`) under `ARCHIVE_WORKER_TIMEOUT`, and all intermediate wire buffers and
//!   partially decoded records zeroize on drop or error.

use std::{
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::Command,
};

use coyote_vault_core::{VaultError, envelope::VaultRecord, storage::PreparedImportEntry};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    import_1pux::{
        OnePuxImportOptions, OnePuxImportReport, PreparedOnePuxOutput, prepare_1pux_from_path,
    },
    import_kdbx::{
        KdbxImportOptions, KdbxImportReport, PreparedKdbxOutput, prepare_kdbx_from_path,
    },
    protocol::SensitiveString,
    subprocess::{ARCHIVE_WORKER_TIMEOUT, run_command_with_timeout_bounded},
};

/// Maximum `stderr` byte budget captured from `--internal-parse-archive` (`64 KiB`).
const MAX_ARCHIVE_WORKER_STDERR_BYTES: usize = 64 * 1024;

/// Maximum serialized JSON header byte budget exchanged with `--internal-parse-archive` (`256 MiB`).
pub const MAX_ARCHIVE_WORKER_JSON_BYTES: usize = 256 * 1024 * 1024;

/// Maximum aggregate raw attachment byte budget exchanged with `--internal-parse-archive` (`256 MiB`).
pub const MAX_ARCHIVE_WORKER_TOTAL_ATTACHMENT_BYTES: usize = 256 * 1024 * 1024;

/// Maximum binary multi-part IPC frame exchanged with `--internal-parse-archive` (`520 MiB`,
/// accommodating up to `256 MiB` of JSON metadata plus `256 MiB` of raw binary attachment chunks
/// without Base64 expansion).
pub const MAX_ARCHIVE_WORKER_FRAME_BYTES: usize =
    MAX_ARCHIVE_WORKER_JSON_BYTES + MAX_ARCHIVE_WORKER_TOTAL_ATTACHMENT_BYTES + (8 * 1024 * 1024);

/// Attachment metadata descriptor inside the JSON header of a binary multi-part archive worker
/// response; raw attachment bytes follow the JSON header as length-prefixed binary chunks.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct WireAttachmentMeta {
    filename: String,
    #[zeroize(skip)]
    byte_len: u32,
}

/// Serialized vault item and its associated attachment descriptors returned by the isolated archive
/// parser worker before parent-side validation and encryption.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WirePreparedEntry {
    id: Uuid,
    record: VaultRecord,
    attachments: Vec<WireAttachmentMeta>,
}

impl Drop for WirePreparedEntry {
    /// Zeroizes the deserialized `VaultRecord` and all Base64 attachment buffers on drop.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// `()` after scrubbing secret fields in memory.
    fn drop(&mut self) {
        self.record.zeroize();
        self.attachments.zeroize();
    }
}

/// Tagged stdio request sent from the parent `coyoted` process to the isolated `.1pux` or `.kdbx`
/// parser worker.
#[derive(Serialize, Deserialize)]
#[serde(tag = "format", rename_all = "snake_case", deny_unknown_fields)]
enum ArchiveWorkerRequest {
    OnePux {
        existing_folders: Vec<(Uuid, String)>,
        input_path: PathBuf,
        options: OnePuxImportOptions,
    },
    Kdbx {
        existing_folders: Vec<(Uuid, String)>,
        input_path: PathBuf,
        kdbx_password: Option<SensitiveString>,
        keyfile_path: Option<PathBuf>,
        options: KdbxImportOptions,
    },
}

impl Drop for ArchiveWorkerRequest {
    /// Zeroizes folder names and any `.kdbx` archive password stored inside the request on drop.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// `()` after scrubbing sensitive request strings.
    fn drop(&mut self) {
        match self {
            Self::OnePux {
                existing_folders, ..
            } => {
                for (_, name) in existing_folders {
                    name.zeroize();
                }
            }
            Self::Kdbx {
                existing_folders,
                kdbx_password,
                ..
            } => {
                for (_, name) in existing_folders {
                    name.zeroize();
                }
                kdbx_password.zeroize();
            }
        }
    }
}

/// Tagged stdio response returned by the isolated archive parser worker to the parent process.
#[derive(Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
enum ArchiveWorkerResponse {
    OnePuxOk {
        created_folders: Vec<(Uuid, String)>,
        entries: Vec<WirePreparedEntry>,
        report: OnePuxImportReport,
    },
    KdbxOk {
        created_folders: Vec<(Uuid, String)>,
        entries: Vec<WirePreparedEntry>,
        report: KdbxImportReport,
    },
    Error {
        is_io: bool,
        message: String,
    },
}

impl Drop for ArchiveWorkerResponse {
    /// Zeroizes created folder names, clears prepared entries (triggering `WirePreparedEntry::drop`),
    /// or scrubs error messages when the worker response is dropped.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// `()` after clearing and zeroizing response buffers.
    fn drop(&mut self) {
        match self {
            Self::OnePuxOk {
                created_folders,
                entries,
                ..
            }
            | Self::KdbxOk {
                created_folders,
                entries,
                ..
            } => {
                for (_, name) in created_folders {
                    name.zeroize();
                }
                entries.clear();
            }
            Self::Error { message, .. } => message.zeroize(),
        }
    }
}

type SplitBinaryWireOutput = (Vec<WirePreparedEntry>, Vec<Zeroizing<Vec<u8>>>);

/// Splits parsed `PreparedImportEntry` tuples into `(Vec<WirePreparedEntry>, Vec<Zeroizing<Vec<u8>>>)`
/// for binary multi-part transmission (`[json_len][json_metadata][att_len][raw_att_bytes]...`) over
/// the worker's `stdout` without Base64 expansion.
///
/// # Arguments
/// * `entries` - Parsed import items and raw attachment byte buffers produced inside the worker.
///
/// # Returns
/// `Ok(SplitBinaryWireOutput)` preserving item UUIDs, records,
/// attachment metadata, and ordered zeroizing raw attachment chunks, or `VaultError::Crypto` if
/// total attachment bytes exceed `MAX_ARCHIVE_WORKER_TOTAL_ATTACHMENT_BYTES`.
fn split_entries_for_binary_wire(
    mut entries: Vec<PreparedImportEntry>,
) -> Result<SplitBinaryWireOutput, VaultError> {
    let mut wire_entries = Vec::with_capacity(entries.len());
    let mut raw_chunks: Vec<Zeroizing<Vec<u8>>> = Vec::new();
    let mut total_attachment_bytes = 0usize;
    for idx in 0..entries.len() {
        let Some(slot) = entries.get_mut(idx) else {
            break;
        };
        let id = slot.0;
        let record = std::mem::replace(
            &mut slot.1,
            VaultRecord {
                kind: coyote_vault_core::envelope::RecordKind::Tombstone,
                revision: 0,
                title: String::new(),
                username: String::new(),
                password: String::new(),
                item_type: coyote_vault_core::envelope::ItemType::Login,
                totp: None,
                details: None,
                custom_fields: Vec::new(),
                password_history: Vec::new(),
                history_cleared_hlc: Default::default(),
                url: None,
                notes: None,
                updated_at_unix: 0,
                folder_id: None,
                favorite: false,
                personal_folder_id: None,
                tags: Vec::new(),
                trashed_at_unix: None,
                hlc: Default::default(),
                clocks: None,
                shared_folder: None,
                file: None,
                integration_settings: None,
            },
        );
        let attachments = std::mem::take(&mut slot.2);
        let mut wire_attachments = Vec::with_capacity(attachments.len());
        for (mut filename, bytes) in attachments {
            let Some(next_total) = total_attachment_bytes.checked_add(bytes.len()) else {
                filename.zeroize();
                record.clone().zeroize();
                zeroize_prepared_entries(&mut entries);
                return Err(VaultError::Crypto("attachment total exceeds its limit"));
            };
            let Ok(byte_len) = u32::try_from(bytes.len()) else {
                filename.zeroize();
                zeroize_prepared_entries(&mut entries);
                return Err(VaultError::Crypto("attachment total exceeds its limit"));
            };
            if next_total > MAX_ARCHIVE_WORKER_TOTAL_ATTACHMENT_BYTES {
                filename.zeroize();
                zeroize_prepared_entries(&mut entries);
                return Err(VaultError::Crypto("attachment total exceeds its limit"));
            }
            total_attachment_bytes = next_total;
            wire_attachments.push(WireAttachmentMeta { filename, byte_len });
            raw_chunks.push(bytes);
        }
        wire_entries.push(WirePreparedEntry {
            id,
            record,
            attachments: wire_attachments,
        });
    }
    Ok((wire_entries, raw_chunks))
}

/// Zeroizes every `VaultRecord` and attachment buffer in a slice of `PreparedImportEntry` items.
///
/// # Arguments
/// * `entries` - Mutable slice of decoded import entries whose plaintext must be scrubbed in place.
///
/// # Returns
/// `()` after zeroizing every record and attachment vector.
fn zeroize_prepared_entries(entries: &mut [PreparedImportEntry]) {
    for (_, record, attachments) in entries {
        record.zeroize();
        attachments.zeroize();
    }
}

/// RAII guard ensuring partially decoded `PreparedImportEntry` items are zeroized if a subsequent
/// entry fails validation or Base64 decoding.
struct ZeroizePreparedGuard(Vec<PreparedImportEntry>);

impl Drop for ZeroizePreparedGuard {
    /// Scrubs any remaining `PreparedImportEntry` records still held by the guard upon drop.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// `()` after calling `zeroize_prepared_entries` on the guarded vector.
    fn drop(&mut self) {
        zeroize_prepared_entries(&mut self.0);
    }
}

/// Validates and decodes wire entries plus their trailing length-prefixed binary attachment chunks
/// from `raw_tail` into `out`, zeroizing both the failing record and all previously staged entries
/// in `out` if any payload violates bounds or framing.
///
/// # Arguments
/// * `entries` - Deserialized `WirePreparedEntry` items received from the isolated child worker.
/// * `raw_tail` - Trailing binary attachment stream (`[raw_attachment_len: u32_le][raw_bytes]...`).
/// * `out` - Destination buffer receiving validated `(Uuid, VaultRecord, attachments)` tuples.
///
/// # Returns
/// `Ok(())` when every record passes `VaultRecord::validate_real_payload`, every attachment chunk
/// matches its header descriptor within `MAX_ARCHIVE_WORKER_TOTAL_ATTACHMENT_BYTES`, and zero
/// trailing bytes remain, or a `VaultError` after scrubbing all partially decoded plaintext.
fn decode_entries_into(
    mut entries: Vec<WirePreparedEntry>,
    raw_tail: &[u8],
    out: &mut Vec<PreparedImportEntry>,
) -> Result<(), VaultError> {
    let mut cursor = 0usize;
    let mut total_attachment_bytes = 0usize;
    for entry in &mut entries {
        let mut record = std::mem::replace(
            &mut entry.record,
            VaultRecord {
                kind: coyote_vault_core::envelope::RecordKind::Tombstone,
                revision: 0,
                title: String::new(),
                username: String::new(),
                password: String::new(),
                item_type: coyote_vault_core::envelope::ItemType::Login,
                totp: None,
                details: None,
                custom_fields: Vec::new(),
                password_history: Vec::new(),
                history_cleared_hlc: Default::default(),
                url: None,
                notes: None,
                updated_at_unix: 0,
                folder_id: None,
                favorite: false,
                personal_folder_id: None,
                tags: Vec::new(),
                trashed_at_unix: None,
                hlc: Default::default(),
                clocks: None,
                shared_folder: None,
                file: None,
                integration_settings: None,
            },
        );
        if let Err(error) = record.validate_real_payload() {
            record.zeroize();
            zeroize_prepared_entries(out);
            return Err(error);
        }
        let mut attachments = Vec::with_capacity(entry.attachments.len());
        for attachment in &entry.attachments {
            let Some(len_end) = cursor.checked_add(4) else {
                record.zeroize();
                attachments.zeroize();
                zeroize_prepared_entries(out);
                return Err(VaultError::Serialization);
            };
            let Some(prefix_bytes) = raw_tail
                .get(cursor..len_end)
                .and_then(|slice| <[u8; 4]>::try_from(slice).ok())
            else {
                record.zeroize();
                attachments.zeroize();
                zeroize_prepared_entries(out);
                return Err(VaultError::Serialization);
            };
            let chunk_len_u32 = u32::from_le_bytes(prefix_bytes);
            if chunk_len_u32 != attachment.byte_len {
                record.zeroize();
                attachments.zeroize();
                zeroize_prepared_entries(out);
                return Err(VaultError::Serialization);
            }
            let chunk_len = chunk_len_u32 as usize;
            let Some(next_total) = total_attachment_bytes.checked_add(chunk_len) else {
                record.zeroize();
                attachments.zeroize();
                zeroize_prepared_entries(out);
                return Err(VaultError::Serialization);
            };
            if next_total > MAX_ARCHIVE_WORKER_TOTAL_ATTACHMENT_BYTES {
                record.zeroize();
                attachments.zeroize();
                zeroize_prepared_entries(out);
                return Err(VaultError::Crypto("attachment total exceeds its limit"));
            }
            let Some(chunk_end) = len_end.checked_add(chunk_len) else {
                record.zeroize();
                attachments.zeroize();
                zeroize_prepared_entries(out);
                return Err(VaultError::Serialization);
            };
            let Some(chunk_slice) = raw_tail.get(len_end..chunk_end) else {
                record.zeroize();
                attachments.zeroize();
                zeroize_prepared_entries(out);
                return Err(VaultError::Serialization);
            };
            total_attachment_bytes = next_total;
            cursor = chunk_end;
            attachments.push((
                attachment.filename.clone(),
                Zeroizing::new(chunk_slice.to_vec()),
            ));
        }
        out.push((entry.id, record, attachments));
    }
    if cursor != raw_tail.len() {
        zeroize_prepared_entries(out);
        return Err(VaultError::Serialization);
    }
    Ok(())
}

/// Decodes and validates a batch of `WirePreparedEntry` values and their binary attachment stream
/// under a drop-safe zeroizing guard.
///
/// # Arguments
/// * `entries` - Wire entries returned by the isolated archive parser worker.
/// * `raw_tail` - Trailing binary attachment stream (`[raw_attachment_len: u32_le][raw_bytes]...`).
///
/// # Returns
/// `Ok(Vec<PreparedImportEntry>)` containing validated records and zeroizing attachment buffers, or
/// a `VaultError` if any record or attachment fails validation.
fn decode_entries(
    entries: Vec<WirePreparedEntry>,
    raw_tail: &[u8],
) -> Result<Vec<PreparedImportEntry>, VaultError> {
    let mut guard = ZeroizePreparedGuard(Vec::with_capacity(entries.len()));
    decode_entries_into(entries, raw_tail, &mut guard.0)?;
    Ok(std::mem::take(&mut guard.0))
}

/// Serializes `value` as a 4-byte little-endian length-prefixed JSON frame inside a `Zeroizing`
/// byte buffer bounded by `MAX_ARCHIVE_WORKER_JSON_BYTES`.
///
/// # Arguments
/// * `value` - Serializable worker request value.
///
/// # Returns
/// `Ok(Zeroizing<Vec<u8>>)` containing the coalesced length prefix and JSON payload, or
/// `VaultError::Serialization` / `VaultError::Crypto` if serialization fails or exceeds `256 MiB`.
fn encode_worker_frame<T: Serialize>(value: &T) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let payload = Zeroizing::new(serde_json::to_vec(value).map_err(|_| VaultError::Serialization)?);
    if payload.is_empty() || payload.len() > MAX_ARCHIVE_WORKER_JSON_BYTES {
        return Err(VaultError::Crypto(
            "archive worker frame exceeds size limit",
        ));
    }
    let len = u32::try_from(payload.len()).map_err(|_| VaultError::Serialization)?;
    let mut frame = Zeroizing::new(Vec::with_capacity(payload.len().saturating_add(4)));
    frame.extend_from_slice(&len.to_le_bytes());
    frame.extend_from_slice(payload.as_slice());
    Ok(frame)
}

/// Encodes an `ArchiveWorkerResponse` plus raw binary attachment chunks in the multi-part wire
/// format `[json_header_len: u32_le][json_metadata_without_attachment_bytes][raw_attachment_len: u32_le][raw_attachment_bytes]...`
/// inside a single `Zeroizing` byte buffer.
///
/// # Arguments
/// * `response` - Worker response header containing records and `WireAttachmentMeta` descriptors.
/// * `raw_attachments` - Ordered zeroizing raw attachment payloads matching the response descriptors.
///
/// # Returns
/// `Ok(Zeroizing<Vec<u8>>)` containing the binary multi-part worker output frame, or `VaultError`
/// if `MAX_ARCHIVE_WORKER_JSON_BYTES` or `MAX_ARCHIVE_WORKER_TOTAL_ATTACHMENT_BYTES` is exceeded.
fn encode_worker_multipart_response(
    response: &ArchiveWorkerResponse,
    raw_attachments: &[Zeroizing<Vec<u8>>],
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let json_payload =
        Zeroizing::new(serde_json::to_vec(response).map_err(|_| VaultError::Serialization)?);
    if json_payload.is_empty() || json_payload.len() > MAX_ARCHIVE_WORKER_JSON_BYTES {
        return Err(VaultError::Crypto(
            "archive worker frame exceeds size limit",
        ));
    }
    let mut total_att_bytes = 0usize;
    let mut framing_bytes = 4usize
        .checked_add(json_payload.len())
        .ok_or(VaultError::Serialization)?;
    for chunk in raw_attachments {
        total_att_bytes = total_att_bytes
            .checked_add(chunk.len())
            .ok_or(VaultError::Serialization)?;
        if total_att_bytes > MAX_ARCHIVE_WORKER_TOTAL_ATTACHMENT_BYTES {
            return Err(VaultError::Crypto("attachment total exceeds its limit"));
        }
        let chunk_frame = 4usize
            .checked_add(chunk.len())
            .ok_or(VaultError::Serialization)?;
        framing_bytes = framing_bytes
            .checked_add(chunk_frame)
            .ok_or(VaultError::Serialization)?;
    }
    if framing_bytes > MAX_ARCHIVE_WORKER_FRAME_BYTES {
        return Err(VaultError::Crypto(
            "archive worker frame exceeds size limit",
        ));
    }
    let json_len = u32::try_from(json_payload.len()).map_err(|_| VaultError::Serialization)?;
    let mut frame = Zeroizing::new(Vec::with_capacity(framing_bytes));
    frame.extend_from_slice(&json_len.to_le_bytes());
    frame.extend_from_slice(json_payload.as_slice());
    for chunk in raw_attachments {
        let att_len = u32::try_from(chunk.len()).map_err(|_| VaultError::Serialization)?;
        frame.extend_from_slice(&att_len.to_le_bytes());
        frame.extend_from_slice(chunk.as_slice());
    }
    Ok(frame)
}

/// Splits a binary multi-part worker `stdout` buffer into the deserialized JSON header and the
/// unconsumed trailing raw attachment stream slice.
///
/// # Arguments
/// * `raw` - Complete captured `stdout` buffer emitted by `--internal-parse-archive`.
///
/// # Returns
/// `Ok((T, remaining_binary_tail))` when the JSON header is within `MAX_ARCHIVE_WORKER_JSON_BYTES`
/// and deserializes cleanly, or `VaultError::Serialization` if malformed or out of bounds.
fn decode_worker_multipart_header<T: DeserializeOwned>(
    raw: &[u8],
) -> Result<(T, &[u8]), VaultError> {
    if raw.len() > MAX_ARCHIVE_WORKER_FRAME_BYTES {
        return Err(VaultError::Serialization);
    }
    let prefix: [u8; 4] = raw
        .get(..4)
        .and_then(|slice| slice.try_into().ok())
        .ok_or(VaultError::Serialization)?;
    let len = u32::from_le_bytes(prefix) as usize;
    if len == 0 || len > MAX_ARCHIVE_WORKER_JSON_BYTES {
        return Err(VaultError::Serialization);
    }
    let end = 4usize.checked_add(len).ok_or(VaultError::Serialization)?;
    let body = raw.get(4..end).ok_or(VaultError::Serialization)?;
    let tail = raw.get(end..).ok_or(VaultError::Serialization)?;
    if tail.len() > MAX_ARCHIVE_WORKER_TOTAL_ATTACHMENT_BYTES + (8 * 1024 * 1024) {
        return Err(VaultError::Serialization);
    }
    let parsed = serde_json::from_slice(body).map_err(|_| VaultError::Serialization)?;
    Ok((parsed, tail))
}

/// Reads and deserializes a single 4-byte little-endian length-prefixed JSON frame from `reader`
/// into a `Zeroizing` staging buffer after enforcing `MAX_ARCHIVE_WORKER_JSON_BYTES` pre-allocation.
///
/// # Arguments
/// * `reader` - Byte stream (such as locked child `stdin`) supplying the length-prefixed frame.
///
/// # Returns
/// `Ok(T)` on valid frame receipt and JSON deserialization, or `VaultError::Io` /
/// `VaultError::Serialization` on truncated I/O, oversized length headers, or invalid JSON.
fn read_worker_frame_from_reader<T: DeserializeOwned>(
    reader: &mut impl Read,
) -> Result<T, VaultError> {
    let mut prefix = [0u8; 4];
    reader.read_exact(&mut prefix)?;
    let len = u32::from_le_bytes(prefix) as usize;
    if len == 0 || len > MAX_ARCHIVE_WORKER_JSON_BYTES {
        return Err(VaultError::Serialization);
    }
    let mut payload = Zeroizing::new(vec![0u8; len]);
    reader.read_exact(payload.as_mut_slice())?;
    serde_json::from_slice(payload.as_slice()).map_err(|_| VaultError::Serialization)
}

/// Converts an in-worker `VaultError` into a serializable `ArchiveWorkerResponse::Error` preserving
/// whether the failure originated from host I/O vs archive validation/authentication.
///
/// # Arguments
/// * `error` - `VaultError` produced by `.1pux` or `.kdbx` archive preparation inside the worker.
///
/// # Returns
/// An `ArchiveWorkerResponse::Error` tagging `is_io` and the sanitized error message string.
fn map_worker_error(error: VaultError) -> ArchiveWorkerResponse {
    match error {
        VaultError::Io(io_err) => ArchiveWorkerResponse::Error {
            is_io: true,
            message: io_err.to_string(),
        },
        other => ArchiveWorkerResponse::Error {
            is_io: false,
            message: other.to_string(),
        },
    }
}

/// Reconstructs a parent-side `VaultError` from the worker's `(is_io, message)` error tuple using
/// a closed allowlist of static `VaultError::Crypto` diagnostics for non-I/O failures.
///
/// # Arguments
/// * `is_io` - `true` when the worker reported a filesystem `VaultError::Io` failure.
/// * `message` - Diagnostic message returned by the child worker.
///
/// # Returns
/// `VaultError::Io` when `is_io` is `true`, or the matching static `VaultError::Crypto` variant.
fn restore_vault_error(is_io: bool, message: &str) -> VaultError {
    if is_io {
        return VaultError::Io(io::Error::other(message.to_owned()));
    }
    match message {
        "invalid or unsupported 1Password archive" => {
            VaultError::Crypto("invalid or unsupported 1Password archive")
        }
        "invalid 1PUX ZIP structure" => VaultError::Crypto("invalid 1PUX ZIP structure"),
        "invalid 1PUX JSON payload" => VaultError::Crypto("invalid 1PUX JSON payload"),
        "1PUX input must be a regular file" => {
            VaultError::Crypto("1PUX input must be a regular file")
        }
        "1PUX archive exceeds the size limit" => {
            VaultError::Crypto("1PUX archive exceeds the size limit")
        }
        "1PUX item limit exceeded" => VaultError::Crypto("1PUX item limit exceeded"),
        "decompressed entry exceeds its limit" => {
            VaultError::Crypto("decompressed entry exceeds its limit")
        }
        "attachment total exceeds its limit" => {
            VaultError::Crypto("attachment total exceeds its limit")
        }
        "1PUX personal folder limit exceeded (16,384)" => {
            VaultError::Crypto("1PUX personal folder limit exceeded (16,384)")
        }
        "KDBX personal folder limit exceeded (16,384)" => {
            VaultError::Crypto("KDBX personal folder limit exceeded (16,384)")
        }
        "KDBX entry exceeds maximum custom field limit (32)" => {
            VaultError::Crypto("KDBX entry exceeds maximum custom field limit (32)")
        }
        "KeePass (.kdbx) authentication or parsing failed — check the archive password and optional keyfile" => {
            VaultError::Crypto(
                "KeePass (.kdbx) authentication or parsing failed — check the archive password and optional keyfile",
            )
        }
        "KDBX Argon2 parameters exceed safe DoS ceilings" => {
            VaultError::Crypto("KDBX Argon2 parameters exceed safe DoS ceilings")
        }
        "KDBX AES-KDF transform rounds exceed the safety ceiling" => {
            VaultError::Crypto("KDBX AES-KDF transform rounds exceed the safety ceiling")
        }
        "KDBX AES-KDF rounds exceed the safety ceiling" => {
            VaultError::Crypto("KDBX AES-KDF rounds exceed the safety ceiling")
        }
        "KDBX group hierarchy exceeds maximum nesting depth" => {
            VaultError::Crypto("KDBX group hierarchy exceeds maximum nesting depth")
        }
        "KDBX database exceeds maximum importable entry count (131,072)" => {
            VaultError::Crypto("KDBX database exceeds maximum importable entry count (131,072)")
        }
        "KDBX attachments exceed the 256 MiB single-import safety limit" => {
            VaultError::Crypto("KDBX attachments exceed the 256 MiB single-import safety limit")
        }
        "KDBX input file is empty or exceeds the 256 MiB limit" => {
            VaultError::Crypto("KDBX input file is empty or exceeds the 256 MiB limit")
        }
        "KDBX input must be a regular non-symlink file" => {
            VaultError::Crypto("KDBX input must be a regular non-symlink file")
        }
        "KeePass (.kdbx) import is not enabled in this minimal build" => {
            VaultError::Crypto("KeePass (.kdbx) import is not enabled in this minimal build")
        }
        _ if message.contains("KDBX") || message.contains("KeePass") => VaultError::Crypto(
            "KeePass (.kdbx) authentication or parsing failed — check the archive password and optional keyfile",
        ),
        _ if message.contains("1PUX") || message.contains("1Password") => {
            VaultError::Crypto("invalid or unsupported 1Password archive")
        }
        _ => VaultError::Crypto("archive validation or parsing failed"),
    }
}

/// Entrypoint executed by `coyoted --internal-parse-archive <1pux|kdbx>` inside the isolated child
/// process, reading one length-prefixed request from `stdin`, parsing the archive without holding
/// any vault keys, and writing one length-prefixed response frame to `stdout`.
///
/// # Arguments
/// * `kind` - Expected archive format selector (`"1pux"` or `"kdbx"`), cross-checked against the
///   deserialized `ArchiveWorkerRequest` variant.
///
/// # Returns
/// `Ok(())` once the encoded response frame is flushed to `stdout`, or `Err(String)` if the format
/// selector is unsupported, `stdin` framing is invalid, or `stdout` transmission fails.
pub fn run_archive_worker_stdio(kind: &str) -> Result<(), String> {
    if !matches!(kind, "1pux" | "kdbx") {
        return Err("unsupported internal archive parser format".to_owned());
    }
    let mut stdin = io::stdin().lock();
    let request: ArchiveWorkerRequest =
        read_worker_frame_from_reader(&mut stdin).map_err(|_| "invalid worker input".to_owned())?;

    let (response, raw_attachments) = match (kind, &request) {
        (
            "1pux",
            ArchiveWorkerRequest::OnePux {
                existing_folders,
                input_path,
                options,
            },
        ) => match prepare_1pux_from_path(existing_folders, input_path, *options) {
            Ok((created_folders, entries, report)) => {
                match split_entries_for_binary_wire(entries) {
                    Ok((wire_entries, raw_chunks)) => (
                        ArchiveWorkerResponse::OnePuxOk {
                            created_folders,
                            entries: wire_entries,
                            report,
                        },
                        raw_chunks,
                    ),
                    Err(error) => {
                        let mut created_folders = created_folders;
                        for (_, name) in &mut created_folders {
                            name.zeroize();
                        }
                        (map_worker_error(error), Vec::new())
                    }
                }
            }
            Err(error) => (map_worker_error(error), Vec::new()),
        },
        (
            "kdbx",
            ArchiveWorkerRequest::Kdbx {
                existing_folders,
                input_path,
                kdbx_password,
                keyfile_path,
                options,
            },
        ) => match prepare_kdbx_from_path(
            existing_folders,
            input_path,
            kdbx_password.as_ref().map(SensitiveString::as_str),
            keyfile_path.as_deref(),
            *options,
        ) {
            Ok((created_folders, entries, report)) => {
                match split_entries_for_binary_wire(entries) {
                    Ok((wire_entries, raw_chunks)) => (
                        ArchiveWorkerResponse::KdbxOk {
                            created_folders,
                            entries: wire_entries,
                            report,
                        },
                        raw_chunks,
                    ),
                    Err(error) => {
                        let mut created_folders = created_folders;
                        for (_, name) in &mut created_folders {
                            name.zeroize();
                        }
                        (map_worker_error(error), Vec::new())
                    }
                }
            }
            Err(error) => (map_worker_error(error), Vec::new()),
        },
        _ => (
            ArchiveWorkerResponse::Error {
                is_io: false,
                message: "worker format mismatch".to_owned(),
            },
            Vec::new(),
        ),
    };
    drop(request);

    let encoded = encode_worker_multipart_response(&response, &raw_attachments)
        .map_err(|_| "failed to encode worker output".to_owned())?;
    drop(raw_attachments);
    drop(response);

    let mut stdout = io::stdout().lock();
    stdout
        .write_all(encoded.as_slice())
        .and_then(|()| stdout.flush())
        .map_err(|_| "failed to write worker output".to_owned())
}

/// Resolves the current Unix effective user ID without `libc` calls inside library code by
/// inspecting `/proc/self` metadata on Linux or caching `/usr/bin/id -u` output on macOS.
///
/// # Arguments
/// * None.
///
/// # Returns
/// `Some(u32)` containing the effective Unix UID when determinable, or `None` if probing fails.
#[cfg(unix)]
pub(crate) fn current_unix_euid() -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    if let Ok(proc_self) = fs::metadata("/proc/self") {
        return Some(proc_self.uid());
    }
    static CACHED_EUID: std::sync::OnceLock<Option<u32>> = std::sync::OnceLock::new();
    *CACHED_EUID.get_or_init(|| {
        for id_bin in ["/usr/bin/id", "/bin/id"] {
            if !Path::new(id_bin).is_file() {
                continue;
            }
            let mut cmd = Command::new(id_bin);
            cmd.arg("-u");
            if let Ok(output) = crate::subprocess::run_command_with_timeout(
                &mut cmd,
                None,
                crate::subprocess::PROBE_TIMEOUT,
            ) && output.status.success()
                && let Ok(text) = std::str::from_utf8(&output.stdout)
                && let Ok(uid) = text.trim_ascii().parse::<u32>()
            {
                return Some(uid);
            }
        }
        None
    })
}

/// Verifies that `path` is a trusted, non-symlink worker binary (and on Unix that both the binary
/// and its parent directory are owned by `root` or the current `euid` without group/world write
/// permissions).
///
/// # Arguments
/// * `path` - Candidate filesystem path to the `coyoted` archive-worker executable.
///
/// # Returns
/// `true` when `path` passes all platform ownership, file-type, and permission checks; `false`
/// otherwise.
pub fn is_trusted_worker_binary(path: &Path) -> bool {
    let Ok(metadata) = fs::symlink_metadata(path) else {
        return false;
    };
    let regular_file = metadata.is_file() && !metadata.file_type().is_symlink();
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if !regular_file {
            return false;
        }
        let Some(euid) = current_unix_euid() else {
            return false;
        };
        let file_owned = metadata.uid() == euid || metadata.uid() == 0;
        let file_mode_ok = metadata.permissions().mode() & 0o022 == 0;
        if !file_owned || !file_mode_ok {
            return false;
        }
        let Some(raw_parent) = path.parent() else {
            return false;
        };
        let parent = if raw_parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            raw_parent
        };
        let Ok(parent_meta) = fs::symlink_metadata(parent) else {
            return false;
        };
        parent_meta.is_dir()
            && !parent_meta.file_type().is_symlink()
            && (parent_meta.uid() == euid || parent_meta.uid() == 0)
            && parent_meta.permissions().mode() & 0o022 == 0
    }
    #[cfg(not(unix))]
    {
        regular_file
    }
}

/// Checks whether `dir` looks like a Cargo build profile output directory (e.g. `target/debug` or
/// `target/<triple>/release`) during development or integration-test worker discovery.
///
/// # Arguments
/// * `dir` - Candidate ancestor directory of the running executable.
///
/// # Returns
/// `true` when `dir` contains `.cargo-lock` or sits beneath a `target` directory; `false`
/// otherwise.
fn is_cargo_profile_dir(dir: &Path) -> bool {
    dir.join(".cargo-lock").is_file()
        || dir
            .parent()
            .and_then(Path::file_name)
            .is_some_and(|name| name == "target")
        || dir
            .parent()
            .and_then(Path::parent)
            .and_then(Path::file_name)
            .is_some_and(|name| name == "target")
}

/// Checks whether `exe` is running from a Cargo test-runner binary inside `deps/` or `build/.../out/`
/// so integration tests can locate the sibling `coyoted` binary in the active Cargo profile.
///
/// # Arguments
/// * `exe` - Path to the currently executing process binary (`std::env::current_exe()`).
///
/// # Returns
/// `true` when `exe` resides in a Cargo `deps` or build-script `out` directory; `false` otherwise.
fn is_cargo_test_runner_path(exe: &Path) -> bool {
    let Some(parent) = exe.parent() else {
        return false;
    };
    let Some(parent_name) = parent.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    if parent_name == "deps" {
        return parent.parent().is_some_and(is_cargo_profile_dir);
    }
    if parent_name == "out" {
        return parent
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
            .is_some_and(|dir| dir.file_name().is_some_and(|name| name == "build"));
    }
    false
}

/// Resolves and validates the trusted `coyoted` executable (or an explicit override) used to spawn
/// the isolated archive parser worker subprocess.
///
/// # Arguments
/// * `override_path` - Optional explicit binary path validated via `is_trusted_worker_binary`
///   instead of probing `current_exe()` and sibling directories.
///
/// # Returns
/// `Ok(PathBuf)` pointing to a verified `coyoted` binary, or `VaultError::Io` / `VaultError::Crypto`
/// if no trusted worker binary is found or `override_path` fails trust validation.
pub fn locate_archive_worker(override_path: Option<&Path>) -> Result<PathBuf, VaultError> {
    if let Some(explicit) = override_path {
        return if is_trusted_worker_binary(explicit) {
            Ok(explicit.to_path_buf())
        } else {
            Err(VaultError::Crypto(
                "archive parser worker binary is not trusted",
            ))
        };
    }

    if let Some(env_bin) = std::env::var_os("COYOTED_BIN") {
        let candidate = PathBuf::from(env_bin);
        if candidate.is_absolute() && is_trusted_worker_binary(&candidate) {
            return Ok(candidate);
        }
    }

    let bin_name = if cfg!(windows) {
        "coyoted.exe"
    } else {
        "coyoted"
    };
    let current = std::env::current_exe().map_err(VaultError::Io)?;
    if current
        .file_stem()
        .and_then(|stem| stem.to_str())
        .is_some_and(|stem| stem.eq_ignore_ascii_case("coyoted"))
        && is_trusted_worker_binary(&current)
    {
        return Ok(current);
    }

    if let Some(parent) = current.parent() {
        let sibling = parent.join(bin_name);
        if is_trusted_worker_binary(&sibling) {
            return Ok(sibling);
        }
    }

    if cfg!(debug_assertions) || is_cargo_test_runner_path(&current) {
        for ancestor in current.ancestors().skip(1).take(7) {
            if is_cargo_profile_dir(ancestor) {
                let target_bin = ancestor.join(bin_name);
                if is_trusted_worker_binary(&target_bin) {
                    return Ok(target_bin);
                }
            }
        }
    }

    Err(VaultError::Crypto(
        "coyoted archive parser worker binary is unavailable",
    ))
}

/// Spawns `coyoted --internal-parse-archive <kind>` with a sanitized environment, feeds the
/// length-prefixed `request` over `stdin`, enforces `ARCHIVE_WORKER_TIMEOUT` and output byte caps,
/// and returns the raw zeroizing multi-part `stdout` buffer for zero-Base64 decoding.
///
/// # Arguments
/// * `override_path` - Optional explicit path to a trusted `coyoted` worker binary.
/// * `kind` - Static archive format argument (`"1pux"` or `"kdbx"`).
/// * `request` - Structured `ArchiveWorkerRequest` serialized into a zeroizing stdio frame.
///
/// # Returns
/// `Ok(Zeroizing<Vec<u8>>)` containing the worker's binary multi-part response buffer, or a
/// `VaultError` on untrusted path, timeout, oversized output, or abnormal worker exit.
fn invoke_archive_worker_raw(
    override_path: Option<&Path>,
    kind: &'static str,
    request: &ArchiveWorkerRequest,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let worker = locate_archive_worker(override_path)?;
    let frame = encode_worker_frame(request)?;
    let mut command = Command::new(worker);
    command.args(["--internal-parse-archive", kind]).env_clear();
    for var in ["SYSTEMROOT", "WINDIR", "PATH"] {
        if let Some(val) = std::env::var_os(var) {
            command.env(var, val);
        }
    }
    let output = run_command_with_timeout_bounded(
        &mut command,
        Some(frame.as_slice()),
        ARCHIVE_WORKER_TIMEOUT,
        MAX_ARCHIVE_WORKER_FRAME_BYTES.saturating_add(16),
        MAX_ARCHIVE_WORKER_STDERR_BYTES,
    )
    .map_err(|error| match error.kind() {
        io::ErrorKind::TimedOut => VaultError::Crypto("archive parser worker timed out"),
        io::ErrorKind::InvalidData => VaultError::Crypto("archive worker frame exceeds size limit"),
        _ => VaultError::Io(error),
    })?;
    if !output.status.success() {
        return Err(VaultError::Crypto(
            "archive parser worker terminated unexpectedly",
        ));
    }
    Ok(output.stdout)
}

/// Parses a `.1pux` archive inside an isolated `coyoted --internal-parse-archive 1pux` child
/// process and validates all returned records before handing them to the vault session.
///
/// # Arguments
/// * `worker_override` - Optional explicit path to a trusted `coyoted` worker binary.
/// * `existing_folders` - Current `(Uuid, name)` folders used to deduplicate imported folder names.
/// * `input_path` - Filesystem path to the source `.1pux` archive file.
/// * `options` - Import configuration flags (including `dry_run` mode).
///
/// # Returns
/// `Ok(PreparedOnePuxOutput)` containing newly created folders, validated import entries (empty
/// on `dry_run`), and the import summary report, or a `VaultError` if worker execution or archive
/// validation fails.
pub fn parse_1pux_in_worker(
    worker_override: Option<&Path>,
    existing_folders: Vec<(Uuid, String)>,
    input_path: PathBuf,
    options: OnePuxImportOptions,
) -> Result<PreparedOnePuxOutput, VaultError> {
    let request = ArchiveWorkerRequest::OnePux {
        existing_folders,
        input_path,
        options,
    };
    let raw_output = invoke_archive_worker_raw(worker_override, "1pux", &request)?;
    let (mut response, raw_tail) =
        decode_worker_multipart_header::<ArchiveWorkerResponse>(raw_output.as_slice())
            .map_err(|_| VaultError::Crypto("archive parser worker returned invalid output"))?;
    match response {
        ArchiveWorkerResponse::OnePuxOk {
            ref mut created_folders,
            ref mut entries,
            ref report,
        } => {
            let mut folders = std::mem::take(created_folders);
            let report_out = report.clone();
            if options.dry_run {
                if !entries.is_empty() || !raw_tail.is_empty() {
                    for (_, name) in &mut folders {
                        name.zeroize();
                    }
                    return Err(VaultError::Crypto(
                        "archive parser worker returned invalid output",
                    ));
                }
                Ok((folders, Vec::new(), report_out))
            } else {
                let raw_entries = std::mem::take(entries);
                match decode_entries(raw_entries, raw_tail) {
                    Ok(decoded) => Ok((folders, decoded, report_out)),
                    Err(error) => {
                        for (_, name) in &mut folders {
                            name.zeroize();
                        }
                        Err(error)
                    }
                }
            }
        }
        ArchiveWorkerResponse::Error { is_io, ref message } => {
            if !raw_tail.is_empty() {
                return Err(VaultError::Crypto(
                    "archive parser worker returned invalid output",
                ));
            }
            Err(restore_vault_error(is_io, message))
        }
        ArchiveWorkerResponse::KdbxOk { .. } => Err(VaultError::Crypto(
            "archive parser worker returned mismatched format",
        )),
    }
}

/// Parses and decrypts a `.kdbx` database inside an isolated `coyoted --internal-parse-archive kdbx`
/// child process and validates all returned records before handing them to the vault session.
///
/// # Arguments
/// * `worker_override` - Optional explicit path to a trusted `coyoted` worker binary.
/// * `existing_folders` - Current `(Uuid, name)` folders used to deduplicate imported group names.
/// * `input_path` - Filesystem path to the source `.kdbx` database file.
/// * `kdbx_password` - Optional `.kdbx` archive passphrase (transmitted over zeroizing child `stdin`,
///   never via CLI arguments or environment variables).
/// * `keyfile_path` - Optional filesystem path to an external KeePass keyfile.
/// * `options` - Import configuration flags (including `dry_run` mode).
///
/// # Returns
/// `Ok(PreparedKdbxOutput)` containing newly created folders, validated import entries (empty on
/// `dry_run`), and the import summary report, or a `VaultError` if worker execution, archive
/// authentication, KDF safety bounds, or record validation fails.
pub fn parse_kdbx_in_worker(
    worker_override: Option<&Path>,
    existing_folders: Vec<(Uuid, String)>,
    input_path: PathBuf,
    kdbx_password: Option<&str>,
    keyfile_path: Option<PathBuf>,
    options: KdbxImportOptions,
) -> Result<PreparedKdbxOutput, VaultError> {
    let request = ArchiveWorkerRequest::Kdbx {
        existing_folders,
        input_path,
        kdbx_password: kdbx_password.map(SensitiveString::new),
        keyfile_path,
        options,
    };
    let raw_output = invoke_archive_worker_raw(worker_override, "kdbx", &request)?;
    let (mut response, raw_tail) =
        decode_worker_multipart_header::<ArchiveWorkerResponse>(raw_output.as_slice())
            .map_err(|_| VaultError::Crypto("archive parser worker returned invalid output"))?;
    match response {
        ArchiveWorkerResponse::KdbxOk {
            ref mut created_folders,
            ref mut entries,
            ref report,
        } => {
            let mut folders = std::mem::take(created_folders);
            let report_out = *report;
            if options.dry_run {
                if !entries.is_empty() || !raw_tail.is_empty() {
                    for (_, name) in &mut folders {
                        name.zeroize();
                    }
                    return Err(VaultError::Crypto(
                        "archive parser worker returned invalid output",
                    ));
                }
                Ok((folders, Vec::new(), report_out))
            } else {
                let raw_entries = std::mem::take(entries);
                match decode_entries(raw_entries, raw_tail) {
                    Ok(decoded) => Ok((folders, decoded, report_out)),
                    Err(error) => {
                        for (_, name) in &mut folders {
                            name.zeroize();
                        }
                        Err(error)
                    }
                }
            }
        }
        ArchiveWorkerResponse::Error { is_io, ref message } => {
            if !raw_tail.is_empty() {
                return Err(VaultError::Crypto(
                    "archive parser worker returned invalid output",
                ));
            }
            Err(restore_vault_error(is_io, message))
        }
        ArchiveWorkerResponse::OnePuxOk { .. } => Err(VaultError::Crypto(
            "archive parser worker returned mismatched format",
        )),
    }
}

#[cfg(test)]
mod tests {
    use coyote_vault_core::{
        envelope::{ItemType, MAX_ITEM_PASSWORD_BYTES, RecordKind, VaultRecord},
        sync::{FieldClocks, HlcTimestamp},
    };
    use uuid::Uuid;

    use super::{WirePreparedEntry, decode_entries, decode_entries_into, locate_archive_worker};

    fn sample_real_record(title: &str, secret: &str) -> VaultRecord {
        VaultRecord {
            kind: RecordKind::Real,
            revision: 1,
            title: title.to_owned(),
            username: "alice@example.org".to_owned(),
            password: secret.to_owned(),
            item_type: ItemType::Login,
            totp: None,
            details: None,
            custom_fields: Vec::new(),
            password_history: Vec::new(),
            history_cleared_hlc: HlcTimestamp::default(),
            url: Some("https://acme.example".to_owned()),
            notes: Some("sensitive archive note".to_owned()),
            updated_at_unix: 1_700_000_000,
            folder_id: None,
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            trashed_at_unix: None,
            hlc: HlcTimestamp::default(),
            clocks: Some(FieldClocks::default()),
            shared_folder: None,
            file: None,
            integration_settings: None,
        }
    }

    #[test]
    fn archive_worker_rejects_world_writable_parent_and_zeroizes_on_partial_decode_error() {
        assert!(locate_archive_worker(Some(std::env::temp_dir().as_path())).is_err());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir = tempfile::TempDir::new().unwrap();
            let insecure_parent = dir.path().join("world-writable");
            std::fs::create_dir_all(&insecure_parent).unwrap();
            let worker_bin = insecure_parent.join("coyoted");
            std::fs::write(&worker_bin, b"#!/bin/sh\nexit 0\n").unwrap();
            std::fs::set_permissions(&worker_bin, std::fs::Permissions::from_mode(0o755)).unwrap();

            // Trusted when parent is private `0700` and owned by current user.
            std::fs::set_permissions(&insecure_parent, std::fs::Permissions::from_mode(0o700))
                .unwrap();
            assert_eq!(
                locate_archive_worker(Some(&worker_bin)).unwrap(),
                worker_bin
            );

            // Rejected when parent directory is world-writable (`0777`), even if binary itself is `0755`.
            std::fs::set_permissions(&insecure_parent, std::fs::Permissions::from_mode(0o777))
                .unwrap();
            assert!(locate_archive_worker(Some(&worker_bin)).is_err());
        }

        let valid_first = WirePreparedEntry {
            id: Uuid::new_v4(),
            record: sample_real_record("Entry One", "EntryOneTopSecretPassphrase!"),
            attachments: Vec::new(),
        };
        let invalid_second = WirePreparedEntry {
            id: Uuid::new_v4(),
            record: sample_real_record("Entry Two", &"X".repeat(MAX_ITEM_PASSWORD_BYTES + 1)),
            attachments: Vec::new(),
        };
        let mut staged = Vec::new();
        assert!(decode_entries_into(vec![valid_first, invalid_second], &[], &mut staged).is_err());
        assert_eq!(staged.len(), 1);
        assert!(staged[0].1.title.is_empty());
        assert!(staged[0].1.username.is_empty());
        assert!(staged[0].1.password.is_empty());
        assert!(staged[0].1.url.is_none());
        assert!(staged[0].1.notes.is_none());

        let valid_again = WirePreparedEntry {
            id: Uuid::new_v4(),
            record: sample_real_record("Entry One", "EntryOneTopSecretPassphrase!"),
            attachments: Vec::new(),
        };
        let bad_again = WirePreparedEntry {
            id: Uuid::new_v4(),
            record: sample_real_record("Entry Two", &"Y".repeat(MAX_ITEM_PASSWORD_BYTES + 1)),
            attachments: Vec::new(),
        };
        assert!(decode_entries(vec![valid_again, bad_again], &[]).is_err());
    }
}
