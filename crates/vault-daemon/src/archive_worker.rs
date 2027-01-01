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
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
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
    protocol::{CxfImportReportView, SensitiveString},
    subprocess::ARCHIVE_WORKER_TIMEOUT,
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

/// Tagged stdio request sent from the parent `coyoted` process to the isolated `.1pux`, `.kdbx`,
/// or FIDO `CXF` parser worker.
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
    Cxf {
        existing_passkeys: Vec<(String, String)>,
        input_path: PathBuf,
        passphrase: Option<SensitiveString>,
        allow_test_kdf: bool,
        dry_run: bool,
        now_unix: i64,
    },
}

impl Drop for ArchiveWorkerRequest {
    /// Zeroizes folder names, passkey identifiers, and any archive passphrase stored inside the
    /// request on drop.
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
            Self::Cxf {
                existing_passkeys,
                passphrase,
                ..
            } => {
                for (rp_id, cred_id) in existing_passkeys {
                    rp_id.zeroize();
                    cred_id.zeroize();
                }
                passphrase.zeroize();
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
    CxfOk {
        entries: Vec<WirePreparedEntry>,
        report: CxfImportReportView,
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
            Self::CxfOk { entries, .. } => {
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
        let mut record = std::mem::replace(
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
                require_step_up: false,
                hlc: Default::default(),
                clocks: None,
                shared_folder: None,
                file: None,
                integration_settings: None,
                emergency_policy: None,
                guardian_pass: None,
                passkey: None,
            },
        );
        let attachments = std::mem::take(&mut slot.2);
        let mut wire_attachments = Vec::with_capacity(attachments.len());
        let mut att_iter = attachments.into_iter();
        while let Some((mut filename, bytes)) = att_iter.next() {
            let Some(next_total) = total_attachment_bytes.checked_add(bytes.len()) else {
                filename.zeroize();
                for (mut rem_name, mut rem_bytes) in att_iter {
                    rem_name.zeroize();
                    rem_bytes.zeroize();
                }
                record.zeroize();
                wire_attachments.zeroize();
                wire_entries.clear();
                raw_chunks.clear();
                zeroize_prepared_entries(&mut entries);
                return Err(VaultError::Crypto("attachment total exceeds its limit"));
            };
            let Ok(byte_len) = u32::try_from(bytes.len()) else {
                filename.zeroize();
                for (mut rem_name, mut rem_bytes) in att_iter {
                    rem_name.zeroize();
                    rem_bytes.zeroize();
                }
                record.zeroize();
                wire_attachments.zeroize();
                wire_entries.clear();
                raw_chunks.clear();
                zeroize_prepared_entries(&mut entries);
                return Err(VaultError::Crypto("attachment total exceeds its limit"));
            };
            if next_total > MAX_ARCHIVE_WORKER_TOTAL_ATTACHMENT_BYTES {
                filename.zeroize();
                for (mut rem_name, mut rem_bytes) in att_iter {
                    rem_name.zeroize();
                    rem_bytes.zeroize();
                }
                record.zeroize();
                wire_attachments.zeroize();
                wire_entries.clear();
                raw_chunks.clear();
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

/// Zeroizes every `VaultRecord`, attachment filename, and attachment buffer in a slice of
/// `PreparedImportEntry` items.
///
/// # Arguments
/// * `entries` - Mutable slice of decoded import entries whose plaintext must be scrubbed in place.
///
/// # Returns
/// `()` after zeroizing every record, attachment filename, and attachment byte vector.
pub fn zeroize_prepared_entries(entries: &mut [PreparedImportEntry]) {
    for (_, record, attachments) in entries {
        record.zeroize();
        for (filename, bytes) in attachments.iter_mut() {
            filename.zeroize();
            bytes.zeroize();
        }
        attachments.clear();
    }
}

/// RAII guard ensuring decoded `PreparedImportEntry` items (including attachment filenames and
/// record secrets) are zeroized automatically whenever an import batch drops or unwinds early.
pub struct ZeroizePreparedGuard(pub Vec<PreparedImportEntry>);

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

/// Maximum initial allocation quantum (`1 MiB`) when streaming length-prefixed chunks from a child
/// worker pipe so a forged 4-byte `u32` header cannot pre-allocate `256 MiB` upfront.
const STREAM_CHUNK_RESERVE_CAP: usize = 1024 * 1024;

/// Reads up to `buf.len()` bytes from `reader`, retrying `ErrorKind::Interrupted` until `buf` is
/// completely filled or clean EOF occurs.
///
/// # Arguments
/// * `reader` - Input byte stream supplying worker framing bytes.
/// * `buf` - Destination slice to fill.
///
/// # Returns
/// `Ok(read_count)` in `0..=buf.len()` (`< buf.len()` strictly when EOF is reached early), or
/// `Err(io::Error)` on underlying stream failure.
fn read_up_to_full(reader: &mut (impl Read + ?Sized), buf: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0usize;
    while filled < buf.len() {
        let Some(tail) = buf.get_mut(filled..) else {
            break;
        };
        match reader.read(tail) {
            Ok(0) => break,
            Ok(n) => filled = filled.saturating_add(n),
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(filled)
}

/// Streams exactly `exact_len` bytes from `reader` into a `Zeroizing<Vec<u8>>` without allocating
/// more than `STREAM_CHUNK_RESERVE_CAP` (`1 MiB`) ahead of actually received pipe bytes.
///
/// # Arguments
/// * `reader` - Input byte stream supplying the payload slice.
/// * `exact_len` - Exact byte count expected from `reader`.
///
/// # Returns
/// `Ok(Zeroizing<Vec<u8>>)` of length `exact_len`, or `Err(VaultError::Serialization)` if EOF or a
/// read error occurs early (after scrubbing any partial bytes).
fn read_exact_zeroizing_vec(
    reader: &mut impl Read,
    exact_len: usize,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    if exact_len == 0 {
        return Ok(Zeroizing::new(Vec::new()));
    }
    let mut buf = Zeroizing::new(Vec::with_capacity(exact_len.min(STREAM_CHUNK_RESERVE_CAP)));
    let mut taken = reader.take(exact_len as u64);
    if taken.read_to_end(&mut buf).is_err() || buf.len() != exact_len {
        buf.zeroize();
        return Err(VaultError::Serialization);
    }
    Ok(buf)
}

/// Zeroize-on-drop wrapper around a `BTreeSet<String>` of lowercased personal-folder names used
/// during pre-lock archive worker validation.
struct ZeroizeNameSet(std::collections::BTreeSet<String>);

impl Drop for ZeroizeNameSet {
    /// Scrubs every heap-allocated folder name string inside `self.0` on drop.
    ///
    /// # Arguments
    /// * `&mut self` - [`ZeroizeNameSet`] leaving scope.
    ///
    /// # Returns
    /// `()` after zeroizing every string in the set.
    fn drop(&mut self) {
        for mut name in std::mem::take(&mut self.0) {
            name.zeroize();
        }
    }
}

/// Validates pre-lock personal-folder descriptors returned by `--internal-parse-archive`,
/// enforcing [`coyote_vault_core::storage::MAX_INDEX_PERSONAL_FOLDERS`] (`16,384`), non-empty
/// control/BiDi-clean folder names, rejection of reserved system singleton UUIDs
/// ([`coyote_vault_core::envelope::is_reserved_system_record_id`]), and pairwise UUID uniqueness.
///
/// # Arguments
/// * `folders` - Slice of `(folder_id, name)` pairs returned in `ArchiveWorkerResponse`.
/// * `seen_ids` - Mutable set recording every unique folder UUID before item UUID validation runs.
///
/// # Returns
/// `Ok(())` when all folder descriptors are unique and valid, or `Err(VaultError)` otherwise.
fn validate_created_folders_pre_lock(
    folders: &[(Uuid, String)],
    seen_ids: &mut std::collections::BTreeSet<Uuid>,
) -> Result<(), VaultError> {
    if folders.len() > coyote_vault_core::storage::MAX_INDEX_PERSONAL_FOLDERS {
        return Err(VaultError::Crypto("archive exceeds personal folder limit"));
    }
    let mut seen_names = ZeroizeNameSet(std::collections::BTreeSet::new());
    for (folder_id, name) in folders {
        if coyote_vault_core::envelope::is_reserved_system_record_id(folder_id)
            || !seen_ids.insert(*folder_id)
        {
            return Err(VaultError::Serialization);
        }
        if name.is_empty()
            || name.chars().count() > coyote_vault_core::envelope::MAX_PERSONAL_FOLDER_NAME_CHARS
            || name
                .chars()
                .any(|ch| coyote_vault_core::envelope::is_bidi_control(ch) || ch.is_control())
            || !seen_names.0.insert(name.to_ascii_lowercase())
        {
            return Err(VaultError::Serialization);
        }
    }
    Ok(())
}

/// Validates and streams wire entries plus their length-prefixed binary attachment chunks from
/// `reader` into `out`, rejecting reserved or duplicate UUIDs in `seen_ids` and zeroizing both the
/// failing record and all previously staged entries in `out` if any payload violates bounds.
///
/// # Arguments
/// * `entries` - Deserialized `WirePreparedEntry` items received from the isolated child worker.
/// * `reader` - Stream supplying `[raw_attachment_len: u32_le][raw_bytes]...` chunks.
/// * `seen_ids` - Mutable UUID set pre-seeded with `created_folders` UUIDs to reject collisions.
/// * `allowed_folder_ids` - Optional set of valid personal-folder UUIDs (`created_folders ∪ existing_folders`).
/// * `out` - Destination buffer receiving validated `(Uuid, VaultRecord, attachments)` tuples.
///
/// # Returns
/// `Ok(())` when every record has a unique non-reserved UUID, passes
/// `VaultRecord::validate_real_payload`, and matches its binary attachment stream with zero
/// trailing bytes, or a `VaultError` after scrubbing all partially decoded plaintext.
fn decode_entries_from_reader_into(
    mut entries: Vec<WirePreparedEntry>,
    reader: &mut impl Read,
    seen_ids: &mut std::collections::BTreeSet<Uuid>,
    allowed_folder_ids: Option<&std::collections::BTreeSet<Uuid>>,
    out: &mut Vec<PreparedImportEntry>,
) -> Result<(), VaultError> {
    if entries.len() > crate::import_1pux::MAX_1PUX_ITEMS {
        for entry in &mut entries {
            entry.record.zeroize();
            for att in &mut entry.attachments {
                att.filename.zeroize();
            }
        }
        zeroize_prepared_entries(out);
        return Err(VaultError::Crypto("archive exceeds item limit"));
    }
    let scrub_partial_attachments = |atts: &mut Vec<(String, Zeroizing<Vec<u8>>)>| {
        for (name, bytes) in atts.iter_mut() {
            name.zeroize();
            bytes.zeroize();
        }
        atts.clear();
    };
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
                require_step_up: false,
                hlc: Default::default(),
                clocks: None,
                shared_folder: None,
                file: None,
                integration_settings: None,
                emergency_policy: None,
                guardian_pass: None,
                passkey: None,
            },
        );
        if coyote_vault_core::envelope::is_reserved_system_record_id(&entry.id)
            || !seen_ids.insert(entry.id)
            || record.kind != coyote_vault_core::envelope::RecordKind::Real
            || record.folder_id.is_some()
            || record.personal_folder_id.is_some_and(|pfid| {
                coyote_vault_core::envelope::is_reserved_system_record_id(&pfid)
            })
            || record.personal_folder_id == Some(entry.id)
            || record.personal_folder_id.is_some_and(|pfid| {
                allowed_folder_ids.is_some_and(|allowed| !allowed.contains(&pfid))
            })
        {
            record.zeroize();
            zeroize_prepared_entries(out);
            return Err(VaultError::Serialization);
        }
        if let Err(error) = record.validate_real_payload() {
            record.zeroize();
            zeroize_prepared_entries(out);
            return Err(error);
        }
        if entry.attachments.len() > coyote_vault_core::files::MAX_ATTACHMENTS_PER_ITEM {
            record.zeroize();
            zeroize_prepared_entries(out);
            return Err(VaultError::Crypto("item exceeds maximum attachment count"));
        }
        let mut attachments = Vec::with_capacity(entry.attachments.len());
        for attachment in &entry.attachments {
            if let Err(error) = coyote_vault_core::files::validate_filename(&attachment.filename) {
                record.zeroize();
                scrub_partial_attachments(&mut attachments);
                zeroize_prepared_entries(out);
                return Err(error);
            }
            if (attachment.byte_len as usize) > coyote_vault_core::files::MAX_FILE_BYTES {
                record.zeroize();
                scrub_partial_attachments(&mut attachments);
                zeroize_prepared_entries(out);
                return Err(VaultError::Crypto("attachment exceeds maximum file size"));
            }
            let mut prefix_bytes = [0u8; 4];
            let Ok(read_prefix) = read_up_to_full(reader, &mut prefix_bytes) else {
                record.zeroize();
                scrub_partial_attachments(&mut attachments);
                zeroize_prepared_entries(out);
                return Err(VaultError::Serialization);
            };
            if read_prefix != 4 {
                record.zeroize();
                scrub_partial_attachments(&mut attachments);
                zeroize_prepared_entries(out);
                return Err(VaultError::Serialization);
            }
            let chunk_len_u32 = u32::from_le_bytes(prefix_bytes);
            if chunk_len_u32 != attachment.byte_len {
                record.zeroize();
                scrub_partial_attachments(&mut attachments);
                zeroize_prepared_entries(out);
                return Err(VaultError::Serialization);
            }
            let chunk_len = chunk_len_u32 as usize;
            let Some(next_total) = total_attachment_bytes.checked_add(chunk_len) else {
                record.zeroize();
                scrub_partial_attachments(&mut attachments);
                zeroize_prepared_entries(out);
                return Err(VaultError::Serialization);
            };
            if next_total > MAX_ARCHIVE_WORKER_TOTAL_ATTACHMENT_BYTES {
                record.zeroize();
                scrub_partial_attachments(&mut attachments);
                zeroize_prepared_entries(out);
                return Err(VaultError::Crypto("attachment total exceeds its limit"));
            }
            let Ok(chunk_buf) = read_exact_zeroizing_vec(reader, chunk_len) else {
                record.zeroize();
                scrub_partial_attachments(&mut attachments);
                zeroize_prepared_entries(out);
                return Err(VaultError::Serialization);
            };
            total_attachment_bytes = next_total;
            attachments.push((attachment.filename.clone(), chunk_buf));
        }
        out.push((entry.id, record, attachments));
    }
    let mut trailing = [0u8; 1];
    match read_up_to_full(reader, &mut trailing) {
        Ok(0) => Ok(()),
        _ => {
            zeroize_prepared_entries(out);
            Err(VaultError::Serialization)
        }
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
#[cfg(test)]
fn decode_entries_into(
    entries: Vec<WirePreparedEntry>,
    raw_tail: &[u8],
    out: &mut Vec<PreparedImportEntry>,
) -> Result<(), VaultError> {
    let mut cursor = raw_tail;
    let mut seen_ids = std::collections::BTreeSet::new();
    decode_entries_from_reader_into(entries, &mut cursor, &mut seen_ids, None, out)
}

/// Decodes and validates a batch of `WirePreparedEntry` values and their binary attachment stream
/// directly from `reader` under a drop-safe zeroizing guard, enforcing UUID uniqueness against
/// `seen_ids` and optional personal-folder membership against `allowed_folder_ids`.
///
/// # Arguments
/// * `entries` - Wire entries returned by the isolated archive parser worker.
/// * `reader` - Stream supplying `[raw_attachment_len: u32_le][raw_bytes]...` chunks.
/// * `seen_ids` - Mutable UUID set pre-seeded with `created_folders` UUIDs.
/// * `allowed_folder_ids` - Optional set of valid personal-folder UUIDs (`created_folders ∪ existing_folders`).
///
/// # Returns
/// `Ok(Vec<PreparedImportEntry>)` containing validated records and zeroizing attachment buffers, or
/// a `VaultError` if any UUID, record, or attachment fails validation.
fn decode_entries_from_reader(
    entries: Vec<WirePreparedEntry>,
    reader: &mut impl Read,
    seen_ids: &mut std::collections::BTreeSet<Uuid>,
    allowed_folder_ids: Option<&std::collections::BTreeSet<Uuid>>,
) -> Result<Vec<PreparedImportEntry>, VaultError> {
    let mut guard = ZeroizePreparedGuard(Vec::with_capacity(entries.len()));
    decode_entries_from_reader_into(entries, reader, seen_ids, allowed_folder_ids, &mut guard.0)?;
    Ok(std::mem::take(&mut guard.0))
}

/// Decodes and validates a batch of `WirePreparedEntry` values and their binary attachment stream
/// slice under a drop-safe zeroizing guard.
///
/// # Arguments
/// * `entries` - Wire entries returned by the isolated archive parser worker.
/// * `raw_tail` - Trailing binary attachment stream (`[raw_attachment_len: u32_le][raw_bytes]...`).
///
/// # Returns
/// `Ok(Vec<PreparedImportEntry>)` containing validated records and zeroizing attachment buffers, or
/// a `VaultError` if any record or attachment fails validation.
#[cfg(test)]
fn decode_entries(
    entries: Vec<WirePreparedEntry>,
    raw_tail: &[u8],
) -> Result<Vec<PreparedImportEntry>, VaultError> {
    let mut cursor = raw_tail;
    let mut seen_ids = std::collections::BTreeSet::new();
    decode_entries_from_reader(entries, &mut cursor, &mut seen_ids, None)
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

/// Streams an `ArchiveWorkerResponse` plus raw binary attachment chunks directly to `writer` in
/// the multi-part wire format
/// `[json_header_len: u32_le][json_metadata_without_attachment_bytes][raw_attachment_len: u32_le][raw_attachment_bytes]...`
/// without allocating a second `520 MiB` coalesced buffer in the child worker.
///
/// # Arguments
/// * `writer` - Destination output stream (such as locked child `stdout`).
/// * `response` - Worker response header containing records and `WireAttachmentMeta` descriptors
///   (dropped immediately after JSON serialization).
/// * `raw_attachments` - Ordered zeroizing raw attachment payloads dropped chunk-by-chunk as written.
///
/// # Returns
/// `Ok(())` once all parts are written and flushed, or `VaultError` if bounds or `stdout` writes fail.
fn write_worker_multipart_response(
    writer: &mut impl Write,
    response: ArchiveWorkerResponse,
    raw_attachments: Vec<Zeroizing<Vec<u8>>>,
) -> Result<(), VaultError> {
    let json_payload =
        Zeroizing::new(serde_json::to_vec(&response).map_err(|_| VaultError::Serialization)?);
    drop(response);
    if json_payload.is_empty() || json_payload.len() > MAX_ARCHIVE_WORKER_JSON_BYTES {
        return Err(VaultError::Crypto(
            "archive worker frame exceeds size limit",
        ));
    }
    let mut total_att_bytes = 0usize;
    let mut framing_bytes = 4usize
        .checked_add(json_payload.len())
        .ok_or(VaultError::Serialization)?;
    for chunk in &raw_attachments {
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
    writer.write_all(&json_len.to_le_bytes())?;
    writer.write_all(json_payload.as_slice())?;
    drop(json_payload);
    for chunk in raw_attachments {
        let att_len = u32::try_from(chunk.len()).map_err(|_| VaultError::Serialization)?;
        writer.write_all(&att_len.to_le_bytes())?;
        writer.write_all(chunk.as_slice())?;
        drop(chunk);
    }
    writer.flush()?;
    Ok(())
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
        let mut sanitized = String::with_capacity(message.len().min(256));
        for ch in message.chars() {
            if sanitized.len() + ch.len_utf8() > 256 {
                break;
            }
            let is_bidi = matches!(
                ch,
                '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}'
            );
            if ch.is_control() || is_bidi {
                sanitized.push('\u{FFFD}');
            } else {
                sanitized.push(ch);
            }
        }
        return VaultError::Io(io::Error::other(sanitized));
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
        "encrypted FIDO CXF file requires an export passphrase" => {
            VaultError::Crypto("encrypted FIDO CXF file requires an export passphrase")
        }
        "invalid encrypted FIDO CXF header" => {
            VaultError::Crypto("invalid encrypted FIDO CXF header")
        }
        "unencrypted FIDO CXF (.cxf) file does not accept a passphrase" => {
            VaultError::Crypto("unencrypted FIDO CXF (.cxf) file does not accept a passphrase")
        }
        "FIDO CXF input must be a regular non-symlink file" => {
            VaultError::Crypto("FIDO CXF input must be a regular non-symlink file")
        }
        "FIDO CXF input file is empty or exceeds the size limit" => {
            VaultError::Crypto("FIDO CXF input file is empty or exceeds the size limit")
        }
        "FIDO CXF JSON exceeds size limit" => {
            VaultError::Crypto("FIDO CXF JSON exceeds size limit")
        }
        "encrypted CXF Argon2id parameters fall below minimum security floor" => {
            VaultError::Crypto(
                "encrypted CXF Argon2id parameters fall below minimum security floor",
            )
        }
        "encrypted CXF Argon2id parameters exceed safe DoS ceiling" => {
            VaultError::Crypto("encrypted CXF Argon2id parameters exceed safe DoS ceiling")
        }
        "FIDO CXF decryption failed — check the export passphrase" => {
            VaultError::Crypto("FIDO CXF decryption failed — check the export passphrase")
        }
        _ if message.contains("CXF")
            || message.contains("PKCS#8")
            || message.contains("passkey") =>
        {
            VaultError::Crypto(
                "FIDO CXF authentication or parsing failed — check the file and optional export passphrase",
            )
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

/// Parses and optionally decrypts a FIDO Alliance `CXF` v1.0 (`.cxf` or `.coyote-cxf`) file
/// inside the isolated archive worker process, deduplicating passkeys by `(rp_id, credential_id)`
/// against `existing_passkeys` and intra-file duplicates.
///
/// # Arguments
/// * `existing_passkeys` - Existing active `(rp_id, credential_id_b64url)` pairs already in the vault.
/// * `input_path` - Path to the `.cxf` or `.coyote-cxf` input file.
/// * `passphrase` - Optional passphrase required when `input_path` holds a `CYCXF1\x01` container.
/// * `allow_test_kdf` - Permits minimal test Argon2id floors when running under test daemon configs.
/// * `dry_run` - When `true`, returns counts only with an empty entry vector.
/// * `now_unix` - Current Unix timestamp in seconds stamped on imported passkey records.
///
/// # Returns
/// `Ok((Vec<PreparedImportEntry>, CxfImportReportView))` or a [`VaultError`] if file checks,
/// decryption, PKCS#8 validation, or CXF JSON parsing fails.
pub fn prepare_cxf_from_path(
    existing_passkeys: &[(String, String)],
    input_path: &Path,
    passphrase: Option<&str>,
    allow_test_kdf: bool,
    dry_run: bool,
    now_unix: i64,
) -> Result<(Vec<PreparedImportEntry>, CxfImportReportView), VaultError> {
    let meta = fs::symlink_metadata(input_path).map_err(VaultError::Io)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(VaultError::Crypto(
            "FIDO CXF input must be a regular non-symlink file",
        ));
    }
    let max_bytes = coyote_vault_core::cxf::MAX_ENCRYPTED_CXF_BYTES as u64;
    if meta.len() == 0 || meta.len() > max_bytes {
        return Err(VaultError::Crypto(
            "FIDO CXF input file is empty or exceeds the size limit",
        ));
    }
    let file = fs::File::open(input_path).map_err(VaultError::Io)?;
    let opened_meta = file.metadata().map_err(VaultError::Io)?;
    if !opened_meta.is_file() || opened_meta.len() == 0 || opened_meta.len() > max_bytes {
        return Err(VaultError::Crypto(
            "FIDO CXF input file is empty or exceeds the size limit",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.dev() != opened_meta.dev() || meta.ino() != opened_meta.ino() {
            return Err(VaultError::Crypto(
                "FIDO CXF input must be a regular non-symlink file",
            ));
        }
    }
    let mut raw_bytes = Zeroizing::new(Vec::with_capacity(
        usize::try_from(opened_meta.len())
            .unwrap_or(0)
            .min(1024 * 1024),
    ));
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut raw_bytes)
        .map_err(VaultError::Io)?;
    if raw_bytes.is_empty() || raw_bytes.len() > coyote_vault_core::cxf::MAX_ENCRYPTED_CXF_BYTES {
        return Err(VaultError::Crypto(
            "FIDO CXF input file is empty or exceeds the size limit",
        ));
    }

    let is_coyote_cxf_ext = input_path
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("coyote-cxf"));

    let plaintext_json = if coyote_vault_core::cxf::is_encrypted_cxf_payload(raw_bytes.as_slice()) {
        let Some(pw) = passphrase.filter(|text| !text.is_empty()) else {
            return Err(VaultError::Crypto(
                "encrypted FIDO CXF file requires an export passphrase",
            ));
        };
        let (min_m_cost, min_t_cost) = if allow_test_kdf {
            (coyote_vault_core::crypto::MIN_TEST_M_COST_KIB, 1)
        } else {
            (
                coyote_vault_core::cxf::CXF_PROD_M_COST_KIB,
                coyote_vault_core::cxf::CXF_PROD_T_COST,
            )
        };
        coyote_vault_core::cxf::open_encrypted_cxf_with_min_kdf(
            raw_bytes.as_slice(),
            pw,
            min_m_cost,
            min_t_cost,
        )
        .map_err(|err| match err {
            VaultError::AuthenticationFailed => {
                VaultError::Crypto("FIDO CXF decryption failed — check the export passphrase")
            }
            other => other,
        })?
    } else {
        if is_coyote_cxf_ext {
            return Err(VaultError::Crypto("invalid encrypted FIDO CXF header"));
        }
        if passphrase.is_some_and(|text| !text.is_empty()) {
            return Err(VaultError::Crypto(
                "unencrypted FIDO CXF (.cxf) file does not accept a passphrase",
            ));
        }
        if raw_bytes.len() > coyote_vault_core::cxf::MAX_CXF_JSON_BYTES {
            return Err(VaultError::Crypto("FIDO CXF JSON exceeds size limit"));
        }
        raw_bytes
    };

    let mut parsed =
        coyote_vault_core::cxf::parse_fido_cxf_json(plaintext_json.as_slice(), now_unix)?;
    drop(plaintext_json);

    /// Drop-safe wrapper zeroizing collected `(rp_id, credential_id)` pairs inside a `BTreeSet`.
    struct ZeroizePasskeySet(std::collections::BTreeSet<(String, String)>);
    impl Drop for ZeroizePasskeySet {
        /// Zeroizes every stored `(rp_id, credential_id)` pair when dropped.
        ///
        /// # Arguments
        /// * `&mut self` - Passkey set leaving scope.
        ///
        /// # Returns
        /// `()` after scrubbing all strings.
        fn drop(&mut self) {
            for (mut rp, mut cid) in std::mem::take(&mut self.0) {
                rp.zeroize();
                cid.zeroize();
            }
        }
    }

    let mut seen_passkeys = ZeroizePasskeySet(
        existing_passkeys
            .iter()
            .map(|(rp, cid)| (rp.to_ascii_lowercase(), cid.clone()))
            .collect(),
    );

    let mut imported_items = 0usize;
    let mut skipped_duplicates = 0usize;
    let mut entries = ZeroizePreparedGuard(Vec::new());

    for record in std::mem::take(&mut parsed.records) {
        let Some(ref pk) = record.passkey else {
            continue;
        };
        let key = (
            pk.rp_id.to_ascii_lowercase(),
            pk.credential_id_b64url.clone(),
        );
        if !seen_passkeys.0.insert(key) {
            skipped_duplicates = skipped_duplicates.saturating_add(1);
            continue;
        }
        imported_items = imported_items.saturating_add(1);
        if !dry_run {
            entries.0.push((Uuid::new_v4(), record, Vec::new()));
        }
    }

    let report = CxfImportReportView {
        imported_items,
        skipped_duplicates,
        skipped_non_passkey_items: parsed.skipped_non_passkey_items,
    };
    Ok((std::mem::take(&mut entries.0), report))
}

/// Entrypoint executed by `coyoted --internal-parse-archive <1pux|kdbx|cxf>` inside the isolated
/// child process, reading one length-prefixed request from `stdin`, parsing the archive without
/// holding any vault keys, and writing one length-prefixed response frame to `stdout`.
///
/// # Arguments
/// * `kind` - Expected archive format selector (`"1pux"`, `"kdbx"`, or `"cxf"`), cross-checked
///   against the deserialized `ArchiveWorkerRequest` variant.
///
/// # Returns
/// `Ok(())` once the encoded response frame is flushed to `stdout`, or `Err(String)` if the format
/// selector is unsupported, `stdin` framing is invalid, or `stdout` transmission fails.
pub fn run_archive_worker_stdio(kind: &str) -> Result<(), String> {
    if !matches!(kind, "1pux" | "kdbx" | "cxf") {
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
        (
            "cxf",
            ArchiveWorkerRequest::Cxf {
                existing_passkeys,
                input_path,
                passphrase,
                allow_test_kdf,
                dry_run,
                now_unix,
            },
        ) => match prepare_cxf_from_path(
            existing_passkeys,
            input_path,
            passphrase.as_ref().map(SensitiveString::as_str),
            *allow_test_kdf,
            *dry_run,
            *now_unix,
        ) {
            Ok((entries, report)) => match split_entries_for_binary_wire(entries) {
                Ok((wire_entries, raw_chunks)) => (
                    ArchiveWorkerResponse::CxfOk {
                        entries: wire_entries,
                        report,
                    },
                    raw_chunks,
                ),
                Err(error) => (map_worker_error(error), Vec::new()),
            },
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

    let mut stdout = io::stdout().lock();
    write_worker_multipart_response(&mut stdout, response, raw_attachments)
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

/// Resolves a trusted archive-worker binary starting from a running executable path `current`
/// (inspecting both raw `current` and `fs::canonicalize(current)` so symlinked macOS/Unix CLI
/// entrypoints resolve sibling `coyoted` inside `<Bundle>.app/Contents/MacOS/`, and falling back
/// to `coyote` itself when standalone CLI installs run without `coyoted` on disk).
///
/// # Arguments
/// * `current` - Path to the running executable (such as `std::env::current_exe()`).
///
/// # Returns
/// `Ok(PathBuf)` pointing to a verified `coyoted` or `coyote` worker executable, or
/// `Err(VaultError::Crypto)` if no trusted worker binary can be located.
fn locate_archive_worker_from_exe(current: &Path) -> Result<PathBuf, VaultError> {
    let daemon_bin_name = if cfg!(windows) {
        "coyoted.exe"
    } else {
        "coyoted"
    };
    let mut exe_candidates = vec![current.to_path_buf()];
    if let Ok(canonical) = fs::canonicalize(current)
        && canonical != current
    {
        exe_candidates.push(canonical);
    }

    for candidate in &exe_candidates {
        if candidate
            .file_stem()
            .and_then(|stem| stem.to_str())
            .is_some_and(|stem| stem.eq_ignore_ascii_case("coyoted"))
            && is_trusted_worker_binary(candidate)
        {
            return Ok(candidate.clone());
        }
        if let Some(parent) = candidate.parent() {
            let sibling = parent.join(daemon_bin_name);
            if is_trusted_worker_binary(&sibling) {
                return Ok(sibling);
            }
        }
        if cfg!(debug_assertions) || is_cargo_test_runner_path(candidate) {
            for ancestor in candidate.ancestors().skip(1).take(7) {
                if is_cargo_profile_dir(ancestor) {
                    let target_bin = ancestor.join(daemon_bin_name);
                    if is_trusted_worker_binary(&target_bin) {
                        return Ok(target_bin);
                    }
                }
            }
        }
    }

    let cli_bin_name = if cfg!(windows) {
        "coyote.exe"
    } else {
        "coyote"
    };
    for candidate in &exe_candidates {
        if candidate
            .file_stem()
            .and_then(|stem| stem.to_str())
            .is_some_and(|stem| stem.eq_ignore_ascii_case("coyote"))
            && is_trusted_worker_binary(candidate)
        {
            return Ok(candidate.clone());
        }
        if let Some(parent) = candidate.parent() {
            let sibling = parent.join(cli_bin_name);
            if is_trusted_worker_binary(&sibling) {
                return Ok(sibling);
            }
        }
        if cfg!(debug_assertions) || is_cargo_test_runner_path(candidate) {
            for ancestor in candidate.ancestors().skip(1).take(7) {
                if is_cargo_profile_dir(ancestor) {
                    let target_bin = ancestor.join(cli_bin_name);
                    if is_trusted_worker_binary(&target_bin) {
                        return Ok(target_bin);
                    }
                }
            }
        }
    }

    Err(VaultError::Crypto(
        "coyoted archive parser worker binary is unavailable",
    ))
}

/// Resolves and validates the trusted `coyoted` (or standalone `coyote`) executable—or an explicit
/// override—used to spawn the isolated `--internal-parse-archive` worker subprocess.
///
/// # Arguments
/// * `override_path` - Optional explicit binary path validated via `is_trusted_worker_binary`
///   instead of probing `current_exe()` and sibling directories.
///
/// # Returns
/// `Ok(PathBuf)` pointing to a verified worker binary, or `VaultError::Io` / `VaultError::Crypto`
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

    let current = std::env::current_exe().map_err(VaultError::Io)?;
    locate_archive_worker_from_exe(&current)
}

/// Streamed parent-side outcome decoded directly from a child `--internal-parse-archive` `stdout`
/// pipe after dropping the raw JSON header buffer.
enum StreamedWorkerOutput {
    OnePux {
        folders: Vec<(Uuid, String)>,
        entries: Vec<PreparedImportEntry>,
        report: OnePuxImportReport,
    },
    Kdbx {
        folders: Vec<(Uuid, String)>,
        entries: Vec<PreparedImportEntry>,
        report: KdbxImportReport,
    },
    Cxf {
        entries: Vec<PreparedImportEntry>,
        report: CxfImportReportView,
    },
}

impl Drop for StreamedWorkerOutput {
    /// Scrubs any unconsumed folder names and prepared entries if a `StreamedWorkerOutput` drops early.
    ///
    /// # Arguments
    /// * `&mut self` - Streamed worker output value leaving scope.
    ///
    /// # Returns
    /// `()` after zeroizing folder names and prepared records/attachments.
    fn drop(&mut self) {
        match self {
            Self::OnePux {
                folders, entries, ..
            }
            | Self::Kdbx {
                folders, entries, ..
            } => {
                for (_, name) in folders {
                    name.zeroize();
                }
                zeroize_prepared_entries(entries);
            }
            Self::Cxf { entries, .. } => {
                zeroize_prepared_entries(entries);
            }
        }
    }
}

/// Error classification produced while streaming multi-part archive worker output from `child.stdout`.
enum WorkerStreamError {
    /// Child closed `stdout` at byte `0` without writing a response frame (e.g. crash or abnormal exit).
    EmptyStdout,
    /// Declared JSON header or attachment stream exceeded the allowed frame byte ceiling.
    Oversized,
    /// Structured archive validation, format mismatch, or worker-reported `VaultError`.
    Vault(VaultError),
}

/// Reads `[json_len_u32_le][json_header]` from `reader`, immediately drops and zeroizes the raw
/// JSON buffer after deserialization, and streams each `[chunk_len_u32_le][raw_bytes]` attachment
/// directly into its final `Zeroizing<Vec<u8>>`.
///
/// # Arguments
/// * `reader` - Child `stdout` pipe supplying the binary multi-part worker response.
/// * `expected_kind` - Expected format tag (`"1pux"` or `"kdbx"`).
/// * `dry_run` - Whether `dry_run` was requested (requiring zero folders, zero entries, and zero attachment bytes).
/// * `existing_folder_ids` - Pre-existing personal-folder UUIDs authorized alongside newly created folder UUIDs.
///
/// # Returns
/// `Ok(StreamedWorkerOutput)` when the header, records, and attachment stream validate cleanly, or
/// `Err(WorkerStreamError)` after scrubbing all intermediate buffers.
fn read_worker_multipart_stream(
    reader: &mut impl Read,
    expected_kind: &'static str,
    dry_run: bool,
    existing_folder_ids: &std::collections::BTreeSet<Uuid>,
) -> Result<StreamedWorkerOutput, WorkerStreamError> {
    let mut prefix = [0u8; 4];
    let read_prefix = read_up_to_full(reader, &mut prefix).map_err(|_| {
        WorkerStreamError::Vault(VaultError::Crypto(
            "archive parser worker returned invalid output",
        ))
    })?;
    if read_prefix == 0 {
        return Err(WorkerStreamError::EmptyStdout);
    }
    if read_prefix != 4 {
        return Err(WorkerStreamError::Vault(VaultError::Crypto(
            "archive parser worker returned invalid output",
        )));
    }
    let json_len = u32::from_le_bytes(prefix) as usize;
    if json_len == 0 {
        return Err(WorkerStreamError::Vault(VaultError::Crypto(
            "archive parser worker returned invalid output",
        )));
    }
    if json_len > MAX_ARCHIVE_WORKER_JSON_BYTES {
        return Err(WorkerStreamError::Oversized);
    }
    let json_buf = read_exact_zeroizing_vec(reader, json_len).map_err(|_| {
        WorkerStreamError::Vault(VaultError::Crypto(
            "archive parser worker returned invalid output",
        ))
    })?;
    let mut response: ArchiveWorkerResponse =
        serde_json::from_slice(json_buf.as_slice()).map_err(|_| {
            WorkerStreamError::Vault(VaultError::Crypto(
                "archive parser worker returned invalid output",
            ))
        })?;
    drop(json_buf);

    let ensure_eof = |stream: &mut dyn Read| -> Result<(), WorkerStreamError> {
        let mut extra = [0u8; 1];
        match read_up_to_full(stream, &mut extra) {
            Ok(0) => Ok(()),
            _ => Err(WorkerStreamError::Vault(VaultError::Crypto(
                "archive parser worker returned invalid output",
            ))),
        }
    };

    match response {
        ArchiveWorkerResponse::OnePuxOk {
            ref mut created_folders,
            ref mut entries,
            ref report,
        } if expected_kind == "1pux" => {
            let mut folders = std::mem::take(created_folders);
            let report_out = report.clone();
            let raw_entries = std::mem::take(entries);
            drop(response);
            let mut seen_ids = std::collections::BTreeSet::new();
            if let Err(error) = validate_created_folders_pre_lock(&folders, &mut seen_ids) {
                for (_, name) in &mut folders {
                    name.zeroize();
                }
                drop(raw_entries);
                return Err(WorkerStreamError::Vault(error));
            }
            if dry_run {
                if !folders.is_empty() || !raw_entries.is_empty() || ensure_eof(reader).is_err() {
                    for (_, name) in &mut folders {
                        name.zeroize();
                    }
                    return Err(WorkerStreamError::Vault(VaultError::Crypto(
                        "archive parser worker returned invalid output",
                    )));
                }
                Ok(StreamedWorkerOutput::OnePux {
                    folders,
                    entries: Vec::new(),
                    report: report_out,
                })
            } else {
                let mut allowed_folders = existing_folder_ids.clone();
                allowed_folders.extend(seen_ids.iter().copied());
                match decode_entries_from_reader(
                    raw_entries,
                    reader,
                    &mut seen_ids,
                    Some(&allowed_folders),
                ) {
                    Ok(decoded) => Ok(StreamedWorkerOutput::OnePux {
                        folders,
                        entries: decoded,
                        report: report_out,
                    }),
                    Err(error) => {
                        for (_, name) in &mut folders {
                            name.zeroize();
                        }
                        Err(WorkerStreamError::Vault(error))
                    }
                }
            }
        }
        ArchiveWorkerResponse::KdbxOk {
            ref mut created_folders,
            ref mut entries,
            ref report,
        } if expected_kind == "kdbx" => {
            let mut folders = std::mem::take(created_folders);
            let report_out = *report;
            let raw_entries = std::mem::take(entries);
            drop(response);
            let mut seen_ids = std::collections::BTreeSet::new();
            if let Err(error) = validate_created_folders_pre_lock(&folders, &mut seen_ids) {
                for (_, name) in &mut folders {
                    name.zeroize();
                }
                drop(raw_entries);
                return Err(WorkerStreamError::Vault(error));
            }
            if dry_run {
                if !folders.is_empty() || !raw_entries.is_empty() || ensure_eof(reader).is_err() {
                    for (_, name) in &mut folders {
                        name.zeroize();
                    }
                    return Err(WorkerStreamError::Vault(VaultError::Crypto(
                        "archive parser worker returned invalid output",
                    )));
                }
                Ok(StreamedWorkerOutput::Kdbx {
                    folders,
                    entries: Vec::new(),
                    report: report_out,
                })
            } else {
                let mut allowed_folders = existing_folder_ids.clone();
                allowed_folders.extend(seen_ids.iter().copied());
                match decode_entries_from_reader(
                    raw_entries,
                    reader,
                    &mut seen_ids,
                    Some(&allowed_folders),
                ) {
                    Ok(decoded) => Ok(StreamedWorkerOutput::Kdbx {
                        folders,
                        entries: decoded,
                        report: report_out,
                    }),
                    Err(error) => {
                        for (_, name) in &mut folders {
                            name.zeroize();
                        }
                        Err(WorkerStreamError::Vault(error))
                    }
                }
            }
        }
        ArchiveWorkerResponse::CxfOk {
            ref mut entries,
            ref report,
        } if expected_kind == "cxf" => {
            let report_out = *report;
            let raw_entries = std::mem::take(entries);
            drop(response);
            if dry_run {
                if !raw_entries.is_empty() || ensure_eof(reader).is_err() {
                    return Err(WorkerStreamError::Vault(VaultError::Crypto(
                        "archive parser worker returned invalid output",
                    )));
                }
                Ok(StreamedWorkerOutput::Cxf {
                    entries: Vec::new(),
                    report: report_out,
                })
            } else {
                let mut seen_ids = std::collections::BTreeSet::new();
                let empty_folders = std::collections::BTreeSet::new();
                match decode_entries_from_reader(
                    raw_entries,
                    reader,
                    &mut seen_ids,
                    Some(&empty_folders),
                ) {
                    Ok(mut decoded) => {
                        if !decoded
                            .iter()
                            .all(|(_, rec, atts)| rec.passkey.is_some() && atts.is_empty())
                        {
                            zeroize_prepared_entries(&mut decoded);
                            return Err(WorkerStreamError::Vault(VaultError::Crypto(
                                "archive parser worker returned invalid output",
                            )));
                        }
                        Ok(StreamedWorkerOutput::Cxf {
                            entries: decoded,
                            report: report_out,
                        })
                    }
                    Err(error) => Err(WorkerStreamError::Vault(error)),
                }
            }
        }
        ArchiveWorkerResponse::Error { is_io, ref message } => {
            ensure_eof(reader)?;
            Err(WorkerStreamError::Vault(restore_vault_error(
                is_io, message,
            )))
        }
        ArchiveWorkerResponse::OnePuxOk { .. }
        | ArchiveWorkerResponse::KdbxOk { .. }
        | ArchiveWorkerResponse::CxfOk { .. } => Err(WorkerStreamError::Vault(VaultError::Crypto(
            "archive parser worker returned mismatched format",
        ))),
    }
}

/// Spawns `<worker> --internal-parse-archive <kind>` with a sanitized environment, moves the
/// length-prefixed `request` frame into a zeroizing `stdin` writer without extra cloning, enforces
/// `ARCHIVE_WORKER_TIMEOUT` and `stderr`/frame byte caps, and streams multi-part `stdout` directly
/// into `StreamedWorkerOutput` without buffering a monolithic `520 MiB` frame.
///
/// # Arguments
/// * `override_path` - Optional explicit path to a trusted archive-worker binary.
/// * `kind` - Static archive format argument (`"1pux"` or `"kdbx"`).
/// * `dry_run` - Whether `dry_run` was requested.
/// * `request` - Structured `ArchiveWorkerRequest` serialized into a zeroizing stdio frame.
///
/// # Returns
/// `Ok(StreamedWorkerOutput)` containing validated folders, entries, and report, or a `VaultError`
/// on untrusted worker binary, timeout, cap overflow, validation failure, or abnormal exit.
fn invoke_archive_worker_streaming(
    override_path: Option<&Path>,
    kind: &'static str,
    dry_run: bool,
    request: &ArchiveWorkerRequest,
) -> Result<StreamedWorkerOutput, VaultError> {
    let worker = locate_archive_worker(override_path)?;
    let frame = encode_worker_frame(request)?;
    let mut command = Command::new(worker);
    command
        .args(["--internal-parse-archive", kind])
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for var in ["SYSTEMROOT", "WINDIR", "PATH"] {
        if let Some(val) = std::env::var_os(var) {
            command.env(var, val);
        }
    }

    let mut child = command.spawn().map_err(VaultError::Io)?;
    let Some(mut child_stdin) = child.stdin.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(VaultError::Io(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "archive worker stdin pipe unavailable",
        )));
    };
    let Some(mut child_stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(VaultError::Io(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "archive worker stdout pipe unavailable",
        )));
    };
    let Some(child_stderr) = child.stderr.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(VaultError::Io(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "archive worker stderr pipe unavailable",
        )));
    };

    let stdin_writer =
        match thread::Builder::new()
            .name("coyote-aw-in".into())
            .spawn(move || -> io::Result<()> {
                child_stdin.write_all(frame.as_slice())?;
                child_stdin.flush()
            }) {
            Ok(handle) => handle,
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(VaultError::Io(err));
            }
        };

    let overflow = Arc::new(AtomicBool::new(false));
    let stream_abort = Arc::new(AtomicBool::new(false));

    let err_overflow = Arc::clone(&overflow);
    let (err_tx, err_rx) = mpsc::sync_channel::<io::Result<Zeroizing<Vec<u8>>>>(1);
    if let Err(err) = thread::Builder::new()
        .name("coyote-aw-err".into())
        .spawn(move || {
            let mut buf = Zeroizing::new(Vec::new());
            let cap = (MAX_ARCHIVE_WORKER_STDERR_BYTES as u64).saturating_add(1);
            let res = match child_stderr.take(cap).read_to_end(&mut buf) {
                Ok(_) if buf.len() > MAX_ARCHIVE_WORKER_STDERR_BYTES => {
                    buf.zeroize();
                    err_overflow.store(true, Ordering::SeqCst);
                    Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "archive worker stderr exceeded byte budget",
                    ))
                }
                Ok(_) => Ok(buf),
                Err(read_err) => {
                    buf.zeroize();
                    Err(read_err)
                }
            };
            let _ = err_tx.send(res);
        })
    {
        let _ = child.kill();
        let _ = child.wait();
        let _ = stdin_writer.join();
        return Err(VaultError::Io(err));
    }

    let existing_folder_ids: std::collections::BTreeSet<Uuid> = match request {
        ArchiveWorkerRequest::OnePux {
            existing_folders, ..
        }
        | ArchiveWorkerRequest::Kdbx {
            existing_folders, ..
        } => existing_folders.iter().map(|(id, _)| *id).collect(),
        ArchiveWorkerRequest::Cxf { .. } => std::collections::BTreeSet::new(),
    };
    let out_overflow = Arc::clone(&overflow);
    let out_abort = Arc::clone(&stream_abort);
    let (out_tx, out_rx) = mpsc::sync_channel::<Result<StreamedWorkerOutput, WorkerStreamError>>(1);
    if let Err(err) = thread::Builder::new()
        .name("coyote-aw-out".into())
        .spawn(move || {
            let res = read_worker_multipart_stream(
                &mut child_stdout,
                kind,
                dry_run,
                &existing_folder_ids,
            );
            drop(child_stdout);
            match &res {
                Err(WorkerStreamError::Oversized) => {
                    out_overflow.store(true, Ordering::SeqCst);
                }
                Err(WorkerStreamError::Vault(_)) => {
                    out_abort.store(true, Ordering::SeqCst);
                }
                Ok(_) | Err(WorkerStreamError::EmptyStdout) => {}
            }
            let _ = out_tx.send(res);
        })
    {
        let _ = child.kill();
        let _ = child.wait();
        let _ = stdin_writer.join();
        return Err(VaultError::Io(err));
    }

    let deadline = Instant::now() + ARCHIVE_WORKER_TIMEOUT;
    let (status, killed_on_abort) = loop {
        if overflow.load(Ordering::SeqCst) {
            let _ = child.kill();
            let _ = child.wait();
            let _ = stdin_writer.join();
            let _ = out_rx.recv_timeout(Duration::from_secs(5));
            let _ = err_rx.recv_timeout(Duration::from_secs(2));
            return Err(VaultError::Crypto(
                "archive worker frame exceeds size limit",
            ));
        }
        if stream_abort.load(Ordering::SeqCst) {
            let _ = child.kill();
            let exit_status = child.wait().map_err(VaultError::Io)?;
            break (exit_status, true);
        }
        match child.try_wait() {
            Ok(Some(status)) => break (status, false),
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdin_writer.join();
                    let _ = out_rx.recv_timeout(Duration::from_secs(5));
                    let _ = err_rx.recv_timeout(Duration::from_secs(2));
                    return Err(VaultError::Crypto("archive parser worker timed out"));
                }
                let remaining = deadline.saturating_duration_since(now);
                thread::sleep(remaining.min(Duration::from_millis(10)));
            }
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdin_writer.join();
                let _ = out_rx.recv_timeout(Duration::from_secs(5));
                let _ = err_rx.recv_timeout(Duration::from_secs(2));
                return Err(VaultError::Io(error));
            }
        }
    };

    // When the child exits cleanly with zero or small attachments, `coyote-aw-out` may still be
    // deserializing, zeroizing, and validating a multi-hundred-megabyte JSON payload within the
    // remaining `ARCHIVE_WORKER_TIMEOUT` window; give it that remaining budget (`>= 15s`) so
    // 100k-item imports never clip on a 1s post-exit race or return with detached plaintext in RAM.
    let out_drain_budget = if killed_on_abort {
        Duration::from_secs(5)
    } else {
        deadline
            .saturating_duration_since(Instant::now())
            .max(Duration::from_secs(15))
    };
    let stream_outcome = out_rx.recv_timeout(out_drain_budget);
    let stderr_outcome = err_rx.recv_timeout(Duration::from_secs(2));
    let stdin_outcome = stdin_writer.join();

    if overflow.load(Ordering::SeqCst) {
        return Err(VaultError::Crypto(
            "archive worker frame exceeds size limit",
        ));
    }
    if let Ok(Err(stderr_err)) = stderr_outcome {
        return Err(VaultError::Io(stderr_err));
    }

    match stream_outcome {
        Ok(Ok(output)) => {
            if !status.success() {
                return Err(VaultError::Crypto(
                    "archive parser worker terminated unexpectedly",
                ));
            }
            if let Ok(Err(write_err)) = stdin_outcome {
                return Err(VaultError::Io(write_err));
            }
            Ok(output)
        }
        Ok(Err(WorkerStreamError::Oversized)) => Err(VaultError::Crypto(
            "archive worker frame exceeds size limit",
        )),
        Ok(Err(WorkerStreamError::EmptyStdout)) => {
            if !status.success() {
                Err(VaultError::Crypto(
                    "archive parser worker terminated unexpectedly",
                ))
            } else {
                Err(VaultError::Crypto(
                    "archive parser worker returned invalid output",
                ))
            }
        }
        Ok(Err(WorkerStreamError::Vault(err))) => {
            if !status.success() && !killed_on_abort {
                Err(VaultError::Crypto(
                    "archive parser worker terminated unexpectedly",
                ))
            } else {
                Err(err)
            }
        }
        Err(_) => {
            if !status.success() {
                Err(VaultError::Crypto(
                    "archive parser worker terminated unexpectedly",
                ))
            } else {
                Err(VaultError::Crypto(
                    "archive parser worker returned invalid output",
                ))
            }
        }
    }
}

/// Parses a `.1pux` archive inside an isolated `--internal-parse-archive 1pux` child process,
/// streaming multi-part metadata and attachments without monolithic buffer duplication.
///
/// # Arguments
/// * `worker_override` - Optional explicit path to a trusted archive-worker binary.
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
    let dry_run = options.dry_run;
    let request = ArchiveWorkerRequest::OnePux {
        existing_folders,
        input_path,
        options,
    };
    let mut streamed = invoke_archive_worker_streaming(worker_override, "1pux", dry_run, &request)?;
    match streamed {
        StreamedWorkerOutput::OnePux {
            ref mut folders,
            ref mut entries,
            ref report,
        } => Ok((
            std::mem::take(folders),
            std::mem::take(entries),
            report.clone(),
        )),
        StreamedWorkerOutput::Kdbx { .. } | StreamedWorkerOutput::Cxf { .. } => Err(
            VaultError::Crypto("archive parser worker returned mismatched format"),
        ),
    }
}

/// Parses and decrypts a `.kdbx` database inside an isolated `--internal-parse-archive kdbx`
/// child process, streaming multi-part metadata and attachments without monolithic buffer duplication.
///
/// # Arguments
/// * `worker_override` - Optional explicit path to a trusted archive-worker binary.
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
    let dry_run = options.dry_run;
    let request = ArchiveWorkerRequest::Kdbx {
        existing_folders,
        input_path,
        kdbx_password: kdbx_password.map(SensitiveString::new),
        keyfile_path,
        options,
    };
    let mut streamed = invoke_archive_worker_streaming(worker_override, "kdbx", dry_run, &request)?;
    match streamed {
        StreamedWorkerOutput::Kdbx {
            ref mut folders,
            ref mut entries,
            ref report,
        } => Ok((std::mem::take(folders), std::mem::take(entries), *report)),
        StreamedWorkerOutput::OnePux { .. } | StreamedWorkerOutput::Cxf { .. } => Err(
            VaultError::Crypto("archive parser worker returned mismatched format"),
        ),
    }
}

/// Parses and optionally decrypts a FIDO `CXF` (`.cxf` or `.coyote-cxf`) file inside an isolated
/// `--internal-parse-archive cxf` child process holding zero vault `DEK`s.
///
/// # Arguments
/// * `worker_override` - Optional explicit path to a trusted archive-worker binary.
/// * `existing_passkeys` - Existing `(rp_id, credential_id_b64url)` pairs already in the vault.
/// * `input_path` - Filesystem path to the source `.cxf` or `.coyote-cxf` file.
/// * `passphrase` - Optional passphrase required for encrypted `.coyote-cxf` files.
/// * `allow_test_kdf` - Permits minimal test Argon2id floors when running under test configs.
/// * `dry_run` - When `true`, validates and counts passkeys without returning private keys.
/// * `now_unix` - Current Unix timestamp in seconds stamped on imported passkey records.
///
/// # Returns
/// `Ok((Vec<PreparedImportEntry>, CxfImportReportView))` or a [`VaultError`] if worker execution,
/// authentication, PKCS#8 verification, or schema validation fails.
pub fn parse_cxf_in_worker(
    worker_override: Option<&Path>,
    existing_passkeys: Vec<(String, String)>,
    input_path: PathBuf,
    passphrase: Option<&str>,
    allow_test_kdf: bool,
    dry_run: bool,
    now_unix: i64,
) -> Result<(Vec<PreparedImportEntry>, CxfImportReportView), VaultError> {
    let request = ArchiveWorkerRequest::Cxf {
        existing_passkeys,
        input_path,
        passphrase: passphrase.map(SensitiveString::new),
        allow_test_kdf,
        dry_run,
        now_unix,
    };
    let mut streamed = invoke_archive_worker_streaming(worker_override, "cxf", dry_run, &request)?;
    match streamed {
        StreamedWorkerOutput::Cxf {
            ref mut entries,
            ref report,
        } => Ok((std::mem::take(entries), *report)),
        StreamedWorkerOutput::OnePux { .. } | StreamedWorkerOutput::Kdbx { .. } => Err(
            VaultError::Crypto("archive parser worker returned mismatched format"),
        ),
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
            require_step_up: false,
            hlc: HlcTimestamp::default(),
            clocks: Some(FieldClocks::default()),
            shared_folder: None,
            file: None,
            integration_settings: None,
            emergency_policy: None,
            guardian_pass: None,
            passkey: None,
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

    #[test]
    fn streaming_archive_worker_resolves_through_symlink_and_self_spawns_cli_binary() {
        use super::{
            ArchiveWorkerResponse, OnePuxImportReport, WireAttachmentMeta,
            read_worker_multipart_stream, write_worker_multipart_response,
        };
        use zeroize::Zeroizing;

        #[cfg(unix)]
        {
            use super::locate_archive_worker_from_exe;
            use std::os::unix::fs::{PermissionsExt, symlink};

            let dir = tempfile::TempDir::new().unwrap();
            let bundle_macos = dir.path().join("Coyote Vault.app/Contents/MacOS");
            let cargo_bin = dir.path().join("standalone-cargo-bin");
            let link_dir = dir.path().join("usr-local-bin");
            std::fs::create_dir_all(&bundle_macos).unwrap();
            std::fs::create_dir_all(&cargo_bin).unwrap();
            std::fs::create_dir_all(&link_dir).unwrap();
            std::fs::set_permissions(&bundle_macos, std::fs::Permissions::from_mode(0o755))
                .unwrap();
            std::fs::set_permissions(&cargo_bin, std::fs::Permissions::from_mode(0o700)).unwrap();
            std::fs::set_permissions(&link_dir, std::fs::Permissions::from_mode(0o755)).unwrap();

            let bundled_coyote = bundle_macos.join("coyote");
            let bundled_coyoted = bundle_macos.join("coyoted");
            std::fs::write(&bundled_coyote, b"#!/bin/sh\nexit 0\n").unwrap();
            std::fs::write(&bundled_coyoted, b"#!/bin/sh\nexit 0\n").unwrap();
            std::fs::set_permissions(&bundled_coyote, std::fs::Permissions::from_mode(0o755))
                .unwrap();
            std::fs::set_permissions(&bundled_coyoted, std::fs::Permissions::from_mode(0o755))
                .unwrap();

            let symlink_to_bundled = link_dir.join("coyote");
            symlink(&bundled_coyote, &symlink_to_bundled).unwrap();
            assert_eq!(
                locate_archive_worker_from_exe(&symlink_to_bundled).unwrap(),
                std::fs::canonicalize(&bundled_coyoted).unwrap(),
                "symlinked macOS CLI invocation must resolve canonical sibling coyoted"
            );

            let standalone_coyote = cargo_bin.join("coyote");
            std::fs::write(&standalone_coyote, b"#!/bin/sh\nexit 0\n").unwrap();
            std::fs::set_permissions(&standalone_coyote, std::fs::Permissions::from_mode(0o755))
                .unwrap();
            let symlink_to_standalone = link_dir.join("coyote-standalone");
            symlink(&standalone_coyote, &symlink_to_standalone).unwrap();
            assert_eq!(
                locate_archive_worker_from_exe(&symlink_to_standalone).unwrap(),
                std::fs::canonicalize(&standalone_coyote).unwrap(),
                "standalone coyote without coyoted must resolve to trusted canonical coyote self-worker"
            );

            // World-writable target parent directory must still fail closed.
            std::fs::set_permissions(&cargo_bin, std::fs::Permissions::from_mode(0o777)).unwrap();
            assert!(
                locate_archive_worker_from_exe(&symlink_to_standalone).is_err(),
                "world-writable target parent must fail closed even through a symlink"
            );
        }

        // Verify binary multi-part streaming round-trips raw non-UTF8 attachments byte-for-byte
        // without Base64 expansion and rejects trailing garbage bytes.
        let att_one = vec![0x00, 0xff, 0x80, 0x42, 0x13, 0x37];
        let att_two = Vec::<u8>::new();
        let entry_id = Uuid::new_v4();
        let response = ArchiveWorkerResponse::OnePuxOk {
            created_folders: vec![(Uuid::new_v4(), "Streamed Folder".to_owned())],
            entries: vec![WirePreparedEntry {
                id: entry_id,
                record: sample_real_record("Streamed Login", "StreamedSecret!99"),
                attachments: vec![
                    WireAttachmentMeta {
                        filename: "keyblob.bin".to_owned(),
                        byte_len: u32::try_from(att_one.len()).unwrap(),
                    },
                    WireAttachmentMeta {
                        filename: "empty.bin".to_owned(),
                        byte_len: 0,
                    },
                ],
            }],
            report: OnePuxImportReport {
                imported_items: 1,
                created_folders: 1,
                imported_attachments: 2,
                ..OnePuxImportReport::default()
            },
        };
        let mut wire_pipe = Vec::new();
        write_worker_multipart_response(
            &mut wire_pipe,
            response,
            vec![
                Zeroizing::new(att_one.clone()),
                Zeroizing::new(att_two.clone()),
            ],
        )
        .unwrap();

        let empty_existing = std::collections::BTreeSet::new();
        let mut reader_slice = wire_pipe.as_slice();
        match read_worker_multipart_stream(&mut reader_slice, "1pux", false, &empty_existing) {
            Ok(super::StreamedWorkerOutput::OnePux {
                ref folders,
                ref entries,
                ref report,
            }) => {
                assert_eq!(folders.len(), 1);
                assert_eq!(entries.len(), 1);
                assert_eq!(entries[0].0, entry_id);
                assert_eq!(entries[0].2.len(), 2);
                assert_eq!(entries[0].2[0].0, "keyblob.bin");
                assert_eq!(entries[0].2[0].1.as_slice(), att_one.as_slice());
                assert_eq!(entries[0].2[1].0, "empty.bin");
                assert!(entries[0].2[1].1.is_empty());
                assert_eq!(report.imported_attachments, 2);
            }
            _ => panic!("expected streamed OnePux output"),
        }

        let mut with_trailing = wire_pipe;
        with_trailing.push(0xaa);
        let mut bad_reader = with_trailing.as_slice();
        assert!(
            read_worker_multipart_stream(&mut bad_reader, "1pux", false, &empty_existing).is_err()
        );

        // Pre-unlock worker response decoder must reject non-`Real` record kinds, shared `folder_id`
        // injections, `> MAX_ATTACHMENTS_PER_ITEM`, and `> MAX_FILE_BYTES` chunks.
        let mut non_real = sample_real_record("Injected Integration", "api-key");
        non_real.kind = RecordKind::IntegrationSettings;
        assert!(
            decode_entries(
                vec![WirePreparedEntry {
                    id: Uuid::new_v4(),
                    record: non_real,
                    attachments: Vec::new(),
                }],
                &[]
            )
            .is_err(),
            "non-Real worker records must be rejected pre-unlock"
        );

        let mut shared_injected = sample_real_record("Shared Injection", "secret");
        shared_injected.folder_id = Some(Uuid::new_v4());
        assert!(
            decode_entries(
                vec![WirePreparedEntry {
                    id: Uuid::new_v4(),
                    record: shared_injected,
                    attachments: Vec::new(),
                }],
                &[]
            )
            .is_err(),
            "worker records carrying shared folder_id must be rejected pre-unlock"
        );

        let oversized_att_len =
            u32::try_from(coyote_vault_core::files::MAX_FILE_BYTES + 1).unwrap();
        assert!(
            decode_entries(
                vec![WirePreparedEntry {
                    id: Uuid::new_v4(),
                    record: sample_real_record("Oversized Attachment", "secret"),
                    attachments: vec![WireAttachmentMeta {
                        filename: "too-big.bin".to_owned(),
                        byte_len: oversized_att_len,
                    }],
                }],
                &[]
            )
            .is_err(),
            "worker attachments exceeding MAX_FILE_BYTES must be rejected before allocation"
        );
    }

    #[test]
    fn archive_worker_rejects_duplicate_and_reserved_uuids_pre_lock() {
        use super::{
            ArchiveWorkerResponse, WireAttachmentMeta, read_worker_multipart_stream,
            write_worker_multipart_response,
        };
        use crate::import_1pux::OnePuxImportReport;
        use coyote_vault_core::envelope::INTEGRATION_SETTINGS_RECORD_ID;
        use zeroize::Zeroizing;

        let is_zeroed = |rec: &VaultRecord| {
            rec.title.is_empty()
                && rec.username.is_empty()
                && rec.password.is_empty()
                && rec.url.is_none()
                && rec.notes.is_none()
        };

        // 1. `decode_entries_into` scrubs preceding staged entries when a subsequent entry carries
        //    a duplicate UUID or `INTEGRATION_SETTINGS_RECORD_ID`.
        let dup_id = Uuid::new_v4();
        let mut staged = Vec::new();
        assert!(
            decode_entries_into(
                vec![
                    WirePreparedEntry {
                        id: dup_id,
                        record: sample_real_record("First Valid", "FirstSecret!111"),
                        attachments: Vec::new(),
                    },
                    WirePreparedEntry {
                        id: dup_id,
                        record: sample_real_record("Duplicate Second", "SecondSecret!222"),
                        attachments: Vec::new(),
                    },
                ],
                &[],
                &mut staged,
            )
            .is_err(),
            "duplicate item UUIDs must be rejected pre-lock"
        );
        assert!(
            staged
                .iter()
                .all(|(_, rec, atts)| is_zeroed(rec) && atts.is_empty()),
            "preceding decoded records must be zeroized in place on duplicate UUID failure"
        );

        let mut staged_reserved = Vec::new();
        assert!(
            decode_entries_into(
                vec![
                    WirePreparedEntry {
                        id: Uuid::new_v4(),
                        record: sample_real_record("Valid Before Reserved", "SecretBefore!333"),
                        attachments: Vec::new(),
                    },
                    WirePreparedEntry {
                        id: INTEGRATION_SETTINGS_RECORD_ID,
                        record: sample_real_record("Reserved Singleton ID", "SecretReserved!444"),
                        attachments: Vec::new(),
                    },
                ],
                &[],
                &mut staged_reserved,
            )
            .is_err(),
            "INTEGRATION_SETTINGS_RECORD_ID must be rejected pre-lock"
        );
        assert!(
            staged_reserved
                .iter()
                .all(|(_, rec, atts)| is_zeroed(rec) && atts.is_empty()),
            "preceding decoded records must be zeroized in place on reserved UUID failure"
        );

        // 2. `read_worker_multipart_stream` rejects `INTEGRATION_SETTINGS_RECORD_ID` in
        //    `created_folders`, duplicate folder UUIDs, and folder-vs-item UUID collisions.
        let encode_onepux = |folders: Vec<(Uuid, String)>,
                             entries: Vec<WirePreparedEntry>,
                             chunks: Vec<Zeroizing<Vec<u8>>>|
         -> Vec<u8> {
            let mut pipe = Vec::new();
            let resp = ArchiveWorkerResponse::OnePuxOk {
                created_folders: folders,
                entries,
                report: OnePuxImportReport::default(),
            };
            write_worker_multipart_response(&mut pipe, resp, chunks).unwrap();
            pipe
        };

        let empty_existing = std::collections::BTreeSet::new();
        let reserved_folder_pipe = encode_onepux(
            vec![(INTEGRATION_SETTINGS_RECORD_ID, " Ops ".trim().to_owned())],
            Vec::new(),
            Vec::new(),
        );
        for dry_run in [false, true] {
            let mut slice = reserved_folder_pipe.as_slice();
            assert!(
                read_worker_multipart_stream(&mut slice, "1pux", dry_run, &empty_existing).is_err(),
                "reserved singleton UUID in created_folders must fail closed (dry_run={dry_run})"
            );
        }

        let dry_run_nonempty_folder_pipe = encode_onepux(
            vec![(Uuid::new_v4(), "Unexpected DryRun Folder".to_owned())],
            Vec::new(),
            Vec::new(),
        );
        let mut dry_run_folder_slice = dry_run_nonempty_folder_pipe.as_slice();
        assert!(
            read_worker_multipart_stream(&mut dry_run_folder_slice, "1pux", true, &empty_existing)
                .is_err(),
            "dry_run worker response must reject non-empty created_folders"
        );

        let dup_folder_id = Uuid::new_v4();
        let dup_folder_pipe = encode_onepux(
            vec![
                (dup_folder_id, "Folder One".to_owned()),
                (dup_folder_id, "Folder Two".to_owned()),
            ],
            Vec::new(),
            Vec::new(),
        );
        let mut dup_folder_slice = dup_folder_pipe.as_slice();
        assert!(
            read_worker_multipart_stream(&mut dup_folder_slice, "1pux", false, &empty_existing)
                .is_err(),
            "duplicate folder UUIDs in created_folders must fail closed"
        );

        let mut unknown_pf_rec = sample_real_record("Unknown PF Entry", "SecretUnknownPf!777");
        unknown_pf_rec.personal_folder_id = Some(Uuid::new_v4());
        let unknown_pf_pipe = encode_onepux(
            Vec::new(),
            vec![WirePreparedEntry {
                id: Uuid::new_v4(),
                record: unknown_pf_rec,
                attachments: Vec::new(),
            }],
            Vec::new(),
        );
        let mut unknown_pf_slice = unknown_pf_pipe.as_slice();
        assert!(
            read_worker_multipart_stream(&mut unknown_pf_slice, "1pux", false, &empty_existing)
                .is_err(),
            "worker record referencing personal_folder_id outside created ∪ existing must fail closed pre-lock"
        );

        let colliding_id = Uuid::new_v4();
        let cross_collision_pipe = encode_onepux(
            vec![(colliding_id, "Shared UUID Folder".to_owned())],
            vec![
                WirePreparedEntry {
                    id: Uuid::new_v4(),
                    record: sample_real_record("Preceding Entry", "PrecedingSecret!555"),
                    attachments: vec![WireAttachmentMeta {
                        filename: "att.bin".to_owned(),
                        byte_len: 4,
                    }],
                },
                WirePreparedEntry {
                    id: colliding_id,
                    record: sample_real_record("Colliding Entry", "CollidingSecret!666"),
                    attachments: Vec::new(),
                },
            ],
            vec![Zeroizing::new(vec![1, 2, 3, 4])],
        );
        let mut cross_slice = cross_collision_pipe.as_slice();
        assert!(
            read_worker_multipart_stream(&mut cross_slice, "1pux", false, &empty_existing).is_err(),
            "entry UUID colliding with created_folders UUID must fail closed pre-lock"
        );
    }
}
