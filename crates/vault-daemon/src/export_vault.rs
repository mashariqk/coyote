// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Multi-format full-vault exporter (`1Password .1pux`, `KeePass .kdbx` v4.0, and `RFC 4180 .csv`).
//!
//! Security & data-hygiene guarantees:
//! - Every export must pass step-up user presence/credential verification before reaching this
//!   module (`AuditLookout` / `ExportVaultToPath`).
//! - Items and file attachments are streamed from SQLite one record at a time via [`Vault::get_item`]
//!   and [`Vault::get_file`], dropping and zeroizing each intermediate [`VaultRecord`] immediately.
//! - Serialized JSON, XML, CSV, GZip/Deflate, and ZIP archive buffers are wrapped in
//!   [`Zeroizing`] so plaintext or intermediate buffers are wiped from heap memory before return.
//! - `.kdbx` exports produce standard **KDBX 4.0** encrypted databases (`Argon2id` KDF + `ChaCha20`
//!   outer stream cipher + `HMAC-SHA256` header MAC & `HmacBlockStream` + `GZip` compression +
//!   `ChaCha20` `InnerRandomStreamID = 3` protected XML values and binary attachment slots).
//! - Output files are written atomically via a private `0600` sibling `.part` file, `fsync`ed, and
//!   renamed into place only after refusing to overwrite existing files.

use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
};

use argon2::{Algorithm, Argon2, Params, Version};
use base64::{Engine, engine::general_purpose::STANDARD};
use chacha20::{
    ChaCha20,
    cipher::{KeyIvInit, StreamCipher},
};
use coyote_vault_core::{
    VaultError,
    crypto::{KdfParams, MIN_TEST_M_COST_KIB},
    envelope::{CustomField, CustomFieldKind, ItemDetails, ItemType, VaultRecord},
    files::{FileSummary, sanitize_imported_filename},
    storage::{ItemSummary, Vault},
};
use flate2::{
    Compression, Crc,
    write::{DeflateEncoder, GzEncoder},
};
use hmac::{Hmac, Mac, digest::KeyInit};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256, Sha512};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::{
    biometrics::zero_wipe_and_remove_file,
    protocol::{ExportFormat, ExportVaultReportView},
};

const KDBX_SIG_PRIMARY: [u8; 4] = [0x03, 0xD9, 0xA2, 0x9A];
const KDBX_SIG_SECONDARY: [u8; 4] = [0x67, 0xFB, 0x4B, 0xB5];
const KDBX4_MINOR_VERSION: u16 = 0;
const KDBX4_MAJOR_VERSION: u16 = 4;
const CIPHER_UUID_CHACHA20: [u8; 16] = [
    0xD6, 0x03, 0x8A, 0x2B, 0x8B, 0x6F, 0x4C, 0xB5, 0xA5, 0x24, 0x33, 0x9A, 0x31, 0xDB, 0xB5, 0x9A,
];
const KDF_UUID_ARGON2ID: [u8; 16] = [
    0x9E, 0x29, 0x8B, 0x19, 0x56, 0xDB, 0x47, 0x73, 0xB2, 0x3D, 0xFC, 0x3E, 0xC6, 0xF0, 0xA1, 0xE6,
];
const KDBX_PROD_ARGON2_M_COST_KIB: u32 = 65_536; // 64 MiB for cross-platform KDBX 4.0 portability
const KDBX_PROD_ARGON2_T_COST: u32 = 3;
const KDBX_PROD_ARGON2_P_COST: u32 = 4;
const KDBX_HMAC_BLOCK_SIZE: usize = 1024 * 1024;
const KDBX_EPOCH_UNIX_OFFSET_SECS: i64 = 62_135_596_800; // Seconds from 0001-01-01T00:00:00Z to 1970-01-01T00:00:00Z
const MIN_KDBX_EXPORT_PASSWORD_CHARS: usize = 12;
const MAX_KDBX_EXPORT_PASSWORD_BYTES: usize = 1024 * 1024;

type HmacSha256 = Hmac<Sha256>;

/// Options controlling a full-vault export run.
pub struct ExportVaultOptions<'a> {
    pub format: ExportFormat,
    pub out_path: &'a Path,
    pub kdbx_password: Option<&'a str>,
    pub kdf_params: &'a KdfParams,
    pub include_trashed: bool,
    pub now_unix: i64,
}

struct EncodedExport {
    bytes: Zeroizing<Vec<u8>>,
    exported_items: usize,
    exported_files: usize,
    exported_folders: usize,
    disclosures: CsvDisclosures,
}

/// What a CSV export could not carry or had to adjust (always zero for `.1pux` / `.kdbx`).
#[derive(Default)]
struct CsvDisclosures {
    omitted_files: usize,
    omitted_password_history_entries: usize,
    spreadsheet_neutralized_cells: usize,
    formula_like_secret_cells: usize,
}

struct ZeroizingJsonValue(Value);

impl ZeroizingJsonValue {
    fn scrub(value: &mut Value) {
        match value {
            Value::String(text) => text.zeroize(),
            Value::Array(items) => {
                for item in items {
                    Self::scrub(item);
                }
            }
            Value::Object(map) => {
                for (mut key, mut val) in std::mem::take(map) {
                    key.zeroize();
                    Self::scrub(&mut val);
                }
            }
            _ => *value = Value::Null,
        }
    }
}

impl Drop for ZeroizingJsonValue {
    fn drop(&mut self) {
        Self::scrub(&mut self.0);
    }
}

/// Per-vault buckets of decrypted 1PUX item trees. Scrubbed on drop so an early `?` return
/// (for example a failed attachment read mid-export) never leaves plaintext JSON in the heap.
struct ZeroizingBuckets(BTreeMap<OnePuxBucket, Vec<Value>>);

impl Drop for ZeroizingBuckets {
    fn drop(&mut self) {
        for (_, items) in std::mem::take(&mut self.0) {
            for mut item in items {
                ZeroizingJsonValue::scrub(&mut item);
            }
        }
    }
}

/// Exports the unlocked [`Vault`] to `options.out_path` in the requested [`ExportFormat`], writes
/// the archive atomically with `0600` permissions, and records `last_export_at_unix` in `SlotsManifest`.
pub fn export_vault_to_path(
    vault: &mut Vault,
    options: ExportVaultOptions<'_>,
) -> Result<ExportVaultReportView, VaultError> {
    validate_export_extension(options.out_path, options.format)?;
    if options.out_path.symlink_metadata().is_ok() {
        return Err(VaultError::Crypto("refusing to overwrite an existing path"));
    }

    let mut encoded = match options.format {
        ExportFormat::OnePux => {
            let password_disallowed = options
                .kdbx_password
                .is_some_and(|password| !password.is_empty());
            if password_disallowed {
                return Err(VaultError::Crypto(
                    "1Password (.1pux) exports are unencrypted archives and do not accept a KDBX password",
                ));
            }
            build_one_pux_archive(vault, options.include_trashed, options.now_unix)?
        }
        ExportFormat::Kdbx => {
            let password = options.kdbx_password.ok_or(VaultError::Crypto(
                "KeePass (.kdbx) export requires an archive password",
            ))?;
            validate_kdbx_export_password(password)?;
            build_kdbx4_archive(
                vault,
                password,
                options.kdf_params,
                options.include_trashed,
                options.now_unix,
            )?
        }
        ExportFormat::Csv => {
            if options
                .kdbx_password
                .is_some_and(|password| !password.is_empty())
            {
                return Err(VaultError::Crypto(
                    "CSV (.csv) exports are unencrypted files and do not accept a KDBX password",
                ));
            }
            build_csv_export(vault, options.include_trashed)?
        }
    };

    write_atomic_export_file(options.out_path, encoded.bytes.as_slice())?;
    let exported_items = encoded.exported_items;
    let exported_files = encoded.exported_files;
    let exported_folders = encoded.exported_folders;
    let disclosures = std::mem::take(&mut encoded.disclosures);
    drop(encoded);
    vault.record_vault_export(options.now_unix)?;

    Ok(ExportVaultReportView {
        path: options.out_path.to_path_buf(),
        format: options.format,
        exported_items,
        exported_files,
        exported_folders,
        encrypted: options.format.is_encrypted(),
        omitted_files: disclosures.omitted_files,
        omitted_password_history_entries: disclosures.omitted_password_history_entries,
        spreadsheet_neutralized_cells: disclosures.spreadsheet_neutralized_cells,
        formula_like_secret_cells: disclosures.formula_like_secret_cells,
    })
}

/// Validates that `path` ends with the exact file extension required for `format`.
pub fn validate_export_extension(path: &Path, format: ExportFormat) -> Result<(), VaultError> {
    let expected = format.extension();
    let matches = path
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case(expected));
    if !matches {
        return Err(VaultError::Crypto(match format {
            ExportFormat::OnePux => "1Password export path must end with .1pux",
            ExportFormat::Kdbx => "KeePass export path must end with .kdbx",
            ExportFormat::Csv => "CSV export path must end with .csv",
        }));
    }
    Ok(())
}

pub fn validate_kdbx_export_password(password: &str) -> Result<(), VaultError> {
    // The archive leaves Coyote's protection entirely, so its password is the only thing between
    // an attacker holding the file and every secret in it. Require a real passphrase.
    if password.chars().count() < MIN_KDBX_EXPORT_PASSWORD_CHARS
        || password.len() > MAX_KDBX_EXPORT_PASSWORD_BYTES
        || password.chars().all(char::is_whitespace)
        || password
            .chars()
            .any(|ch| ch.is_control() || coyote_vault_core::envelope::is_bidi_control(ch))
    {
        return Err(VaultError::Crypto(
            "KeePass archive password must be at least 12 characters and free of control characters",
        ));
    }
    Ok(())
}

fn write_atomic_export_file(dest_path: &Path, bytes: &[u8]) -> Result<(), VaultError> {
    if dest_path.symlink_metadata().is_ok() {
        return Err(VaultError::Crypto("refusing to overwrite an existing path"));
    }
    let parent = dest_path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if !fs::metadata(parent).is_ok_and(|meta| meta.is_dir()) {
        return Err(VaultError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "export parent directory does not exist",
        )));
    }
    let mut random_suffix = [0u8; 16];
    getrandom::fill(&mut random_suffix).map_err(|_| VaultError::Rng)?;
    let temp_name = format!(
        ".coyote-export-{}.part",
        coyote_vault_core::sync::hex_lower(&random_suffix)
    );
    let temp_path: PathBuf = parent.join(temp_name);
    let write_result = (|| -> Result<(), VaultError> {
        let mut file = private_create_new(&temp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(error) = write_result {
        let _ = zero_wipe_and_remove_file(&temp_path);
        return Err(error);
    }
    // Publish WITHOUT ever replacing an existing destination. `rename` silently overwrites a file
    // that appeared after validation, so instead hard-link the finished temp file into place:
    // `link(2)` / `CreateHardLinkW` fail with `AlreadyExists`, making this an atomic
    // create-if-absent that also never exposes a half-written export.
    match fs::hard_link(&temp_path, dest_path) {
        Ok(()) => {
            // Same inode as the published export: plain unlink, never a zero-wipe.
            let _ = fs::remove_file(&temp_path);
            #[cfg(unix)]
            if let Ok(directory) = fs::File::open(parent) {
                let _ = directory.sync_all();
            }
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            let _ = zero_wipe_and_remove_file(&temp_path);
            Err(VaultError::Crypto("refusing to overwrite an existing path"))
        }
        Err(_) => {
            // Filesystems without hard links (FAT/exFAT, some network shares): fall back to an
            // exclusive `create_new` directly at the destination, which still cannot overwrite.
            let _ = zero_wipe_and_remove_file(&temp_path);
            let mut file = match private_create_new(dest_path) {
                Ok(file) => file,
                Err(VaultError::Io(error)) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    return Err(VaultError::Crypto("refusing to overwrite an existing path"));
                }
                Err(error) => return Err(error),
            };
            let written = file
                .write_all(bytes)
                .and_then(|()| file.sync_all())
                .map_err(VaultError::Io);
            drop(file);
            if written.is_err() {
                // We created this file exclusively above, so removing it cannot touch user data.
                let _ = fs::remove_file(dest_path);
            }
            written
        }
    }
}

/// Opens `path` with `create_new` (fails if it exists) and `0600` permissions on Unix.
fn private_create_new(path: &Path) -> Result<fs::File, VaultError> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    Ok(options.open(path)?)
}

struct CollectedStructure {
    personal_folders: BTreeMap<Uuid, String>,
    shared_folders: BTreeMap<Uuid, String>,
    summaries: Vec<ItemSummary>,
    attached_files: BTreeMap<Uuid, Vec<FileSummary>>,
    standalone_files: Vec<FileSummary>,
}

fn collect_vault_structure(
    vault: &Vault,
    include_trashed: bool,
) -> Result<CollectedStructure, VaultError> {
    let mut personal_folders = BTreeMap::new();
    for folder in vault.list_personal_folders()? {
        personal_folders.insert(folder.folder_id, folder.name.clone());
    }
    let mut shared_folders = BTreeMap::new();
    for folder in vault.list_shared_folders()? {
        shared_folders.insert(folder.folder_id, folder.name.clone());
    }
    let mut summaries = vault
        .list_summaries()?
        .into_iter()
        .filter(|item| include_trashed || item.trashed_at_unix.is_none())
        .collect::<Vec<_>>();
    summaries.sort_by(|left, right| {
        left.title
            .to_ascii_lowercase()
            .cmp(&right.title.to_ascii_lowercase())
            .then_with(|| left.id.cmp(&right.id))
    });
    let included_item_ids = summaries
        .iter()
        .map(|summary| summary.id)
        .collect::<std::collections::BTreeSet<_>>();

    let mut attached_files: BTreeMap<Uuid, Vec<FileSummary>> = BTreeMap::new();
    let mut standalone_files = Vec::new();
    for file in vault.list_files()? {
        if !include_trashed && file.trashed_at_unix.is_some() {
            continue;
        }
        if let Some(parent_id) = file.parent_id {
            if included_item_ids.contains(&parent_id) {
                attached_files.entry(parent_id).or_default().push(file);
            } else {
                standalone_files.push(file);
            }
        } else {
            standalone_files.push(file);
        }
    }
    for list in attached_files.values_mut() {
        list.sort_by(|a, b| a.filename.cmp(&b.filename).then_with(|| a.id.cmp(&b.id)));
    }
    standalone_files.sort_by(|a, b| a.filename.cmp(&b.filename).then_with(|| a.id.cmp(&b.id)));

    Ok(CollectedStructure {
        personal_folders,
        shared_folders,
        summaries,
        attached_files,
        standalone_files,
    })
}

// ============================================================================
// 1. 1Password (.1pux) ZIP/JSON Exporter
// ============================================================================

struct ZipFileBuilder {
    buffer: Zeroizing<Vec<u8>>,
    central_records: Vec<CentralRecord>,
}

struct CentralRecord {
    name: Zeroizing<String>,
    method: u16,
    crc32: u32,
    compressed_size: u32,
    uncompressed_size: u32,
    local_offset: u32,
}

impl ZipFileBuilder {
    fn new() -> Self {
        Self {
            buffer: Zeroizing::new(Vec::new()),
            central_records: Vec::new(),
        }
    }

    fn add_deflated_file(&mut self, name: &str, data: &[u8]) -> Result<(), VaultError> {
        let name_bytes = name.as_bytes();
        let name_len = u16::try_from(name_bytes.len()).map_err(|_| VaultError::Serialization)?;
        let uncompressed_size = u32::try_from(data.len()).map_err(|_| {
            VaultError::Crypto("export entry exceeds standard 4 GiB ZIP entry ceiling")
        })?;
        let mut crc = Crc::new();
        crc.update(data);
        let crc32 = crc.sum();

        let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(data).map_err(VaultError::Io)?;
        let compressed = Zeroizing::new(encoder.finish().map_err(VaultError::Io)?);
        let (method, payload): (u16, &[u8]) = if compressed.len() < data.len() {
            (8, compressed.as_slice())
        } else {
            (0, data)
        };
        let compressed_size = u32::try_from(payload.len()).map_err(|_| {
            VaultError::Crypto("export archive exceeds standard 4 GiB ZIP size ceiling")
        })?;
        let local_offset = u32::try_from(self.buffer.len()).map_err(|_| {
            VaultError::Crypto("export archive exceeds standard 4 GiB ZIP size ceiling")
        })?;

        // PKZIP Local File Header (PK\x03\x04)
        self.buffer.extend_from_slice(b"PK\x03\x04");
        self.buffer.extend_from_slice(&20u16.to_le_bytes()); // version needed: 2.0
        self.buffer.extend_from_slice(&0x0800u16.to_le_bytes()); // UTF-8 filename flag
        self.buffer.extend_from_slice(&method.to_le_bytes());
        self.buffer.extend_from_slice(&0u16.to_le_bytes()); // mod time
        self.buffer.extend_from_slice(&0x5421u16.to_le_bytes()); // mod date (2022-01-01)
        self.buffer.extend_from_slice(&crc32.to_le_bytes());
        self.buffer
            .extend_from_slice(&compressed_size.to_le_bytes());
        self.buffer
            .extend_from_slice(&uncompressed_size.to_le_bytes());
        self.buffer.extend_from_slice(&name_len.to_le_bytes());
        self.buffer.extend_from_slice(&0u16.to_le_bytes()); // extra len
        self.buffer.extend_from_slice(name_bytes);
        self.buffer.extend_from_slice(payload);

        self.central_records.push(CentralRecord {
            name: Zeroizing::new(name.to_owned()),
            method,
            crc32,
            compressed_size,
            uncompressed_size,
            local_offset,
        });
        Ok(())
    }

    fn finish(mut self) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        let entry_count = u16::try_from(self.central_records.len())
            .map_err(|_| VaultError::Crypto("export archive exceeds 65,535 ZIP entry limit"))?;
        let central_offset = u32::try_from(self.buffer.len()).map_err(|_| {
            VaultError::Crypto("export archive exceeds standard 4 GiB ZIP size ceiling")
        })?;

        for record in &self.central_records {
            let name_bytes = record.name.as_bytes();
            let name_len =
                u16::try_from(name_bytes.len()).map_err(|_| VaultError::Serialization)?;
            self.buffer.extend_from_slice(b"PK\x01\x02");
            self.buffer.extend_from_slice(&0x0314u16.to_le_bytes()); // Unix + 2.0
            self.buffer.extend_from_slice(&20u16.to_le_bytes()); // version needed
            self.buffer.extend_from_slice(&0x0800u16.to_le_bytes()); // UTF-8 flag
            self.buffer.extend_from_slice(&record.method.to_le_bytes());
            self.buffer.extend_from_slice(&0u16.to_le_bytes());
            self.buffer.extend_from_slice(&0x5421u16.to_le_bytes());
            self.buffer.extend_from_slice(&record.crc32.to_le_bytes());
            self.buffer
                .extend_from_slice(&record.compressed_size.to_le_bytes());
            self.buffer
                .extend_from_slice(&record.uncompressed_size.to_le_bytes());
            self.buffer.extend_from_slice(&name_len.to_le_bytes());
            self.buffer.extend_from_slice(&0u16.to_le_bytes()); // extra len
            self.buffer.extend_from_slice(&0u16.to_le_bytes()); // comment len
            self.buffer.extend_from_slice(&0u16.to_le_bytes()); // disk number
            self.buffer.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
            self.buffer
                .extend_from_slice(&(0o100600u32 << 16).to_le_bytes()); // regular 0600 file
            self.buffer
                .extend_from_slice(&record.local_offset.to_le_bytes());
            self.buffer.extend_from_slice(name_bytes);
        }

        let central_end = u32::try_from(self.buffer.len()).map_err(|_| {
            VaultError::Crypto("export archive exceeds standard 4 GiB ZIP size ceiling")
        })?;
        let central_size = central_end
            .checked_sub(central_offset)
            .ok_or(VaultError::Serialization)?;

        // End of Central Directory Record (PK\x05\x06)
        self.buffer.extend_from_slice(b"PK\x05\x06");
        self.buffer.extend_from_slice(&0u16.to_le_bytes()); // disk
        self.buffer.extend_from_slice(&0u16.to_le_bytes()); // central dir start disk
        self.buffer.extend_from_slice(&entry_count.to_le_bytes());
        self.buffer.extend_from_slice(&entry_count.to_le_bytes());
        self.buffer.extend_from_slice(&central_size.to_le_bytes());
        self.buffer.extend_from_slice(&central_offset.to_le_bytes());
        self.buffer.extend_from_slice(&0u16.to_le_bytes()); // comment len
        Ok(self.buffer)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum OnePuxBucket {
    PersonalRoot,
    PersonalFolder(Uuid),
    SharedFolder(Uuid),
}

fn build_one_pux_archive(
    vault: &Vault,
    include_trashed: bool,
    now_unix: i64,
) -> Result<EncodedExport, VaultError> {
    let structure = collect_vault_structure(vault, include_trashed)?;
    let mut zip = ZipFileBuilder::new();

    let attributes_json = ZeroizingJsonValue(json!({
        "version": 1,
        "description": "Coyote zero-knowledge 1PUX export",
        "createdAt": now_unix.max(0),
        "applicationName": "Coyote",
        "applicationVersion": env!("CARGO_PKG_VERSION"),
    }));
    let attributes_bytes = Zeroizing::new(
        serde_json::to_vec_pretty(&attributes_json.0).map_err(|_| VaultError::Serialization)?,
    );
    zip.add_deflated_file("export.attributes", attributes_bytes.as_slice())?;

    let mut bucket_items = ZeroizingBuckets(BTreeMap::new());
    for folder_id in structure.personal_folders.keys() {
        bucket_items
            .0
            .insert(OnePuxBucket::PersonalFolder(*folder_id), Vec::new());
    }
    for folder_id in structure.shared_folders.keys() {
        bucket_items
            .0
            .insert(OnePuxBucket::SharedFolder(*folder_id), Vec::new());
    }

    let mut exported_items = 0usize;
    let mut exported_files = 0usize;

    for summary in &structure.summaries {
        let record = vault.get_item(&summary.id)?;
        let bucket = if let Some(shared_id) = record.folder_id {
            OnePuxBucket::SharedFolder(shared_id)
        } else if let Some(personal_id) = record.personal_folder_id {
            OnePuxBucket::PersonalFolder(personal_id)
        } else {
            OnePuxBucket::PersonalRoot
        };

        let mut attachment_descriptors = Vec::new();
        if let Some(files) = structure.attached_files.get(&summary.id) {
            for file_meta in files {
                let decrypted = vault.get_file(&file_meta.id)?;
                let doc_id = file_meta.id.simple().to_string();
                let safe_name = sanitize_imported_filename(&file_meta.filename);
                let zip_entry_name = format!("files/{doc_id}__{safe_name}");
                zip.add_deflated_file(&zip_entry_name, decrypted.bytes.as_slice())?;
                attachment_descriptors.push((doc_id, safe_name, decrypted.bytes.len()));
                exported_files = exported_files.saturating_add(1);
            }
        }

        let item_value = one_pux_item_value(&summary.id, &record, &attachment_descriptors);
        drop(record);
        bucket_items.0.entry(bucket).or_default().push(item_value);
        exported_items = exported_items.saturating_add(1);
    }

    for standalone in &structure.standalone_files {
        let decrypted = vault.get_file(&standalone.id)?;
        let doc_id = standalone.id.simple().to_string();
        let safe_name = sanitize_imported_filename(&standalone.filename);
        let zip_entry_name = format!("files/{doc_id}__{safe_name}");
        zip.add_deflated_file(&zip_entry_name, decrypted.bytes.as_slice())?;
        let bucket = match standalone.folder_id {
            Some(shared_id) => OnePuxBucket::SharedFolder(shared_id),
            None => OnePuxBucket::PersonalRoot,
        };
        let state = if standalone.trashed_at_unix.is_some() {
            "trashed"
        } else {
            "active"
        };
        let doc_item = json!({
            "uuid": standalone.id.to_string(),
            "favIndex": 0,
            "createdAt": standalone.updated_at_unix.max(0),
            "updatedAt": standalone.updated_at_unix.max(0),
            "state": state,
            "categoryUuid": "006",
            "overview": {
                "title": standalone.filename,
                "subtitle": standalone.mime_type,
                "url": "",
                "urls": [],
                "tags": [],
            },
            "details": {
                "notesPlain": standalone.notes.clone().unwrap_or_default(),
                "sections": [],
                "passwordHistory": [],
                "documentAttributes": {
                    "documentId": doc_id,
                    "fileName": safe_name,
                    "decryptedSize": decrypted.bytes.len(),
                }
            }
        });
        drop(decrypted);
        bucket_items.0.entry(bucket).or_default().push(doc_item);
        exported_files = exported_files.saturating_add(1);
    }

    let mut vaults_array = Vec::new();
    let mut exported_folders = 0usize;
    let root_uuid = Uuid::nil().simple().to_string();
    if let Some(items) = bucket_items.0.remove(&OnePuxBucket::PersonalRoot)
        && (!items.is_empty()
            || (structure.personal_folders.is_empty() && structure.shared_folders.is_empty()))
    {
        vaults_array.push(json!({
            "attrs": {
                "uuid": root_uuid,
                "name": "Personal",
                "desc": "Coyote Personal Vault",
                "type": "P",
                "default": true,
            },
            "items": items,
        }));
    }
    for (folder_id, name) in &structure.personal_folders {
        let items = bucket_items
            .0
            .remove(&OnePuxBucket::PersonalFolder(*folder_id))
            .unwrap_or_default();
        vaults_array.push(json!({
            "attrs": {
                "uuid": folder_id.simple().to_string(),
                "name": name,
                "desc": "",
                "type": "U",
            },
            "items": items,
        }));
        exported_folders = exported_folders.saturating_add(1);
    }
    for (folder_id, name) in &structure.shared_folders {
        let items = bucket_items
            .0
            .remove(&OnePuxBucket::SharedFolder(*folder_id))
            .unwrap_or_default();
        vaults_array.push(json!({
            "attrs": {
                "uuid": folder_id.simple().to_string(),
                "name": name,
                "desc": "Shared Folder",
                "type": "U",
            },
            "items": items,
        }));
        exported_folders = exported_folders.saturating_add(1);
    }
    if vaults_array.is_empty() {
        vaults_array.push(json!({
            "attrs": {
                "uuid": Uuid::nil().simple().to_string(),
                "name": "Personal",
                "desc": "Coyote Personal Vault",
                "type": "P",
                "default": true,
            },
            "items": [],
        }));
    }

    let export_data = ZeroizingJsonValue(json!({
        "accounts": [
            {
                "attrs": {
                    "accountName": "Coyote Vault",
                    "name": "Coyote Vault",
                    "avatar": "",
                    "email": "",
                    "uuid": vault.public_key().short_fingerprint(),
                    "domain": "coyote.local",
                    "registered": true,
                    "type": "I",
                },
                "vaults": vaults_array,
            }
        ]
    }));
    let data_bytes = Zeroizing::new(
        serde_json::to_vec_pretty(&export_data.0).map_err(|_| VaultError::Serialization)?,
    );
    drop(export_data);
    zip.add_deflated_file("export.data", data_bytes.as_slice())?;
    drop(data_bytes);

    let archive = zip.finish()?;
    Ok(EncodedExport {
        bytes: archive,
        exported_items,
        exported_files,
        exported_folders,
        disclosures: CsvDisclosures::default(),
    })
}

fn one_pux_item_value(
    item_id: &Uuid,
    record: &VaultRecord,
    attachments: &[(String, String, usize)],
) -> Value {
    let category_uuid = match record.item_type {
        ItemType::Login => "001",
        ItemType::PaymentCard => "002",
        ItemType::SecureNote => "003",
        ItemType::Identity => "004",
        ItemType::SshKey => "114",
        ItemType::ApiCredential => "112",
    };
    let state = if record.trashed_at_unix.is_some() {
        "trashed"
    } else if record
        .tags
        .iter()
        .any(|tag| tag.eq_ignore_ascii_case("archived"))
    {
        "archived"
    } else {
        "active"
    };

    let mut urls = Vec::new();
    if let Some(url) = &record.url
        && !url.is_empty()
    {
        urls.push(json!({ "label": "website", "url": url }));
    }

    let mut details = Map::new();
    details.insert(
        "notesPlain".into(),
        Value::String(record.notes.clone().unwrap_or_default()),
    );
    let history = record
        .password_history
        .iter()
        .map(|entry| {
            json!({
                "value": entry.password,
                "time": entry.replaced_at_unix.max(0),
            })
        })
        .collect::<Vec<_>>();
    details.insert("passwordHistory".into(), Value::Array(history));

    let mut sections = Vec::new();
    match record.item_type {
        ItemType::Login => {
            details.insert(
                "loginFields".into(),
                json!([
                    {
                        "name": "username",
                        "designation": "username",
                        "fieldType": "T",
                        "value": record.username,
                    },
                    {
                        "name": "password",
                        "designation": "password",
                        "fieldType": "P",
                        "value": record.password,
                    }
                ]),
            );
        }
        ItemType::PaymentCard => {
            details.insert("loginFields".into(), json!([]));
            if let Some(ItemDetails::PaymentCard(card)) = &record.details {
                let mut fields = Vec::new();
                fields.push(json!({
                    "id": "cardholder",
                    "title": "cardholder name",
                    "value": { "string": card.cardholder_name }
                }));
                if let Some(brand) = &card.brand {
                    fields.push(json!({
                        "id": "type",
                        "title": "type",
                        "value": { "creditCardType": brand }
                    }));
                }
                fields.push(json!({
                    "id": "ccnum",
                    "title": "number",
                    "value": { "creditCardNumber": card.card_number }
                }));
                if let (Some(month), Some(year)) = (card.expiry_month, card.expiry_year) {
                    fields.push(json!({
                        "id": "expiry",
                        "title": "expiry date",
                        "value": { "monthYear": format!("{year:04}{month:02}") }
                    }));
                }
                if let Some(cvv) = &card.cvv {
                    fields.push(json!({
                        "id": "cvv",
                        "title": "verification number",
                        "value": { "concealed": cvv }
                    }));
                }
                if let Some(pin) = &card.pin {
                    fields.push(json!({
                        "id": "pin",
                        "title": "PIN",
                        "value": { "concealed": pin }
                    }));
                }
                if let Some(zip_code) = &card.billing_zip {
                    fields.push(json!({
                        "id": "zip",
                        "title": "billing zip",
                        "value": { "string": zip_code }
                    }));
                }
                sections.push(json!({
                    "name": "details",
                    "title": "",
                    "fields": fields,
                }));
            }
        }
        ItemType::SecureNote => {
            details.insert("loginFields".into(), json!([]));
        }
        ItemType::Identity => {
            details.insert("loginFields".into(), json!([]));
            if let Some(ItemDetails::Identity(identity)) = &record.details {
                let mut fields = Vec::new();
                fields.push(json!({
                    "id": "fullname",
                    "title": "full name",
                    "value": { "string": identity.full_name }
                }));
                if let Some(email) = &identity.email {
                    fields.push(json!({
                        "id": "email",
                        "title": "email",
                        "value": { "email": email }
                    }));
                }
                if let Some(phone) = &identity.phone {
                    fields.push(json!({
                        "id": "defphone",
                        "title": "phone",
                        "value": { "phone": phone }
                    }));
                }
                if let Some(company) = &identity.company {
                    fields.push(json!({
                        "id": "company",
                        "title": "company",
                        "value": { "string": company }
                    }));
                }
                if let Some(id_number) = &identity.id_number {
                    fields.push(json!({
                        "id": "number",
                        "title": "identification number",
                        "value": { "concealed": id_number }
                    }));
                }
                details.insert(
                    "address".into(),
                    json!({
                        "street": identity.address_line1.clone().unwrap_or_default(),
                        "address2": identity.address_line2.clone().unwrap_or_default(),
                        "city": identity.city.clone().unwrap_or_default(),
                        "state": identity.state_or_region.clone().unwrap_or_default(),
                        "zip": identity.postal_code.clone().unwrap_or_default(),
                        "country": identity.country.clone().unwrap_or_default(),
                    }),
                );
                sections.push(json!({
                    "name": "details",
                    "title": "",
                    "fields": fields,
                }));
            }
        }
        ItemType::SshKey => {
            details.insert("loginFields".into(), json!([]));
            if let Some(ItemDetails::SshKey(ssh)) = &record.details {
                let mut fields = vec![
                    json!({
                        "id": "privateKey",
                        "title": "private key",
                        "value": { "sshKey": ssh.private_key }
                    }),
                    json!({
                        "id": "publicKey",
                        "title": "public key",
                        "value": { "string": ssh.public_key }
                    }),
                ];
                if let Some(fp) = &ssh.fingerprint {
                    fields.push(json!({
                        "id": "fingerprint",
                        "title": "fingerprint",
                        "value": { "string": fp }
                    }));
                }
                if let Some(key_type) = &ssh.key_type {
                    fields.push(json!({
                        "id": "keyType",
                        "title": "key type",
                        "value": { "string": key_type }
                    }));
                }
                sections.push(json!({
                    "name": "details",
                    "title": "",
                    "fields": fields,
                }));
            }
        }
        ItemType::ApiCredential => {
            details.insert("loginFields".into(), json!([]));
            if let Some(ItemDetails::ApiCredential(api)) = &record.details {
                let mut fields = vec![
                    json!({
                        "id": "username",
                        "title": "access key ID",
                        "value": { "string": api.access_key_id }
                    }),
                    json!({
                        "id": "credential",
                        "title": "credential",
                        "value": { "concealed": record.password }
                    }),
                ];
                if let Some(host) = &record.url {
                    fields.push(json!({
                        "id": "hostname",
                        "title": "hostname",
                        "value": { "string": host }
                    }));
                }
                if let Some(scope) = &api.scope {
                    fields.push(json!({
                        "id": "scope",
                        "title": "scope",
                        "value": { "string": scope }
                    }));
                }
                if let Some(expires) = api.expires_at_unix {
                    fields.push(json!({
                        "id": "expires",
                        "title": "expires",
                        "value": { "date": expires }
                    }));
                }
                sections.push(json!({
                    "name": "details",
                    "title": "",
                    "fields": fields,
                }));
            }
        }
    }

    let mut extra_fields = Vec::new();
    if let Some(totp) = &record.totp {
        extra_fields.push(json!({
            "id": "TOTP_primary",
            "title": "one-time password",
            "value": { "totp": totp }
        }));
    }
    for (index, field) in record.custom_fields.iter().enumerate() {
        let value = match field.kind {
            CustomFieldKind::Hidden => json!({ "concealed": field.value }),
            CustomFieldKind::Text => json!({ "string": field.value }),
            CustomFieldKind::Url => json!({ "url": field.value }),
            CustomFieldKind::ItemLink => json!({ "reference": field.value }),
        };
        extra_fields.push(json!({
            "id": format!("custom_{index}"),
            "title": field.label,
            "value": value,
        }));
    }
    for (doc_id, file_name, size) in attachments {
        extra_fields.push(json!({
            "id": format!("file_{doc_id}"),
            "title": file_name,
            "value": {
                "file": {
                    "documentId": doc_id,
                    "fileName": file_name,
                    "decryptedSize": size,
                }
            }
        }));
    }
    if !extra_fields.is_empty() {
        sections.push(json!({
            "name": "custom",
            "title": "Details",
            "fields": extra_fields,
        }));
    }
    details.insert("sections".into(), Value::Array(sections));

    json!({
        "uuid": item_id.to_string(),
        "favIndex": u8::from(record.favorite),
        "createdAt": record.updated_at_unix.max(0),
        "updatedAt": record.updated_at_unix.max(0),
        "state": state,
        "categoryUuid": category_uuid,
        "overview": {
            "title": record.title,
            "subtitle": record.subtitle(),
            "url": record.url.clone().unwrap_or_default(),
            "urls": urls,
            "tags": record.tags,
        },
        "details": Value::Object(details),
    })
}

// ============================================================================
// 2. KeePass (.kdbx) v4.0 Encrypted Database Exporter
// ============================================================================

struct KdbxXmlWriter {
    xml: Zeroizing<String>,
    inner_cipher: ChaCha20,
    binaries: Vec<Zeroizing<Vec<u8>>>,
}

impl KdbxXmlWriter {
    fn new(inner_stream_key: &[u8; 64]) -> Result<Self, VaultError> {
        let mut digest = Zeroizing::new([0u8; 64]);
        digest.copy_from_slice(Sha512::digest(inner_stream_key).as_slice());
        let mut key = Zeroizing::new([0u8; 32]);
        let mut nonce = Zeroizing::new([0u8; 12]);
        let key_slice = digest
            .get(..32)
            .ok_or(VaultError::Crypto("invalid KDBX stream digest length"))?;
        let nonce_slice = digest
            .get(32..44)
            .ok_or(VaultError::Crypto("invalid KDBX stream digest length"))?;
        key.copy_from_slice(key_slice);
        nonce.copy_from_slice(nonce_slice);
        let inner_cipher = ChaCha20::new((&*key).into(), (&*nonce).into());
        Ok(Self {
            xml: Zeroizing::new(String::with_capacity(16_384)),
            inner_cipher,
            binaries: Vec::new(),
        })
    }

    fn push_raw(&mut self, raw: &str) {
        self.xml.push_str(raw);
    }

    fn push_escaped(&mut self, value: &str) {
        for ch in value.chars() {
            match ch {
                '&' => self.xml.push_str("&amp;"),
                '<' => self.xml.push_str("&lt;"),
                '>' => self.xml.push_str("&gt;"),
                '"' => self.xml.push_str("&quot;"),
                '\'' => self.xml.push_str("&apos;"),
                '\n' | '\t' => self.xml.push(ch),
                c if c.is_control() => {}
                c => self.xml.push(c),
            }
        }
    }

    fn write_string_field(&mut self, key: &str, value: &str, protected: bool) {
        self.xml.push_str("<String><Key>");
        self.push_escaped(key);
        if protected {
            let mut masked = Zeroizing::new(value.as_bytes().to_vec());
            self.inner_cipher.apply_keystream(masked.as_mut_slice());
            let encoded = Zeroizing::new(STANDARD.encode(masked.as_slice()));
            self.xml.push_str("</Key><Value Protected=\"True\">");
            self.xml.push_str(encoded.as_str());
            self.xml.push_str("</Value></String>");
        } else {
            self.xml.push_str("</Key><Value>");
            self.push_escaped(value);
            self.xml.push_str("</Value></String>");
        }
    }

    fn intern_binary(&mut self, bytes: Zeroizing<Vec<u8>>) -> usize {
        if let Some(existing) = self
            .binaries
            .iter()
            .position(|candidate| candidate.as_slice() == bytes.as_slice())
        {
            return existing;
        }
        let index = self.binaries.len();
        self.binaries.push(bytes);
        index
    }
}

fn kdbx4_timestamp_base64(unix_secs: i64) -> String {
    let clamped = unix_secs.max(0);
    let kdbx_secs = clamped.saturating_add(KDBX_EPOCH_UNIX_OFFSET_SECS);
    STANDARD.encode(kdbx_secs.to_le_bytes())
}

fn build_kdbx4_archive(
    vault: &Vault,
    password: &str,
    server_kdf_params: &KdfParams,
    include_trashed: bool,
    now_unix: i64,
) -> Result<EncodedExport, VaultError> {
    let structure = collect_vault_structure(vault, include_trashed)?;

    let mut master_seed = Zeroizing::new([0u8; 32]);
    let mut encryption_iv = Zeroizing::new([0u8; 12]);
    let mut kdf_salt = Zeroizing::new([0u8; 32]);
    let mut inner_stream_key = Zeroizing::new([0u8; 64]);
    let mut root_group_uuid_bytes = [0u8; 16];
    let mut recycle_bin_uuid_bytes = [0u8; 16];
    let mut files_group_uuid_bytes = [0u8; 16];
    getrandom::fill(master_seed.as_mut_slice()).map_err(|_| VaultError::Rng)?;
    getrandom::fill(encryption_iv.as_mut_slice()).map_err(|_| VaultError::Rng)?;
    getrandom::fill(kdf_salt.as_mut_slice()).map_err(|_| VaultError::Rng)?;
    getrandom::fill(inner_stream_key.as_mut_slice()).map_err(|_| VaultError::Rng)?;
    getrandom::fill(&mut root_group_uuid_bytes).map_err(|_| VaultError::Rng)?;
    getrandom::fill(&mut recycle_bin_uuid_bytes).map_err(|_| VaultError::Rng)?;
    getrandom::fill(&mut files_group_uuid_bytes).map_err(|_| VaultError::Rng)?;

    let (m_cost_kib, t_cost, p_cost) = if server_kdf_params.m_cost_kib == MIN_TEST_M_COST_KIB {
        (
            server_kdf_params.m_cost_kib,
            server_kdf_params.t_cost,
            server_kdf_params.p_cost,
        )
    } else {
        (
            KDBX_PROD_ARGON2_M_COST_KIB,
            KDBX_PROD_ARGON2_T_COST,
            KDBX_PROD_ARGON2_P_COST,
        )
    };

    let mut writer = KdbxXmlWriter::new(&inner_stream_key)?;
    let now_b64 = kdbx4_timestamp_base64(now_unix);
    let root_uuid_b64 = STANDARD.encode(root_group_uuid_bytes);
    let recycle_uuid_b64 = STANDARD.encode(recycle_bin_uuid_bytes);

    writer.push_raw("<?xml version=\"1.0\" encoding=\"utf-8\" standalone=\"yes\"?>");
    writer.push_raw("<KeePassFile><Meta>");
    writer.push_raw("<Generator>Coyote</Generator>");
    writer.push_raw("<DatabaseName>Coyote Export</DatabaseName>");
    writer.push_raw("<DatabaseNameChanged>");
    writer.push_raw(&now_b64);
    writer.push_raw("</DatabaseNameChanged>");
    writer.push_raw("<DatabaseDescription>Exported from Coyote</DatabaseDescription>");
    writer.push_raw("<DatabaseDescriptionChanged>");
    writer.push_raw(&now_b64);
    writer.push_raw("</DatabaseDescriptionChanged>");
    writer.push_raw("<MemoryProtection><ProtectTitle>False</ProtectTitle><ProtectUserName>False</ProtectUserName><ProtectPassword>True</ProtectPassword><ProtectURL>False</ProtectURL><ProtectNotes>False</ProtectNotes></MemoryProtection>");
    writer.push_raw("<RecycleBinEnabled>True</RecycleBinEnabled>");
    writer.push_raw("<RecycleBinUUID>");
    writer.push_raw(&recycle_uuid_b64);
    writer.push_raw("</RecycleBinUUID>");
    writer.push_raw("<RecycleBinChanged>");
    writer.push_raw(&now_b64);
    writer.push_raw("</RecycleBinChanged>");
    writer.push_raw("<HistoryMaxItems>10</HistoryMaxItems>");
    writer.push_raw("<HistoryMaxSize>6291456</HistoryMaxSize>");
    writer.push_raw("</Meta><Root><Group>");
    writer.push_raw("<UUID>");
    writer.push_raw(&root_uuid_b64);
    writer.push_raw("</UUID><Name>Coyote Vault</Name><IsExpanded>True</IsExpanded>");
    write_kdbx_times(&mut writer, now_unix, None);

    let mut root_items = Vec::new();
    let mut personal_groups: BTreeMap<Uuid, Vec<&ItemSummary>> = BTreeMap::new();
    let mut shared_groups: BTreeMap<Uuid, Vec<&ItemSummary>> = BTreeMap::new();
    let mut trashed_items = Vec::new();

    for summary in &structure.summaries {
        if summary.trashed_at_unix.is_some() {
            trashed_items.push(summary);
        } else if let Some(shared_id) = summary.folder_id {
            shared_groups.entry(shared_id).or_default().push(summary);
        } else if let Some(personal_id) = summary.personal_folder_id {
            personal_groups
                .entry(personal_id)
                .or_default()
                .push(summary);
        } else {
            root_items.push(summary);
        }
    }

    let mut exported_items = 0usize;
    let mut exported_files = 0usize;
    let mut exported_folders = 0usize;

    for summary in root_items {
        exported_files = exported_files.saturating_add(write_kdbx_item_entry(
            vault,
            &mut writer,
            summary,
            structure.attached_files.get(&summary.id),
        )?);
        exported_items = exported_items.saturating_add(1);
    }

    for (folder_id, name) in &structure.personal_folders {
        writer.push_raw("<Group><UUID>");
        writer.push_raw(&STANDARD.encode(folder_id.as_bytes()));
        writer.push_raw("</UUID><Name>");
        writer.push_escaped(name);
        writer.push_raw("</Name><IsExpanded>True</IsExpanded>");
        write_kdbx_times(&mut writer, now_unix, None);
        if let Some(items) = personal_groups.get(folder_id) {
            for summary in items {
                exported_files = exported_files.saturating_add(write_kdbx_item_entry(
                    vault,
                    &mut writer,
                    summary,
                    structure.attached_files.get(&summary.id),
                )?);
                exported_items = exported_items.saturating_add(1);
            }
        }
        writer.push_raw("</Group>");
        exported_folders = exported_folders.saturating_add(1);
    }

    for (folder_id, name) in &structure.shared_folders {
        writer.push_raw("<Group><UUID>");
        writer.push_raw(&STANDARD.encode(folder_id.as_bytes()));
        writer.push_raw("</UUID><Name>");
        writer.push_escaped(name);
        writer.push_raw("</Name><IsExpanded>True</IsExpanded>");
        write_kdbx_times(&mut writer, now_unix, None);
        if let Some(items) = shared_groups.get(folder_id) {
            for summary in items {
                exported_files = exported_files.saturating_add(write_kdbx_item_entry(
                    vault,
                    &mut writer,
                    summary,
                    structure.attached_files.get(&summary.id),
                )?);
                exported_items = exported_items.saturating_add(1);
            }
        }
        for file in structure
            .standalone_files
            .iter()
            .filter(|f| f.trashed_at_unix.is_none() && f.folder_id == Some(*folder_id))
        {
            write_kdbx_standalone_file_entry(vault, &mut writer, file)?;
            exported_files = exported_files.saturating_add(1);
        }
        writer.push_raw("</Group>");
        exported_folders = exported_folders.saturating_add(1);
    }

    let active_personal_files = structure
        .standalone_files
        .iter()
        .filter(|file| file.trashed_at_unix.is_none() && file.folder_id.is_none())
        .collect::<Vec<_>>();
    if !active_personal_files.is_empty() {
        writer.push_raw("<Group><UUID>");
        writer.push_raw(&STANDARD.encode(files_group_uuid_bytes));
        writer.push_raw("</UUID><Name>Files</Name><IsExpanded>True</IsExpanded>");
        write_kdbx_times(&mut writer, now_unix, None);
        for file in active_personal_files {
            write_kdbx_standalone_file_entry(vault, &mut writer, file)?;
            exported_files = exported_files.saturating_add(1);
        }
        writer.push_raw("</Group>");
    }

    let trashed_standalone_files = structure
        .standalone_files
        .iter()
        .filter(|file| file.trashed_at_unix.is_some())
        .collect::<Vec<_>>();
    if include_trashed && (!trashed_items.is_empty() || !trashed_standalone_files.is_empty()) {
        writer.push_raw("<Group><UUID>");
        writer.push_raw(&recycle_uuid_b64);
        writer.push_raw("</UUID><Name>Recycle Bin</Name><IsExpanded>False</IsExpanded>");
        write_kdbx_times(&mut writer, now_unix, None);
        for summary in trashed_items {
            exported_files = exported_files.saturating_add(write_kdbx_item_entry(
                vault,
                &mut writer,
                summary,
                structure.attached_files.get(&summary.id),
            )?);
            exported_items = exported_items.saturating_add(1);
        }
        for file in trashed_standalone_files {
            write_kdbx_standalone_file_entry(vault, &mut writer, file)?;
            exported_files = exported_files.saturating_add(1);
        }
        writer.push_raw("</Group>");
    }

    writer.push_raw("</Group></Root></KeePassFile>");

    // Assemble KDBX 4.0 Inner Header (Stream ID = 3 ChaCha20, Stream Key, Binary slots, EndOfHeader)
    let mut inner_payload = Zeroizing::new(Vec::with_capacity(writer.xml.len() + 256));
    write_kdbx4_tlv(&mut inner_payload, 1, &3u32.to_le_bytes())?;
    write_kdbx4_tlv(&mut inner_payload, 2, inner_stream_key.as_slice())?;
    for binary in &writer.binaries {
        let mut slot = Zeroizing::new(Vec::with_capacity(binary.len().saturating_add(1)));
        slot.push(0x01); // Protected flag
        slot.extend_from_slice(binary.as_slice());
        write_kdbx4_tlv(&mut inner_payload, 3, slot.as_slice())?;
    }
    write_kdbx4_tlv(&mut inner_payload, 0, &[])?;
    inner_payload.extend_from_slice(writer.xml.as_bytes());
    drop(writer);

    // GZip-compress Inner Header + KeePassFile XML
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(inner_payload.as_slice())
        .map_err(VaultError::Io)?;
    drop(inner_payload);
    let mut ciphertext = Zeroizing::new(gz.finish().map_err(VaultError::Io)?);

    // Build KDBX 4.0 Outer Header + VariantDictionary v1.0
    let kdf_dict = encode_kdbx4_argon2id_dict(&kdf_salt, m_cost_kib, t_cost, p_cost);
    let mut outer_header = Vec::with_capacity(256);
    outer_header.extend_from_slice(&KDBX_SIG_PRIMARY);
    outer_header.extend_from_slice(&KDBX_SIG_SECONDARY);
    outer_header.extend_from_slice(&KDBX4_MINOR_VERSION.to_le_bytes());
    outer_header.extend_from_slice(&KDBX4_MAJOR_VERSION.to_le_bytes());
    write_kdbx4_tlv(&mut outer_header, 2, &CIPHER_UUID_CHACHA20)?;
    write_kdbx4_tlv(&mut outer_header, 3, &1u32.to_le_bytes())?; // GZip
    write_kdbx4_tlv(&mut outer_header, 4, master_seed.as_slice())?;
    write_kdbx4_tlv(&mut outer_header, 7, encryption_iv.as_slice())?;
    write_kdbx4_tlv(&mut outer_header, 11, kdf_dict.as_slice())?;
    write_kdbx4_tlv(&mut outer_header, 0, b"\r\n\r\n")?;

    // Derive KDBX 4.0 Composite Key -> Argon2id Transformed Key -> Cipher Key & HMAC Key Base
    let mut pw_sha = Zeroizing::new([0u8; 32]);
    pw_sha.copy_from_slice(Sha256::digest(password.as_bytes()).as_slice());
    let mut composite_key = Zeroizing::new([0u8; 32]);
    composite_key.copy_from_slice(Sha256::digest(pw_sha.as_slice()).as_slice());
    drop(pw_sha);

    let params = Params::new(m_cost_kib, t_cost, p_cost, Some(32))
        .map_err(|_| VaultError::Crypto("invalid KDBX Argon2id parameters"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut transformed_key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(
            composite_key.as_slice(),
            kdf_salt.as_slice(),
            transformed_key.as_mut_slice(),
        )
        .map_err(|_| VaultError::Crypto("KDBX Argon2id key derivation failed"))?;
    drop(composite_key);

    let mut cipher_key = Zeroizing::new([0u8; 32]);
    let mut cipher_hasher = Sha256::new();
    cipher_hasher.update(master_seed.as_slice());
    cipher_hasher.update(transformed_key.as_slice());
    cipher_key.copy_from_slice(cipher_hasher.finalize().as_slice());

    let mut hmac_key_base = Zeroizing::new([0u8; 64]);
    let mut hmac_seed_hasher = Sha512::new();
    hmac_seed_hasher.update(master_seed.as_slice());
    hmac_seed_hasher.update(transformed_key.as_slice());
    hmac_seed_hasher.update([0x01]);
    hmac_key_base.copy_from_slice(hmac_seed_hasher.finalize().as_slice());
    drop(transformed_key);

    // Encrypt compressed inner payload with outer ChaCha20
    let mut outer_cipher = ChaCha20::new((&*cipher_key).into(), (&*encryption_iv).into());
    outer_cipher.apply_keystream(ciphertext.as_mut_slice());
    drop(cipher_key);

    // Outer Header SHA-256 + Header HMAC-SHA256 (block_index = u64::MAX)
    let header_sha256 = Sha256::digest(&outer_header);
    let header_hmac_key = kdbx4_block_hmac_key(u64::MAX, &hmac_key_base);
    let mut header_mac = <HmacSha256 as KeyInit>::new_from_slice(header_hmac_key.as_slice())
        .map_err(|_| VaultError::Crypto("KDBX header HMAC initialization failed"))?;
    header_mac.update(&outer_header);
    let header_hmac = header_mac.finalize().into_bytes();

    // Assemble final KDBX 4.0 file with HmacBlockStream (1 MiB blocks + trailing 0-byte block)
    let mut out = Zeroizing::new(Vec::with_capacity(
        outer_header.len() + 64 + ciphertext.len() + 128,
    ));
    out.extend_from_slice(&outer_header);
    out.extend_from_slice(header_sha256.as_slice());
    out.extend_from_slice(header_hmac.as_slice());

    let mut block_index = 0u64;
    for chunk in ciphertext.chunks(KDBX_HMAC_BLOCK_SIZE) {
        write_kdbx4_hmac_block(&mut out, block_index, chunk, &hmac_key_base)?;
        block_index = block_index.saturating_add(1);
    }
    write_kdbx4_hmac_block(&mut out, block_index, &[], &hmac_key_base)?;
    drop(ciphertext);
    drop(hmac_key_base);

    Ok(EncodedExport {
        bytes: out,
        exported_items,
        exported_files,
        exported_folders,
        disclosures: CsvDisclosures::default(),
    })
}

fn kdbx4_block_hmac_key(block_index: u64, hmac_key_base: &[u8; 64]) -> Zeroizing<[u8; 64]> {
    let mut hasher = Sha512::new();
    hasher.update(block_index.to_le_bytes());
    hasher.update(hmac_key_base);
    let mut out = Zeroizing::new([0u8; 64]);
    out.copy_from_slice(hasher.finalize().as_slice());
    out
}

fn write_kdbx4_hmac_block(
    out: &mut Vec<u8>,
    block_index: u64,
    block_bytes: &[u8],
    hmac_key_base: &[u8; 64],
) -> Result<(), VaultError> {
    let block_len = u32::try_from(block_bytes.len()).map_err(|_| VaultError::Serialization)?;
    let block_key = kdbx4_block_hmac_key(block_index, hmac_key_base);
    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(block_key.as_slice())
        .map_err(|_| VaultError::Crypto("KDBX block HMAC initialization failed"))?;
    mac.update(&block_index.to_le_bytes());
    mac.update(&block_len.to_le_bytes());
    mac.update(block_bytes);
    let tag = mac.finalize().into_bytes();
    out.extend_from_slice(tag.as_slice());
    out.extend_from_slice(&block_len.to_le_bytes());
    out.extend_from_slice(block_bytes);
    Ok(())
}

fn write_kdbx4_tlv(out: &mut Vec<u8>, field_id: u8, payload: &[u8]) -> Result<(), VaultError> {
    let len = u32::try_from(payload.len()).map_err(|_| VaultError::Serialization)?;
    out.push(field_id);
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(payload);
    Ok(())
}

fn encode_kdbx4_argon2id_dict(
    salt: &[u8; 32],
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> Zeroizing<Vec<u8>> {
    let mut dict = Zeroizing::new(Vec::with_capacity(160));
    dict.extend_from_slice(&0x0100u16.to_le_bytes()); // VariantDictionary v1.0
    push_vd_entry(&mut dict, 0x42, "$UUID", &KDBX_UUID_BYTES_ARGON2ID);
    push_vd_entry(&mut dict, 0x42, "S", salt);
    push_vd_entry(&mut dict, 0x04, "P", &p_cost.to_le_bytes());
    let memory_bytes = u64::from(m_cost_kib).saturating_mul(1024);
    push_vd_entry(&mut dict, 0x05, "M", &memory_bytes.to_le_bytes());
    push_vd_entry(&mut dict, 0x05, "I", &u64::from(t_cost).to_le_bytes());
    push_vd_entry(&mut dict, 0x04, "V", &0x13u32.to_le_bytes());
    dict.push(0x00); // Terminator
    dict
}

const KDBX_UUID_BYTES_ARGON2ID: [u8; 16] = KDF_UUID_ARGON2ID;

fn push_vd_entry(dict: &mut Vec<u8>, value_type: u8, key: &str, val: &[u8]) {
    dict.push(value_type);
    dict.extend_from_slice(&(key.len() as u32).to_le_bytes());
    dict.extend_from_slice(key.as_bytes());
    dict.extend_from_slice(&(val.len() as u32).to_le_bytes());
    dict.extend_from_slice(val);
}

fn write_kdbx_times(writer: &mut KdbxXmlWriter, updated_unix: i64, expires_unix: Option<i64>) {
    let ts = kdbx4_timestamp_base64(updated_unix);
    writer.push_raw("<Times><CreationTime>");
    writer.push_raw(&ts);
    writer.push_raw("</CreationTime><LastModificationTime>");
    writer.push_raw(&ts);
    writer.push_raw("</LastModificationTime><LastAccessTime>");
    writer.push_raw(&ts);
    writer.push_raw("</LastAccessTime>");
    if let Some(exp) = expires_unix {
        writer.push_raw("<ExpiryTime>");
        writer.push_raw(&kdbx4_timestamp_base64(exp));
        writer.push_raw("</ExpiryTime><Expires>True</Expires>");
    } else {
        writer.push_raw("<ExpiryTime>");
        writer.push_raw(&ts);
        writer.push_raw("</ExpiryTime><Expires>False</Expires>");
    }
    writer.push_raw("<UsageCount>0</UsageCount><LocationChanged>");
    writer.push_raw(&ts);
    writer.push_raw("</LocationChanged></Times>");
}

fn write_kdbx_item_entry(
    vault: &Vault,
    writer: &mut KdbxXmlWriter,
    summary: &ItemSummary,
    attachments: Option<&Vec<FileSummary>>,
) -> Result<usize, VaultError> {
    let record = vault.get_item(&summary.id)?;
    let mut binary_refs = Vec::new();
    let mut exported_attachments = 0usize;
    if let Some(files) = attachments {
        for file_meta in files {
            let decrypted = vault.get_file(&file_meta.id)?;
            let idx = writer.intern_binary(decrypted.bytes.clone());
            binary_refs.push((sanitize_imported_filename(&file_meta.filename), idx));
            exported_attachments = exported_attachments.saturating_add(1);
        }
    }

    write_kdbx_record_body(writer, &summary.id, &record, &binary_refs, true);
    Ok(exported_attachments)
}

fn write_kdbx_standalone_file_entry(
    vault: &Vault,
    writer: &mut KdbxXmlWriter,
    file: &FileSummary,
) -> Result<(), VaultError> {
    let decrypted = vault.get_file(&file.id)?;
    let idx = writer.intern_binary(decrypted.bytes.clone());
    let safe_name = sanitize_imported_filename(&file.filename);
    writer.push_raw("<Entry><UUID>");
    writer.push_raw(&STANDARD.encode(file.id.as_bytes()));
    writer.push_raw("</UUID>");
    write_kdbx_times(writer, file.updated_at_unix, None);
    writer.write_string_field("Title", &file.filename, false);
    writer.write_string_field("UserName", "", false);
    writer.write_string_field("Password", "", true);
    writer.write_string_field("URL", "", false);
    writer.write_string_field("Notes", file.notes.as_deref().unwrap_or(""), false);
    writer.write_string_field("MimeType", &file.mime_type, false);
    writer.push_raw("<Binary><Key>");
    writer.push_escaped(&safe_name);
    writer.push_raw("</Key><Value Ref=\"");
    writer.push_raw(&idx.to_string());
    writer.push_raw("\"/></Binary></Entry>");
    Ok(())
}

fn write_kdbx_record_body(
    writer: &mut KdbxXmlWriter,
    item_id: &Uuid,
    record: &VaultRecord,
    binary_refs: &[(String, usize)],
    include_history: bool,
) {
    let expires_unix = match &record.details {
        Some(ItemDetails::ApiCredential(api)) => api.expires_at_unix,
        _ => None,
    };
    writer.push_raw("<Entry><UUID>");
    writer.push_raw(&STANDARD.encode(item_id.as_bytes()));
    writer.push_raw("</UUID>");
    write_kdbx_times(writer, record.updated_at_unix, expires_unix);

    let mut tags = record.tags.clone();
    if record.favorite && !tags.iter().any(|tag| tag.eq_ignore_ascii_case("favorite")) {
        tags.push("favorite".to_owned());
    }
    if !tags.is_empty() {
        writer.push_raw("<Tags>");
        writer.push_escaped(&tags.join(";"));
        writer.push_raw("</Tags>");
    }

    writer.write_string_field("Title", &record.title, false);
    writer.write_string_field("UserName", &record.username, false);
    writer.write_string_field("Password", &record.password, true);
    writer.write_string_field("URL", record.url.as_deref().unwrap_or(""), false);
    writer.write_string_field("Notes", record.notes.as_deref().unwrap_or(""), false);
    if let Some(totp) = &record.totp {
        writer.write_string_field("otp", totp, true);
    }

    match &record.details {
        Some(ItemDetails::PaymentCard(card)) => {
            writer.write_string_field("CoyoteType", "payment_card", false);
            writer.write_string_field("Cardholder Name", &card.cardholder_name, false);
            if let Some(brand) = &card.brand {
                writer.write_string_field("Card Brand", brand, false);
            }
            writer.write_string_field("Card Number", &card.card_number, true);
            if let (Some(month), Some(year)) = (card.expiry_month, card.expiry_year) {
                writer.write_string_field("Expiry", &format!("{month:02}/{year:04}"), false);
            }
            if let Some(cvv) = &card.cvv {
                writer.write_string_field("CVV", cvv, true);
            }
            if let Some(pin) = &card.pin {
                writer.write_string_field("PIN", pin, true);
            }
            if let Some(zip_code) = &card.billing_zip {
                writer.write_string_field("Billing ZIP", zip_code, false);
            }
        }
        Some(ItemDetails::Identity(identity)) => {
            writer.write_string_field("CoyoteType", "identity", false);
            writer.write_string_field("Full Name", &identity.full_name, false);
            if let Some(email) = &identity.email {
                writer.write_string_field("Email", email, false);
            }
            if let Some(phone) = &identity.phone {
                writer.write_string_field("Phone", phone, false);
            }
            if let Some(company) = &identity.company {
                writer.write_string_field("Company", company, false);
            }
            if let Some(line1) = &identity.address_line1 {
                writer.write_string_field("Address Line 1", line1, false);
            }
            if let Some(line2) = &identity.address_line2 {
                writer.write_string_field("Address Line 2", line2, false);
            }
            if let Some(city) = &identity.city {
                writer.write_string_field("City", city, false);
            }
            if let Some(region) = &identity.state_or_region {
                writer.write_string_field("State / Region", region, false);
            }
            if let Some(postal) = &identity.postal_code {
                writer.write_string_field("Postal Code", postal, false);
            }
            if let Some(country) = &identity.country {
                writer.write_string_field("Country", country, false);
            }
            if let Some(id_number) = &identity.id_number {
                writer.write_string_field("ID Number", id_number, true);
            }
        }
        Some(ItemDetails::SshKey(ssh)) => {
            writer.write_string_field("CoyoteType", "ssh_key", false);
            writer.write_string_field("Public Key", &ssh.public_key, false);
            writer.write_string_field("Private Key", &ssh.private_key, true);
            if let Some(fp) = &ssh.fingerprint {
                writer.write_string_field("Fingerprint", fp, false);
            }
            if let Some(key_type) = &ssh.key_type {
                writer.write_string_field("Key Type", key_type, false);
            }
        }
        Some(ItemDetails::ApiCredential(api)) => {
            writer.write_string_field("CoyoteType", "api_credential", false);
            writer.write_string_field("Access Key ID", &api.access_key_id, false);
            if let Some(scope) = &api.scope {
                writer.write_string_field("Scope", scope, false);
            }
        }
        None if record.item_type == ItemType::SecureNote => {
            writer.write_string_field("CoyoteType", "secure_note", false);
        }
        None => {}
    }

    let mut used_keys = std::collections::BTreeSet::from([
        "Title".to_owned(),
        "UserName".to_owned(),
        "Password".to_owned(),
        "URL".to_owned(),
        "Notes".to_owned(),
        "otp".to_owned(),
    ]);
    for field in &record.custom_fields {
        let mut key = field.label.trim().to_owned();
        if key.is_empty() {
            key = "Field".to_owned();
        }
        if used_keys.contains(&key) {
            let mut suffix = 2usize;
            while used_keys.contains(&format!("{key} ({suffix})")) {
                suffix = suffix.saturating_add(1);
            }
            key = format!("{key} ({suffix})");
        }
        used_keys.insert(key.clone());
        writer.write_string_field(
            &key,
            &field.value,
            matches!(field.kind, CustomFieldKind::Hidden),
        );
    }

    for (file_name, ref_index) in binary_refs {
        writer.push_raw("<Binary><Key>");
        writer.push_escaped(file_name);
        writer.push_raw("</Key><Value Ref=\"");
        writer.push_raw(&ref_index.to_string());
        writer.push_raw("\"/></Binary>");
    }

    if include_history && !record.password_history.is_empty() {
        writer.push_raw("<History>");
        for hist in &record.password_history {
            let mut snapshot = record.clone();
            snapshot.password = hist.password.clone();
            snapshot.updated_at_unix = hist.replaced_at_unix;
            snapshot.password_history.clear();
            write_kdbx_record_body(writer, item_id, &snapshot, binary_refs, false);
        }
        writer.push_raw("</History>");
    }

    writer.push_raw("</Entry>");
}

// ============================================================================
// 3. RFC 4180 UTF-8 CSV Exporter
// ============================================================================

const CSV_HEADER: &str = "folder,favorite,trashed,type,title,username,password,url,totp,notes,tags,type_details,custom_fields,updated_at_unix\r\n";

fn build_csv_export(vault: &Vault, include_trashed: bool) -> Result<EncodedExport, VaultError> {
    let structure = collect_vault_structure(vault, include_trashed)?;
    let mut csv = Zeroizing::new(String::with_capacity(8_192));
    csv.push_str(CSV_HEADER);

    let mut exported_items = 0usize;
    let exported_folders = structure
        .personal_folders
        .len()
        .saturating_add(structure.shared_folders.len());
    // CSV is a flat credential table, not a backup: report exactly what it cannot carry.
    let mut disclosures = CsvDisclosures {
        omitted_files: structure
            .attached_files
            .values()
            .map(Vec::len)
            .sum::<usize>()
            .saturating_add(structure.standalone_files.len()),
        ..CsvDisclosures::default()
    };

    for summary in &structure.summaries {
        let record = vault.get_item(&summary.id)?;
        let folder_label = if let Some(shared_id) = record.folder_id {
            structure
                .shared_folders
                .get(&shared_id)
                .cloned()
                .unwrap_or_default()
        } else if let Some(personal_id) = record.personal_folder_id {
            structure
                .personal_folders
                .get(&personal_id)
                .cloned()
                .unwrap_or_default()
        } else {
            String::new()
        };
        let item_type = match record.item_type {
            ItemType::Login => "login",
            ItemType::SecureNote => "secure_note",
            ItemType::PaymentCard => "payment_card",
            ItemType::Identity => "identity",
            ItemType::SshKey => "ssh_key",
            ItemType::ApiCredential => "api_credential",
        };
        let details_json = Zeroizing::new(match &record.details {
            Some(details) => {
                serde_json::to_string(details).map_err(|_| VaultError::Serialization)?
            }
            None => String::new(),
        });
        let custom_json = Zeroizing::new(serialize_custom_fields_csv(&record.custom_fields)?);
        let tags = Zeroizing::new(record.tags.join(";"));
        let updated = record.updated_at_unix.to_string();
        disclosures.omitted_password_history_entries = disclosures
            .omitted_password_history_entries
            .saturating_add(record.password_history.len());

        // `Text` cells are descriptive and neutralized for spreadsheets; `Secret` cells (password
        // and TOTP) are written byte-exact so a migration never silently changes a credential.
        let cells: [(&str, CsvCell); 14] = [
            (folder_label.as_str(), CsvCell::Text),
            (if record.favorite { "1" } else { "0" }, CsvCell::Text),
            (
                if record.trashed_at_unix.is_some() {
                    "1"
                } else {
                    "0"
                },
                CsvCell::Text,
            ),
            (item_type, CsvCell::Text),
            (record.title.as_str(), CsvCell::Text),
            (record.username.as_str(), CsvCell::Text),
            (record.password.as_str(), CsvCell::Secret),
            (record.url.as_deref().unwrap_or(""), CsvCell::Text),
            (record.totp.as_deref().unwrap_or(""), CsvCell::Secret),
            (record.notes.as_deref().unwrap_or(""), CsvCell::Text),
            (tags.as_str(), CsvCell::Text),
            (details_json.as_str(), CsvCell::Text),
            (custom_json.as_str(), CsvCell::Text),
            (updated.as_str(), CsvCell::Text),
        ];
        for (index, (value, kind)) in cells.iter().enumerate() {
            if index > 0 {
                csv.push(',');
            }
            let formula_like = is_spreadsheet_formula_prefix(value);
            match kind {
                CsvCell::Text if formula_like => {
                    disclosures.spreadsheet_neutralized_cells =
                        disclosures.spreadsheet_neutralized_cells.saturating_add(1);
                    let neutralized = Zeroizing::new(format!("'{value}"));
                    write_csv_field(&mut csv, neutralized.as_str());
                }
                CsvCell::Secret if formula_like => {
                    disclosures.formula_like_secret_cells =
                        disclosures.formula_like_secret_cells.saturating_add(1);
                    write_csv_field(&mut csv, value);
                }
                _ => write_csv_field(&mut csv, value),
            }
        }
        csv.push_str("\r\n");

        drop(record);
        exported_items = exported_items.saturating_add(1);
    }

    let mut bytes = Zeroizing::new(Vec::with_capacity(csv.len()));
    bytes.extend_from_slice(csv.as_bytes());
    drop(csv);
    Ok(EncodedExport {
        bytes,
        exported_items,
        exported_files: 0,
        exported_folders,
        disclosures,
    })
}

/// Whether a CSV cell carries descriptive text (safe to neutralize) or a credential (exact).
#[derive(Clone, Copy)]
enum CsvCell {
    Text,
    Secret,
}

/// Returns `true` if spreadsheet apps (Excel, Numbers, LibreOffice, Sheets) would evaluate a cell
/// starting with this value as a formula (OWASP CSV-injection prefixes).
fn is_spreadsheet_formula_prefix(value: &str) -> bool {
    matches!(
        value.as_bytes().first(),
        Some(b'=' | b'+' | b'-' | b'@' | b'\t' | b'\r')
    )
}

fn serialize_custom_fields_csv(fields: &[CustomField]) -> Result<String, VaultError> {
    if fields.is_empty() {
        return Ok(String::new());
    }
    serde_json::to_string(fields).map_err(|_| VaultError::Serialization)
}

fn write_csv_field(out: &mut String, value: &str) {
    let needs_quotes = value.is_empty()
        || value.starts_with(' ')
        || value.ends_with(' ')
        || value
            .bytes()
            .any(|b| matches!(b, b',' | b'"' | b'\r' | b'\n'));
    if !needs_quotes {
        out.push_str(value);
        return;
    }
    if value.is_empty() {
        return;
    }
    out.push('"');
    for ch in value.chars() {
        if ch == '"' {
            out.push_str("\"\"");
        } else {
            out.push(ch);
        }
    }
    out.push('"');
}
