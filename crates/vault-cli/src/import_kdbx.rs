// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Standalone hardened KeePass and KeePassXC (`.kdbx` v3.1 and v4.x) parser and extraction
//! pipeline for `coyote-vault-cli`.
//!
//! Architectural purpose & security boundaries:
//! - Isolates third-party `.kdbx` container parsing inside `coyote-vault-cli` behind the
//!   `kdbx-import` feature so `coyote-vault-core` remains minimal and parser-independent while
//!   CLI and daemon IPC flows receive pre-validated `VaultRecord` batches.
//! - Pre-validates unauthenticated outer `.kdbx` binary headers (`VariantDictionary` Argon2d /
//!   Argon2id memory, iteration, parallelism, combined work-factor ceilings, and KDBX v3 / v4.0 /
//!   v4.1 AES-KDF transform round limits) **before** invoking `keepass::Database::open`, preventing
//!   malicious archives from triggering pre-authentication CPU or OOM exhaustion.
//! - Enforces TOCTOU-checked bounded regular-file reads (`<= 256 MiB`, rejecting symlinks) and
//!   rejects canonical or raw path overlap against registered Coyote Vault Data Folders, `.vault`
//!   SQLite cache families, daemon runtime artifacts, and `.key` Device Keys.
//! - Prompts for archive passwords exclusively on an interactive TTY via `rpassword`, holds raw
//!   database/keyfile/attachment buffers in `Zeroizing` allocations, migrates standard OTP custom
//!   attributes without leaking TOTP seeds into plaintext notes, strips terminal and bidirectional
//!   control characters, and enforces per-item (`<= 8` files, `<= 12 MiB` each) and per-import
//!   (`<= 256 MiB`) attachment budgets.

use std::{
    fs::File,
    io::{Cursor, IsTerminal, Read},
    path::Path,
};

use anyhow::{Context, anyhow, bail};
#[cfg(test)]
use coyote_vault_core::storage::EntryWithAttachments;
#[cfg(test)]
use coyote_vault_core::storage::Vault;
use coyote_vault_core::{
    envelope::{RecordKind, VaultRecord},
    files::{MAX_ATTACHMENTS_PER_ITEM, MAX_FILE_BYTES, sanitize_imported_filename},
    keyfile::check_keyfile_permissions,
};
use secrecy::{ExposeSecret, SecretString};
use zeroize::Zeroizing;

use keepass::{Database, DatabaseKey};

/// Maximum permitted byte length (`256 MiB`) for any `.kdbx` archive or `.kdbx` keyfile input.
pub const MAX_KDBX_BYTES: u64 = 256 * 1024 * 1024;
const MAX_KDBX_GROUP_DEPTH: usize = 64;
const MAX_KDBX_ENTRIES: usize = 131_072;
const MAX_KDBX_TOTAL_ATTACHMENT_BYTES: usize = 256 * 1024 * 1024;
const MAX_KDBX_ARGON2_MEMORY_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_KDBX_ARGON2_ITERATIONS: u64 = 64;
const MAX_KDBX_ARGON2_PARALLELISM: u64 = 64;
const MAX_KDBX_ARGON2_WORK_FACTOR_KIB: u64 = 8 * 1_048_576;
const MAX_KDBX_AES_ROUNDS: u64 = 100_000_000;
const KDBX_SIG_PRIMARY: [u8; 4] = [0x03, 0xD9, 0xA2, 0x9A];
const KDBX_SIG_SECONDARY: [u8; 4] = [0x67, 0xFB, 0x4B, 0xB5];
const KDF_UUID_ARGON2D: [u8; 16] = [
    0xEF, 0x63, 0x6D, 0xDF, 0x8C, 0x29, 0x44, 0x4B, 0x91, 0xF7, 0xA9, 0xA4, 0x03, 0xE3, 0x0A, 0x0C,
];
const KDF_UUID_ARGON2ID: [u8; 16] = [
    0x9E, 0x29, 0x8B, 0x19, 0x56, 0xDB, 0x47, 0x73, 0xB2, 0x3D, 0xFC, 0x3E, 0xC6, 0xF0, 0xA1, 0xE6,
];
const KDF_UUID_AES: [u8; 16] = [
    0xC9, 0xD9, 0xF3, 0x9A, 0x62, 0x8A, 0x44, 0x60, 0xBF, 0x74, 0x0D, 0x08, 0xC1, 0x8A, 0x4F, 0xEA,
];
const KDF_UUID_AES_KDBX41: [u8; 16] = [
    0x7C, 0x02, 0xBB, 0x82, 0x79, 0xA7, 0x4A, 0xC0, 0x92, 0x7D, 0x11, 0x4A, 0x00, 0x64, 0x82, 0x38,
];

/// Options controlling direct in-memory `.kdbx` import behavior in unit tests.
#[cfg(test)]
pub struct KdbxImportOptions {
    /// Whether entries residing inside the `.kdbx` Recycle Bin group should be imported.
    pub include_recycle_bin: bool,
    /// Whether extraction and validation should run without committing records to the `Vault`.
    pub dry_run: bool,
}

/// Summary metrics produced by a completed or dry-run `.kdbx` test import.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg(test)]
pub struct KdbxImportReport {
    /// Number of `VaultRecord` items extracted (and committed when `dry_run` is `false`).
    pub imported_count: usize,
    /// Total number of binary attachments retained across all imported entries.
    pub imported_attachments: usize,
    /// Number of entries skipped because they belonged to an active `.kdbx` Recycle Bin group.
    pub skipped_recycle_bin: usize,
    /// Number of attachments skipped because their payload exceeded `MAX_FILE_BYTES` (`12 MiB`).
    pub skipped_oversized_attachments: usize,
    /// Number of attachments skipped because an entry exceeded `MAX_ATTACHMENTS_PER_ITEM` (`8`).
    pub skipped_excess_attachments: usize,
    /// Number of text fields clamped to Coyote's per-field character ceilings.
    pub truncated_fields: usize,
}

/// Decrypted, sanitized batch of Coyote records, binary attachments, and diagnostic counters
/// extracted from a validated `.kdbx` database.
pub struct ExtractedKdbxBatch {
    /// Zeroizing vector of normalized `VaultRecord` entries ready for vault or daemon import.
    pub records: Zeroizing<Vec<VaultRecord>>,
    /// Per-record attachment lists aligned positionally with `records`.
    pub attachments: Vec<ImportedAttachments>,
    /// Total count of binary attachments retained across `attachments`.
    pub imported_attachments: usize,
    /// Count of entries omitted because they resided inside the `.kdbx` Recycle Bin group.
    pub skipped_recycle_bin: usize,
    /// Count of attachments omitted because their size exceeded `MAX_FILE_BYTES`.
    pub skipped_oversized_attachments: usize,
    /// Count of attachments omitted because an entry already reached `MAX_ATTACHMENTS_PER_ITEM`.
    pub skipped_excess_attachments: usize,
    /// Count of imported text fields truncated to Coyote's field length bounds.
    pub truncated_fields: usize,
}

/// Sanitized `(filename, zeroizing_bytes)` attachment pairs belonging to a single imported entry.
pub type ImportedAttachments = Vec<(String, Zeroizing<Vec<u8>>)>;

/// Mutable accumulator used while recursively traversing `.kdbx` group hierarchies.
#[derive(Default)]
struct ImportStats {
    records: Vec<VaultRecord>,
    attachments: Vec<ImportedAttachments>,
    total_attachment_bytes: usize,
    skipped_recycle_bin: usize,
    skipped_oversized_attachments: usize,
    skipped_excess_attachments: usize,
    truncated_fields: usize,
}

/// Validates that `.kdbx` database and optional `.kdbx` keyfile paths refer to bounded regular
/// files and do not overlap any registered Coyote Vault Data Folder, daemon runtime state file,
/// active `.vault` SQLite cache family, or `.key` Device Key path.
///
/// # Arguments
/// * `cli` - Parsed top-level CLI options providing state directory and `.key` paths.
/// * `kdbx_path` - Filesystem path to the source `.kdbx` archive being imported.
/// * `kdbx_keyfile` - Optional filesystem path to the KeePass keyfile paired with `kdbx_path`.
/// * `vault_path` - Filesystem path to the target Coyote `.vault` SQLite cache file.
///
/// # Returns
/// `Ok(())` when all candidate paths are distinct, non-symlink regular files within size bounds,
/// or an `anyhow::Error` if any file is missing, oversized, a symlink, or overlaps a protected path.
pub fn validate_kdbx_paths(
    cli: &super::Cli,
    kdbx_path: &Path,
    kdbx_keyfile: Option<&Path>,
    vault_path: &Path,
) -> anyhow::Result<()> {
    validate_input_file(kdbx_path)?;
    let registry =
        coyote_vault_daemon::VaultProfileRegistry::load(&super::cli_sync_state_dir(cli)?)?;
    super::reject_protected_cli_path(cli, kdbx_path, &registry, false)?;
    for protected in super::sqlite_path_family(vault_path) {
        if coyote_vault_daemon::profiles::paths_equal(kdbx_path, &protected) {
            bail!("KDBX input must not overlap the Coyote vault");
        }
    }
    for coyote_keyfile in &cli.key_file {
        if coyote_vault_daemon::profiles::paths_equal(kdbx_path, coyote_keyfile) {
            bail!("KDBX input must not overlap a Coyote keyfile");
        }
    }
    if let Some(keyfile) = kdbx_keyfile {
        validate_input_file(keyfile)?;
        super::reject_protected_cli_path(cli, keyfile, &registry, false)?;
        for protected in super::sqlite_path_family(vault_path) {
            if coyote_vault_daemon::profiles::paths_equal(keyfile, &protected) {
                bail!("KDBX keyfile overlaps the Coyote vault");
            }
        }
        if coyote_vault_daemon::profiles::paths_equal(keyfile, kdbx_path) {
            bail!("KDBX keyfile must differ from its database");
        }
        for coyote_keyfile in &cli.key_file {
            if coyote_vault_daemon::profiles::paths_equal(keyfile, coyote_keyfile) {
                bail!("KDBX keyfile must not overlap a Coyote keyfile");
            }
        }
    }
    Ok(())
}

/// Reads, pre-validates, decrypts, and normalizes a `.kdbx` v3.1 or v4.x database using
/// caller-supplied password and optional keyfile credentials.
///
/// # Arguments
/// * `kdbx_path` - Filesystem path to the `.kdbx` database file.
/// * `kdbx_password` - Optional `.kdbx` master password; `None` or empty tries blank-password and keyfile-only unlock modes.
/// * `kdbx_keyfile` - Optional filesystem path to a KeePass keyfile.
/// * `include_recycle_bin` - When `true`, imports entries inside the database's Recycle Bin group instead of skipping them.
///
/// # Returns
/// `Ok(ExtractedKdbxBatch)` containing sanitized `VaultRecord` items, bounded attachments, and skip/truncation counts,
/// or an `anyhow::Error` if file bounds, outer-header KDF ceilings, authentication, or entry limits fail.
pub fn extract_kdbx_with_credentials(
    kdbx_path: &Path,
    kdbx_password: Option<&SecretString>,
    kdbx_keyfile: Option<&Path>,
    include_recycle_bin: bool,
) -> anyhow::Result<ExtractedKdbxBatch> {
    let keyfile_bytes = kdbx_keyfile.map(read_bounded_file).transpose()?;
    let source_bytes = read_bounded_file(kdbx_path)?;
    validate_kdbx_outer_header(source_bytes.as_slice())?;
    let supplied_password = kdbx_password.map(ExposeSecret::expose_secret).unwrap_or("");
    let db = if !supplied_password.is_empty() {
        let mut key = DatabaseKey::new().with_password(supplied_password);
        if let Some(bytes) = &keyfile_bytes {
            key = key.with_keyfile(&mut Cursor::new(bytes.as_slice()))?;
        }
        Database::open(&mut Cursor::new(source_bytes.as_slice()), key)
    } else if keyfile_bytes.is_none() {
        Database::open(
            &mut Cursor::new(source_bytes.as_slice()),
            DatabaseKey::new().with_password(""),
        )
    } else {
        let keyfile_only = DatabaseKey::new().with_keyfile(&mut Cursor::new(
            keyfile_bytes
                .as_ref()
                .map(|bytes| bytes.as_slice())
                .unwrap_or_default(),
        ))?;
        match Database::open(&mut Cursor::new(source_bytes.as_slice()), keyfile_only) {
            Ok(db) => Ok(db),
            Err(_) => {
                let key = DatabaseKey::new()
                    .with_password("")
                    .with_keyfile(&mut Cursor::new(
                        keyfile_bytes
                            .as_ref()
                            .map(|bytes| bytes.as_slice())
                            .unwrap_or_default(),
                    ))?;
                Database::open(&mut Cursor::new(source_bytes.as_slice()), key)
            }
        }
    }
    .map_err(|_| anyhow!("KDBX authentication or parsing failed"))?;

    let recycle_bin = if include_recycle_bin || db.meta.recyclebin_enabled == Some(false) {
        None
    } else {
        db.meta.recyclebin_uuid
    };
    let mut stats = ImportStats::default();
    let updated_at_unix = current_unix_time()?;
    visit_group(
        &db.root(),
        "",
        true,
        0,
        recycle_bin,
        updated_at_unix,
        &mut stats,
    )?;
    drop(db);
    Ok(ExtractedKdbxBatch {
        imported_attachments: stats.attachments.iter().map(Vec::len).sum(),
        records: Zeroizing::new(stats.records),
        attachments: stats.attachments,
        skipped_recycle_bin: stats.skipped_recycle_bin,
        skipped_oversized_attachments: stats.skipped_oversized_attachments,
        skipped_excess_attachments: stats.skipped_excess_attachments,
        truncated_fields: stats.truncated_fields,
    })
}

/// Pre-validates a `.kdbx` file and optional keyfile, prompts for the archive password on an
/// interactive TTY with echo disabled, and extracts all eligible entries and attachments.
///
/// # Arguments
/// * `kdbx_path` - Filesystem path to the `.kdbx` archive to import.
/// * `kdbx_keyfile` - Optional filesystem path to a KeePass keyfile; emits a warning on overly permissive Unix modes.
/// * `include_recycle_bin` - When `true`, includes entries stored inside the `.kdbx` Recycle Bin group.
///
/// # Returns
/// `Ok(ExtractedKdbxBatch)` with decrypted records and attachments, or an `anyhow::Error` if the
/// outer header is malformed or exceeds safety ceilings, `stdin` is not a terminal, or decryption fails.
pub fn extract_kdbx_interactive(
    kdbx_path: &Path,
    kdbx_keyfile: Option<&Path>,
    include_recycle_bin: bool,
) -> anyhow::Result<ExtractedKdbxBatch> {
    validate_input_file(kdbx_path)?;
    let preview_bytes = read_bounded_file(kdbx_path)?;
    validate_kdbx_outer_header(preview_bytes.as_slice())?;
    drop(preview_bytes);
    if let Some(keyfile) = kdbx_keyfile {
        validate_input_file(keyfile)?;
        if !check_keyfile_permissions(keyfile)? {
            eprintln!(
                "Warning: KDBX keyfile {} is accessible by group or other users; chmod 600 is recommended",
                keyfile.display()
            );
        }
    }
    if !std::io::stdin().is_terminal() {
        bail!("failed to read KDBX password from TTY: standard input is not a terminal");
    }
    let password = SecretString::from(rpassword::prompt_password(
        "KeePassXC (.kdbx) Password (leave empty if none): ",
    )?);
    extract_kdbx_with_credentials(
        kdbx_path,
        Some(&password),
        kdbx_keyfile,
        include_recycle_bin,
    )
}

/// Extracts a `.kdbx` archive with explicit credentials and optionally commits the resulting
/// entries and binary attachments directly into an open `Vault` instance during tests.
///
/// # Arguments
/// * `vault` - Mutable reference to an unlocked Coyote `Vault` receiving the imported items.
/// * `kdbx_path` - Filesystem path to the source `.kdbx` archive.
/// * `kdbx_password` - Optional `.kdbx` database password.
/// * `kdbx_keyfile` - Optional filesystem path to a KeePass keyfile.
/// * `options` - Recycle-bin inclusion and `dry_run` commit flags.
///
/// # Returns
/// `Ok(KdbxImportReport)` summarizing imported and skipped counts, or an `anyhow::Error` if
/// extraction or batched SQLite storage fails.
#[cfg(test)]
pub fn import_kdbx_with_credentials(
    vault: &mut Vault,
    kdbx_path: &Path,
    kdbx_password: Option<&SecretString>,
    kdbx_keyfile: Option<&Path>,
    options: KdbxImportOptions,
) -> anyhow::Result<KdbxImportReport> {
    let batch = extract_kdbx_with_credentials(
        kdbx_path,
        kdbx_password,
        kdbx_keyfile,
        options.include_recycle_bin,
    )?;
    let report = KdbxImportReport {
        imported_count: batch.records.len(),
        imported_attachments: batch.imported_attachments,
        skipped_recycle_bin: batch.skipped_recycle_bin,
        skipped_oversized_attachments: batch.skipped_oversized_attachments,
        skipped_excess_attachments: batch.skipped_excess_attachments,
        truncated_fields: batch.truncated_fields,
    };
    if !options.dry_run {
        let entries: Vec<EntryWithAttachments> = batch
            .records
            .iter()
            .cloned()
            .zip(batch.attachments)
            .collect();
        vault.import_entries_with_attachments(&entries)?;
    }
    Ok(report)
}

/// Reads a non-empty regular file up to `MAX_KDBX_BYTES` (`256 MiB`) into a `Zeroizing<Vec<u8>>`
/// buffer while rejecting symlinks and detecting Unix `dev`/`ino` replacement during open.
///
/// # Arguments
/// * `path` - Filesystem path to the input `.kdbx` archive or keyfile.
///
/// # Returns
/// `Ok(Zeroizing<Vec<u8>>)` containing the file's raw bytes, or an `anyhow::Error` if the target
/// is missing, a symlink, not a regular file, swapped mid-open, empty, or larger than `256 MiB`.
fn read_bounded_file(path: &Path) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let pre_metadata = std::fs::symlink_metadata(path)
        .with_context(|| format!("cannot access input file {}", path.display()))?;
    validate_file_metadata(&pre_metadata, path)?;
    let file =
        File::open(path).with_context(|| format!("cannot access input file {}", path.display()))?;
    let metadata = file.metadata()?;
    validate_file_metadata(&metadata, path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if pre_metadata.dev() != metadata.dev() || pre_metadata.ino() != metadata.ino() {
            bail!("input file changed during open: {}", path.display());
        }
    }
    let capacity = usize::try_from(metadata.len())
        .context("input file exceeds address space")?
        .saturating_add(1);
    let mut bytes = Zeroizing::new(Vec::with_capacity(capacity));
    file.take(MAX_KDBX_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.is_empty() || bytes.len() as u64 > MAX_KDBX_BYTES {
        bail!("input file is empty or exceeds 256 MiB: {}", path.display());
    }
    Ok(bytes)
}

/// Parses the unauthenticated outer binary header of a `.kdbx` v3 or v4 archive to verify magic
/// signatures, header field framing, and pre-authentication KDF DoS ceilings before key derivation.
///
/// # Arguments
/// * `bytes` - Raw `.kdbx` file bytes beginning with the 8-byte KeePass signature and version words.
///
/// # Returns
/// `Ok(())` when the outer header is well-formed and specifies bounded KDF parameters, or an
/// `anyhow::Error` if signatures mismatch, fields are truncated/excessive, or KDF costs exceed limits.
fn validate_kdbx_outer_header(bytes: &[u8]) -> anyhow::Result<()> {
    if bytes.len() < 12
        || bytes.get(..4) != Some(KDBX_SIG_PRIMARY.as_slice())
        || bytes.get(4..8) != Some(KDBX_SIG_SECONDARY.as_slice())
    {
        bail!("KDBX authentication or parsing failed");
    }
    let major_bytes: [u8; 2] = bytes
        .get(10..12)
        .and_then(|slice| slice.try_into().ok())
        .ok_or_else(|| anyhow!("truncated KDBX outer header"))?;
    let major = u16::from_le_bytes(major_bytes);
    let mut cursor = 12usize;
    match major {
        3 => {
            let mut saw_rounds = false;
            for _ in 0..64 {
                let field_id = *bytes
                    .get(cursor)
                    .ok_or_else(|| anyhow!("truncated KDBX v3 header"))?;
                let len_bytes: [u8; 2] = bytes
                    .get(cursor + 1..cursor + 3)
                    .and_then(|slice| slice.try_into().ok())
                    .ok_or_else(|| anyhow!("truncated KDBX v3 header field length"))?;
                let field_len = usize::from(u16::from_le_bytes(len_bytes));
                let field_start = cursor + 3;
                let field_end = field_start
                    .checked_add(field_len)
                    .ok_or_else(|| anyhow!("truncated KDBX v3 header field payload"))?;
                let payload = bytes
                    .get(field_start..field_end)
                    .ok_or_else(|| anyhow!("truncated KDBX v3 header field payload"))?;
                cursor = field_end;
                if field_id == 0 {
                    if !saw_rounds {
                        bail!("KDBX v3 header is missing transform rounds");
                    }
                    return Ok(());
                }
                if field_id == 6 {
                    let raw: [u8; 8] = payload
                        .try_into()
                        .map_err(|_| anyhow!("invalid KDBX v3 transform rounds field"))?;
                    let rounds = u64::from_le_bytes(raw);
                    if !(1..=MAX_KDBX_AES_ROUNDS).contains(&rounds) {
                        bail!(
                            "KDBX AES-KDF transform rounds ({rounds}) exceed the safety ceiling ({MAX_KDBX_AES_ROUNDS})"
                        );
                    }
                    saw_rounds = true;
                }
            }
            bail!("KDBX v3 outer header exceeds field count limit")
        }
        4 => {
            let mut saw_kdf = false;
            for _ in 0..64 {
                let field_id = *bytes
                    .get(cursor)
                    .ok_or_else(|| anyhow!("truncated KDBX v4 header"))?;
                let raw_len: [u8; 4] = bytes
                    .get(cursor + 1..cursor + 5)
                    .and_then(|slice| slice.try_into().ok())
                    .ok_or_else(|| anyhow!("truncated KDBX v4 header field length"))?;
                let field_len = usize::try_from(u32::from_le_bytes(raw_len))
                    .context("KDBX header field exceeds address space")?;
                if field_len > 1024 * 1024 {
                    bail!("KDBX outer header field exceeds 1 MiB safety limit");
                }
                let field_start = cursor + 5;
                let field_end = field_start
                    .checked_add(field_len)
                    .ok_or_else(|| anyhow!("truncated KDBX v4 header field payload"))?;
                let payload = bytes
                    .get(field_start..field_end)
                    .ok_or_else(|| anyhow!("truncated KDBX v4 header field payload"))?;
                cursor = field_end;
                if field_id == 0 {
                    if !saw_kdf {
                        bail!("KDBX v4 header is missing KDF parameters");
                    }
                    return Ok(());
                }
                if field_id == 11 {
                    validate_kdbx4_kdf_parameters(payload)?;
                    saw_kdf = true;
                }
            }
            bail!("KDBX v4 outer header exceeds field count limit")
        }
        _ => bail!("unsupported KDBX major format version: {major}"),
    }
}

/// Parses a KDBX v4 serialized `VariantDictionary` payload and enforces safe CPU and memory bounds
/// on Argon2d, Argon2id, and AES-KDF (v4.0 and v4.1) key-derivation parameters.
///
/// # Arguments
/// * `dict` - Raw byte slice of header field `11` (`KdfParameters`) from a KDBX v4 outer header.
///
/// # Returns
/// `Ok(())` when a supported KDF UUID and complete, bounded cost parameters are present, or an
/// `anyhow::Error` if the dictionary is malformed, unterminated, uses an unknown KDF, or exceeds DoS caps.
fn validate_kdbx4_kdf_parameters(dict: &[u8]) -> anyhow::Result<()> {
    let ver_bytes: [u8; 2] = dict
        .get(..2)
        .and_then(|slice| slice.try_into().ok())
        .filter(|_| dict.len() >= 3)
        .ok_or_else(|| anyhow!("truncated KDBX v4 KDF VariantDictionary"))?;
    let version = u16::from_le_bytes(ver_bytes);
    if version & 0xFF00 != 0x0100 {
        bail!("unsupported KDBX VariantDictionary version");
    }
    let mut cursor = 2usize;
    let mut kdf_uuid: Option<[u8; 16]> = None;
    let mut argon_memory: Option<u64> = None;
    let mut argon_iterations: Option<u64> = None;
    let mut argon_parallelism: Option<u64> = None;
    let mut aes_rounds: Option<u64> = None;

    for _ in 0..32 {
        let value_type = *dict
            .get(cursor)
            .ok_or_else(|| anyhow!("unterminated KDBX KDF VariantDictionary"))?;
        cursor += 1;
        if value_type == 0 {
            let uuid = kdf_uuid.ok_or_else(|| anyhow!("KDBX KDF parameters missing $UUID"))?;
            if uuid == KDF_UUID_ARGON2D || uuid == KDF_UUID_ARGON2ID {
                let memory = argon_memory
                    .ok_or_else(|| anyhow!("KDBX Argon2 parameters missing memory cost"))?;
                let iterations = argon_iterations
                    .ok_or_else(|| anyhow!("KDBX Argon2 parameters missing iteration count"))?;
                let parallelism = argon_parallelism
                    .ok_or_else(|| anyhow!("KDBX Argon2 parameters missing parallelism"))?;
                if !(8_192..=MAX_KDBX_ARGON2_MEMORY_BYTES).contains(&memory)
                    || !(1..=MAX_KDBX_ARGON2_ITERATIONS).contains(&iterations)
                    || !(1..=MAX_KDBX_ARGON2_PARALLELISM).contains(&parallelism)
                    || (memory / 1024).saturating_mul(iterations) > MAX_KDBX_ARGON2_WORK_FACTOR_KIB
                {
                    bail!(
                        "KDBX Argon2 parameters exceed safe DoS ceilings (M={memory} bytes, I={iterations}, P={parallelism})"
                    );
                }
                return Ok(());
            } else if uuid == KDF_UUID_AES || uuid == KDF_UUID_AES_KDBX41 {
                let rounds =
                    aes_rounds.ok_or_else(|| anyhow!("KDBX AES-KDF parameters missing rounds"))?;
                if !(1..=MAX_KDBX_AES_ROUNDS).contains(&rounds) {
                    bail!(
                        "KDBX AES-KDF rounds ({rounds}) exceed the safety ceiling ({MAX_KDBX_AES_ROUNDS})"
                    );
                }
                return Ok(());
            } else {
                bail!("unsupported KDBX KDF algorithm");
            }
        }
        let key_len_bytes = dict
            .get(cursor..cursor + 4)
            .ok_or_else(|| anyhow!("truncated VariantDictionary key length"))?;
        let mut raw_key_len = [0u8; 4];
        raw_key_len.copy_from_slice(key_len_bytes);
        let key_len = usize::try_from(u32::from_le_bytes(raw_key_len))
            .context("VariantDictionary key length overflow")?;
        let key_start = cursor + 4;
        let key_end = key_start
            .checked_add(key_len)
            .ok_or_else(|| anyhow!("truncated VariantDictionary key"))?;
        let key_slice = dict
            .get(key_start..key_end)
            .ok_or_else(|| anyhow!("truncated VariantDictionary key"))?;
        let key =
            std::str::from_utf8(key_slice).context("invalid UTF-8 in VariantDictionary key")?;
        let val_len_bytes = dict
            .get(key_end..key_end + 4)
            .ok_or_else(|| anyhow!("truncated VariantDictionary value length"))?;
        let mut raw_val_len = [0u8; 4];
        raw_val_len.copy_from_slice(val_len_bytes);
        let val_len = usize::try_from(u32::from_le_bytes(raw_val_len))
            .context("VariantDictionary value length overflow")?;
        let val_start = key_end + 4;
        let val_end = val_start
            .checked_add(val_len)
            .ok_or_else(|| anyhow!("truncated VariantDictionary value"))?;
        let val = dict
            .get(val_start..val_end)
            .ok_or_else(|| anyhow!("truncated VariantDictionary value"))?;
        cursor = val_end;

        match (key, value_type) {
            ("$UUID", 0x42) if val.len() == 16 => {
                let mut uuid = [0u8; 16];
                uuid.copy_from_slice(val);
                kdf_uuid = Some(uuid);
            }
            ("M", 0x05 | 0x0D) if val.len() == 8 => {
                let mut raw = [0u8; 8];
                raw.copy_from_slice(val);
                argon_memory = Some(u64::from_le_bytes(raw));
            }
            ("I", 0x05 | 0x0D) if val.len() == 8 => {
                let mut raw = [0u8; 8];
                raw.copy_from_slice(val);
                argon_iterations = Some(u64::from_le_bytes(raw));
            }
            ("P", 0x04 | 0x0C) if val.len() == 4 => {
                let mut raw = [0u8; 4];
                raw.copy_from_slice(val);
                argon_parallelism = Some(u64::from(u32::from_le_bytes(raw)));
            }
            ("P", 0x05 | 0x0D) if val.len() == 8 => {
                let mut raw = [0u8; 8];
                raw.copy_from_slice(val);
                argon_parallelism = Some(u64::from_le_bytes(raw));
            }
            ("R", 0x05 | 0x0D) if val.len() == 8 => {
                let mut raw = [0u8; 8];
                raw.copy_from_slice(val);
                aes_rounds = Some(u64::from_le_bytes(raw));
            }
            _ => {}
        }
    }
    bail!("KDBX KDF VariantDictionary exceeds entry count limit")
}

/// Checks via `symlink_metadata` that `path` exists on disk and satisfies `validate_file_metadata`
/// without following symbolic links.
///
/// # Arguments
/// * `path` - Filesystem path to inspect.
///
/// # Returns
/// `Ok(())` if `path` is a non-empty regular non-symlink file within `MAX_KDBX_BYTES`, or an
/// `anyhow::Error` otherwise.
fn validate_input_file(path: &Path) -> anyhow::Result<()> {
    let metadata = std::fs::symlink_metadata(path)
        .with_context(|| format!("cannot access input file {}", path.display()))?;
    validate_file_metadata(&metadata, path)
}

/// Verifies that captured filesystem metadata describes a non-symlink regular file whose byte size
/// lies within `1..=MAX_KDBX_BYTES`.
///
/// # Arguments
/// * `metadata` - Filesystem metadata obtained from `symlink_metadata` or an open `File` handle.
/// * `path` - Original path used to format diagnostic error messages.
///
/// # Returns
/// `Ok(())` if file type and byte-length invariants hold, or an `anyhow::Error` on symlinks,
/// special files, empty files, or files exceeding `256 MiB`.
fn validate_file_metadata(metadata: &std::fs::Metadata, path: &Path) -> anyhow::Result<()> {
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        bail!(
            "input is not a regular file or is a symbolic link: {}",
            path.display()
        );
    }
    if metadata.len() == 0 || metadata.len() > MAX_KDBX_BYTES {
        bail!("input file is empty or exceeds 256 MiB: {}", path.display());
    }
    Ok(())
}

/// Returns the current wall-clock UTC timestamp in whole seconds since the Unix epoch for stamping
/// newly imported `VaultRecord` items.
///
/// # Arguments
/// * None.
///
/// # Returns
/// `Ok(i64)` containing the current Unix timestamp in seconds, or an `anyhow::Error` if the system
/// clock precedes `UNIX_EPOCH` or overflows `i64`.
fn current_unix_time() -> anyhow::Result<i64> {
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .context("system clock is before the Unix epoch")?
        .as_secs();
    i64::try_from(seconds).context("system timestamp overflow")
}

/// Recursively traverses a `.kdbx` group subtree, flattening sanitized group breadcrumbs onto
/// entry titles, enforcing depth/entry/password/attachment ceilings, and collecting `ImportStats`.
///
/// # Arguments
/// * `group` - Reference to the current KeePass group node being visited.
/// * `parent_path` - Sanitized `" / "`-delimited ancestor group prefix accumulated above `group`.
/// * `is_root` - `true` for the top-level database root group so its own name is omitted from title prefixes.
/// * `depth` - Zero-based recursion depth checked against `MAX_KDBX_GROUP_DEPTH` (`64`).
/// * `recycle_bin` - Optional UUID of the active Recycle Bin group to skip and count when encountered.
/// * `updated_at_unix` - Unix timestamp assigned to every `VaultRecord` created during this import.
/// * `stats` - Mutable accumulator receiving normalized records, zeroizing attachments, and diagnostic counters.
///
/// # Returns
/// `Ok(())` after visiting `group` and all descendants, or an `anyhow::Error` if nesting depth,
/// total entry count, entry password size, or cumulative attachment memory (`256 MiB`) exceeds safety limits.
fn visit_group(
    group: &keepass::db::GroupRef<'_>,
    parent_path: &str,
    is_root: bool,
    depth: usize,
    recycle_bin: Option<uuid::Uuid>,
    updated_at_unix: i64,
    stats: &mut ImportStats,
) -> anyhow::Result<()> {
    if depth > MAX_KDBX_GROUP_DEPTH {
        bail!("KDBX group hierarchy exceeds maximum nesting depth ({MAX_KDBX_GROUP_DEPTH})");
    }
    if recycle_bin == Some(group.id().uuid()) {
        stats.skipped_recycle_bin = stats
            .skipped_recycle_bin
            .saturating_add(count_entries(group, depth)?);
        return Ok(());
    }
    let group_name = sanitize_imported_single_line(&group.name);
    let path = if is_root {
        String::new()
    } else if parent_path.is_empty() {
        group_name
    } else if group_name.is_empty() {
        parent_path.to_owned()
    } else {
        format!("{parent_path} / {group_name}")
    };
    for entry in group.entries() {
        if stats.records.len() >= MAX_KDBX_ENTRIES {
            bail!("KDBX database exceeds maximum importable entry count ({MAX_KDBX_ENTRIES})");
        }
        let record = map_entry(&entry, &path, updated_at_unix, &mut stats.truncated_fields);
        if record.password.len() > coyote_vault_core::envelope::MAX_ITEM_PASSWORD_BYTES {
            bail!("KDBX entry password exceeds Coyote's 1 MiB storage limit");
        }
        stats.records.push(record);
        let mut entry_attachments = Vec::new();
        for (name, attachment) in entry.attachments_named() {
            let bytes = attachment.data.get().as_slice();
            if bytes.len() > MAX_FILE_BYTES {
                stats.skipped_oversized_attachments += 1;
            } else if entry_attachments.len() >= MAX_ATTACHMENTS_PER_ITEM {
                stats.skipped_excess_attachments += 1;
            } else {
                let next_total = stats
                    .total_attachment_bytes
                    .checked_add(bytes.len())
                    .filter(|total| *total <= MAX_KDBX_TOTAL_ATTACHMENT_BYTES)
                    .ok_or_else(|| {
                        anyhow!(
                            "KDBX attachments exceed the 256 MiB single-import memory safety limit"
                        )
                    })?;
                stats.total_attachment_bytes = next_total;
                entry_attachments.push((
                    sanitize_imported_filename(name),
                    Zeroizing::new(bytes.to_vec()),
                ));
            }
        }
        stats.attachments.push(entry_attachments);
    }
    for child in group.groups() {
        visit_group(
            &child,
            &path,
            false,
            depth + 1,
            recycle_bin,
            updated_at_unix,
            stats,
        )?;
    }
    Ok(())
}

/// Recursively counts all entries inside a skipped `.kdbx` group subtree (such as the Recycle Bin)
/// while still enforcing `MAX_KDBX_GROUP_DEPTH`.
///
/// # Arguments
/// * `group` - Root of the skipped KeePass group subtree to count.
/// * `depth` - Current recursion depth checked against `MAX_KDBX_GROUP_DEPTH`.
///
/// # Returns
/// `Ok(usize)` with the saturating total entry count across `group` and its subgroups, or an
/// `anyhow::Error` if subgroup nesting exceeds `MAX_KDBX_GROUP_DEPTH`.
fn count_entries(group: &keepass::db::GroupRef<'_>, depth: usize) -> anyhow::Result<usize> {
    if depth > MAX_KDBX_GROUP_DEPTH {
        bail!("KDBX group hierarchy exceeds maximum nesting depth ({MAX_KDBX_GROUP_DEPTH})");
    }
    let mut total = group.entries().count();
    for child in group.groups() {
        total = total.saturating_add(count_entries(&child, depth + 1)?);
    }
    Ok(total)
}

/// Extracts and validates a TOTP configuration from standard KeePass / KeePassXC OTP custom fields
/// (`otp`, `TOTP Seed` + `TOTP Settings`, or `TimeOtp-*`) and reports which field keys were consumed.
///
/// # Arguments
/// * `entry` - KeePass entry whose custom string fields are inspected for OTP secrets and parameters.
///
/// # Returns
/// A tuple `(Option<String>, Vec<&'static str>)` containing the validated TOTP URI or Base32 secret
/// (if one parsed cleanly via `TotpConfig::parse`) paired with the list of source custom-field names
/// that must be excluded from synthesized plaintext notes.
fn extract_totp(entry: &keepass::db::Entry) -> (Option<String>, Vec<&'static str>) {
    if let Some(value) = entry.get("otp") {
        let candidate = value.trim();
        if coyote_vault_core::totp::TotpConfig::parse(candidate).is_ok() {
            return (Some(candidate.to_owned()), vec!["otp"]);
        }
    }
    let (seed, settings_key, keepassxc) = if let Some(seed) = entry.get("TOTP Seed") {
        (seed, "TOTP Seed", true)
    } else if let Some(seed) = entry.get("TimeOtp-Secret-Base32") {
        (seed, "TimeOtp-Secret-Base32", false)
    } else {
        return (None, Vec::new());
    };
    let seed = Zeroizing::new(
        seed.trim()
            .chars()
            .filter(|character| !character.is_ascii_whitespace() && *character != '-')
            .collect::<String>(),
    );
    let settings = if keepassxc {
        entry.get("TOTP Settings")
    } else {
        None
    };
    if let Some(settings) = settings {
        let mut parts = settings.split(';');
        if !matches!(
            (parts.next(), parts.next(), parts.next()),
            (Some(_), Some(_), None)
        ) {
            return (None, Vec::new());
        }
    }
    let period = (!keepassxc).then(|| entry.get("TimeOtp-Period")).flatten();
    let digits = (!keepassxc).then(|| entry.get("TimeOtp-Length")).flatten();
    let algorithm = (!keepassxc)
        .then(|| entry.get("TimeOtp-Algorithm"))
        .flatten();
    if settings.is_none() && period.is_none() && digits.is_none() && algorithm.is_none() {
        let is_uri = seed
            .as_str()
            .get(..10)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("otpauth://"));
        let has_min_base32_entropy = is_uri || seed.trim_end_matches('=').len() >= 16;
        return if has_min_base32_entropy
            && coyote_vault_core::totp::TotpConfig::parse(seed.as_str()).is_ok()
        {
            (Some(seed.as_str().to_owned()), vec![settings_key])
        } else {
            (None, Vec::new())
        };
    }
    let mut candidate = Zeroizing::new(String::with_capacity(seed.len().saturating_add(128)));
    candidate.push_str("otpauth://totp/?secret=");
    candidate.push_str(seed.as_str());
    if let Some(settings) = settings {
        let mut parts = settings.split(';');
        if let (Some(period), Some(digits), None) = (parts.next(), parts.next(), parts.next()) {
            candidate.push_str("&period=");
            candidate.push_str(period.trim());
            candidate.push_str("&digits=");
            candidate.push_str(digits.trim());
        }
    }
    for (name, value) in [
        ("period", period),
        ("digits", digits),
        ("algorithm", algorithm),
    ] {
        if let Some(value) = value {
            candidate.push('&');
            candidate.push_str(name);
            candidate.push('=');
            candidate.push_str(value.trim());
        }
    }
    if coyote_vault_core::totp::TotpConfig::parse(&candidate).is_ok() {
        let mut consumed = vec![settings_key];
        for (present, key) in [
            (settings.is_some(), "TOTP Settings"),
            (period.is_some(), "TimeOtp-Period"),
            (digits.is_some(), "TimeOtp-Length"),
            (algorithm.is_some(), "TimeOtp-Algorithm"),
        ] {
            if present {
                consumed.push(key);
            }
        }
        (Some(std::mem::take(&mut *candidate)), consumed)
    } else {
        (None, Vec::new())
    }
}

/// Replaces Unicode control and bidirectional override characters with ASCII spaces and trims
/// leading and trailing whitespace for single-line metadata fields such as titles, group names, and URLs.
///
/// # Arguments
/// * `raw` - Untrusted string slice read from a `.kdbx` metadata or custom-field key.
///
/// # Returns
/// A sanitized, trimmed `String` free of terminal control codes and bidirectional spoofing characters.
fn sanitize_imported_single_line(raw: &str) -> String {
    raw.chars()
        .map(|character| {
            if character.is_control() || coyote_vault_core::envelope::is_bidi_control(character) {
                ' '
            } else {
                character
            }
        })
        .collect::<String>()
        .trim()
        .to_owned()
}

/// Replaces Unicode control and bidirectional override characters with ASCII spaces in an imported
/// username without trimming intentional leading or trailing spaces.
///
/// # Arguments
/// * `raw` - Untrusted username string slice from a `.kdbx` entry.
///
/// # Returns
/// A sanitized `String` with control and bidirectional characters neutralized.
fn sanitize_imported_username(raw: &str) -> String {
    raw.chars()
        .map(|character| {
            if character.is_control() || coyote_vault_core::envelope::is_bidi_control(character) {
                ' '
            } else {
                character
            }
        })
        .collect()
}

/// Appends multiline `.kdbx` note or custom-field text to `out`, normalizing `\r\n` and bare `\r`
/// line endings to `\n`, preserving `\n` and `\t`, and replacing other control or bidirectional characters with spaces.
///
/// # Arguments
/// * `raw` - Untrusted multiline text slice from an entry's notes or unconsumed custom attribute.
/// * `out` - Destination `String` buffer (typically wrapped in `Zeroizing`) to append normalized text into.
///
/// # Returns
/// `()` after appending the normalized characters to `out`.
fn normalize_imported_multiline(raw: &str, out: &mut String) {
    let mut characters = raw.chars().peekable();
    while let Some(character) = characters.next() {
        match character {
            '\r' => {
                if characters.peek() == Some(&'\n') {
                    characters.next();
                }
                out.push('\n');
            }
            '\n' | '\t' => out.push(character),
            character
                if character.is_control()
                    || coyote_vault_core::envelope::is_bidi_control(character) =>
            {
                out.push(' ');
            }
            character => out.push(character),
        }
    }
}

/// Clamps `value` to at most `max_chars` Unicode scalar values and increments `truncated_fields`
/// whenever truncation occurs.
///
/// # Arguments
/// * `value` - Sanitized owned string to enforce a character-count ceiling on.
/// * `max_chars` - Maximum number of `char` values permitted in the returned string.
/// * `truncated_fields` - Mutable counter incremented by `1` (saturating) if `value` exceeded `max_chars`.
///
/// # Returns
/// The original `String` when within bounds, or a new `String` containing the first `max_chars` characters.
fn clamp_chars(value: String, max_chars: usize, truncated_fields: &mut usize) -> String {
    if value.chars().count() <= max_chars {
        value
    } else {
        *truncated_fields = truncated_fields.saturating_add(1);
        value.chars().take(max_chars).collect()
    }
}

/// Converts a single `.kdbx` `Entry` and its flattened ancestor `group_path` into a Coyote
/// `ItemType::Login` `VaultRecord`, preserving the exact password while sanitizing metadata,
/// migrating TOTP fields, and folding remaining non-empty custom attributes into `notes`.
///
/// # Arguments
/// * `entry` - Source KeePass entry to map.
/// * `group_path` - Sanitized `" / "`-joined group breadcrumb prefix (empty for root-level entries).
/// * `updated_at_unix` - Unix timestamp in seconds recorded on the resulting `VaultRecord`.
/// * `truncated_fields` - Mutable counter incremented for each title, username, URL, or notes field clamped to storage bounds.
///
/// # Returns
/// A populated `VaultRecord` (`RecordKind::Real`, revision `1`) ready for size validation and batched vault import.
fn map_entry(
    entry: &keepass::db::Entry,
    group_path: &str,
    updated_at_unix: i64,
    truncated_fields: &mut usize,
) -> VaultRecord {
    let title = sanitize_imported_single_line(entry.get_title().unwrap_or(""));
    let title = if title.is_empty() {
        "Untitled".to_owned()
    } else {
        title
    };
    let title = clamp_chars(
        if group_path.is_empty() {
            title
        } else {
            format!("{group_path} / {title}")
        },
        4_096,
        truncated_fields,
    );
    let url = entry
        .get_url()
        .map(sanitize_imported_single_line)
        .filter(|url| !url.is_empty())
        .map(|url| clamp_chars(url, 65_536, truncated_fields));
    let base_notes = entry.get(keepass::db::fields::NOTES).unwrap_or("").trim();
    let (totp, consumed_otp_fields) = extract_totp(entry);
    let mut custom: Vec<(&String, &str)> = entry
        .fields
        .keys()
        .filter(|key| {
            let key = key.as_str();
            !consumed_otp_fields.contains(&key)
                && ![
                    keepass::db::fields::TITLE,
                    keepass::db::fields::USERNAME,
                    keepass::db::fields::PASSWORD,
                    keepass::db::fields::URL,
                    keepass::db::fields::NOTES,
                ]
                .contains(&key)
        })
        .filter_map(|key| entry.get(key).map(|value| (key, value)))
        .filter(|(_, value)| !value.trim().is_empty())
        .collect();
    custom.sort_by(|left, right| left.0.cmp(right.0));
    let mut total_notes_len = base_notes.len();
    for (key, value) in &custom {
        if total_notes_len > 0 {
            total_notes_len = total_notes_len.saturating_add(2);
        }
        total_notes_len = total_notes_len
            .saturating_add(key.len())
            .saturating_add(2)
            .saturating_add(value.len());
    }
    let mut notes = Zeroizing::new(String::with_capacity(total_notes_len));
    normalize_imported_multiline(base_notes, &mut notes);
    for (key, value) in custom {
        if !notes.is_empty() {
            notes.push_str("\n\n");
        }
        notes.push_str(&sanitize_imported_single_line(key));
        notes.push_str(": ");
        normalize_imported_multiline(value, &mut notes);
    }

    let username = clamp_chars(
        sanitize_imported_username(entry.get_username().unwrap_or("")),
        4_096,
        truncated_fields,
    );
    if notes.chars().count() > 65_536 {
        *truncated_fields = truncated_fields.saturating_add(1);
    }
    let notes = if notes.is_empty() {
        None
    } else if notes.chars().count() <= 65_536 {
        Some(std::mem::take(&mut *notes))
    } else {
        Some(notes.chars().take(65_536).collect())
    };

    VaultRecord {
        kind: RecordKind::Real,
        revision: 1,
        title,
        username,
        password: entry.get_password().unwrap_or("").to_owned(),
        item_type: coyote_vault_core::envelope::ItemType::Login,
        totp,
        details: None,
        custom_fields: Vec::new(),
        password_history: Vec::new(),
        history_cleared_hlc: coyote_vault_core::sync::HlcTimestamp::default(),
        url,
        notes,
        updated_at_unix,
        folder_id: None,
        favorite: false,
        personal_folder_id: None,
        tags: Vec::new(),
        trashed_at_unix: None,
        hlc: coyote_vault_core::sync::HlcTimestamp::default(),
        clocks: None,
        shared_folder: None,
        file: None,
        integration_settings: None,
    }
}

#[cfg(all(test, feature = "kdbx-import"))]
mod tests {
    use super::*;
    use coyote_vault_core::{
        crypto::KdfParams, keyfile::derive_keyfile_slices_factor, storage::NewSlotEnrollment,
    };
    use keepass::db::fields;
    use rusqlite::Connection;
    use tempfile::TempDir;

    const KDBX_PASSWORD: &str = "kdbx-test-password";
    const ENTRY_PASSWORD: &str = "AWS-SECRET-9941";
    const OTP: &str = "otpauth://totp/AWS?secret=JBSWY3DPEHPK3PXP";
    const RECOVERY_PIN: &str = "RECOVERY-PIN-SECRET-7F3A9C2E-9941";
    const MIN_RAW_LEAK_SENTINEL_BYTES: usize = 14;

    fn test_device_key(label: &[u8]) -> coyote_vault_core::memory::LockedKey {
        let mut raw = [0u8; 64];
        for (slot, byte) in raw.iter_mut().zip(label.iter().cycle()) {
            *slot = *byte;
        }
        derive_keyfile_slices_factor(&[&raw]).unwrap()
    }

    #[test]
    fn windows_line_endings_and_controls_are_normalized_without_changing_passwords() {
        let mut database = Database::new();
        database.root_mut().add_entry().edit(|entry| {
            entry.set_unprotected(fields::TITLE, "Title\tWith\r\nControls");
            entry.set_unprotected(fields::USERNAME, "user\r\nname");
            entry.set_protected(fields::PASSWORD, "exact\r\npassword\x07");
            entry.set_unprotected(fields::URL, "https://example.test/login\r\n");
            entry.set_unprotected(fields::NOTES, "Line 1\r\nLine 2\rOld Mac\x07");
            entry.set_unprotected("Custom\r\nLabel", "Custom\r\nValue");
        });
        let root = database.root();
        let entry = root.entries().next().unwrap();
        let mut truncated_fields = 0;
        let record = map_entry(&entry, "", 1_700_000_000, &mut truncated_fields);

        assert_eq!(record.title, "Title With  Controls");
        assert_eq!(record.username, "user  name");
        assert_eq!(record.password, "exact\r\npassword\x07");
        assert_eq!(record.url.as_deref(), Some("https://example.test/login"));
        let notes = record.notes.as_deref().unwrap();
        assert!(notes.contains("Line 1\nLine 2\nOld Mac "));
        assert!(notes.contains("Custom  Label: Custom\nValue"));
        assert!(!notes.contains('\r'));
        assert!(!notes.contains('\x07'));
        for value in [
            record.title.as_str(),
            record.username.as_str(),
            record.url.as_deref().unwrap_or(""),
        ] {
            assert!(!value.chars().any(char::is_control));
        }
        assert!(
            !notes
                .chars()
                .any(|character| character.is_control() && !matches!(character, '\n' | '\t'))
        );
    }

    #[test]
    fn keepass_timeotp_hmac_aliases_migrate_without_leaking_into_notes() {
        let mut database = Database::new();
        database.root_mut().add_entry().edit(|entry| {
            entry.set_unprotected(fields::TITLE, "TimeOtp entry");
            entry.set_unprotected(fields::NOTES, "retain ordinary notes");
            entry.set_unprotected("TimeOtp-Secret-Base32", "JBSW-Y3DP EHPK3PXP");
            entry.set_unprotected("TimeOtp-Period", "30");
            entry.set_unprotected("TimeOtp-Length", "6");
            entry.set_unprotected("TimeOtp-Algorithm", "HMAC-SHA-256");
        });
        let root = database.root();
        let entry = root.entries().next().unwrap();
        let mut truncated_fields = 0;
        let record = map_entry(&entry, "", 1_700_000_000, &mut truncated_fields);
        let totp = record.totp.as_deref().unwrap();
        assert!(totp.contains("secret=JBSWY3DPEHPK3PXP"));
        assert!(totp.contains("algorithm=HMAC-SHA-256"));
        let config = coyote_vault_core::totp::TotpConfig::parse(totp).unwrap();
        assert_eq!(
            config.algorithm,
            coyote_vault_core::totp::TotpAlgorithm::Sha256
        );
        assert_eq!(config.generate_at(59).unwrap().code.len(), 6);
        let notes = record.notes.as_deref().unwrap();
        assert!(notes.contains("retain ordinary notes"));
        assert!(!notes.contains("JBSW"));
        assert!(!notes.contains("TimeOtp"));
    }

    #[test]
    fn encrypted_kdbx4_import_maps_nested_entries_and_preserves_custom_secrets() {
        let directory = TempDir::new().unwrap();
        let kdbx_path = directory.path().join("passwords.kdbx");
        let kdbx_keyfile = directory.path().join("kdbx.key");
        fs_write(&kdbx_keyfile, &[0x42; 32]);
        create_kdbx_fixture(&kdbx_path, &kdbx_keyfile);

        let vault_path = directory.path().join("coyote.vault");
        let factor = test_device_key(b"coyote-test-keyfile");
        let mut vault = Vault::init_with_enrollment(
            &vault_path,
            NewSlotEnrollment {
                label: "primary".into(),
                master_password: &SecretString::from("vault-password"),
                keyfile_factor: &factor,
                yubikey: None,
                kdf_params: KdfParams::new_for_testing().unwrap(),
            },
        )
        .unwrap();

        let dry_run = import_kdbx_with_credentials(
            &mut vault,
            &kdbx_path,
            Some(&SecretString::from(KDBX_PASSWORD)),
            Some(&kdbx_keyfile),
            KdbxImportOptions {
                include_recycle_bin: false,
                dry_run: true,
            },
        )
        .unwrap();
        assert_eq!(dry_run.imported_count, 1);
        assert_eq!(dry_run.skipped_recycle_bin, 1);
        assert!(vault.list_summaries().unwrap().is_empty());

        let report = import_kdbx_with_credentials(
            &mut vault,
            &kdbx_path,
            Some(&SecretString::from(KDBX_PASSWORD)),
            Some(&kdbx_keyfile),
            KdbxImportOptions {
                include_recycle_bin: false,
                dry_run: false,
            },
        )
        .unwrap();
        assert_eq!(report.imported_count, 1);
        let summaries = vault.list_summaries().unwrap();
        assert_eq!(summaries.len(), 1);
        assert_eq!(
            summaries[0].title,
            "Engineering / AWS / Production-Bastion-9941"
        );
        let record = vault.get_item(&summaries[0].id).unwrap();
        assert_eq!(record.password, ENTRY_PASSWORD);
        assert_eq!(record.url.as_deref(), Some("https://aws.example"));
        assert_eq!(record.totp.as_deref(), Some(OTP));
        let notes = record.notes.as_deref().unwrap();
        assert!(!notes.contains(OTP));
        assert!(!notes.contains("JBSWY3DPEHPK3PXP"));
        assert!(notes.contains(&format!("recovery_pin: {RECOVERY_PIN}")));
        assert!(!notes.contains("empty_custom"));
        let code = vault.generate_totp_at(&summaries[0].id, 59).unwrap();
        assert_eq!(code.code.len(), 6);
        assert!(code.code.bytes().all(|byte| byte.is_ascii_digit()));

        let wrong_password = import_kdbx_with_credentials(
            &mut vault,
            &kdbx_path,
            Some(&SecretString::from("wrong-password")),
            Some(&kdbx_keyfile),
            KdbxImportOptions {
                include_recycle_bin: false,
                dry_run: false,
            },
        );
        assert!(wrong_password.is_err());
        assert_eq!(vault.list_summaries().unwrap().len(), 1);
        drop(vault);

        let conn = Connection::open(&vault_path).unwrap();
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM vault_items", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count, 64);
        drop(conn);
        let raw = std::fs::read(&vault_path).unwrap();
        for sentinel in [
            ENTRY_PASSWORD,
            OTP,
            RECOVERY_PIN,
            "Production-Bastion-9941",
            "DELETED-ENTRY-SECRET",
        ] {
            assert!(
                !contains_bytes(&raw, sentinel.as_bytes()),
                "plaintext sentinel leaked: {sentinel}"
            );
        }
        let wal_path = directory.path().join("coyote.vault-wal");
        if wal_path.exists() {
            let wal = std::fs::read(wal_path).unwrap();
            for sentinel in [ENTRY_PASSWORD, OTP, "DELETED-ENTRY-SECRET"] {
                assert!(!contains_bytes(&wal, sentinel.as_bytes()));
            }
        }
    }

    #[test]
    fn kdbx4_binary_attachment_is_counted_while_text_fields_import() {
        let directory = TempDir::new().unwrap();
        let path = directory.path().join("attachment.kdbx");
        let mut db = Database::new();
        db.root_mut().add_entry().edit(|entry| {
            entry.set_unprotected(fields::TITLE, "Attachment entry");
            entry.set_unprotected(fields::USERNAME, "attachment-user");
            entry.set_protected(fields::PASSWORD, ENTRY_PASSWORD);
            entry.add_attachment(
                "recovery.bin",
                keepass::db::Value::protected(vec![0x00, 0x42, 0xff]),
            );
            entry.add_attachment(
                "too-big.bin",
                keepass::db::Value::protected(vec![0x24; MAX_FILE_BYTES + 1]),
            );
        });
        let mut encoded = Vec::new();
        db.save(
            &mut encoded,
            DatabaseKey::new().with_password(KDBX_PASSWORD),
        )
        .unwrap();
        fs_write(&path, &encoded);

        let batch = extract_kdbx_with_credentials(
            &path,
            Some(&SecretString::from(KDBX_PASSWORD)),
            None,
            false,
        )
        .unwrap();
        assert_eq!(batch.imported_attachments, 1);
        assert_eq!(batch.skipped_oversized_attachments, 1);
        assert_eq!(batch.records.len(), 1);
        assert_eq!(batch.records[0].title, "Attachment entry");
        assert_eq!(batch.records[0].username, "attachment-user");
        assert_eq!(batch.records[0].password, ENTRY_PASSWORD);

        let vault_path = directory.path().join("attachment-import.vault");
        let factor = test_device_key(b"attachment-import-keyfile");
        let mut vault = Vault::init_with_enrollment(
            &vault_path,
            NewSlotEnrollment {
                label: "primary".into(),
                master_password: &SecretString::from("vault-password"),
                keyfile_factor: &factor,
                yubikey: None,
                kdf_params: KdfParams::new_for_testing().unwrap(),
            },
        )
        .unwrap();
        let report = import_kdbx_with_credentials(
            &mut vault,
            &path,
            Some(&SecretString::from(KDBX_PASSWORD)),
            None,
            KdbxImportOptions {
                include_recycle_bin: false,
                dry_run: false,
            },
        )
        .unwrap();
        assert_eq!(report.imported_count, 1);
        assert_eq!(report.imported_attachments, 1);
        assert_eq!(report.skipped_oversized_attachments, 1);
        let entry_id = vault.list_summaries().unwrap()[0].id;
        let files = vault.list_files().unwrap();
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].parent_id, Some(entry_id));
        assert_eq!(files[0].filename, "recovery.bin");
        assert_eq!(
            vault.get_file(&files[0].id).unwrap().bytes.as_slice(),
            [0x00, 0x42, 0xff]
        );
    }

    #[test]
    fn blank_password_and_keyfile_only_kdbx4_databases_import_cleanly() {
        let directory = TempDir::new().unwrap();
        let blank_path = directory.path().join("blank-password.kdbx");
        let mut blank = Database::new();
        blank.root_mut().add_entry().edit(|entry| {
            entry.set_unprotected(fields::TITLE, "Blank password");
            entry.set_protected(fields::PASSWORD, ENTRY_PASSWORD);
        });
        let mut encoded = Vec::new();
        blank
            .save(&mut encoded, DatabaseKey::new().with_password(""))
            .unwrap();
        fs_write(&blank_path, &encoded);
        let batch =
            extract_kdbx_with_credentials(&blank_path, Some(&SecretString::from("")), None, false)
                .unwrap();
        assert_eq!(batch.records.len(), 1);
        assert_eq!(batch.records[0].password, ENTRY_PASSWORD);

        let keyfile_path = directory.path().join("keyfile-only.key");
        fs_write(&keyfile_path, &[0x24; 32]);
        let keyfile_only_path = directory.path().join("keyfile-only.kdbx");
        let mut keyfile_only = Database::new();
        keyfile_only.root_mut().add_entry().edit(|entry| {
            entry.set_unprotected(fields::TITLE, "Keyfile only");
            entry.set_protected(fields::PASSWORD, ENTRY_PASSWORD);
        });
        let mut encoded = Vec::new();
        keyfile_only
            .save(
                &mut encoded,
                DatabaseKey::new()
                    .with_keyfile(&mut File::open(&keyfile_path).unwrap())
                    .unwrap(),
            )
            .unwrap();
        fs_write(&keyfile_only_path, &encoded);
        let batch = extract_kdbx_with_credentials(
            &keyfile_only_path,
            Some(&SecretString::from("")),
            Some(&keyfile_path),
            false,
        )
        .unwrap();
        assert_eq!(batch.records.len(), 1);
        assert_eq!(batch.records[0].password, ENTRY_PASSWORD);
    }

    fn create_kdbx_fixture(kdbx_path: &Path, keyfile_path: &Path) {
        let mut db = Database::new();
        {
            let mut root = db.root_mut();
            root.edit(|group| group.name = "PasswordsRoot".into());
            let mut engineering = root.add_group();
            engineering.edit(|group| group.name = "Engineering".into());
            let mut aws = engineering.add_group();
            aws.edit(|group| group.name = "AWS".into());
            aws.add_entry().edit(|entry| {
                entry.set_unprotected(fields::TITLE, "Production-Bastion-9941");
                entry.set_unprotected(fields::USERNAME, "deployer");
                entry.set_protected(fields::PASSWORD, ENTRY_PASSWORD);
                entry.set_unprotected(fields::URL, "https://aws.example");
                entry.set_unprotected(fields::NOTES, "Production credential");
                entry.set_protected("otp", OTP);
                entry.set_protected("recovery_pin", RECOVERY_PIN);
                entry.set_unprotected("empty_custom", "   ");
            });
        }

        let recycle_id = {
            let mut root = db.root_mut();
            let mut recycle = root.add_group();
            recycle.edit(|group| group.name = "Recycle Bin".into());
            recycle.add_entry().edit(|entry| {
                entry.set_unprotected(fields::TITLE, "Deleted");
                entry.set_protected(fields::PASSWORD, "DELETED-ENTRY-SECRET");
            });
            recycle.id()
        };
        db.meta.recyclebin_enabled = Some(true);
        db.meta.recyclebin_uuid = Some(recycle_id.uuid());

        let mut destination = Vec::new();
        let mut keyfile = File::open(keyfile_path).unwrap();
        let key = DatabaseKey::new()
            .with_password(KDBX_PASSWORD)
            .with_keyfile(&mut keyfile)
            .unwrap();
        db.save(&mut destination, key).unwrap();
        fs_write(kdbx_path, &destination);
    }

    fn fs_write(path: &Path, bytes: &[u8]) {
        std::fs::write(path, bytes).unwrap();
    }

    fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
        assert!(
            needle.len() >= MIN_RAW_LEAK_SENTINEL_BYTES,
            "raw-ciphertext leakage sentinel {:?} ({} bytes) must be >= {} bytes",
            String::from_utf8_lossy(needle),
            needle.len(),
            MIN_RAW_LEAK_SENTINEL_BYTES,
        );
        haystack
            .windows(needle.len())
            .any(|window| window == needle)
    }

    #[test]
    fn kdbx_password_over_one_mib_is_rejected_during_extraction() {
        let directory = TempDir::new().unwrap();
        let path = directory.path().join("oversized-password.kdbx");
        let password = "x".repeat(coyote_vault_core::envelope::MAX_ITEM_PASSWORD_BYTES + 1);
        let mut database = Database::new();
        database.root_mut().add_entry().edit(|entry| {
            entry.set_unprotected(fields::TITLE, "Oversized password");
            entry.set_protected(fields::PASSWORD, password.as_str());
        });
        let mut encoded = Vec::new();
        database
            .save(
                &mut encoded,
                DatabaseKey::new().with_password(KDBX_PASSWORD),
            )
            .unwrap();
        fs_write(&path, &encoded);
        assert!(
            extract_kdbx_with_credentials(
                &path,
                Some(&SecretString::from(KDBX_PASSWORD)),
                None,
                false,
            )
            .is_err()
        );
    }

    #[test]
    fn kdbx41_aes_kdf_uuid_is_accepted_with_bounded_rounds() {
        fn append_field(dict: &mut Vec<u8>, value_type: u8, key: &str, value: &[u8]) {
            dict.push(value_type);
            dict.extend_from_slice(&(key.len() as u32).to_le_bytes());
            dict.extend_from_slice(key.as_bytes());
            dict.extend_from_slice(&(value.len() as u32).to_le_bytes());
            dict.extend_from_slice(value);
        }
        for uuid in [KDF_UUID_AES, KDF_UUID_AES_KDBX41] {
            let mut dict = vec![0x00, 0x01];
            append_field(&mut dict, 0x42, "$UUID", &uuid);
            append_field(&mut dict, 0x05, "R", &1_000_000u64.to_le_bytes());
            dict.push(0);
            validate_kdbx4_kdf_parameters(&dict).unwrap();
            let mut header = Vec::new();
            header.extend_from_slice(&KDBX_SIG_PRIMARY);
            header.extend_from_slice(&KDBX_SIG_SECONDARY);
            header.extend_from_slice(&1u16.to_le_bytes());
            header.extend_from_slice(&4u16.to_le_bytes());
            header.push(11);
            header.extend_from_slice(&(dict.len() as u32).to_le_bytes());
            header.extend_from_slice(&dict);
            header.push(0);
            header.extend_from_slice(&4u32.to_le_bytes());
            header.extend_from_slice(b"\r\n\r\n");
            validate_kdbx_outer_header(&header).unwrap();
        }
    }

    #[test]
    fn kdbx_import_counts_every_clamped_text_field() {
        let mut database = Database::new();
        database.root_mut().add_entry().edit(|entry| {
            entry.set_unprotected(fields::TITLE, "t".repeat(4_097));
            entry.set_unprotected(fields::USERNAME, "u".repeat(4_097));
            entry.set_unprotected(fields::URL, "u".repeat(65_537));
            entry.set_unprotected(fields::NOTES, "n".repeat(65_537));
            entry.set_protected(fields::PASSWORD, ENTRY_PASSWORD);
        });
        let root = database.root();
        let entry = root.entries().next().unwrap();
        let mut truncated_fields = 0;
        let record = map_entry(&entry, "", 1_700_000_000, &mut truncated_fields);
        assert_eq!(truncated_fields, 4);
        assert_eq!(record.title.chars().count(), 4_096);
        assert_eq!(record.username.chars().count(), 4_096);
        assert_eq!(record.url.as_deref().unwrap().chars().count(), 65_536);
        assert_eq!(record.notes.as_deref().unwrap().chars().count(), 65_536);
        assert_eq!(record.password, ENTRY_PASSWORD);
        record.validate_real_payload().unwrap();
    }

    #[test]
    fn kdbx_extreme_argon2_and_aes_kdf_headers_are_rejected_pre_auth() {
        let mut db = Database::new();
        db.root_mut().add_entry().edit(|entry| {
            entry.set_unprotected(fields::TITLE, "DoS check");
            entry.set_protected(fields::PASSWORD, ENTRY_PASSWORD);
        });
        let mut encoded = Vec::new();
        db.save(
            &mut encoded,
            DatabaseKey::new().with_password(KDBX_PASSWORD),
        )
        .unwrap();
        validate_kdbx_outer_header(&encoded).unwrap();

        // Patch Argon2 memory parameter ("M", UInt64 = 0x05, len = 1, val_len = 8) to 8 GiB.
        let needle = [0x05u8, 1, 0, 0, 0, b'M', 8, 0, 0, 0];
        let pos = encoded
            .windows(needle.len())
            .position(|window| window == needle)
            .expect("KDBX4 Argon2 M parameter present");
        let mut oversized_mem = encoded.clone();
        let eight_gib = (8u64 * 1024 * 1024 * 1024).to_le_bytes();
        oversized_mem[pos + needle.len()..pos + needle.len() + 8].copy_from_slice(&eight_gib);
        assert!(validate_kdbx_outer_header(&oversized_mem).is_err());

        // Craft a KDBX3 outer header claiming 500,000,000 AES-KDF rounds.
        let mut kdbx3 = Vec::new();
        kdbx3.extend_from_slice(&KDBX_SIG_PRIMARY);
        kdbx3.extend_from_slice(&KDBX_SIG_SECONDARY);
        kdbx3.extend_from_slice(&1u16.to_le_bytes());
        kdbx3.extend_from_slice(&3u16.to_le_bytes());
        kdbx3.push(6u8); // TransformRounds
        kdbx3.extend_from_slice(&8u16.to_le_bytes());
        kdbx3.extend_from_slice(&500_000_000u64.to_le_bytes());
        kdbx3.push(0u8); // EndOfHeader
        kdbx3.extend_from_slice(&4u16.to_le_bytes());
        kdbx3.extend_from_slice(b"\r\n\r\n");
        assert!(validate_kdbx_outer_header(&kdbx3).is_err());
    }

    #[test]
    fn kdbx4_export_opens_in_keepass_crate_and_roundtrips_entries_totp_history_and_attachments() {
        use coyote_vault_core::{
            envelope::{CustomField, CustomFieldKind, ItemType},
            files::NewFileInput,
        };
        use coyote_vault_daemon::{
            ExportFormat,
            export_vault::{ExportVaultOptions, export_vault_to_path},
        };

        let directory = TempDir::new().unwrap();
        let vault_path = directory.path().join("source.vault");
        let export_path = directory.path().join("exported.kdbx");
        let factor = derive_keyfile_slices_factor(&[
            b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        ])
        .unwrap();
        let master_pw = SecretString::from("coyote-master-password".to_owned());
        let kdf = KdfParams::new_for_testing().unwrap();
        let mut vault = Vault::init_with_enrollment(
            &vault_path,
            NewSlotEnrollment {
                label: "primary".into(),
                master_password: &master_pw,
                keyfile_factor: &factor,
                yubikey: None,
                kdf_params: kdf.clone(),
            },
        )
        .unwrap();

        let folder_id = vault.create_personal_folder("Cloud Ops").unwrap();
        let mut login = VaultRecord {
            kind: RecordKind::Real,
            revision: 1,
            title: "Production Bastion".into(),
            username: "root".into(),
            password: "FirstBastionPassword!1".into(),
            item_type: ItemType::Login,
            totp: Some(OTP.into()),
            details: None,
            custom_fields: vec![CustomField {
                label: "Cluster".into(),
                kind: CustomFieldKind::Hidden,
                value: "us-west-prod-01".into(),
            }],
            password_history: Vec::new(),
            history_cleared_hlc: coyote_vault_core::sync::HlcTimestamp::default(),
            url: Some("https://bastion.example.com".into()),
            notes: Some("Emergency SSH jump host".into()),
            updated_at_unix: 1_700_000_100,
            folder_id: None,
            favorite: true,
            personal_folder_id: Some(folder_id),
            tags: vec!["ops".into()],
            trashed_at_unix: None,
            hlc: coyote_vault_core::sync::HlcTimestamp::default(),
            clocks: None,
            shared_folder: None,
            file: None,
            integration_settings: None,
        };
        let item_id = vault.add_item(&login).unwrap();
        login.password = ENTRY_PASSWORD.into();
        login.updated_at_unix = 1_700_000_200;
        vault.update_item(&item_id, &login).unwrap();

        vault
            .add_file(NewFileInput {
                filename: "bastion-ca.pem".into(),
                mime_type: "application/x-pem-file".into(),
                notes: None,
                updated_at_unix: 1_700_000_200,
                folder_id: None,
                parent_id: Some(item_id),
                bytes: b"-----BEGIN CERTIFICATE-----\nKDBX4TEST\n-----END CERTIFICATE-----\n",
            })
            .unwrap();

        let mut trashed = login.clone();
        trashed.title = "Old Staging Login".into();
        trashed.personal_folder_id = None;
        let trashed_id = vault.add_item(&trashed).unwrap();
        vault.trash_item(&trashed_id).unwrap();

        let report = export_vault_to_path(
            &mut vault,
            ExportVaultOptions {
                format: ExportFormat::Kdbx,
                out_path: &export_path,
                kdbx_password: Some(KDBX_PASSWORD),
                kdf_params: &kdf,
                include_trashed: true,
                now_unix: 1_700_000_300,
            },
        )
        .unwrap();
        assert_eq!(report.exported_items, 2);
        assert_eq!(report.exported_files, 1);
        assert_eq!(report.exported_folders, 1);
        assert!(report.encrypted);

        let raw = std::fs::read(&export_path).unwrap();
        validate_kdbx_outer_header(&raw).unwrap();
        assert!(
            !contains_bytes(&raw, ENTRY_PASSWORD.as_bytes()),
            "KDBX export must encrypt entry passwords"
        );

        // Wrong KDBX password must fail closed.
        assert!(
            Database::open(
                &mut Cursor::new(raw.as_slice()),
                DatabaseKey::new().with_password("wrong-kdbx-password"),
            )
            .is_err()
        );

        // Real KDBX password opens cleanly in third-party `keepass` crate AND re-imports via Coyote!
        let opened = Database::open(
            &mut Cursor::new(raw.as_slice()),
            DatabaseKey::new().with_password(KDBX_PASSWORD),
        )
        .unwrap();
        assert_eq!(opened.meta.database_name.as_deref(), Some("Coyote Export"));

        let kdbx_secret = SecretString::from(KDBX_PASSWORD.to_owned());
        let without_trash =
            extract_kdbx_with_credentials(&export_path, Some(&kdbx_secret), None, false).unwrap();
        assert_eq!(without_trash.records.len(), 1);
        assert_eq!(without_trash.skipped_recycle_bin, 1);
        assert_eq!(without_trash.imported_attachments, 1);
        assert_eq!(
            without_trash.records[0].title,
            "Cloud Ops / Production Bastion"
        );
        assert_eq!(without_trash.records[0].password, ENTRY_PASSWORD);
        assert_eq!(without_trash.records[0].totp.as_deref(), Some(OTP));
        assert!(
            without_trash.records[0]
                .notes
                .as_deref()
                .unwrap()
                .contains("Cluster: us-west-prod-01")
        );
        assert_eq!(without_trash.attachments[0][0].0, "bastion-ca.pem");
        assert_eq!(
            without_trash.attachments[0][0].1.as_slice(),
            b"-----BEGIN CERTIFICATE-----\nKDBX4TEST\n-----END CERTIFICATE-----\n"
        );

        let with_trash =
            extract_kdbx_with_credentials(&export_path, Some(&kdbx_secret), None, true).unwrap();
        assert_eq!(with_trash.records.len(), 2);
    }
}
