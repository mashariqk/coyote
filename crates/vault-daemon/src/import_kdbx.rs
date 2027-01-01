// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Hardened KeePassXC (`.kdbx` v3.1 / v4.x) importer for `coyoted` IPC and desktop workflows.
//!
//! Architectural boundary & DoS-resistance invariants:
//! - Exposes [`prepare_kdbx_from_path`] so untrusted `.kdbx` decryption and XML parsing can execute
//!   inside an isolated out-of-process worker without holding an open [`Vault`] or DEK, while
//!   zeroizing source archive and optional keyfile buffers on drop.
//! - Pre-validates outer `.kdbx` binary headers (`VariantDictionary` Argon2d/Argon2id memory,
//!   iteration, parallelism, and AES-KDF round bounds) **before** invoking `keepass::Database::open`
//!   so crafted `.kdbx` archives cannot trigger pre-authentication CPU or memory exhaustion.
//! - Never returns `VaultError::AuthenticationFailed` on wrong KDBX archive credentials so clients
//!   never confuse an invalid external `.kdbx` password with a Coyote Master Password failure.
//! - Commits created Personal Folders, items, custom fields, TOTP configs, password history, and
//!   `<= 12 MiB` attachments in one atomic SQLite transaction (`import_prepared_entries_with_folders`).

use std::path::Path;

use coyote_vault_core::{
    VaultError,
    storage::{PreparedImportEntry, Vault},
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Maximum `.kdbx` file or keyfile size accepted on disk (`256 MiB`).
pub const MAX_KDBX_BYTES: u64 = 256 * 1024 * 1024;

/// Validated, pre-commit output produced by [`prepare_kdbx_from_path`].
pub type PreparedKdbxOutput = (
    Vec<(Uuid, String)>,
    Vec<PreparedImportEntry>,
    KdbxImportReport,
);

/// Options controlling how a KeePassXC `.kdbx` archive is previewed or imported into an unlocked vault.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KdbxImportOptions {
    pub include_recycle_bin: bool,
    pub create_group_folders: bool,
    pub dry_run: bool,
}

/// Non-secret summary of a `.kdbx` dry-run preview or live encrypted import.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KdbxImportReport {
    pub imported_items: usize,
    pub created_folders: usize,
    pub imported_attachments: usize,
    pub trashed_items: usize,
    pub skipped_recycle_bin: usize,
    pub skipped_oversized_attachments: usize,
    pub skipped_excess_attachments: usize,
    pub truncated_fields: usize,
}

#[cfg(feature = "kdbx-import")]
mod imp {
    use std::{
        collections::BTreeMap,
        fs::File,
        io::{Cursor, Read},
        path::Path,
        time::{SystemTime, UNIX_EPOCH},
    };

    use coyote_vault_core::{
        VaultError,
        envelope::{
            ApiCredentialDetails, CardDetails, CustomField, CustomFieldKind, IdentityDetails,
            ItemDetails, ItemType, MAX_CUSTOM_FIELDS, MAX_ITEM_NOTES_CHARS,
            MAX_ITEM_PASSWORD_BYTES, MAX_ITEM_TITLE_CHARS, MAX_ITEM_URL_CHARS,
            MAX_ITEM_USERNAME_CHARS, MAX_PASSWORD_HISTORY, MAX_PERSONAL_FOLDER_NAME_CHARS,
            MAX_TAGS_PER_ITEM, PasswordHistoryEntry, RecordKind, SshKeyDetails, VaultRecord,
            is_bidi_control, normalize_password_history,
        },
        files::{MAX_ATTACHMENTS_PER_ITEM, MAX_FILE_BYTES, sanitize_imported_filename},
        ssh::inspect_openssh_key,
        storage::{Vault, validate_personal_folder_name},
        sync::HlcTimestamp,
        totp::TotpConfig,
    };
    use keepass::{Database, DatabaseKey, db::Value as KpValue};
    use secrecy::ExposeSecret;
    use uuid::Uuid;
    use zeroize::{Zeroize, Zeroizing};

    use super::{KdbxImportOptions, KdbxImportReport, MAX_KDBX_BYTES, PreparedKdbxOutput};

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
        0xEF, 0x63, 0x6D, 0xDF, 0x8C, 0x29, 0x44, 0x4B, 0x91, 0xF7, 0xA9, 0xA4, 0x03, 0xE3, 0x0A,
        0x0C,
    ];
    const KDF_UUID_ARGON2ID: [u8; 16] = [
        0x9E, 0x29, 0x8B, 0x19, 0x56, 0xDB, 0x47, 0x73, 0xB2, 0x3D, 0xFC, 0x3E, 0xC6, 0xF0, 0xA1,
        0xE6,
    ];
    const KDF_UUID_AES: [u8; 16] = [
        0xC9, 0xD9, 0xF3, 0x9A, 0x62, 0x8A, 0x44, 0x60, 0xBF, 0x74, 0x0D, 0x08, 0xC1, 0x8A, 0x4F,
        0xEA,
    ];
    const KDF_UUID_AES_KDBX41: [u8; 16] = [
        0x7C, 0x02, 0xBB, 0x82, 0x79, 0xA7, 0x4A, 0xC0, 0x92, 0x7D, 0x11, 0x4A, 0x00, 0x64, 0x82,
        0x38,
    ];

    /// Tracks existing and newly planned Personal Folders keyed by ASCII-lowercased folder name,
    /// zeroizing all map keys and remaining planned folder names on drop.
    struct FolderState {
        existing_by_lower: BTreeMap<String, Uuid>,
        planned_by_lower: BTreeMap<String, Uuid>,
        create: Vec<(Uuid, String)>,
    }

    impl Drop for FolderState {
        /// Zeroizes all lowercased map keys and any remaining planned Personal Folder names on drop.
        ///
        /// # Arguments
        /// * None.
        ///
        /// # Returns
        /// * `()` after scrubbing all folder name strings in `existing_by_lower`, `planned_by_lower`, and `create`.
        fn drop(&mut self) {
            use zeroize::Zeroize;
            for (mut key, _) in std::mem::take(&mut self.existing_by_lower) {
                key.zeroize();
            }
            for (mut key, _) in std::mem::take(&mut self.planned_by_lower) {
                key.zeroize();
            }
            for (_, name) in &mut self.create {
                name.zeroize();
            }
        }
    }

    /// RAII wrapper zeroizing `(Uuid, String)` Personal Folder lists on drop across local `.kdbx` imports.
    struct ZeroizeKdbxFolders(Vec<(Uuid, String)>);

    impl Drop for ZeroizeKdbxFolders {
        /// Zeroizes every folder name stored in `self.0` on drop.
        ///
        /// # Arguments
        /// * None.
        ///
        /// # Returns
        /// * `()` after scrubbing all folder name strings.
        fn drop(&mut self) {
            use zeroize::Zeroize;
            for (_, name) in &mut self.0 {
                name.zeroize();
            }
        }
    }

    impl FolderState {
        /// Seeds a [`FolderState`] index from the vault's currently existing Personal Folders.
        ///
        /// # Arguments
        /// * `existing_folders` - Slice of `(folder_id, name)` pairs already present in the target vault.
        ///
        /// # Returns
        /// * Initialized [`FolderState`] with empty planned creation list.
        fn from_existing(existing_folders: &[(Uuid, String)]) -> Self {
            let mut existing_by_lower = BTreeMap::new();
            for (folder_id, name) in existing_folders {
                existing_by_lower.insert(name.to_ascii_lowercase(), *folder_id);
            }
            Self {
                existing_by_lower,
                planned_by_lower: BTreeMap::new(),
                create: Vec::new(),
            }
        }

        /// Sanitizes and validates `raw_group_path`, reusing an existing or planned Personal Folder
        /// UUID case-insensitively or scheduling a new folder UUID for atomic creation.
        ///
        /// # Arguments
        /// * `raw_group_path` - Slash-joined KeePass group hierarchy name.
        ///
        /// # Returns
        /// * `Ok(Some(Uuid))` for the resolved/planned Personal Folder, `Ok(None)` when blank, or `Err(VaultError)` if folder name validation fails.
        fn resolve_or_plan(&mut self, raw_group_path: &str) -> Result<Option<Uuid>, VaultError> {
            let cleaned = sanitize_single_line(raw_group_path);
            if cleaned.is_empty() {
                return Ok(None);
            }
            let mut folder_name = Zeroizing::new(
                cleaned
                    .chars()
                    .take(MAX_PERSONAL_FOLDER_NAME_CHARS)
                    .collect::<String>()
                    .trim()
                    .to_owned(),
            );
            if folder_name.is_empty() {
                return Ok(None);
            }
            validate_personal_folder_name(&folder_name)?;
            let mut key = Zeroizing::new(folder_name.to_ascii_lowercase());
            if let Some(&existing_id) = self.existing_by_lower.get(key.as_str()) {
                return Ok(Some(existing_id));
            }
            if let Some(&planned_id) = self.planned_by_lower.get(key.as_str()) {
                return Ok(Some(planned_id));
            }
            if self
                .existing_by_lower
                .len()
                .saturating_add(self.create.len())
                >= coyote_vault_core::storage::MAX_INDEX_PERSONAL_FOLDERS
            {
                return Err(VaultError::Crypto(
                    "KDBX personal folder limit exceeded (16,384)",
                ));
            }
            let new_id = Uuid::new_v4();
            self.planned_by_lower
                .insert(std::mem::take(&mut *key), new_id);
            self.create
                .push((new_id, std::mem::take(&mut *folder_name)));
            Ok(Some(new_id))
        }
    }

    /// Mutable traversal state accumulating converted items, planned folders, attachment byte totals, and report counters.
    struct ImportAccumulator {
        entries: crate::archive_worker::ZeroizePreparedGuard,
        imported_items_count: usize,
        folders: FolderState,
        options: KdbxImportOptions,
        report: KdbxImportReport,
        total_attachment_bytes: usize,
        updated_at_unix: i64,
    }

    /// Drop guard zeroizing per-entry `(filename, bytes)` attachment buffers if `.kdbx` conversion errors mid-item.
    struct ZeroizeKdbxAttachments(Vec<(String, Zeroizing<Vec<u8>>)>);

    impl Drop for ZeroizeKdbxAttachments {
        /// Zeroizes every attachment filename and byte buffer remaining inside the guard on drop.
        ///
        /// # Arguments
        /// * None.
        ///
        /// # Returns
        /// * `()` after scrubbing attachment filenames and buffers.
        fn drop(&mut self) {
            for (name, bytes) in &mut self.0 {
                name.zeroize();
                bytes.zeroize();
            }
        }
    }

    /// Pre-validates regular non-symlink `.kdbx` archive and optional keyfile bounds plus outer
    /// `.kdbx` binary headers and `VariantDictionary` KDF cost ceilings before prompting for
    /// archive or vault credentials.
    ///
    /// # Arguments
    /// * `kdbx_path` - Filesystem path to the candidate `.kdbx` archive (`<= 256 MiB`).
    /// * `kdbx_keyfile` - Optional path to an external KeePass keyfile (`<= 256 MiB`).
    ///
    /// # Returns
    /// * `Ok(())` when file metadata and outer KDF safety bounds pass, or `Err(VaultError)`.
    pub(super) fn prevalidate_kdbx_files(
        kdbx_path: &Path,
        kdbx_keyfile: Option<&Path>,
    ) -> Result<(), VaultError> {
        if let Some(kf) = kdbx_keyfile {
            let pre = std::fs::symlink_metadata(kf)?;
            validate_file_metadata(&pre)?;
        }
        let source_bytes = read_bounded_file(kdbx_path)?;
        validate_kdbx_outer_header(source_bytes.as_slice())
    }

    /// Validates, opens, and converts a `.kdbx` v3.1 / v4.x database into prepared folders, entries, and summary metrics.
    ///
    /// # Arguments
    /// * `existing_folders` - Existing `(folder_id, name)` Personal Folders in the target vault.
    /// * `kdbx_path` - Filesystem path to the regular `.kdbx` archive (`<= 256 MiB`).
    /// * `kdbx_password` - Optional KDBX master password (`None` or `Some("")` for keyfile-only/empty-password databases).
    /// * `kdbx_keyfile` - Optional path to a regular KDBX keyfile (`<= 256 MiB`).
    /// * `options` - [`KdbxImportOptions`] controlling recycle-bin inclusion, folder creation, and dry-run mode.
    ///
    /// # Returns
    /// * `Ok(PreparedKdbxOutput)` containing planned folders, prepared records/attachments (empty on `dry_run`), and [`KdbxImportReport`], or `Err(VaultError)` on I/O, header KDF ceiling, or authentication failure.
    pub(super) fn prepare_import(
        existing_folders: &[(Uuid, String)],
        kdbx_path: &Path,
        kdbx_password: Option<&str>,
        kdbx_keyfile: Option<&Path>,
        options: KdbxImportOptions,
    ) -> Result<PreparedKdbxOutput, VaultError> {
        let keyfile_bytes = kdbx_keyfile.map(read_bounded_file).transpose()?;
        let source_bytes = read_bounded_file(kdbx_path)?;
        validate_kdbx_outer_header(source_bytes.as_slice())?;

        let supplied_password = kdbx_password.unwrap_or("");
        let opened = if !supplied_password.is_empty() {
            let mut key = DatabaseKey::new().with_password(supplied_password);
            if let Some(bytes) = &keyfile_bytes {
                key = key
                    .with_keyfile(&mut Cursor::new(bytes.as_slice()))
                    .map_err(|_| invalid_kdbx_credentials())?;
            }
            Database::open(&mut Cursor::new(source_bytes.as_slice()), key)
        } else if let Some(bytes) = &keyfile_bytes {
            let keyfile_only = DatabaseKey::new()
                .with_keyfile(&mut Cursor::new(bytes.as_slice()))
                .map_err(|_| invalid_kdbx_credentials())?;
            match Database::open(&mut Cursor::new(source_bytes.as_slice()), keyfile_only) {
                Ok(db) => Ok(db),
                Err(_) => {
                    let composite_empty = DatabaseKey::new()
                        .with_password("")
                        .with_keyfile(&mut Cursor::new(bytes.as_slice()))
                        .map_err(|_| invalid_kdbx_credentials())?;
                    Database::open(&mut Cursor::new(source_bytes.as_slice()), composite_empty)
                }
            }
        } else {
            Database::open(
                &mut Cursor::new(source_bytes.as_slice()),
                DatabaseKey::new().with_password(""),
            )
        };
        let db = opened.map_err(|_| invalid_kdbx_credentials())?;

        let recycle_bin = if db.meta.recyclebin_enabled == Some(false) {
            None
        } else {
            db.meta.recyclebin_uuid
        };
        let mut acc = ImportAccumulator {
            entries: crate::archive_worker::ZeroizePreparedGuard(Vec::new()),
            imported_items_count: 0,
            folders: FolderState::from_existing(existing_folders),
            options,
            report: KdbxImportReport::default(),
            total_attachment_bytes: 0,
            updated_at_unix: current_unix_time()?,
        };
        visit_group(&db.root(), "", true, false, 0, recycle_bin, &mut acc)?;
        drop(db);

        acc.report.imported_items = acc.imported_items_count;
        acc.report.created_folders = acc.folders.create.len();

        if options.dry_run {
            Ok((Vec::new(), Vec::new(), acc.report))
        } else {
            Ok((
                std::mem::take(&mut acc.folders.create),
                std::mem::take(&mut acc.entries.0),
                acc.report,
            ))
        }
    }

    /// Reads existing Personal Folders from `vault`, prepares the `.kdbx` import, and commits all
    /// folders and entries atomically when `options.dry_run` is `false`.
    ///
    /// # Arguments
    /// * `vault` - Unlocked mutable [`Vault`] receiving the imported folders, items, and attachments.
    /// * `kdbx_path` - Path to the `.kdbx` archive on disk.
    /// * `kdbx_password` - Optional `.kdbx` archive password.
    /// * `kdbx_keyfile` - Optional `.kdbx` keyfile path.
    /// * `options` - [`KdbxImportOptions`] controlling recycle-bin handling, group folders, and dry-run mode.
    ///
    /// # Returns
    /// * `Ok(KdbxImportReport)` summarizing imported or previewed counts, or `Err(VaultError)` on failure.
    pub(super) fn run_import(
        vault: &mut Vault,
        kdbx_path: &Path,
        kdbx_password: Option<&str>,
        kdbx_keyfile: Option<&Path>,
        options: KdbxImportOptions,
    ) -> Result<KdbxImportReport, VaultError> {
        let existing = ZeroizeKdbxFolders(
            vault
                .list_personal_folders()?
                .into_iter()
                .map(|folder| (folder.folder_id, folder.name.clone()))
                .collect::<Vec<_>>(),
        );
        let (created_raw, entries_raw, report) =
            prepare_import(&existing.0, kdbx_path, kdbx_password, kdbx_keyfile, options)?;
        let created_folders = ZeroizeKdbxFolders(created_raw);
        let entries = crate::archive_worker::ZeroizePreparedGuard(entries_raw);
        if !options.dry_run {
            vault.import_prepared_entries_with_folders(&created_folders.0, &entries.0)?;
        }
        Ok(report)
    }

    /// Constructs a descriptive non-session [`VaultError::Crypto`] for `.kdbx` credential or format errors
    /// so callers never misinterpret a wrong external archive password as a Coyote unlock failure.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * [`VaultError::Crypto`] describing `.kdbx` authentication or parsing failure.
    fn invalid_kdbx_credentials() -> VaultError {
        VaultError::Crypto(
            "KeePass (.kdbx) authentication or parsing failed — check the archive password and optional keyfile",
        )
    }

    /// Opens and reads a regular non-symlink file up to [`MAX_KDBX_BYTES`] (`256 MiB`) into a
    /// [`Zeroizing`] buffer while verifying Unix `(dev, ino)` consistency across `symlink_metadata` and `open`.
    ///
    /// # Arguments
    /// * `path` - Filesystem path to the `.kdbx` archive or keyfile.
    ///
    /// # Returns
    /// * `Ok(Zeroizing<Vec<u8>>)` containing the bounded file contents, or `Err(VaultError)` if empty, oversized, a symlink, or swapped mid-open.
    fn read_bounded_file(path: &Path) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        let pre_metadata = std::fs::symlink_metadata(path)?;
        validate_file_metadata(&pre_metadata)?;
        let file = File::open(path)?;
        let metadata = file.metadata()?;
        validate_file_metadata(&metadata)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if pre_metadata.dev() != metadata.dev() || pre_metadata.ino() != metadata.ino() {
                return Err(VaultError::Crypto("input file changed during open"));
            }
        }
        let capacity = usize::try_from(metadata.len())
            .map_err(|_| VaultError::Crypto("input file exceeds address space"))?
            .saturating_add(1);
        let mut bytes = Zeroizing::new(Vec::with_capacity(capacity));
        file.take(MAX_KDBX_BYTES + 1).read_to_end(&mut bytes)?;
        if bytes.is_empty() || bytes.len() as u64 > MAX_KDBX_BYTES {
            return Err(VaultError::Crypto(
                "KDBX input file is empty or exceeds the 256 MiB limit",
            ));
        }
        Ok(bytes)
    }

    /// Enforces that `metadata` describes a non-empty regular non-symlink file at most [`MAX_KDBX_BYTES`] long.
    ///
    /// # Arguments
    /// * `metadata` - Filesystem metadata captured via `symlink_metadata` or an open file handle.
    ///
    /// # Returns
    /// * `Ok(())` when valid, or `Err(VaultError::Crypto)` if a symlink, directory/special file, empty, or oversized.
    fn validate_file_metadata(metadata: &std::fs::Metadata) -> Result<(), VaultError> {
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(VaultError::Crypto(
                "KDBX input must be a regular non-symlink file",
            ));
        }
        if metadata.len() == 0 || metadata.len() > MAX_KDBX_BYTES {
            return Err(VaultError::Crypto(
                "KDBX input file is empty or exceeds the 256 MiB limit",
            ));
        }
        Ok(())
    }

    /// Decodes an exact 2-byte slice as a little-endian `u16`.
    ///
    /// # Arguments
    /// * `slice` - Candidate 2-byte slice.
    ///
    /// # Returns
    /// * `Some(u16)` when `slice.len() == 2`, or `None`.
    fn read_le_u16(slice: &[u8]) -> Option<u16> {
        let pair: [u8; 2] = slice.try_into().ok()?;
        Some(u16::from_le_bytes(pair))
    }

    /// Decodes an exact 4-byte slice as a little-endian `u32`.
    ///
    /// # Arguments
    /// * `slice` - Candidate 4-byte slice.
    ///
    /// # Returns
    /// * `Some(u32)` when `slice.len() == 4`, or `None`.
    fn read_le_u32(slice: &[u8]) -> Option<u32> {
        let quad: [u8; 4] = slice.try_into().ok()?;
        Some(u32::from_le_bytes(quad))
    }

    /// Decodes an exact 8-byte slice as a little-endian `u64`.
    ///
    /// # Arguments
    /// * `slice` - Candidate 8-byte slice.
    ///
    /// # Returns
    /// * `Some(u64)` when `slice.len() == 8`, or `None`.
    fn read_le_u64(slice: &[u8]) -> Option<u64> {
        let oct: [u8; 8] = slice.try_into().ok()?;
        Some(u64::from_le_bytes(oct))
    }

    /// Pre-parses and bounds-checks the unauthenticated outer `.kdbx` v3 or v4 binary header
    /// before passing bytes to `keepass::Database::open`.
    ///
    /// # Arguments
    /// * `bytes` - Raw `.kdbx` archive bytes read from disk.
    ///
    /// # Returns
    /// * `Ok(())` when magic bytes, major version (`3` or `4`), header field bounds, and KDF cost ceilings pass, or `Err(VaultError::Crypto)`.
    fn validate_kdbx_outer_header(bytes: &[u8]) -> Result<(), VaultError> {
        if bytes.len() < 12
            || bytes.get(..4) != Some(KDBX_SIG_PRIMARY.as_slice())
            || bytes.get(4..8) != Some(KDBX_SIG_SECONDARY.as_slice())
        {
            return Err(invalid_kdbx_credentials());
        }
        let major = bytes
            .get(10..12)
            .and_then(read_le_u16)
            .ok_or_else(invalid_kdbx_credentials)?;
        let mut cursor = 12usize;
        match major {
            3 => {
                let mut saw_rounds = false;
                for _ in 0..64 {
                    let field_id = *bytes
                        .get(cursor)
                        .ok_or(VaultError::Crypto("truncated KDBX v3 header"))?;
                    let len_end = cursor
                        .checked_add(3)
                        .ok_or(VaultError::Crypto("truncated KDBX v3 header"))?;
                    let field_len = usize::from(
                        bytes
                            .get(cursor.saturating_add(1)..len_end)
                            .and_then(read_le_u16)
                            .ok_or(VaultError::Crypto("truncated KDBX v3 header field length"))?,
                    );
                    let field_end = len_end
                        .checked_add(field_len)
                        .filter(|end| *end <= bytes.len())
                        .ok_or(VaultError::Crypto("truncated KDBX v3 header field payload"))?;
                    let payload = bytes
                        .get(len_end..field_end)
                        .ok_or(VaultError::Crypto("truncated KDBX v3 header field payload"))?;
                    cursor = field_end;
                    if field_id == 0 {
                        if !saw_rounds {
                            return Err(VaultError::Crypto(
                                "KDBX v3 header is missing transform rounds",
                            ));
                        }
                        return Ok(());
                    }
                    if field_id == 6 {
                        let rounds = read_le_u64(payload)
                            .ok_or(VaultError::Crypto("invalid KDBX v3 transform rounds field"))?;
                        if !(1..=MAX_KDBX_AES_ROUNDS).contains(&rounds) {
                            return Err(VaultError::Crypto(
                                "KDBX AES-KDF transform rounds exceed the safety ceiling",
                            ));
                        }
                        saw_rounds = true;
                    }
                }
                Err(VaultError::Crypto(
                    "KDBX v3 outer header exceeds field count limit",
                ))
            }
            4 => {
                let mut saw_kdf = false;
                for _ in 0..64 {
                    let field_id = *bytes
                        .get(cursor)
                        .ok_or(VaultError::Crypto("truncated KDBX v4 header"))?;
                    let len_end = cursor
                        .checked_add(5)
                        .ok_or(VaultError::Crypto("truncated KDBX v4 header"))?;
                    let raw_len = bytes
                        .get(cursor.saturating_add(1)..len_end)
                        .and_then(read_le_u32)
                        .ok_or(VaultError::Crypto("truncated KDBX v4 header field length"))?;
                    let field_len = usize::try_from(raw_len)
                        .map_err(|_| VaultError::Crypto("KDBX header field length overflow"))?;
                    if field_len > 1024 * 1024 {
                        return Err(VaultError::Crypto(
                            "KDBX outer header field exceeds 1 MiB safety limit",
                        ));
                    }
                    let field_end = len_end
                        .checked_add(field_len)
                        .filter(|end| *end <= bytes.len())
                        .ok_or(VaultError::Crypto("truncated KDBX v4 header field payload"))?;
                    let payload = bytes
                        .get(len_end..field_end)
                        .ok_or(VaultError::Crypto("truncated KDBX v4 header field payload"))?;
                    cursor = field_end;
                    if field_id == 0 {
                        if !saw_kdf {
                            return Err(VaultError::Crypto(
                                "KDBX v4 header is missing KDF parameters",
                            ));
                        }
                        return Ok(());
                    }
                    if field_id == 11 {
                        validate_kdbx4_kdf_parameters(payload)?;
                        saw_kdf = true;
                    }
                }
                Err(VaultError::Crypto(
                    "KDBX v4 outer header exceeds field count limit",
                ))
            }
            _ => Err(VaultError::Crypto("unsupported KDBX major format version")),
        }
    }

    /// Parses a KDBX v4 `VariantDictionary` KDF payload and enforces memory (`<= 1 GiB`),
    /// iterations (`<= 64`), parallelism (`<= 64`), combined Argon2 work-factor, and AES-KDF round ceilings.
    ///
    /// # Arguments
    /// * `dict` - Raw KDBX v4 outer-header field `11` (`VariantDictionary`) byte slice.
    ///
    /// # Returns
    /// * `Ok(())` when the KDF algorithm UUID is recognized and all cost parameters sit within DoS ceilings, or `Err(VaultError::Crypto)`.
    fn validate_kdbx4_kdf_parameters(dict: &[u8]) -> Result<(), VaultError> {
        let version = dict
            .get(..2)
            .and_then(read_le_u16)
            .ok_or(VaultError::Crypto(
                "truncated KDBX v4 KDF VariantDictionary",
            ))?;
        if dict.len() < 3 || (version & 0xFF00) != 0x0100 {
            return Err(VaultError::Crypto(
                "unsupported KDBX VariantDictionary version",
            ));
        }
        let mut cursor = 2usize;
        let mut seen_keys = std::collections::BTreeSet::<&str>::new();
        let mut kdf_uuid: Option<[u8; 16]> = None;
        let mut argon_memory: Option<u64> = None;
        let mut argon_iterations: Option<u64> = None;
        let mut argon_parallelism: Option<u64> = None;
        let mut aes_rounds: Option<u64> = None;

        for _ in 0..32 {
            let value_type = *dict.get(cursor).ok_or(VaultError::Crypto(
                "unterminated KDBX KDF VariantDictionary",
            ))?;
            cursor = cursor.saturating_add(1);
            if value_type == 0 {
                if cursor != dict.len() {
                    return Err(VaultError::Crypto(
                        "trailing bytes after KDBX KDF VariantDictionary terminator",
                    ));
                }
                let uuid =
                    kdf_uuid.ok_or(VaultError::Crypto("KDBX KDF parameters missing UUID"))?;
                if uuid == KDF_UUID_ARGON2D || uuid == KDF_UUID_ARGON2ID {
                    let memory = argon_memory.ok_or(VaultError::Crypto(
                        "KDBX Argon2 parameters missing memory cost",
                    ))?;
                    let iterations = argon_iterations.ok_or(VaultError::Crypto(
                        "KDBX Argon2 parameters missing iteration count",
                    ))?;
                    let parallelism = argon_parallelism.ok_or(VaultError::Crypto(
                        "KDBX Argon2 parameters missing parallelism",
                    ))?;
                    if !(8_192..=MAX_KDBX_ARGON2_MEMORY_BYTES).contains(&memory)
                        || !(1..=MAX_KDBX_ARGON2_ITERATIONS).contains(&iterations)
                        || !(1..=MAX_KDBX_ARGON2_PARALLELISM).contains(&parallelism)
                        || (memory / 1024).saturating_mul(iterations)
                            > MAX_KDBX_ARGON2_WORK_FACTOR_KIB
                    {
                        return Err(VaultError::Crypto(
                            "KDBX Argon2 parameters exceed safe DoS ceilings",
                        ));
                    }
                    return Ok(());
                } else if uuid == KDF_UUID_AES || uuid == KDF_UUID_AES_KDBX41 {
                    let rounds = aes_rounds
                        .ok_or(VaultError::Crypto("KDBX AES-KDF parameters missing rounds"))?;
                    if !(1..=MAX_KDBX_AES_ROUNDS).contains(&rounds) {
                        return Err(VaultError::Crypto(
                            "KDBX AES-KDF rounds exceed the safety ceiling",
                        ));
                    }
                    return Ok(());
                } else {
                    return Err(VaultError::Crypto("unsupported KDBX KDF algorithm"));
                }
            }

            let key_len_end = cursor
                .checked_add(4)
                .ok_or(VaultError::Crypto("truncated VariantDictionary key length"))?;
            let key_len = usize::try_from(
                dict.get(cursor..key_len_end)
                    .and_then(read_le_u32)
                    .ok_or(VaultError::Crypto("truncated VariantDictionary key length"))?,
            )
            .map_err(|_| VaultError::Crypto("VariantDictionary key length overflow"))?;
            let key_end = key_len_end
                .checked_add(key_len)
                .filter(|end| *end <= dict.len())
                .ok_or(VaultError::Crypto("truncated VariantDictionary key"))?;
            let key = std::str::from_utf8(
                dict.get(key_len_end..key_end)
                    .ok_or(VaultError::Crypto("truncated VariantDictionary key"))?,
            )
            .map_err(|_| VaultError::Crypto("invalid UTF-8 in VariantDictionary key"))?;

            if !seen_keys.insert(key) {
                return Err(VaultError::Crypto(
                    "duplicate key in KDBX KDF VariantDictionary",
                ));
            }

            let val_len_end = key_end.checked_add(4).ok_or(VaultError::Crypto(
                "truncated VariantDictionary value length",
            ))?;
            let val_len =
                usize::try_from(dict.get(key_end..val_len_end).and_then(read_le_u32).ok_or(
                    VaultError::Crypto("truncated VariantDictionary value length"),
                )?)
                .map_err(|_| VaultError::Crypto("VariantDictionary value length overflow"))?;
            let val_end = val_len_end
                .checked_add(val_len)
                .filter(|end| *end <= dict.len())
                .ok_or(VaultError::Crypto("truncated VariantDictionary value"))?;
            let val = dict
                .get(val_len_end..val_end)
                .ok_or(VaultError::Crypto("truncated VariantDictionary value"))?;
            cursor = val_end;

            match key {
                "$UUID" => {
                    if value_type != 0x42 || val.len() != 16 {
                        return Err(VaultError::Crypto("invalid KDBX KDF UUID parameter"));
                    }
                    kdf_uuid = Some(
                        <[u8; 16]>::try_from(val)
                            .map_err(|_| VaultError::Crypto("invalid KDBX KDF UUID parameter"))?,
                    );
                }
                "M" => {
                    if !matches!(value_type, 0x05 | 0x0D) {
                        return Err(VaultError::Crypto(
                            "invalid KDBX Argon2 memory parameter type",
                        ));
                    }
                    argon_memory = Some(read_le_u64(val).ok_or(VaultError::Crypto(
                        "invalid KDBX Argon2 memory parameter length",
                    ))?);
                }
                "I" => {
                    if !matches!(value_type, 0x05 | 0x0D) {
                        return Err(VaultError::Crypto(
                            "invalid KDBX Argon2 iterations parameter type",
                        ));
                    }
                    argon_iterations = Some(read_le_u64(val).ok_or(VaultError::Crypto(
                        "invalid KDBX Argon2 iterations parameter length",
                    ))?);
                }
                "P" => {
                    argon_parallelism = Some(match value_type {
                        0x04 | 0x0C => u64::from(read_le_u32(val).ok_or(VaultError::Crypto(
                            "invalid KDBX Argon2 parallelism parameter length",
                        ))?),
                        0x05 | 0x0D => read_le_u64(val).ok_or(VaultError::Crypto(
                            "invalid KDBX Argon2 parallelism parameter length",
                        ))?,
                        _ => {
                            return Err(VaultError::Crypto(
                                "invalid KDBX Argon2 parallelism parameter type",
                            ));
                        }
                    });
                }
                "R" => {
                    if !matches!(value_type, 0x05 | 0x0D) {
                        return Err(VaultError::Crypto(
                            "invalid KDBX AES-KDF rounds parameter type",
                        ));
                    }
                    aes_rounds = Some(read_le_u64(val).ok_or(VaultError::Crypto(
                        "invalid KDBX AES-KDF rounds parameter length",
                    ))?);
                }
                _ => {}
            }
        }
        Err(VaultError::Crypto(
            "KDBX KDF VariantDictionary exceeds entry count limit",
        ))
    }

    /// Captures the current system wall-clock time as Unix seconds for imported item timestamps.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * `Ok(i64)` Unix timestamp in seconds, or `Err(VaultError::Crypto)` if the system clock precedes the Unix epoch or overflows `i64`.
    fn current_unix_time() -> Result<i64, VaultError> {
        let seconds = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| VaultError::Crypto("system clock is before the Unix epoch"))?
            .as_secs();
        i64::try_from(seconds).map_err(|_| VaultError::Crypto("system timestamp overflow"))
    }

    /// Recursively counts entries under a skipped KeePass recycle-bin subtree while enforcing [`MAX_KDBX_GROUP_DEPTH`].
    ///
    /// # Arguments
    /// * `group` - KeePass group subtree being tallied.
    /// * `depth` - Current 0-based group recursion depth.
    ///
    /// # Returns
    /// * `Ok(usize)` total entry count inside `group` and its descendants, or `Err(VaultError::Crypto)` if `depth` exceeds 64.
    fn count_entries(group: &keepass::db::GroupRef<'_>, depth: usize) -> Result<usize, VaultError> {
        if depth > MAX_KDBX_GROUP_DEPTH {
            return Err(VaultError::Crypto(
                "KDBX group hierarchy exceeds maximum nesting depth",
            ));
        }
        let mut total = group.entries().count();
        for child in group.groups() {
            total = total.saturating_add(count_entries(&child, depth.saturating_add(1))?);
        }
        Ok(total)
    }

    /// Walks a KeePass group hierarchy depth-first, planning Personal Folders, mapping entries into
    /// validated [`VaultRecord`]s, and extracting bounded attachments into `acc`.
    ///
    /// # Arguments
    /// * `group` - Current KeePass group node.
    /// * `parent_path` - Slash-separated sanitized ancestor group path.
    /// * `is_root` - `true` for the top-level database root group (whose name is omitted from folder paths).
    /// * `in_recycle_bin` - `true` when an ancestor group matched the database recycle-bin UUID.
    /// * `depth` - Current recursion depth checked against [`MAX_KDBX_GROUP_DEPTH`] (`64`).
    /// * `recycle_bin` - Optional UUID of the database's configured recycle-bin group.
    /// * `acc` - Mutable [`ImportAccumulator`] collecting folders, prepared entries, attachments, and report counts.
    ///
    /// # Returns
    /// * `Ok(())` when the subtree is converted within all depth, item (`131,072`), and attachment (`256 MiB`) limits, or `Err(VaultError)`.
    fn visit_group(
        group: &keepass::db::GroupRef<'_>,
        parent_path: &str,
        is_root: bool,
        in_recycle_bin: bool,
        depth: usize,
        recycle_bin: Option<Uuid>,
        acc: &mut ImportAccumulator,
    ) -> Result<(), VaultError> {
        if depth > MAX_KDBX_GROUP_DEPTH {
            return Err(VaultError::Crypto(
                "KDBX group hierarchy exceeds maximum nesting depth",
            ));
        }
        let is_recycle_group = in_recycle_bin || recycle_bin == Some(group.id().uuid());
        if is_recycle_group && !acc.options.include_recycle_bin {
            acc.report.skipped_recycle_bin = acc
                .report
                .skipped_recycle_bin
                .saturating_add(count_entries(group, depth)?);
            return Ok(());
        }

        let group_name = sanitize_single_line(&group.name);
        let group_path = if is_root || is_recycle_group {
            String::new()
        } else if parent_path.is_empty() {
            group_name
        } else if group_name.is_empty() {
            parent_path.to_owned()
        } else {
            format!("{parent_path} / {group_name}")
        };

        let has_direct_entries = group.entries().next().is_some();
        let target_folder_id = if !is_recycle_group
            && acc.options.create_group_folders
            && !group_path.is_empty()
            && has_direct_entries
        {
            let resolved = acc.folders.resolve_or_plan(&group_path)?;
            if acc.options.dry_run { None } else { resolved }
        } else {
            None
        };

        let prefix_title_with_group =
            !is_recycle_group && !acc.options.create_group_folders && !group_path.is_empty();

        for entry in group.entries() {
            if acc.imported_items_count >= MAX_KDBX_ENTRIES {
                return Err(VaultError::Crypto(
                    "KDBX database exceeds maximum importable entry count (131,072)",
                ));
            }
            let mut record = map_entry(
                &entry,
                if prefix_title_with_group {
                    &group_path
                } else {
                    ""
                },
                target_folder_id,
                is_recycle_group,
                acc.updated_at_unix,
                &mut acc.report.truncated_fields,
            )?;
            record.validate_real_payload()?;
            if is_recycle_group {
                acc.report.trashed_items = acc.report.trashed_items.saturating_add(1);
            }
            let mut entry_attachments = ZeroizeKdbxAttachments(Vec::new());
            let mut entry_attachment_count = 0usize;
            for (name, attachment) in entry.attachments_named() {
                let bytes = attachment.data.get().as_slice();
                if bytes.len() > MAX_FILE_BYTES {
                    acc.report.skipped_oversized_attachments =
                        acc.report.skipped_oversized_attachments.saturating_add(1);
                } else if entry_attachment_count >= MAX_ATTACHMENTS_PER_ITEM {
                    acc.report.skipped_excess_attachments =
                        acc.report.skipped_excess_attachments.saturating_add(1);
                } else {
                    let next_total = acc
                        .total_attachment_bytes
                        .checked_add(bytes.len())
                        .filter(|total| *total <= MAX_KDBX_TOTAL_ATTACHMENT_BYTES)
                        .ok_or(VaultError::Crypto(
                            "KDBX attachments exceed the 256 MiB single-import safety limit",
                        ))?;
                    acc.total_attachment_bytes = next_total;
                    entry_attachment_count = entry_attachment_count.saturating_add(1);
                    if !acc.options.dry_run {
                        entry_attachments.0.push((
                            sanitize_imported_filename(name),
                            Zeroizing::new(bytes.to_vec()),
                        ));
                    }
                    acc.report.imported_attachments =
                        acc.report.imported_attachments.saturating_add(1);
                }
            }
            // Promote standalone Coyote-exported file entries back to Secure Notes when they carry
            // attachments and no credentials.
            if record.item_type == ItemType::Login
                && record.username.is_empty()
                && record.password.is_empty()
                && record.url.is_none()
                && record.totp.is_none()
                && entry_attachment_count > 0
            {
                record.item_type = ItemType::SecureNote;
            }
            acc.imported_items_count = acc.imported_items_count.saturating_add(1);
            if !acc.options.dry_run {
                acc.entries.0.push((
                    Uuid::new_v4(),
                    record,
                    std::mem::take(&mut entry_attachments.0),
                ));
            }
        }

        for child in group.groups() {
            visit_group(
                &child,
                &group_path,
                false,
                is_recycle_group,
                depth.saturating_add(1),
                recycle_bin,
                acc,
            )?;
        }
        Ok(())
    }

    /// Extracts and validates an `otpauth://` or Base32 TOTP configuration from KeePassXC (`otp`,
    /// `TOTP Seed` + `TOTP Settings`) or KeePass 2 (`TimeOtp-*`) entry attributes.
    ///
    /// # Arguments
    /// * `entry` - KeePass entry whose custom string fields are inspected.
    ///
    /// # Returns
    /// * `(Option<String>, Vec<&'static str>)` pairing any validated TOTP URI/secret with the list of consumed attribute keys.
    fn extract_totp(entry: &keepass::db::Entry) -> (Option<String>, Vec<&'static str>) {
        if let Some(value) = entry.get("otp") {
            let candidate = sanitize_single_line(value);
            if TotpConfig::parse(&candidate).is_ok() {
                return (Some(candidate), vec!["otp"]);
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
            return if has_min_base32_entropy && TotpConfig::parse(seed.as_str()).is_ok() {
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
        if TotpConfig::parse(&candidate).is_ok() {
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

    /// Replaces control and Unicode bidi-override characters with ASCII spaces and trims outer whitespace.
    ///
    /// # Arguments
    /// * `raw` - Untrusted single-line string from a `.kdbx` field.
    ///
    /// # Returns
    /// * Sanitized, trimmed single-line `String`.
    fn sanitize_single_line(raw: &str) -> String {
        raw.chars()
            .map(|character| {
                if character.is_control() || is_bidi_control(character) {
                    ' '
                } else {
                    character
                }
            })
            .collect::<String>()
            .trim()
            .to_owned()
    }

    /// Replaces control and Unicode bidi-override characters in a username with spaces without trimming intentional edges.
    ///
    /// # Arguments
    /// * `raw` - Raw KeePass `UserName` field string.
    ///
    /// # Returns
    /// * Sanitized username `String`.
    fn sanitize_username(raw: &str) -> String {
        raw.chars()
            .map(|character| {
                if character.is_control() || is_bidi_control(character) {
                    ' '
                } else {
                    character
                }
            })
            .collect()
    }

    /// Normalizes CRLF/CR line endings to `\n`, replaces other control/bidi characters (including tabs)
    /// with spaces, caps output at `max_chars` scalar values, and trims outer whitespace.
    ///
    /// # Arguments
    /// * `raw` - Multiline text (such as an OpenSSH key or API scope) to sanitize.
    /// * `max_chars` - Maximum Unicode scalar count retained.
    ///
    /// # Returns
    /// * Normalized multiline `String`.
    fn sanitize_multiline_no_tabs(raw: &str, max_chars: usize) -> String {
        let mut out = String::with_capacity(raw.len().min(max_chars.saturating_mul(4)));
        let mut chars = raw.chars().peekable();
        let mut count = 0usize;
        while let Some(character) = chars.next() {
            if count >= max_chars {
                break;
            }
            match character {
                '\r' => {
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                    out.push('\n');
                }
                '\n' => out.push('\n'),
                other if other.is_control() || is_bidi_control(other) => out.push(' '),
                other => out.push(other),
            }
            count += 1;
        }
        out.trim().to_owned()
    }

    /// Appends normalized multiline notes text into `out`, preserving `\n` and `\t` while scrubbing
    /// CRLF and other control or bidi characters.
    ///
    /// # Arguments
    /// * `raw` - Source multiline note string.
    /// * `out` - Destination buffer (typically wrapped in [`Zeroizing`]) receiving sanitized characters.
    ///
    /// # Returns
    /// * `()` after appending sanitized text to `out`.
    fn normalize_notes_multiline(raw: &str, out: &mut String) {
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
                character if character.is_control() || is_bidi_control(character) => {
                    out.push(' ');
                }
                character => out.push(character),
            }
        }
    }

    /// Truncates `value` to at most `max_chars` Unicode scalar values, incrementing `truncated_fields` when clamped.
    ///
    /// # Arguments
    /// * `value` - Sanitized string to bound.
    /// * `max_chars` - Maximum allowed character count.
    /// * `truncated_fields` - Report counter incremented if `value` exceeded `max_chars`.
    ///
    /// # Returns
    /// * Original or truncated `String`.
    fn clamp_chars(value: String, max_chars: usize, truncated_fields: &mut usize) -> String {
        if value.chars().count() <= max_chars {
            value
        } else {
            *truncated_fields = truncated_fields.saturating_add(1);
            value.chars().take(max_chars).collect()
        }
    }

    /// Clamps a password string on a valid UTF-8 boundary to `MAX_ITEM_PASSWORD_BYTES`, incrementing `truncated_fields` if truncated.
    ///
    /// # Arguments
    /// * `raw` - Raw password string from a KeePass entry.
    /// * `truncated_fields` - Report counter incremented if `raw.len()` exceeds `MAX_ITEM_PASSWORD_BYTES`.
    ///
    /// # Returns
    /// * Bounded UTF-8 password `String`.
    fn clamp_password(raw: &str, truncated_fields: &mut usize) -> String {
        if raw.len() <= MAX_ITEM_PASSWORD_BYTES {
            return raw.to_owned();
        }
        *truncated_fields = truncated_fields.saturating_add(1);
        let mut end = MAX_ITEM_PASSWORD_BYTES;
        while end > 0 && !raw.is_char_boundary(end) {
            end -= 1;
        }
        raw.get(..end).unwrap_or_default().to_owned()
    }

    /// Reads, sanitizes, and clamps an optional single-line custom string attribute from `entry`.
    ///
    /// # Arguments
    /// * `entry` - KeePass entry to read `key` from.
    /// * `key` - Attribute key name.
    /// * `max_chars` - Maximum character length before truncation.
    /// * `truncated_fields` - Counter incremented when truncation occurs.
    ///
    /// # Returns
    /// * `Some(String)` when present and non-empty after sanitization, or `None`.
    fn optional_clamped(
        entry: &keepass::db::Entry,
        key: &str,
        max_chars: usize,
        truncated_fields: &mut usize,
    ) -> Option<String> {
        let cleaned = sanitize_single_line(entry.get(key)?);
        if cleaned.is_empty() {
            None
        } else {
            Some(clamp_chars(cleaned, max_chars, truncated_fields))
        }
    }

    /// Parses `"MM/YY"`, `"MM/YYYY"`, `"YYYY-MM"`, or `"YYYY/MM"` payment card expiry strings into `(month, year)`.
    ///
    /// # Arguments
    /// * `raw` - Optional raw expiry attribute value.
    ///
    /// # Returns
    /// * `(Some(month), Some(year))` when within `1..=12` and `2000..=2200`, or `(None, None)`.
    fn parse_card_expiry(raw: Option<&str>) -> (Option<u8>, Option<u16>) {
        let Some(raw) = raw else {
            return (None, None);
        };
        let parts = raw
            .trim()
            .split(['/', '-'])
            .map(str::trim)
            .collect::<Vec<_>>();
        let (Some(&first), Some(&second)) = (parts.first(), parts.get(1)) else {
            return (None, None);
        };
        if let (Ok(month), Ok(year)) = (first.parse::<u8>(), second.parse::<u16>()) {
            let full_year = if year < 100 {
                2000u16.saturating_add(year)
            } else {
                year
            };
            if (1..=12).contains(&month) && (2000..=2200).contains(&full_year) {
                return (Some(month), Some(full_year));
            }
        }
        if let (Ok(year), Ok(month)) = (first.parse::<u16>(), second.parse::<u8>())
            && (1..=12).contains(&month)
            && (2000..=2200).contains(&year)
        {
            return (Some(month), Some(year));
        }
        (None, None)
    }

    /// Extracts deduplicated sanitized tags (up to `MAX_TAGS_PER_ITEM`) and detects `"favorite"` tag markers.
    ///
    /// # Arguments
    /// * `entry` - KeePass entry whose `tags` list (semicolon or comma separated) is parsed.
    ///
    /// # Returns
    /// * `(tags, is_favorite)` tuple.
    fn extract_tags_and_favorite(entry: &keepass::db::Entry) -> (Vec<String>, bool) {
        let mut tags = Vec::new();
        let mut favorite = false;
        for raw_tag in &entry.tags {
            for piece in raw_tag.split([';', ',']) {
                let cleaned = sanitize_single_line(piece.trim_start_matches('#'));
                if cleaned.is_empty() {
                    continue;
                }
                if cleaned.eq_ignore_ascii_case("favorite") {
                    favorite = true;
                    continue;
                }
                let clamped: String = cleaned.chars().take(64).collect();
                if !clamped.is_empty()
                    && tags.len() < MAX_TAGS_PER_ITEM
                    && !tags
                        .iter()
                        .any(|existing: &String| existing.eq_ignore_ascii_case(&clamped))
                {
                    tags.push(clamped);
                }
            }
        }
        (tags, favorite)
    }

    /// Extracts up to `MAX_PASSWORD_HISTORY` distinct non-empty historical passwords from `entry.history`.
    ///
    /// # Arguments
    /// * `entry` - KeePass entry whose embedded history snapshots are inspected.
    /// * `current_password` - Active entry password excluded from historical duplicates.
    /// * `fallback_unix` - Unix timestamp assigned to imported history records.
    ///
    /// # Returns
    /// * Normalized `Vec<PasswordHistoryEntry>`.
    fn extract_password_history(
        entry: &keepass::db::Entry,
        current_password: &str,
        fallback_unix: i64,
    ) -> Vec<PasswordHistoryEntry> {
        let Some(history) = &entry.history else {
            return Vec::new();
        };
        let mut entries = Vec::new();
        for past in history.get_entries() {
            let Some(past_pw) = past.get_password() else {
                continue;
            };
            if past_pw.is_empty()
                || past_pw == current_password
                || past_pw.len() > MAX_ITEM_PASSWORD_BYTES
            {
                continue;
            }
            entries.push(PasswordHistoryEntry {
                password: past_pw.to_owned(),
                replaced_at_unix: fallback_unix,
                replaced_hlc: HlcTimestamp::default(),
            });
            if entries.len() >= MAX_PASSWORD_HISTORY {
                break;
            }
        }
        normalize_password_history(entries)
    }

    /// Maps a single KeePass [`keepass::db::Entry`] (including Coyote round-trip `CoyoteType` metadata,
    /// TOTP attributes, protected/unprotected custom fields, tags, and history) into a [`VaultRecord`].
    ///
    /// # Arguments
    /// * `entry` - Source KeePass entry to convert.
    /// * `group_prefix` - Optional group path prepended to `title` when `create_group_folders` is disabled.
    /// * `personal_folder_id` - Optional target Personal Folder UUID.
    /// * `in_recycle_bin` - Whether the entry resides inside the recycle bin (marking `trashed_at_unix`).
    /// * `updated_at_unix` - Import timestamp assigned to `updated_at_unix` (and `trashed_at_unix` when trashed).
    /// * `truncated_fields` - Mutable counter incremented whenever a field or custom-field list is clamped.
    ///
    /// # Returns
    /// * `Ok(VaultRecord)` constructed as `RecordKind::Real` ready for `validate_real_payload()`, or `Err(VaultError::Crypto)` if protected custom fields exceed `32`.
    fn map_entry(
        entry: &keepass::db::Entry,
        group_prefix: &str,
        personal_folder_id: Option<Uuid>,
        in_recycle_bin: bool,
        updated_at_unix: i64,
        truncated_fields: &mut usize,
    ) -> Result<VaultRecord, VaultError> {
        let base_title = sanitize_single_line(entry.get_title().unwrap_or(""));
        let base_title = if base_title.is_empty() {
            "Untitled".to_owned()
        } else {
            base_title
        };
        let title = clamp_chars(
            if group_prefix.is_empty() {
                base_title
            } else {
                format!("{group_prefix} / {base_title}")
            },
            MAX_ITEM_TITLE_CHARS,
            truncated_fields,
        );
        let url = entry
            .get_url()
            .map(sanitize_single_line)
            .filter(|url| !url.is_empty())
            .map(|url| clamp_chars(url, MAX_ITEM_URL_CHARS, truncated_fields));
        let username = clamp_chars(
            sanitize_username(entry.get_username().unwrap_or("")),
            MAX_ITEM_USERNAME_CHARS,
            truncated_fields,
        );
        let mut password = clamp_password(entry.get_password().unwrap_or(""), truncated_fields);
        let (mut totp, mut consumed_fields) = extract_totp(entry);
        let (tags, favorite) = extract_tags_and_favorite(entry);
        let password_history = extract_password_history(entry, &password, updated_at_unix);

        let coyote_type = entry
            .get("CoyoteType")
            .map(sanitize_single_line)
            .unwrap_or_default();
        let mut item_type = ItemType::Login;
        let mut details = None;

        match coyote_type.as_str() {
            "secure_note" => {
                consumed_fields.push("CoyoteType");
                item_type = ItemType::SecureNote;
            }
            "payment_card" => {
                let (expiry_month, expiry_year) = parse_card_expiry(entry.get("Expiry"));
                for key in [
                    "CoyoteType",
                    "Cardholder Name",
                    "Card Brand",
                    "Card Number",
                    "Expiry",
                    "CVV",
                    "PIN",
                    "Billing ZIP",
                ] {
                    consumed_fields.push(key);
                }
                item_type = ItemType::PaymentCard;
                details = Some(ItemDetails::PaymentCard(CardDetails {
                    cardholder_name: clamp_chars(
                        sanitize_single_line(entry.get("Cardholder Name").unwrap_or("")),
                        256,
                        truncated_fields,
                    ),
                    brand: optional_clamped(entry, "Card Brand", 64, truncated_fields),
                    card_number: clamp_chars(
                        sanitize_single_line(entry.get("Card Number").unwrap_or("")),
                        64,
                        truncated_fields,
                    ),
                    expiry_month,
                    expiry_year,
                    cvv: optional_clamped(entry, "CVV", 16, truncated_fields),
                    pin: optional_clamped(entry, "PIN", 32, truncated_fields),
                    billing_zip: optional_clamped(entry, "Billing ZIP", 32, truncated_fields),
                }));
            }
            "identity" => {
                for key in [
                    "CoyoteType",
                    "Full Name",
                    "Email",
                    "Phone",
                    "Company",
                    "Address Line 1",
                    "Address Line 2",
                    "City",
                    "State / Region",
                    "Postal Code",
                    "Country",
                    "ID Number",
                ] {
                    consumed_fields.push(key);
                }
                item_type = ItemType::Identity;
                details = Some(ItemDetails::Identity(IdentityDetails {
                    full_name: clamp_chars(
                        sanitize_single_line(entry.get("Full Name").unwrap_or("")),
                        256,
                        truncated_fields,
                    ),
                    email: optional_clamped(entry, "Email", 320, truncated_fields),
                    phone: optional_clamped(entry, "Phone", 64, truncated_fields),
                    company: optional_clamped(entry, "Company", 256, truncated_fields),
                    address_line1: optional_clamped(entry, "Address Line 1", 512, truncated_fields),
                    address_line2: optional_clamped(entry, "Address Line 2", 512, truncated_fields),
                    city: optional_clamped(entry, "City", 128, truncated_fields),
                    state_or_region: optional_clamped(
                        entry,
                        "State / Region",
                        128,
                        truncated_fields,
                    ),
                    postal_code: optional_clamped(entry, "Postal Code", 32, truncated_fields),
                    country: optional_clamped(entry, "Country", 128, truncated_fields),
                    id_number: optional_clamped(entry, "ID Number", 128, truncated_fields),
                }));
            }
            "ssh_key" => {
                for key in [
                    "CoyoteType",
                    "Public Key",
                    "Private Key",
                    "Fingerprint",
                    "Key Type",
                ] {
                    consumed_fields.push(key);
                }
                let pub_raw =
                    sanitize_multiline_no_tabs(entry.get("Public Key").unwrap_or(""), 32_768);
                let priv_raw =
                    sanitize_multiline_no_tabs(entry.get("Private Key").unwrap_or(""), 131_072);
                let inspected = inspect_openssh_key(
                    (!pub_raw.is_empty()).then_some(pub_raw.as_str()),
                    (!priv_raw.is_empty()).then_some(priv_raw.as_str()),
                )
                .ok();
                item_type = ItemType::SshKey;
                details = Some(ItemDetails::SshKey(SshKeyDetails {
                    public_key: inspected
                        .as_ref()
                        .map(|meta| sanitize_multiline_no_tabs(&meta.public_key, 32_768))
                        .unwrap_or(pub_raw),
                    private_key: priv_raw,
                    fingerprint: optional_clamped(entry, "Fingerprint", 256, truncated_fields)
                        .or_else(|| {
                            inspected
                                .as_ref()
                                .map(|meta| sanitize_single_line(&meta.fingerprint))
                                .filter(|fp| !fp.is_empty())
                        }),
                    key_type: optional_clamped(entry, "Key Type", 64, truncated_fields).or_else(
                        || {
                            inspected
                                .as_ref()
                                .map(|meta| sanitize_single_line(&meta.key_type))
                                .filter(|kt| !kt.is_empty())
                        },
                    ),
                    ssh_agent_enabled: false,
                }));
            }
            "api_credential" => {
                for key in ["CoyoteType", "Access Key ID", "Scope"] {
                    consumed_fields.push(key);
                }
                let scope = entry
                    .get("Scope")
                    .map(|raw| sanitize_multiline_no_tabs(raw, 1024))
                    .filter(|s| !s.is_empty());
                item_type = ItemType::ApiCredential;
                details = Some(ItemDetails::ApiCredential(ApiCredentialDetails {
                    access_key_id: clamp_chars(
                        sanitize_single_line(entry.get("Access Key ID").unwrap_or(&username)),
                        512,
                        truncated_fields,
                    ),
                    scope,
                    expires_at_unix: None,
                }));
            }
            _ => {}
        }

        let base_notes = entry.get(keepass::db::fields::NOTES).unwrap_or("").trim();
        let mut notes = Zeroizing::new(String::with_capacity(base_notes.len()));
        normalize_notes_multiline(base_notes, &mut notes);

        let mut raw_custom: Vec<(&String, &KpValue<String>)> = entry
            .fields
            .iter()
            .filter(|(key, _)| {
                let key_str = key.as_str();
                !consumed_fields.contains(&key_str)
                    && ![
                        keepass::db::fields::TITLE,
                        keepass::db::fields::USERNAME,
                        keepass::db::fields::PASSWORD,
                        keepass::db::fields::URL,
                        keepass::db::fields::NOTES,
                    ]
                    .contains(&key_str)
            })
            .collect();
        raw_custom.sort_by(|left, right| {
            let left_unprotected = matches!(left.1, KpValue::Unprotected(_));
            let right_unprotected = matches!(right.1, KpValue::Unprotected(_));
            left_unprotected
                .cmp(&right_unprotected)
                .then_with(|| left.0.cmp(right.0))
        });

        let mut custom_fields = Vec::new();
        for (raw_key, kp_value) in raw_custom {
            let (raw_val, is_protected) = match kp_value {
                KpValue::Protected(sec) => (sec.expose_secret().as_str(), true),
                KpValue::Unprotected(text) => (text.as_str(), false),
            };
            if raw_val.trim().is_empty() {
                continue;
            }
            let label = {
                let cleaned = sanitize_single_line(raw_key);
                if cleaned.is_empty() {
                    "Field".to_owned()
                } else {
                    clamp_chars(cleaned, 128, truncated_fields)
                }
            };
            let mut single_line_val =
                clamp_chars(sanitize_single_line(raw_val), 16_384, truncated_fields);
            if is_protected {
                if custom_fields.len() >= MAX_CUSTOM_FIELDS {
                    single_line_val.zeroize();
                    password.zeroize();
                    totp.zeroize();
                    return Err(VaultError::Crypto(
                        "KDBX entry exceeds maximum custom field limit (32)",
                    ));
                }
                if raw_val.contains('\n') {
                    *truncated_fields = truncated_fields.saturating_add(1);
                }
                custom_fields.push(CustomField {
                    label,
                    kind: CustomFieldKind::Hidden,
                    value: single_line_val,
                });
            } else if custom_fields.len() < MAX_CUSTOM_FIELDS && !raw_val.contains('\n') {
                custom_fields.push(CustomField {
                    label,
                    kind: CustomFieldKind::Text,
                    value: single_line_val,
                });
            } else {
                *truncated_fields = truncated_fields.saturating_add(1);
                if !notes.is_empty() {
                    notes.push_str("\n\n");
                }
                notes.push_str(&label);
                notes.push_str(": ");
                normalize_notes_multiline(raw_val, &mut notes);
            }
        }

        if notes.chars().count() > MAX_ITEM_NOTES_CHARS {
            *truncated_fields = truncated_fields.saturating_add(1);
        }
        let notes_opt = if notes.is_empty() {
            None
        } else if notes.chars().count() <= MAX_ITEM_NOTES_CHARS {
            Some(std::mem::take(&mut *notes))
        } else {
            Some(notes.chars().take(MAX_ITEM_NOTES_CHARS).collect())
        };

        Ok(VaultRecord {
            kind: RecordKind::Real,
            revision: 1,
            title,
            username,
            password,
            item_type,
            totp,
            details,
            custom_fields,
            password_history,
            history_cleared_hlc: HlcTimestamp::default(),
            url,
            notes: notes_opt,
            updated_at_unix,
            folder_id: None,
            favorite,
            personal_folder_id,
            tags,
            trashed_at_unix: in_recycle_bin.then_some(updated_at_unix),
            require_step_up: false,
            hlc: HlcTimestamp::default(),
            clocks: None,
            shared_folder: None,
            file: None,
            integration_settings: None,
            emergency_policy: None,
            guardian_pass: None,
            passkey: None,
        })
    }
}

/// Pre-validates `.kdbx` file/keyfile regular-file bounds and outer `.kdbx` KDF safety ceilings
/// without prompting for credentials or opening a [`Vault`].
///
/// # Arguments
/// * `kdbx_path` - Path to the candidate `.kdbx` file (`<= 256 MiB`).
/// * `kdbx_keyfile` - Optional path to an external KeePass keyfile (`<= 256 MiB`).
///
/// # Returns
/// * `Ok(())` when file metadata and outer `.kdbx` KDF header bounds pass, or `Err(VaultError)`.
pub fn validate_kdbx_file_pre_prompt(
    kdbx_path: &Path,
    kdbx_keyfile: Option<&Path>,
) -> Result<(), VaultError> {
    #[cfg(feature = "kdbx-import")]
    {
        imp::prevalidate_kdbx_files(kdbx_path, kdbx_keyfile)
    }
    #[cfg(not(feature = "kdbx-import"))]
    {
        let _ = (kdbx_path, kdbx_keyfile);
        Err(VaultError::Crypto(
            "KeePass (.kdbx) import is not enabled in this minimal build",
        ))
    }
}

/// Validates and parses a KeePassXC `.kdbx` v3.1 / v4.x database without holding an open [`Vault`].
///
/// # Arguments
/// * `existing_folders` - Existing `(folder_id, name)` Personal Folders in the destination vault.
/// * `kdbx_path` - Path to the regular `.kdbx` archive file (`<= 256 MiB`).
/// * `kdbx_password` - Optional KDBX archive password.
/// * `kdbx_keyfile` - Optional KDBX keyfile path (`<= 256 MiB`).
/// * `options` - [`KdbxImportOptions`] controlling recycle-bin inclusion, group folders, and dry-run mode.
///
/// # Returns
/// * `Ok(PreparedKdbxOutput)` containing planned folders, prepared records/attachments, and [`KdbxImportReport`], or `Err(VaultError)` if disabled at compile time or if header/credential validation fails.
pub fn prepare_kdbx_from_path(
    existing_folders: &[(Uuid, String)],
    kdbx_path: &Path,
    kdbx_password: Option<&str>,
    kdbx_keyfile: Option<&Path>,
    options: KdbxImportOptions,
) -> Result<PreparedKdbxOutput, VaultError> {
    #[cfg(feature = "kdbx-import")]
    {
        imp::prepare_import(
            existing_folders,
            kdbx_path,
            kdbx_password,
            kdbx_keyfile,
            options,
        )
    }
    #[cfg(not(feature = "kdbx-import"))]
    {
        let _ = (
            existing_folders,
            kdbx_path,
            kdbx_password,
            kdbx_keyfile,
            options,
        );
        Err(VaultError::Crypto(
            "KeePass (.kdbx) import is not enabled in this minimal build",
        ))
    }
}

/// Validates and imports (or dry-run previews) a KeePassXC `.kdbx` v3.1 / v4.x database into `vault`.
///
/// # Arguments
/// * `vault` - Mutable unlocked [`Vault`] receiving imported folders, records, and attachments.
/// * `kdbx_path` - Path to the regular `.kdbx` archive file (`<= 256 MiB`).
/// * `kdbx_password` - Optional KDBX archive password.
/// * `kdbx_keyfile` - Optional KDBX keyfile path (`<= 256 MiB`).
/// * `options` - [`KdbxImportOptions`] controlling recycle-bin inclusion, group folders, and dry-run mode.
///
/// # Returns
/// * `Ok(KdbxImportReport)` summarizing imported or previewed counts, or `Err(VaultError)` on feature unavailability, credential/header rejection, or SQLite failure.
pub fn import_kdbx_from_path(
    vault: &mut Vault,
    kdbx_path: &Path,
    kdbx_password: Option<&str>,
    kdbx_keyfile: Option<&Path>,
    options: KdbxImportOptions,
) -> Result<KdbxImportReport, VaultError> {
    #[cfg(feature = "kdbx-import")]
    {
        imp::run_import(vault, kdbx_path, kdbx_password, kdbx_keyfile, options)
    }
    #[cfg(not(feature = "kdbx-import"))]
    {
        let _ = (vault, kdbx_path, kdbx_password, kdbx_keyfile, options);
        Err(VaultError::Crypto(
            "KeePass (.kdbx) import is not enabled in this minimal build",
        ))
    }
}

#[cfg(all(test, feature = "kdbx-import"))]
mod tests {
    use std::{fs::File, io::Cursor, path::Path};

    use coyote_vault_core::{
        crypto::KdfParams,
        envelope::{CustomField, CustomFieldKind, ItemType, RecordKind, VaultRecord},
        files::{MAX_FILE_BYTES, NewFileInput},
        keyfile::derive_keyfile_slices_factor,
        memory::LockedKey,
        storage::{NewSlotEnrollment, Vault},
        sync::HlcTimestamp,
    };
    use keepass::{Database, DatabaseKey, db::fields};
    use secrecy::SecretString;
    use tempfile::TempDir;

    use super::{
        KdbxImportOptions, import_kdbx_from_path, prepare_kdbx_from_path,
        validate_kdbx_file_pre_prompt,
    };
    use crate::{
        export_vault::{ExportVaultOptions, export_vault_to_path},
        protocol::ExportFormat,
    };

    const KDBX_PASSWORD: &str = "correct horse battery kdbx";
    const ENTRY_PASSWORD: &str = "KDBX-IMPORTED-ENTRY-SECRET-8472";
    const OTP: &str = "otpauth://totp/Coyote:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Coyote&algorithm=SHA1&digits=6&period=30";
    const RECOVERY_PIN: &str = "CUSTOM-RECOVERY-PIN-6129";
    const MIN_RAW_LEAK_SENTINEL_BYTES: usize = 14;

    fn test_device_key(seed: &[u8]) -> LockedKey {
        let mut padded = [0x42u8; 64];
        let copy_len = seed.len().min(padded.len());
        if let (Some(dst), Some(src)) = (padded.get_mut(..copy_len), seed.get(..copy_len)) {
            dst.copy_from_slice(src);
        }
        derive_keyfile_slices_factor(&[&padded]).expect("test device key")
    }

    fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
        assert!(
            needle.len() >= MIN_RAW_LEAK_SENTINEL_BYTES,
            "raw-ciphertext leakage sentinel {:?} ({} bytes) must be >= {} bytes",
            String::from_utf8_lossy(needle),
            needle.len(),
            MIN_RAW_LEAK_SENTINEL_BYTES,
        );
        if haystack.len() < needle.len() {
            return false;
        }
        let limit = haystack.len() - needle.len();
        (0..=limit).any(|offset| haystack.get(offset..offset + needle.len()) == Some(needle))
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
        let mut keyfile = File::open(keyfile_path).expect("open fixture keyfile");
        let key = DatabaseKey::new()
            .with_password(KDBX_PASSWORD)
            .with_keyfile(&mut keyfile)
            .expect("composite key");
        db.save(&mut destination, key).expect("save kdbx fixture");
        std::fs::write(kdbx_path, &destination).expect("write kdbx fixture");
    }

    #[test]
    fn kdbx_control_chars_timeotp_and_protected_custom_fields_map_cleanly() {
        let directory = TempDir::new().expect("tempdir");
        let path = directory.path().join("sanitized.kdbx");
        let mut database = Database::new();
        database.root_mut().add_entry().edit(|entry| {
            entry.set_unprotected(fields::TITLE, "Title\x1bWith\r\nControls");
            entry.set_unprotected(fields::USERNAME, "user\r\nname");
            entry.set_protected(fields::PASSWORD, "exact\r\npassword\x07");
            entry.set_unprotected(fields::URL, "https://example.test/login\x07");
            entry.set_unprotected(fields::NOTES, "Line 1\r\nLine 2\rOld Mac\x07");
            entry.set_unprotected("Custom\r\nLabel", "Custom\r\nValue");
            entry.set_protected("MultiSecret", "line-one\r\nline-two");
            entry.set_unprotected("TimeOtp-Secret-Base32", "JBSW-Y3DP EHPK3PXP");
            entry.set_unprotected("TimeOtp-Period", "30");
            entry.set_unprotected("TimeOtp-Length", "6");
            entry.set_unprotected("TimeOtp-Algorithm", "HMAC-SHA-256");
        });
        let mut encoded = Vec::new();
        database
            .save(
                &mut encoded,
                DatabaseKey::new().with_password(KDBX_PASSWORD),
            )
            .expect("save kdbx");
        std::fs::write(&path, &encoded).expect("write kdbx");

        let (_folders, entries, _report) = prepare_kdbx_from_path(
            &[],
            &path,
            Some(KDBX_PASSWORD),
            None,
            KdbxImportOptions {
                include_recycle_bin: false,
                create_group_folders: true,
                dry_run: false,
            },
        )
        .expect("prepare kdbx");
        assert_eq!(entries.len(), 1);
        let record = &entries[0].1;
        assert_eq!(record.title, "Title With  Controls");
        assert_eq!(record.username, "user  name");
        assert_eq!(record.password, "exact\r\npassword\x07");
        assert_eq!(record.url.as_deref(), Some("https://example.test/login"));
        let totp = record.totp.as_deref().expect("migrated totp");
        assert!(totp.contains("secret=JBSWY3DPEHPK3PXP"));
        assert!(totp.contains("algorithm=HMAC-SHA-256"));
        let notes = record.notes.as_deref().expect("notes");
        assert!(notes.contains("Line 1\nLine 2\nOld Mac"));
        assert!(notes.contains("Custom  Label: Custom\nValue"));
        assert!(!notes.contains("JBSW"));
        assert!(!notes.contains("line-one"));
        assert!(record.custom_fields.iter().any(|field| {
            field.label == "MultiSecret"
                && field.kind == CustomFieldKind::Hidden
                && field.value == "line-one  line-two"
        }));
    }

    #[test]
    fn encrypted_kdbx4_import_supports_group_folders_no_group_folders_and_dry_run_zero_retention() {
        let directory = TempDir::new().expect("tempdir");
        let kdbx_path = directory.path().join("passwords.kdbx");
        let kdbx_keyfile = directory.path().join("kdbx.key");
        std::fs::write(&kdbx_keyfile, [0x42; 32]).expect("write keyfile");
        create_kdbx_fixture(&kdbx_path, &kdbx_keyfile);

        let (dry_folders, dry_entries, dry_report) = prepare_kdbx_from_path(
            &[],
            &kdbx_path,
            Some(KDBX_PASSWORD),
            Some(&kdbx_keyfile),
            KdbxImportOptions {
                include_recycle_bin: false,
                create_group_folders: true,
                dry_run: true,
            },
        )
        .expect("dry-run prepare");
        assert_eq!(dry_report.imported_items, 1);
        assert_eq!(dry_report.created_folders, 1);
        assert_eq!(dry_report.skipped_recycle_bin, 1);
        assert!(dry_folders.is_empty());
        assert!(dry_entries.is_empty());

        let vault_path = directory.path().join("coyote.vault");
        let factor = test_device_key(b"coyote-test-keyfile");
        let mut vault = Vault::init_with_enrollment(
            &vault_path,
            NewSlotEnrollment {
                label: "primary".into(),
                master_password: &SecretString::from("vault-password"),
                keyfile_factor: &factor,
                yubikey: None,
                kdf_params: KdfParams::new_for_testing().expect("test kdf"),
            },
        )
        .expect("init vault");

        let report = import_kdbx_from_path(
            &mut vault,
            &kdbx_path,
            Some(KDBX_PASSWORD),
            Some(&kdbx_keyfile),
            KdbxImportOptions {
                include_recycle_bin: false,
                create_group_folders: false,
                dry_run: false,
            },
        )
        .expect("import breadcrumb titles");
        assert_eq!(report.imported_items, 1);
        assert_eq!(report.created_folders, 0);
        let summaries = vault.list_summaries().expect("summaries");
        assert_eq!(summaries.len(), 1);
        assert_eq!(
            summaries[0].title,
            "Engineering / AWS / Production-Bastion-9941"
        );
        let record = vault.get_item(&summaries[0].id).expect("get item");
        assert_eq!(record.password, ENTRY_PASSWORD);
        assert_eq!(record.totp.as_deref(), Some(OTP));
        assert!(record.custom_fields.iter().any(|field| {
            field.label == "recovery_pin"
                && field.kind == CustomFieldKind::Hidden
                && field.value == RECOVERY_PIN
        }));
        drop(vault);

        let raw = std::fs::read(&vault_path).expect("read raw vault");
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
    }

    #[test]
    fn kdbx4_attachments_blank_passwords_keyfile_only_and_export_roundtrip_succeed() {
        let directory = TempDir::new().expect("tempdir");
        let att_path = directory.path().join("attachment.kdbx");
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
        db.save(&mut encoded, DatabaseKey::new().with_password(""))
            .expect("save blank-pw kdbx");
        std::fs::write(&att_path, &encoded).expect("write blank-pw kdbx");

        let vault_path = directory.path().join("roundtrip.vault");
        let export_path = directory.path().join("exported.kdbx");
        let factor = test_device_key(b"roundtrip-device-key");
        let kdf = KdfParams::new_for_testing().expect("test kdf");
        let mut vault = Vault::init_with_enrollment(
            &vault_path,
            NewSlotEnrollment {
                label: "primary".into(),
                master_password: &SecretString::from("coyote-master-password"),
                keyfile_factor: &factor,
                yubikey: None,
                kdf_params: kdf.clone(),
            },
        )
        .expect("init vault");

        let report = import_kdbx_from_path(
            &mut vault,
            &att_path,
            Some(""),
            None,
            KdbxImportOptions {
                include_recycle_bin: false,
                create_group_folders: true,
                dry_run: false,
            },
        )
        .expect("import blank-pw kdbx");
        assert_eq!(report.imported_items, 1);
        assert_eq!(report.imported_attachments, 1);
        assert_eq!(report.skipped_oversized_attachments, 1);

        let folder_id = vault
            .create_personal_folder("Cloud Ops")
            .expect("create personal folder");
        let login = VaultRecord {
            kind: RecordKind::Real,
            revision: 1,
            title: "Production Bastion".into(),
            username: "root".into(),
            password: ENTRY_PASSWORD.into(),
            item_type: ItemType::Login,
            totp: Some(OTP.into()),
            details: None,
            custom_fields: vec![CustomField {
                label: "Cluster".into(),
                kind: CustomFieldKind::Hidden,
                value: "us-west-prod-01".into(),
            }],
            password_history: Vec::new(),
            history_cleared_hlc: HlcTimestamp::default(),
            url: Some("https://bastion.example.com".into()),
            notes: Some("Emergency SSH jump host".into()),
            updated_at_unix: 1_700_000_200,
            folder_id: None,
            favorite: true,
            personal_folder_id: Some(folder_id),
            tags: vec!["ops".into()],
            trashed_at_unix: None,
            require_step_up: false,
            hlc: HlcTimestamp::default(),
            clocks: None,
            shared_folder: None,
            file: None,
            integration_settings: None,
            emergency_policy: None,
            guardian_pass: None,
            passkey: None,
        };
        let item_id = vault.add_item(&login).expect("add login");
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
            .expect("add file");

        let export_report = export_vault_to_path(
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
        .expect("export kdbx");
        assert_eq!(export_report.exported_items, 2);
        assert_eq!(export_report.exported_files, 2);
        validate_kdbx_file_pre_prompt(&export_path, None).expect("exported kdbx header valid");
        let raw_export = std::fs::read(&export_path).expect("read export");
        assert!(!contains_bytes(&raw_export, ENTRY_PASSWORD.as_bytes()));
        let opened = Database::open(
            &mut Cursor::new(raw_export.as_slice()),
            DatabaseKey::new().with_password(KDBX_PASSWORD),
        )
        .expect("open exported kdbx in keepass crate");
        assert_eq!(opened.meta.database_name.as_deref(), Some("Coyote Export"));
    }

    #[test]
    fn kdbx_preauth_header_rejects_extreme_kdf_and_duplicate_variant_dictionary_keys() {
        fn append_field(dict: &mut Vec<u8>, value_type: u8, key: &str, value: &[u8]) {
            dict.push(value_type);
            dict.extend_from_slice(&(key.len() as u32).to_le_bytes());
            dict.extend_from_slice(key.as_bytes());
            dict.extend_from_slice(&(value.len() as u32).to_le_bytes());
            dict.extend_from_slice(value);
        }

        let directory = TempDir::new().expect("tempdir");
        let dup_path = directory.path().join("duplicate-key.kdbx");
        let argon2id_uuid: [u8; 16] = [
            0x9E, 0x29, 0x8B, 0x19, 0x56, 0xDB, 0x47, 0x73, 0xB2, 0x3D, 0xFC, 0x3E, 0xC6, 0xF0,
            0xA1, 0xE6,
        ];
        let mut dict = vec![0x00, 0x01];
        append_field(&mut dict, 0x42, "$UUID", &argon2id_uuid);
        append_field(&mut dict, 0x05, "M", &(64u64 * 1024 * 1024).to_le_bytes());
        // Second duplicate "M" entry attempting a 16 GiB override!
        append_field(
            &mut dict,
            0x05,
            "M",
            &(16u64 * 1024 * 1024 * 1024).to_le_bytes(),
        );
        append_field(&mut dict, 0x05, "I", &2u64.to_le_bytes());
        append_field(&mut dict, 0x04, "P", &1u32.to_le_bytes());
        dict.push(0);

        let mut header = Vec::new();
        header.extend_from_slice(&[0x03, 0xD9, 0xA2, 0x9A, 0x67, 0xFB, 0x4B, 0xB5]);
        header.extend_from_slice(&1u16.to_le_bytes());
        header.extend_from_slice(&4u16.to_le_bytes());
        header.push(11);
        header.extend_from_slice(&(dict.len() as u32).to_le_bytes());
        header.extend_from_slice(&dict);
        header.push(0);
        header.extend_from_slice(&4u32.to_le_bytes());
        header.extend_from_slice(b"\r\n\r\n");
        std::fs::write(&dup_path, &header).expect("write crafted kdbx");
        assert!(validate_kdbx_file_pre_prompt(&dup_path, None).is_err());

        let kdbx3_path = directory.path().join("extreme-v3.kdbx");
        let mut kdbx3 = Vec::new();
        kdbx3.extend_from_slice(&[0x03, 0xD9, 0xA2, 0x9A, 0x67, 0xFB, 0x4B, 0xB5]);
        kdbx3.extend_from_slice(&1u16.to_le_bytes());
        kdbx3.extend_from_slice(&3u16.to_le_bytes());
        kdbx3.push(6u8);
        kdbx3.extend_from_slice(&8u16.to_le_bytes());
        kdbx3.extend_from_slice(&500_000_000u64.to_le_bytes());
        kdbx3.push(0u8);
        kdbx3.extend_from_slice(&4u16.to_le_bytes());
        kdbx3.extend_from_slice(b"\r\n\r\n");
        std::fs::write(&kdbx3_path, &kdbx3).expect("write extreme kdbx3");
        assert!(validate_kdbx_file_pre_prompt(&kdbx3_path, None).is_err());
    }
}
