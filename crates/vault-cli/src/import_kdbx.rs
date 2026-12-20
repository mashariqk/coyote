// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

use std::{
    fs::File,
    io::{Cursor, Read},
    path::{Path, PathBuf},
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

pub const MAX_KDBX_BYTES: u64 = 128 * 1024 * 1024;

#[cfg(test)]
pub struct KdbxImportOptions {
    pub include_recycle_bin: bool,
    pub dry_run: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg(test)]
pub struct KdbxImportReport {
    pub imported_count: usize,
    pub imported_attachments: usize,
    pub skipped_recycle_bin: usize,
    pub skipped_oversized_attachments: usize,
    pub skipped_excess_attachments: usize,
}

pub struct ExtractedKdbxBatch {
    pub records: Zeroizing<Vec<VaultRecord>>,
    pub attachments: Vec<ImportedAttachments>,
    pub imported_attachments: usize,
    pub skipped_recycle_bin: usize,
    pub skipped_oversized_attachments: usize,
    pub skipped_excess_attachments: usize,
}

pub type ImportedAttachments = Vec<(String, Zeroizing<Vec<u8>>)>;

#[derive(Default)]
struct ImportStats {
    records: Vec<VaultRecord>,
    attachments: Vec<ImportedAttachments>,
    skipped_recycle_bin: usize,
    skipped_oversized_attachments: usize,
    skipped_excess_attachments: usize,
}

pub fn validate_kdbx_paths(
    kdbx_path: &Path,
    kdbx_keyfile: Option<&Path>,
    vault_path: &Path,
    cli_keyfiles: &[PathBuf],
) -> anyhow::Result<()> {
    validate_input_file(kdbx_path)?;
    if paths_overlap(kdbx_path, vault_path) {
        bail!("KDBX input must not overlap the Coyote vault");
    }
    let mut protected = cli_keyfiles.to_vec();
    let default_keyfile = PathBuf::from(crate::DEFAULT_KEYFILE);
    if default_keyfile.exists() && !protected.contains(&default_keyfile) {
        protected.push(default_keyfile);
    }
    for coyote_keyfile in &protected {
        if paths_overlap(kdbx_path, coyote_keyfile) {
            bail!("KDBX input must not overlap a Coyote keyfile");
        }
    }
    if let Some(keyfile) = kdbx_keyfile {
        validate_input_file(keyfile)?;
        if paths_overlap(keyfile, vault_path) || paths_overlap(keyfile, kdbx_path) {
            bail!("KDBX keyfile overlaps another protected input");
        }
        for coyote_keyfile in &protected {
            if paths_overlap(keyfile, coyote_keyfile) {
                bail!("KDBX keyfile must not overlap a Coyote keyfile");
            }
        }
    }
    Ok(())
}

pub fn extract_kdbx_with_credentials(
    kdbx_path: &Path,
    kdbx_password: Option<&SecretString>,
    kdbx_keyfile: Option<&Path>,
    include_recycle_bin: bool,
) -> anyhow::Result<ExtractedKdbxBatch> {
    let keyfile_bytes = kdbx_keyfile.map(read_bounded_file).transpose()?;
    let source_bytes = read_bounded_file(kdbx_path)?;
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
    })
}

pub fn extract_kdbx_interactive(
    kdbx_path: &Path,
    kdbx_keyfile: Option<&Path>,
    include_recycle_bin: bool,
) -> anyhow::Result<ExtractedKdbxBatch> {
    validate_input_file(kdbx_path)?;
    if let Some(keyfile) = kdbx_keyfile {
        validate_input_file(keyfile)?;
        if !check_keyfile_permissions(keyfile)? {
            eprintln!(
                "Warning: KDBX keyfile {} is accessible by group or other users; chmod 600 is recommended",
                keyfile.display()
            );
        }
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

fn read_bounded_file(path: &Path) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let file =
        File::open(path).with_context(|| format!("cannot access input file {}", path.display()))?;
    let metadata = file.metadata()?;
    validate_file_metadata(&metadata, path)?;
    let capacity = usize::try_from(metadata.len())
        .context("input file exceeds address space")?
        .saturating_add(1);
    let mut bytes = Zeroizing::new(Vec::with_capacity(capacity));
    file.take(MAX_KDBX_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.is_empty() || bytes.len() as u64 > MAX_KDBX_BYTES {
        bail!("input file is empty or exceeds 128 MiB: {}", path.display());
    }
    Ok(bytes)
}

fn validate_input_file(path: &Path) -> anyhow::Result<()> {
    let metadata = std::fs::metadata(path)
        .with_context(|| format!("cannot access input file {}", path.display()))?;
    validate_file_metadata(&metadata, path)
}

fn validate_file_metadata(metadata: &std::fs::Metadata, path: &Path) -> anyhow::Result<()> {
    if !metadata.is_file() {
        bail!("input is not a regular file: {}", path.display());
    }
    if metadata.len() == 0 || metadata.len() > MAX_KDBX_BYTES {
        bail!("input file is empty or exceeds 128 MiB: {}", path.display());
    }
    Ok(())
}

fn paths_overlap(left: &Path, right: &Path) -> bool {
    if left == right {
        return true;
    }
    match (std::fs::canonicalize(left), std::fs::canonicalize(right)) {
        (Ok(left), Ok(right)) => left == right,
        _ => false,
    }
}

fn current_unix_time() -> anyhow::Result<i64> {
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .context("system clock is before the Unix epoch")?
        .as_secs();
    i64::try_from(seconds).context("system timestamp overflow")
}

fn visit_group(
    group: &keepass::db::GroupRef<'_>,
    parent_path: &str,
    is_root: bool,
    recycle_bin: Option<uuid::Uuid>,
    updated_at_unix: i64,
    stats: &mut ImportStats,
) -> anyhow::Result<()> {
    if recycle_bin == Some(group.id().uuid()) {
        stats.skipped_recycle_bin += count_entries(group);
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
        stats
            .records
            .push(map_entry(&entry, &path, updated_at_unix));
        let mut entry_attachments = Vec::new();
        for (name, attachment) in entry.attachments_named() {
            let bytes = attachment.data.get().as_slice();
            if bytes.len() > MAX_FILE_BYTES {
                stats.skipped_oversized_attachments += 1;
            } else if entry_attachments.len() >= MAX_ATTACHMENTS_PER_ITEM {
                stats.skipped_excess_attachments += 1;
            } else {
                entry_attachments.push((
                    sanitize_imported_filename(name),
                    Zeroizing::new(bytes.to_vec()),
                ));
            }
        }
        stats.attachments.push(entry_attachments);
    }
    for child in group.groups() {
        visit_group(&child, &path, false, recycle_bin, updated_at_unix, stats)?;
    }
    Ok(())
}

fn count_entries(group: &keepass::db::GroupRef<'_>) -> usize {
    group.entries().count()
        + group
            .groups()
            .map(|child| count_entries(&child))
            .sum::<usize>()
}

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
        return if coyote_vault_core::totp::TotpConfig::parse(seed.as_str()).is_ok() {
            (Some(seed.as_str().to_owned()), vec![settings_key])
        } else {
            (None, Vec::new())
        };
    }
    let mut candidate = Zeroizing::new(format!("otpauth://totp/?secret={}", seed.as_str()));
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

fn sanitize_imported_single_line(raw: &str) -> String {
    raw.chars()
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .collect::<String>()
        .trim()
        .to_owned()
}

fn sanitize_imported_username(raw: &str) -> String {
    raw.chars()
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .collect()
}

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
            character if character.is_control() => out.push(' '),
            character => out.push(character),
        }
    }
}

fn map_entry(entry: &keepass::db::Entry, group_path: &str, updated_at_unix: i64) -> VaultRecord {
    let title = sanitize_imported_single_line(entry.get_title().unwrap_or(""));
    let title = if title.is_empty() {
        "Untitled".to_owned()
    } else {
        title
    };
    let title = if group_path.is_empty() {
        title
    } else {
        format!("{group_path} / {title}")
    };
    let url = entry
        .get_url()
        .map(sanitize_imported_single_line)
        .filter(|url| !url.is_empty());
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

    VaultRecord {
        kind: RecordKind::Real,
        revision: 1,
        title,
        username: sanitize_imported_username(entry.get_username().unwrap_or("")),
        password: entry.get_password().unwrap_or("").to_owned(),
        item_type: coyote_vault_core::envelope::ItemType::Login,
        totp,
        details: None,
        custom_fields: Vec::new(),
        password_history: Vec::new(),
        history_cleared_hlc: coyote_vault_core::sync::HlcTimestamp::default(),
        url,
        notes: if notes.is_empty() {
            None
        } else {
            Some(std::mem::take(&mut *notes))
        },
        updated_at_unix,
        folder_id: None,
        hlc: coyote_vault_core::sync::HlcTimestamp::default(),
        clocks: None,
        shared_folder: None,
        file: None,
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
        let record = map_entry(&entry, "", 1_700_000_000);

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
        let record = map_entry(&entry, "", 1_700_000_000);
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
        let factor = derive_keyfile_slices_factor(&[b"coyote-test-keyfile"]).unwrap();
        let mut vault = Vault::init_with_enrollment(
            &vault_path,
            NewSlotEnrollment {
                label: "primary".into(),
                master_password: &SecretString::from("vault-password"),
                keyfile_factor: Some(&factor),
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
        assert_eq!(summaries[0].title, "Engineering / AWS / Production");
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
            "Production",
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
        let factor = derive_keyfile_slices_factor(&[b"attachment-import-keyfile"]).unwrap();
        let mut vault = Vault::init_with_enrollment(
            &vault_path,
            NewSlotEnrollment {
                label: "primary".into(),
                master_password: &SecretString::from("vault-password"),
                keyfile_factor: Some(&factor),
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
                entry.set_unprotected(fields::TITLE, "Production");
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
        haystack
            .windows(needle.len())
            .any(|window| window == needle)
    }
}
