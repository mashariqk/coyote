// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

use std::{fs::File, path::Path};

use anyhow::{Context, anyhow, bail};
use secrecy::{ExposeSecret, SecretString};
use vault_core::{
    envelope::{RecordKind, VaultRecord},
    storage::Vault,
};
use zeroize::Zeroizing;

#[cfg(feature = "kdbx-import")]
use keepass::{Database, DatabaseKey};

pub const MAX_KDBX_BYTES: u64 = 128 * 1024 * 1024;

pub struct KdbxImportOptions {
    pub include_recycle_bin: bool,
    pub dry_run: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KdbxImportReport {
    pub imported_count: usize,
    pub skipped_recycle_bin: usize,
}

pub fn validate_kdbx_paths(
    kdbx_path: &Path,
    kdbx_keyfile: Option<&Path>,
    vault_path: &Path,
) -> anyhow::Result<()> {
    validate_input_file(kdbx_path)?;
    if paths_overlap(kdbx_path, vault_path) {
        bail!("KDBX input must not overlap the Coyote vault");
    }
    if let Some(keyfile) = kdbx_keyfile {
        validate_input_file(keyfile)?;
        if paths_overlap(keyfile, vault_path) || paths_overlap(keyfile, kdbx_path) {
            bail!("KDBX keyfile overlaps another protected input");
        }
    }
    Ok(())
}

#[cfg(feature = "kdbx-import")]
pub fn import_kdbx_with_credentials(
    vault: &mut Vault,
    kdbx_path: &Path,
    kdbx_password: Option<&SecretString>,
    kdbx_keyfile: Option<&Path>,
    options: KdbxImportOptions,
) -> anyhow::Result<KdbxImportReport> {
    validate_input_file(kdbx_path)?;
    if let Some(keyfile) = kdbx_keyfile {
        validate_input_file(keyfile)?;
    }

    let mut key = DatabaseKey::new();
    if let Some(password) = kdbx_password
        && !password.expose_secret().is_empty()
    {
        key = key.with_password(password.expose_secret());
    }
    if let Some(path) = kdbx_keyfile {
        let mut file = File::open(path)?;
        key = key.with_keyfile(&mut file)?;
    }
    let mut source = File::open(kdbx_path)?;
    let db = Database::open(&mut source, key)
        .map_err(|_| anyhow!("KDBX authentication or parsing failed"))?;

    let recycle_bin = if options.include_recycle_bin || db.meta.recyclebin_enabled == Some(false) {
        None
    } else {
        db.meta.recyclebin_uuid
    };
    let mut skipped_recycle_bin = 0usize;
    let mut records = Zeroizing::new(Vec::new());
    visit_group(
        &db.root(),
        "",
        recycle_bin,
        &mut records,
        &mut skipped_recycle_bin,
    )?;
    drop(db);

    let report = KdbxImportReport {
        imported_count: records.len(),
        skipped_recycle_bin,
    };
    if !options.dry_run {
        vault.import_items(&records)?;
    }
    Ok(report)
}

#[cfg(not(feature = "kdbx-import"))]
pub fn import_kdbx_with_credentials(
    _vault: &mut Vault,
    _kdbx_path: &Path,
    _kdbx_password: Option<&SecretString>,
    _kdbx_keyfile: Option<&Path>,
    _options: KdbxImportOptions,
) -> anyhow::Result<KdbxImportReport> {
    bail!("KDBX import requires building with --features kdbx-import (enabled by default)")
}

pub fn run_interactive_kdbx_import(
    vault: &mut Vault,
    kdbx_path: &Path,
    kdbx_keyfile: Option<&Path>,
    options: KdbxImportOptions,
) -> anyhow::Result<KdbxImportReport> {
    validate_input_file(kdbx_path)?;
    if let Some(keyfile) = kdbx_keyfile {
        validate_input_file(keyfile)?;
    }
    let password = SecretString::from(rpassword::prompt_password(
        "KeePassXC (.kdbx) Password (leave empty if none): ",
    )?);
    import_kdbx_with_credentials(vault, kdbx_path, Some(&password), kdbx_keyfile, options)
}

fn validate_input_file(path: &Path) -> anyhow::Result<()> {
    let metadata = std::fs::metadata(path)
        .with_context(|| format!("cannot access input file {}", path.display()))?;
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

#[cfg(feature = "kdbx-import")]
fn visit_group(
    group: &keepass::db::GroupRef<'_>,
    parent_path: &str,
    recycle_bin: Option<uuid::Uuid>,
    records: &mut Vec<VaultRecord>,
    skipped_recycle_bin: &mut usize,
) -> anyhow::Result<()> {
    if recycle_bin == Some(group.id().uuid()) {
        *skipped_recycle_bin += count_entries(group);
        return Ok(());
    }
    let path = if parent_path.is_empty() {
        group.name.trim().to_owned()
    } else if group.name.trim().is_empty() {
        parent_path.to_owned()
    } else {
        format!("{parent_path} / {}", group.name.trim())
    };
    for entry in group.entries() {
        records.push(map_entry(&entry, &path)?);
    }
    for child in group.groups() {
        visit_group(&child, &path, recycle_bin, records, skipped_recycle_bin)?;
    }
    Ok(())
}

#[cfg(feature = "kdbx-import")]
fn count_entries(group: &keepass::db::GroupRef<'_>) -> usize {
    group.entries().count()
        + group
            .groups()
            .map(|child| count_entries(&child))
            .sum::<usize>()
}

#[cfg(feature = "kdbx-import")]
fn map_entry(entry: &keepass::db::Entry, group_path: &str) -> anyhow::Result<VaultRecord> {
    let title = entry.get_title().unwrap_or("").trim();
    let title = if title.is_empty() { "Untitled" } else { title };
    let title = if group_path.is_empty() {
        title.to_owned()
    } else {
        format!("{group_path} / {title}")
    };
    let url = entry
        .get_url()
        .map(str::trim)
        .filter(|url| !url.is_empty())
        .map(str::to_owned);
    let mut notes = Zeroizing::new(
        entry
            .get(keepass::db::fields::NOTES)
            .unwrap_or("")
            .trim()
            .to_owned(),
    );
    let mut custom: Vec<(&String, &str)> = entry
        .fields
        .keys()
        .filter(|key| {
            let key = key.as_str();
            ![
                keepass::db::fields::TITLE,
                keepass::db::fields::USERNAME,
                keepass::db::fields::PASSWORD,
                keepass::db::fields::URL,
                keepass::db::fields::NOTES,
            ]
            .contains(&key)
        })
        .filter_map(|key| entry.get(key).map(|value| (key, value)))
        .collect();
    custom.sort_by(|left, right| left.0.cmp(right.0));
    for (key, value) in custom {
        if !notes.is_empty() {
            notes.push_str("\n\n");
        }
        notes.push_str(key);
        notes.push_str(": ");
        notes.push_str(value);
    }

    let updated_at_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .context("system clock is before the Unix epoch")?
        .as_secs();
    Ok(VaultRecord {
        kind: RecordKind::Real,
        title,
        username: entry.get_username().unwrap_or("").to_owned(),
        password: entry.get_password().unwrap_or("").to_owned(),
        url,
        notes: if notes.is_empty() {
            None
        } else {
            Some(notes.to_string())
        },
        updated_at_unix: i64::try_from(updated_at_unix).context("system timestamp overflow")?,
    })
}

#[cfg(all(test, feature = "kdbx-import"))]
mod tests {
    use super::*;
    use keepass::db::fields;
    use rusqlite::Connection;
    use tempfile::TempDir;
    use vault_core::{
        crypto::KdfParams, keyfile::derive_keyfile_slices_factor, storage::NewSlotEnrollment,
    };

    const KDBX_PASSWORD: &str = "kdbx-test-password";
    const ENTRY_PASSWORD: &str = "AWS-SECRET-9941";
    const OTP: &str = "otpauth://totp/AWS?secret=JBSWY3DPEHPK3PXP";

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
        let notes = record.notes.as_deref().unwrap();
        assert!(notes.contains(OTP));
        assert!(notes.contains("recovery_pin: 9941"));
        assert!(notes.find("otp:").unwrap() < notes.find("recovery_pin:").unwrap());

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
            "9941",
            "Production",
            "DELETED-ENTRY-SECRET",
        ] {
            assert!(!contains_bytes(&raw, sentinel.as_bytes()));
        }
        let wal_path = directory.path().join("coyote.vault-wal");
        if wal_path.exists() {
            let wal = std::fs::read(wal_path).unwrap();
            for sentinel in [ENTRY_PASSWORD, OTP, "DELETED-ENTRY-SECRET"] {
                assert!(!contains_bytes(&wal, sentinel.as_bytes()));
            }
        }
    }

    fn create_kdbx_fixture(kdbx_path: &Path, keyfile_path: &Path) {
        let mut db = Database::new();
        {
            let mut root = db.root_mut();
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
                entry.set_protected("recovery_pin", "9941");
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
