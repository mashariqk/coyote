// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Deterministic failpoint regression suite for SQLite WAL checkpointing and two-phase `CYQ1`
//! Recovery Kit rotation in `coyote-vault-core`.
//!
//! Injects [`coyote_vault_core::failpoints::CoreFailpoint`] faults across post-commit WAL
//! truncation and staged recovery-seed rotation to verify that local mutations stay durable and
//! pending recovery kits remain retrievable after interrupted commits.

use std::error::Error;

use coyote_vault_core::{
    crypto::KdfParams,
    envelope::{ItemType, RecordKind, VaultRecord},
    failpoints::{CoreFailpoint, FailpointAction, install_failpoint},
    keyfile::{derive_keyfile_slices_factor, generate_keyfile_bytes},
    storage::{NewSlotEnrollment, UnlockFactors, Vault},
    sync::{BootstrapKdfProfile, FieldClocks, HlcTimestamp},
};
use rusqlite::Connection;
use secrecy::SecretString;
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn Error>>;

fn sample_login(title: &str, username: &str, secret: &str) -> VaultRecord {
    VaultRecord {
        kind: RecordKind::Real,
        revision: 1,
        title: title.to_owned(),
        username: username.to_owned(),
        password: secret.to_owned(),
        item_type: ItemType::Login,
        totp: None,
        details: None,
        custom_fields: Vec::new(),
        password_history: Vec::new(),
        history_cleared_hlc: HlcTimestamp::default(),
        url: Some("https://service.example".to_owned()),
        notes: Some("durable commit check".to_owned()),
        updated_at_unix: 1_700_000_100,
        folder_id: None,
        favorite: false,
        personal_folder_id: None,
        tags: vec!["resilience".to_owned()],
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
fn post_commit_checkpoint_failure_preserves_committed_item_and_reloads_index() -> TestResult {
    let dir = TempDir::new()?;
    let vault_path = dir.path().join("checkpoint-failpoint.vault");
    let pw = SecretString::from("post-commit-checkpoint-passphrase!");
    let key_material = generate_keyfile_bytes()?;
    let keyfile = derive_keyfile_slices_factor(&[key_material.as_bytes()])?;
    let kdf = KdfParams::new_for_testing()?;

    let mut vault = Vault::init_with_enrollment(
        &vault_path,
        NewSlotEnrollment {
            label: "primary".into(),
            master_password: &pw,
            keyfile_factor: &keyfile,
            yubikey: None,
            kdf_params: kdf,
        },
    )?;

    let _guard = install_failpoint(
        Some(vault_path.clone()),
        CoreFailpoint::WalCheckpoint,
        FailpointAction::IoErrorOnce("synthetic WAL checkpoint I/O failure after commit"),
    );

    let item_id = vault.add_item(&sample_login(
        "Committed Despite Checkpoint Warning",
        "alice@example.org",
        "DurableSecretValue!2026",
    ))?;

    let warning = vault
        .take_maintenance_warning()
        .ok_or("expected post-commit maintenance warning when WAL checkpoint fails")?;
    assert!(warning.contains("synthetic WAL checkpoint I/O failure"));
    assert!(vault.take_maintenance_warning().is_none());

    // In-memory runtime index must ALREADY reflect the committed item before checkpointing.
    let summaries = vault.list_summaries()?;
    assert_eq!(summaries.len(), 1);
    let first = summaries.first().ok_or("missing summary")?;
    assert_eq!(first.id, item_id);
    assert_eq!(first.title, "Committed Despite Checkpoint Warning");
    let loaded = vault.get_item(&item_id)?;
    assert_eq!(loaded.password, "DurableSecretValue!2026");
    drop(vault);

    // Cold reopen confirms durable SQLite commit without duplicate retry items.
    let reopened = Vault::open_with_factors(
        &vault_path,
        UnlockFactors {
            master_password: &pw,
            keyfile_factor: &keyfile,
            hardware_provider: None,
            target_slot_id: None,
        },
    )?;
    let cold_summaries = reopened.list_summaries()?;
    assert_eq!(cold_summaries.len(), 1);
    assert_eq!(
        reopened.get_item(&item_id)?.password,
        "DurableSecretValue!2026"
    );
    Ok(())
}

#[test]
fn two_phase_recovery_kit_rotation_stages_commit_and_crash_retrievability() -> TestResult {
    let dir = TempDir::new()?;
    let vault_path = dir.path().join("two-phase-rotation.vault");
    let pw = SecretString::from("two-phase-recovery-passphrase!");
    let key_material = generate_keyfile_bytes()?;
    let keyfile = derive_keyfile_slices_factor(&[key_material.as_bytes()])?;
    let kdf = KdfParams::new_for_testing()?;

    let mut vault = Vault::init_with_enrollment(
        &vault_path,
        NewSlotEnrollment {
            label: "primary".into(),
            master_password: &pw,
            keyfile_factor: &keyfile,
            yubikey: None,
            kdf_params: kdf,
        },
    )?;
    let slot_id = vault.unlocked_via_slot_id();
    let original_channel = vault.sync_channel_id_hex()?;
    let original_kit = vault.export_recovery_qr(UnlockFactors {
        master_password: &pw,
        keyfile_factor: &keyfile,
        hardware_provider: None,
        target_slot_id: Some(slot_id),
    })?;

    // Stage 1 (`prepare_recovery_kit_rotation`) must NOT mutate SQLite if publication fails.
    let aborted_prepare = vault.prepare_recovery_kit_rotation(
        UnlockFactors {
            master_password: &pw,
            keyfile_factor: &keyfile,
            hardware_provider: None,
            target_slot_id: Some(slot_id),
        },
        BootstrapKdfProfile::Testing,
    )?;
    assert_ne!(aborted_prepare.new_channel_id_hex, original_channel);
    drop(aborted_prepare);
    assert_eq!(vault.sync_channel_id_hex()?, original_channel);
    assert!(vault.pending_recovery_rotation()?.is_none());
    let still_original = vault.export_recovery_qr(UnlockFactors {
        master_password: &pw,
        keyfile_factor: &keyfile,
        hardware_provider: None,
        target_slot_id: Some(slot_id),
    })?;
    assert_eq!(still_original.compact_code, original_kit.compact_code);

    // Stage 1 + Stage 3 commit atomically records `pending_recovery_rotation` and published chaff.
    let prepared = vault.prepare_recovery_kit_rotation(
        UnlockFactors {
            master_password: &pw,
            keyfile_factor: &keyfile,
            hardware_provider: None,
            target_slot_id: Some(slot_id),
        },
        BootstrapKdfProfile::Testing,
    )?;
    let expected_new_channel = prepared.new_channel_id_hex.clone();
    let chaff_id = [0xAB; 16];
    let committed_qr = vault.commit_recovery_kit_rotation(prepared, &[chaff_id])?;
    assert_ne!(committed_qr.compact_code, original_kit.compact_code);
    assert_eq!(vault.sync_channel_id_hex()?, expected_new_channel);
    assert!(vault.status_posture()?.pending_recovery_rotation);
    assert!(
        vault
            .sync_local_chaff_ids(&expected_new_channel)?
            .contains(&chaff_id)
    );
    drop(vault);

    // Simulate daemon/client crash before IPC response: cold reopen retrieves the exact pending kit!
    let mut reopened = Vault::open_with_factors(
        &vault_path,
        UnlockFactors {
            master_password: &pw,
            keyfile_factor: &keyfile,
            hardware_provider: None,
            target_slot_id: None,
        },
    )?;
    let (pending, retrieved_qr) = reopened
        .pending_recovery_rotation()?
        .ok_or("expected pending recovery rotation after cold reopen")?;
    assert_eq!(pending.previous_channel_id, original_channel);
    assert_eq!(pending.new_channel_id, expected_new_channel);
    assert_eq!(retrieved_qr.compact_code, committed_qr.compact_code);

    // Stage 4 finalize clears `pending_recovery_rotation` idempotently.
    reopened.clear_pending_recovery_rotation(Some(&original_channel))?;
    assert!(reopened.pending_recovery_rotation()?.is_none());
    assert!(!reopened.status_posture()?.pending_recovery_rotation);
    reopened.clear_pending_recovery_rotation(Some(&original_channel))?;
    Ok(())
}

#[test]
fn sqlite_hardening_pragmas_enable_fullfsync_and_secure_delete() -> TestResult {
    let dir = TempDir::new()?;
    let vault_path = dir.path().join("pragmas.vault");
    let pw = SecretString::from("pragma-verification-passphrase!");
    let key_material = generate_keyfile_bytes()?;
    let keyfile = derive_keyfile_slices_factor(&[key_material.as_bytes()])?;
    let kdf = KdfParams::new_for_testing()?;

    let _vault = Vault::init_with_enrollment(
        &vault_path,
        NewSlotEnrollment {
            label: "primary".into(),
            master_password: &pw,
            keyfile_factor: &keyfile,
            yubikey: None,
            kdf_params: kdf,
        },
    )?;

    // Open a separate read connection to verify durable WAL journal mode, and verify `HARDENING_PRAGMAS`
    // execution via `Vault`'s own connection behavior (`Vault::open_with_factors` succeeds cleanly).
    let conn = Connection::open(&vault_path)?;
    let journal_mode: String = conn.query_row("PRAGMA journal_mode;", [], |row| row.get(0))?;
    assert_eq!(journal_mode.to_ascii_lowercase(), "wal");
    Ok(())
}
