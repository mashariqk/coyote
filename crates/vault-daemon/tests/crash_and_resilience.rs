// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Crash-consistency, abrupt-abort, and OS-helper resilience integration tests for `coyoted`.
//!
//! Verifies two-phase `CYQ1` recovery rotation, write-first Setup Capsule rotation under child
//! `SIGABRT` failpoints, retired blind-channel purge retries, bounded subprocess timeouts/pipe
//! caps, and fail-closed screen-lock / auto-lock behavior.

use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, AtomicU8, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use coyote_vault_core::{
    crypto::KdfParams,
    envelope::{ItemType, ProviderMode, RecordKind, VaultRecord},
    failpoints::{CoreFailpoint, FailpointAction, global_argon2_evaluations, install_failpoint},
    keyfile::{derive_keyfile_slices_factor, generate_keyfile_bytes},
    storage::{NewSlotEnrollment, UnlockFactors, Vault},
    sync::{
        BootstrapKdfProfile, CloudSyncFrame, FieldClocks, HlcTimestamp, SYNC_OBJECT_BYTES_V1,
        new_chaff_object,
    },
};
use coyote_vault_daemon::{
    DaemonClient, DaemonClientError, DaemonRequest, DaemonResponse, DaemonServer, ServerConfig,
    StepUpAuth, VaultProfileRegistry,
    biometrics::{BiometricProvider, SimulatedBiometricProvider},
    hardware::SystemHardwareProviderFactory,
    keychain::SimulatedKeychainProvider,
    protocol::{
        BreachAuditPhase, CopySecretField, CustomFieldInput, DaemonErrorKind, FactorCredentials,
        ItemQueryParams, ItemQueryScope, SensitiveString, SessionState,
    },
    session::{ScreenLockState, SystemIdleProvider},
    sync_transport::{
        BlindSyncPool, ObservedPeers, SyncPoolFailpoint, install_sync_pool_failpoint,
        read_sync_object,
    },
};
use coyote_vault_integrations::{
    IntegrationError, ProviderRegistry,
    http_client::{BoundedHttpResponse, HardenedHttpClient},
};
use secrecy::SecretString;
use tempfile::TempDir;
use uuid::Uuid;
use zeroize::Zeroizing;

const TEST_PASS: &str = "resilience-master-passphrase-2026!";
const ROTATED_PASS: &str = "rotated-resilience-passphrase-2026!";

fn fast_server_config(root: &Path) -> ServerConfig {
    let mut cfg = ServerConfig::new(root.join("runtime"), root.join("state")).unwrap();
    cfg.set_kdf_costs(19_456, 3, 4).unwrap();
    cfg.idle_timeout = Duration::from_secs(300);
    cfg.max_lifetime = Duration::from_secs(600);
    cfg.auto_sync_interval = Duration::from_millis(250);
    cfg
}

fn daemon_client(root: &Path) -> DaemonClient {
    DaemonClient::connect(&root.join("runtime")).unwrap()
}

fn human_creds(keyfile: &Path, password: &str) -> FactorCredentials {
    FactorCredentials {
        master_password: SensitiveString::new(password),
        keyfile_paths: vec![keyfile.to_path_buf()],
        default_keyfile_path: None,
        use_yubikey: false,
        yubikey_serial: None,
        fido2_pin: None,
    }
}

fn create_test_vault(
    client: &DaemonClient,
    data_dir: &Path,
    keyfile: &Path,
    password: &str,
) -> (Uuid, String, String) {
    fs::create_dir_all(data_dir).unwrap();
    match client
        .request(&DaemonRequest::CreateVault {
            display_name: "Resilience Vault".into(),
            data_dir: data_dir.to_path_buf(),
            master_password: SensitiveString::new(password),
            label: "primary".into(),
            keyfile_path: Some(keyfile.to_path_buf()),
            remember_in_keychain: false,
            enroll_biometric: false,
        })
        .unwrap()
    {
        DaemonResponse::VaultCreated {
            ref profile,
            ref recovery_qr,
            ..
        } => (
            profile.profile_id,
            profile.blind_channel_id.clone(),
            recovery_qr.grouped_code.as_str().to_owned(),
        ),
        _ => panic!("expected VaultCreated"),
    }
}

fn add_login_item(client: &DaemonClient, title: &str, username: &str, secret: &str) -> Uuid {
    match client
        .request(&DaemonRequest::AddItem {
            title: title.into(),
            username: username.into(),
            password: SensitiveString::new(secret),
            item_type: ItemType::Login,
            totp: None,
            details: None,
            custom_fields: Vec::new(),
            url: Some("https://acme.example".into()),
            notes: Some("resilience test".into()),
            folder_id: None,
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
        })
        .unwrap()
    {
        DaemonResponse::ItemAdded { id } => id,
        _ => panic!("expected ItemAdded"),
    }
}

fn sample_core_record(title: &str, secret: &str) -> VaultRecord {
    VaultRecord {
        kind: RecordKind::Real,
        revision: 1,
        title: title.to_owned(),
        username: "crash@example.org".to_owned(),
        password: secret.to_owned(),
        item_type: ItemType::Login,
        totp: None,
        details: None,
        custom_fields: Vec::new(),
        password_history: Vec::new(),
        history_cleared_hlc: HlcTimestamp::default(),
        url: Some("https://crash.example".to_owned()),
        notes: None,
        updated_at_unix: 1_700_000_500,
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

/// Child-process crash helper invoked ONLY when `COYOTE_CRASH_CHILD_SCENARIO` is set by one of
/// the `process_abort_*` tests below, executing a real `std::process::abort()` at the exact
/// SQLite or blind-pool boundary under test.
#[test]
fn crash_child_entrypoint() {
    let Ok(scenario) = std::env::var("COYOTE_CRASH_CHILD_SCENARIO") else {
        return;
    };
    let work_dir = PathBuf::from(std::env::var("COYOTE_CRASH_WORKDIR").unwrap());
    let vault_path = work_dir.join("child.vault");
    let key_bytes = fs::read(work_dir.join("device.key")).unwrap();
    let keyfile = derive_keyfile_slices_factor(&[key_bytes.as_slice()]).unwrap();
    let pw = SecretString::from(TEST_PASS);

    match scenario.as_str() {
        "before_sqlite_commit" => {
            let mut vault = Vault::open_with_factors(
                &vault_path,
                UnlockFactors {
                    master_password: &pw,
                    keyfile_factor: &keyfile,
                    hardware_provider: None,
                    target_slot_id: None,
                },
            )
            .unwrap();
            let _guard = install_failpoint(
                Some(vault_path.clone()),
                CoreFailpoint::BeforeSqliteCommit,
                FailpointAction::Custom(Arc::new(|| std::process::abort())),
            );
            let _ = vault.add_item(&sample_core_record("Uncommitted Item", "ShouldRollBack!1"));
        }
        "after_sqlite_commit" => {
            let mut vault = Vault::open_with_factors(
                &vault_path,
                UnlockFactors {
                    master_password: &pw,
                    keyfile_factor: &keyfile,
                    hardware_provider: None,
                    target_slot_id: None,
                },
            )
            .unwrap();
            let _guard = install_failpoint(
                Some(vault_path.clone()),
                CoreFailpoint::AfterSqliteCommit,
                FailpointAction::Custom(Arc::new(|| std::process::abort())),
            );
            let _ = vault.add_item(&sample_core_record(
                "Durable Aborted Item",
                "SurvivedAbort!2",
            ));
        }
        "mid_delta_publication" => {
            let data_dir = work_dir.join("data");
            let mut vault = Vault::open_with_factors(
                &vault_path,
                UnlockFactors {
                    master_password: &pw,
                    keyfile_factor: &keyfile,
                    hardware_provider: None,
                    target_slot_id: None,
                },
            )
            .unwrap();
            let channel_hex = vault.sync_channel_id_hex().unwrap();
            let export = vault.export_sync_delta().unwrap().unwrap();
            let pool = BlindSyncPool::new(data_dir).unwrap();
            for frame in &export.frames {
                pool.write_object_for_bytes(&channel_hex, frame, SYNC_OBJECT_BYTES_V1)
                    .unwrap();
            }
            // Abruptly abort AFTER writing `.bin` delta frames to disk, BEFORE `commit_sync_delta`!
            std::process::abort();
        }
        "mid_compaction" => {
            let data_dir = work_dir.join("data");
            let mut vault = Vault::open_with_factors(
                &vault_path,
                UnlockFactors {
                    master_password: &pw,
                    keyfile_factor: &keyfile,
                    hardware_provider: None,
                    target_slot_id: None,
                },
            )
            .unwrap();
            let channel_hex = vault.sync_channel_id_hex().unwrap();
            let pending_cap = vault.prepare_sync_capsule_compaction().unwrap();
            let checkpoint = vault.export_sync_checkpoint(&[]).unwrap();
            let pool = BlindSyncPool::new(data_dir).unwrap();
            let new_cap = CloudSyncFrame {
                id: pending_cap.object_id,
                bytes: pending_cap.bytes.clone(),
            };
            pool.write_object_for_bytes(&channel_hex, &new_cap, SYNC_OBJECT_BYTES_V1)
                .unwrap();
            for frame in &checkpoint.frames {
                pool.write_object_for_bytes(&channel_hex, frame, SYNC_OBJECT_BYTES_V1)
                    .unwrap();
            }
            // Abort mid-compaction after writing new capsule & checkpoint, before deleting old objects or committing SQLite!
            std::process::abort();
        }
        "mid_recovery_rotation_before_commit" => {
            let data_dir = work_dir.join("data");
            let mut vault = Vault::open_with_factors(
                &vault_path,
                UnlockFactors {
                    master_password: &pw,
                    keyfile_factor: &keyfile,
                    hardware_provider: None,
                    target_slot_id: None,
                },
            )
            .unwrap();
            let slot_id = vault.unlocked_via_slot_id();
            let prepared = vault
                .prepare_recovery_kit_rotation(
                    UnlockFactors {
                        master_password: &pw,
                        keyfile_factor: &keyfile,
                        hardware_provider: None,
                        target_slot_id: Some(slot_id),
                    },
                    BootstrapKdfProfile::Testing,
                )
                .unwrap();
            let pool = BlindSyncPool::new(data_dir).unwrap();
            pool.write_object_for_bytes(
                &prepared.new_channel_id_hex,
                &prepared.capsule,
                SYNC_OBJECT_BYTES_V1,
            )
            .unwrap();
            for frame in &prepared.checkpoint.frames {
                pool.write_object_for_bytes(
                    &prepared.new_channel_id_hex,
                    frame,
                    SYNC_OBJECT_BYTES_V1,
                )
                .unwrap();
            }
            // Abort after publishing `<new_channel>/`, BEFORE committing SQLite!
            std::process::abort();
        }
        "mid_recovery_rotation_after_commit" => {
            let data_dir = work_dir.join("data");
            let mut vault = Vault::open_with_factors(
                &vault_path,
                UnlockFactors {
                    master_password: &pw,
                    keyfile_factor: &keyfile,
                    hardware_provider: None,
                    target_slot_id: None,
                },
            )
            .unwrap();
            let slot_id = vault.unlocked_via_slot_id();
            let prepared = vault
                .prepare_recovery_kit_rotation(
                    UnlockFactors {
                        master_password: &pw,
                        keyfile_factor: &keyfile,
                        hardware_provider: None,
                        target_slot_id: Some(slot_id),
                    },
                    BootstrapKdfProfile::Testing,
                )
                .unwrap();
            let pool = BlindSyncPool::new(data_dir).unwrap();
            pool.write_object_for_bytes(
                &prepared.new_channel_id_hex,
                &prepared.capsule,
                SYNC_OBJECT_BYTES_V1,
            )
            .unwrap();
            for frame in &prepared.checkpoint.frames {
                pool.write_object_for_bytes(
                    &prepared.new_channel_id_hex,
                    frame,
                    SYNC_OBJECT_BYTES_V1,
                )
                .unwrap();
            }
            let mut structured = BTreeSet::new();
            structured.insert(prepared.capsule.id);
            structured.extend(prepared.checkpoint.token.object_ids.iter().copied());
            let maint = pool
                .ensure_pool_quantized(
                    &prepared.new_channel_id_hex,
                    &structured,
                    &BTreeSet::new(),
                    SYNC_OBJECT_BYTES_V1,
                )
                .unwrap();
            let _ = vault
                .commit_recovery_kit_rotation(prepared, &maint.created)
                .unwrap();
            // Abort immediately AFTER SQLite commit, BEFORE returning the new kit to the user or purging `<old_channel>/`!
            std::process::abort();
        }
        "mid_quantization" => {
            let data_dir = work_dir.join("data");
            let mut vault = Vault::open_with_factors(
                &vault_path,
                UnlockFactors {
                    master_password: &pw,
                    keyfile_factor: &keyfile,
                    hardware_provider: None,
                    target_slot_id: None,
                },
            )
            .unwrap();
            let channel_hex = vault.sync_channel_id_hex().unwrap();
            let structured = vault.sync_structured_object_ids().unwrap();
            let local_chaff = vault.sync_local_chaff_ids(&channel_hex).unwrap();
            let pool = BlindSyncPool::new(data_dir).unwrap();
            // Pre-record candidate chaff IDs in SQLite and abort mid-way through writing decoys!
            let _ = pool.ensure_pool_quantized_with_hook(
                &channel_hex,
                &structured,
                &local_chaff,
                SYNC_OBJECT_BYTES_V1,
                |planned| {
                    vault.record_sync_pool_maintenance(&channel_hex, planned, &[])?;
                    if let Some(first_id) = planned.first() {
                        let mut frame = new_chaff_object()?;
                        frame.id = *first_id;
                        pool.write_object_for_bytes(&channel_hex, &frame, SYNC_OBJECT_BYTES_V1)?;
                    }
                    std::process::abort();
                },
            );
        }
        "capsule_rotate_abort_1" | "capsule_rotate_abort_2" | "capsule_rotate_abort_3" => {
            let write_limit = match scenario.as_str() {
                "capsule_rotate_abort_1" => 1,
                "capsule_rotate_abort_2" => 2,
                _ => 3,
            };
            let data_dir = work_dir.join("data");
            let mut vault = Vault::open_with_factors(
                &vault_path,
                UnlockFactors {
                    master_password: &pw,
                    keyfile_factor: &keyfile,
                    hardware_provider: None,
                    target_slot_id: None,
                },
            )
            .unwrap();
            let old_capsule_id = vault.sync_state().unwrap().capsule_object_id;
            let channel_hex = vault.sync_channel_id_hex().unwrap();
            // Prepare outer capsule rotation (`pending_capsule` is NOT yet stored in SQLite,
            // testing the hardest case where `capsule.object_id` is absent from `structured_ids`!).
            let capsule = vault.prepare_sync_capsule_compaction().unwrap();
            let pool = BlindSyncPool::new(data_dir.clone()).unwrap();
            let _fp = install_sync_pool_failpoint(
                &data_dir,
                SyncPoolFailpoint::AbortAfterWrites(write_limit),
            );
            let _ = pool.rotate_capsule_for_vault(
                &mut vault,
                &channel_hex,
                Some(old_capsule_id),
                &capsule,
                SYNC_OBJECT_BYTES_V1,
            );
        }
        other => panic!("unknown crash scenario: {other}"),
    }
}

fn spawn_crash_child(scenario: &str, work_dir: &Path) {
    let status = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "crash_child_entrypoint", "--nocapture"])
        .env("COYOTE_CRASH_CHILD_SCENARIO", scenario)
        .env("COYOTE_CRASH_WORKDIR", work_dir)
        .status()
        .unwrap();
    assert!(
        !status.success(),
        "expected child scenario {scenario} to terminate via abort()"
    );
}

fn setup_standalone_crash_fixture(work_dir: &Path) -> (PathBuf, PathBuf, String, String) {
    let vault_path = work_dir.join("child.vault");
    let data_dir = work_dir.join("data");
    fs::create_dir_all(&data_dir).unwrap();
    let key_material = generate_keyfile_bytes().unwrap();
    fs::write(work_dir.join("device.key"), key_material.as_bytes()).unwrap();
    let keyfile = derive_keyfile_slices_factor(&[key_material.as_bytes()]).unwrap();
    let pw = SecretString::from(TEST_PASS);
    let mut vault = Vault::init_with_enrollment(
        &vault_path,
        NewSlotEnrollment {
            label: "primary".into(),
            master_password: &pw,
            keyfile_factor: &keyfile,
            yubikey: None,
            kdf_params: KdfParams::new_for_testing().unwrap(),
        },
    )
    .unwrap();
    let slot_id = vault.unlocked_via_slot_id();
    let qr = vault
        .export_recovery_qr(UnlockFactors {
            master_password: &pw,
            keyfile_factor: &keyfile,
            hardware_provider: None,
            target_slot_id: Some(slot_id),
        })
        .unwrap();
    let channel_hex = vault.sync_channel_id_hex().unwrap();
    let pool = BlindSyncPool::new(data_dir.clone()).unwrap();
    if let Some(pending) = vault.pending_sync_capsule().unwrap() {
        let cap_frame = CloudSyncFrame {
            id: pending.object_id,
            bytes: pending.bytes.clone(),
        };
        pool.write_object_for_bytes(&channel_hex, &cap_frame, SYNC_OBJECT_BYTES_V1)
            .unwrap();
        vault.commit_pending_sync_capsule(&pending).unwrap();
    }
    vault
        .add_item(&sample_core_record(
            "Baseline Seed Item",
            "BaselineSecret!0",
        ))
        .unwrap();
    while let Some(delta) = vault.export_sync_delta().unwrap() {
        for frame in &delta.frames {
            pool.write_object_for_bytes(&channel_hex, frame, SYNC_OBJECT_BYTES_V1)
                .unwrap();
        }
        vault.commit_sync_delta(&delta.token).unwrap();
    }
    let structured = vault.sync_structured_object_ids().unwrap();
    pool.quantize_pool_for_vault(&mut vault, &channel_hex, &structured, SYNC_OBJECT_BYTES_V1)
        .unwrap();
    (
        vault_path,
        data_dir,
        channel_hex,
        qr.grouped_code.as_str().to_owned(),
    )
}

#[test]
fn process_abort_before_sqlite_commit_rolls_back_and_reopens() {
    let dir = TempDir::new().unwrap();
    let (vault_path, _, _, _) = setup_standalone_crash_fixture(dir.path());
    spawn_crash_child("before_sqlite_commit", dir.path());

    let key_bytes = fs::read(dir.path().join("device.key")).unwrap();
    let keyfile = derive_keyfile_slices_factor(&[key_bytes.as_slice()]).unwrap();
    let pw = SecretString::from(TEST_PASS);
    let mut reopened = Vault::open_with_factors(
        &vault_path,
        UnlockFactors {
            master_password: &pw,
            keyfile_factor: &keyfile,
            hardware_provider: None,
            target_slot_id: None,
        },
    )
    .unwrap();
    let items = reopened.list_summaries().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].title, "Baseline Seed Item");
    // Subsequent writes succeed cleanly after WAL rollback recovery.
    reopened
        .add_item(&sample_core_record(
            "Post-Crash Item",
            "CleanAfterRollback!",
        ))
        .unwrap();
    assert_eq!(reopened.list_summaries().unwrap().len(), 2);
}

#[test]
fn process_abort_after_commit_recovers_exactly_one_mutation() {
    let dir = TempDir::new().unwrap();
    let (vault_path, _, _, _) = setup_standalone_crash_fixture(dir.path());
    spawn_crash_child("after_sqlite_commit", dir.path());

    let key_bytes = fs::read(dir.path().join("device.key")).unwrap();
    let keyfile = derive_keyfile_slices_factor(&[key_bytes.as_slice()]).unwrap();
    let pw = SecretString::from(TEST_PASS);
    let reopened = Vault::open_with_factors(
        &vault_path,
        UnlockFactors {
            master_password: &pw,
            keyfile_factor: &keyfile,
            hardware_provider: None,
            target_slot_id: None,
        },
    )
    .unwrap();
    let items = reopened.list_summaries().unwrap();
    assert_eq!(items.len(), 2);
    assert!(
        items
            .iter()
            .any(|item| item.title == "Durable Aborted Item")
    );
}

#[test]
fn process_abort_during_delta_publication_is_idempotent() {
    let dir = TempDir::new().unwrap();
    let (vault_path, data_dir, channel_hex, recovery_kit) =
        setup_standalone_crash_fixture(dir.path());

    // Queue a local mutation without flushing delta frames yet, then abort child mid-publication.
    let key_bytes = fs::read(dir.path().join("device.key")).unwrap();
    let keyfile = derive_keyfile_slices_factor(&[key_bytes.as_slice()]).unwrap();
    let pw = SecretString::from(TEST_PASS);
    {
        let mut vault = Vault::open_with_factors(
            &vault_path,
            UnlockFactors {
                master_password: &pw,
                keyfile_factor: &keyfile,
                hardware_provider: None,
                target_slot_id: None,
            },
        )
        .unwrap();
        vault
            .add_item(&sample_core_record(
                "Idempotent Delta Item",
                "NoDuplicates!",
            ))
            .unwrap();
    }
    spawn_crash_child("mid_delta_publication", dir.path());

    // Reopen and retry delta publication + quantization: must succeed idempotently!
    {
        let mut vault = Vault::open_with_factors(
            &vault_path,
            UnlockFactors {
                master_password: &pw,
                keyfile_factor: &keyfile,
                hardware_provider: None,
                target_slot_id: None,
            },
        )
        .unwrap();
        let pool = BlindSyncPool::new(data_dir.clone()).unwrap();
        while let Some(export) = vault.export_sync_delta().unwrap() {
            for frame in &export.frames {
                pool.write_object_for_bytes(&channel_hex, frame, SYNC_OBJECT_BYTES_V1)
                    .unwrap();
            }
            vault.commit_sync_delta(&export.token).unwrap();
        }
        let structured = vault.sync_structured_object_ids().unwrap();
        pool.quantize_pool_for_vault(&mut vault, &channel_hex, &structured, SYNC_OBJECT_BYTES_V1)
            .unwrap();
    }

    // Bootstrap a brand-new peer from `data_dir` and confirm exact convergence with zero duplicates.
    let peer_root = dir.path().join("peer");
    let mut server = DaemonServer::start(
        fast_server_config(&peer_root),
        Arc::new(SimulatedBiometricProvider::new()),
    )
    .unwrap();
    let peer_client = daemon_client(&peer_root);
    match peer_client
        .request(&DaemonRequest::ConnectVaultDataFolder {
            display_name: Some("Peer Verify".into()),
            data_dir,
            recovery_qr_code: SensitiveString::new(&recovery_kit),
            master_password: SensitiveString::new(TEST_PASS),
            remember_in_keychain: false,
            keyfile_path: Some(peer_root.join("peer.key")),
            enroll_biometric: false,
        })
        .unwrap()
    {
        DaemonResponse::VaultConnected { imported_items, .. } => {
            assert_eq!(imported_items, 2);
        }
        _ => panic!("expected VaultConnected"),
    }
    server.stop();
}

#[test]
fn process_abort_during_compaction_preserves_capsule_and_checkpoint() {
    let dir = TempDir::new().unwrap();
    let (_, data_dir, _, recovery_kit) = setup_standalone_crash_fixture(dir.path());
    spawn_crash_child("mid_compaction", dir.path());

    // Even after aborting mid-compaction, bootstrapping from `data_dir` recovers every item cleanly.
    let peer_root = dir.path().join("p2");
    let mut server = DaemonServer::start(
        fast_server_config(&peer_root),
        Arc::new(SimulatedBiometricProvider::new()),
    )
    .unwrap();
    let peer_client = daemon_client(&peer_root);
    match peer_client
        .request(&DaemonRequest::ConnectVaultDataFolder {
            display_name: Some("Compaction Recovery".into()),
            data_dir,
            recovery_qr_code: SensitiveString::new(&recovery_kit),
            master_password: SensitiveString::new(TEST_PASS),
            remember_in_keychain: false,
            keyfile_path: Some(peer_root.join("peer.key")),
            enroll_biometric: false,
        })
        .unwrap()
    {
        DaemonResponse::VaultConnected { imported_items, .. } => {
            assert_eq!(imported_items, 1);
        }
        _ => panic!("expected VaultConnected"),
    }
    server.stop();
}

#[test]
fn process_abort_during_recovery_rotation_preserves_a_recovery_path() {
    // Subcase A: Crash AFTER publishing `<new_channel>/`, BEFORE committing SQLite -> old kit still works!
    let dir_a = TempDir::new().unwrap();
    let (_, data_dir_a, old_channel_a, old_kit_a) = setup_standalone_crash_fixture(dir_a.path());
    spawn_crash_child("mid_recovery_rotation_before_commit", dir_a.path());
    assert!(data_dir_a.join(&old_channel_a).is_dir());

    let peer_a = dir_a.path().join("peer-a");
    let mut server_a = DaemonServer::start(
        fast_server_config(&peer_a),
        Arc::new(SimulatedBiometricProvider::new()),
    )
    .unwrap();
    let client_a = daemon_client(&peer_a);
    match client_a
        .request(&DaemonRequest::ConnectVaultDataFolder {
            display_name: Some("Old Kit Intact".into()),
            data_dir: data_dir_a,
            recovery_qr_code: SensitiveString::new(&old_kit_a),
            master_password: SensitiveString::new(TEST_PASS),
            remember_in_keychain: false,
            keyfile_path: Some(peer_a.join("peer.key")),
            enroll_biometric: false,
        })
        .unwrap()
    {
        DaemonResponse::VaultConnected { imported_items, .. } => assert_eq!(imported_items, 1),
        _ => panic!("expected VaultConnected"),
    }
    server_a.stop();

    // Subcase B: Crash AFTER SQLite commit, BEFORE user receives IPC response -> pending kit is retrievable
    // after re-unlock, `<old_channel>/` is still intact until finalized, and new kit bootstraps cleanly!
    let dir_b = TempDir::new().unwrap();
    let (vault_path_b, data_dir_b, old_channel_b, old_kit_b) =
        setup_standalone_crash_fixture(dir_b.path());
    spawn_crash_child("mid_recovery_rotation_after_commit", dir_b.path());

    // Register this vault into a daemon `state_dir` with STALE `old_channel_b` in `profiles.json`
    // to verify automatic `blind_channel_id` self-healing + `RetrievePendingRecoveryKit` + `FinalizeRecoveryKitRotation`!
    let host_b = dir_b.path().join("host-b");
    fs::create_dir_all(host_b.join("state/vaults")).unwrap();
    let profile_id = Uuid::new_v4();
    let daemon_cache_path = host_b
        .join("state/vaults")
        .join(format!("{profile_id}.vault"));
    fs::copy(&vault_path_b, &daemon_cache_path).unwrap();
    let key_file_b = dir_b.path().join("host-b.key");
    fs::copy(dir_b.path().join("device.key"), &key_file_b).unwrap();

    let mut reg = VaultProfileRegistry::default();
    reg.upsert(coyote_vault_daemon::profiles::VaultProfileEntry {
        profile_id,
        display_name: "Crashed Post-Commit".into(),
        data_dir: fs::canonicalize(&data_dir_b).unwrap(),
        blind_channel_id: old_channel_b.clone(), // deliberately stale!
        cache_vault_path: daemon_cache_path,
        last_opened_unix: 1_700_000_000,
        master_password_due_at_unix: None,
        force_master_password_unlock: false,
    });
    reg.save(&host_b.join("state")).unwrap();

    let mut server_b = DaemonServer::start(
        fast_server_config(&host_b),
        Arc::new(SimulatedBiometricProvider::new()),
    )
    .unwrap();
    let client_b = daemon_client(&host_b);
    client_b
        .request(&DaemonRequest::UnlockWithFactors {
            profile_id: Some(profile_id),
            credentials: human_creds(&key_file_b, TEST_PASS),
            target_slot_id: None,
        })
        .unwrap();

    let status = match client_b.request(&DaemonRequest::Status).unwrap() {
        DaemonResponse::Status { ref status } => status.clone(),
        _ => panic!("expected Status"),
    };
    assert!(status.pending_recovery_kit_rotation);
    // `profiles.json` self-healed to the new channel ID on unlock!
    let healed_channel = VaultProfileRegistry::load(&host_b.join("state"))
        .unwrap()
        .get(&profile_id)
        .unwrap()
        .blind_channel_id
        .clone();
    assert_ne!(healed_channel, old_channel_b);
    assert!(data_dir_b.join(&old_channel_b).exists());

    // Retrieve the pending new CYQ1 kit, finalize rotation (purging `<old_channel_b>/`), and bootstrap a peer!
    let retrieved_kit = match client_b
        .request(&DaemonRequest::RetrievePendingRecoveryKit {
            current: human_creds(&key_file_b, TEST_PASS),
        })
        .unwrap()
    {
        DaemonResponse::RecoveryQrGenerated { ref qr } => qr.grouped_code.as_str().to_owned(),
        _ => panic!("expected RecoveryQrGenerated"),
    };
    assert_ne!(retrieved_kit, old_kit_b);

    client_b
        .request(&DaemonRequest::FinalizeRecoveryKitRotation)
        .unwrap();
    assert!(!data_dir_b.join(&old_channel_b).exists());
    // Idempotent second finalize succeeds cleanly.
    client_b
        .request(&DaemonRequest::FinalizeRecoveryKitRotation)
        .unwrap();
    let post_finalize = match client_b.request(&DaemonRequest::Status).unwrap() {
        DaemonResponse::Status { ref status } => status.clone(),
        _ => panic!("expected Status"),
    };
    assert!(!post_finalize.pending_recovery_kit_rotation);

    let peer_b = dir_b.path().join("peer-b");
    let mut server_peer_b = DaemonServer::start(
        fast_server_config(&peer_b),
        Arc::new(SimulatedBiometricProvider::new()),
    )
    .unwrap();
    let client_peer_b = daemon_client(&peer_b);
    match client_peer_b
        .request(&DaemonRequest::ConnectVaultDataFolder {
            display_name: Some("Recovered Rotated Kit".into()),
            data_dir: data_dir_b,
            recovery_qr_code: SensitiveString::new(&retrieved_kit),
            master_password: SensitiveString::new(TEST_PASS),
            remember_in_keychain: false,
            keyfile_path: Some(peer_b.join("peer.key")),
            enroll_biometric: false,
        })
        .unwrap()
    {
        DaemonResponse::VaultConnected { imported_items, .. } => assert_eq!(imported_items, 1),
        _ => panic!("expected VaultConnected"),
    }
    server_peer_b.stop();
    server_b.stop();
}

#[test]
fn crash_mid_quantization_and_post_commit_checkpoint_failures_converge_cleanly() {
    // 1. Child aborts mid-quantization after pre-recording planned chaff IDs -> parent converges to Quantum: 8.
    let dir = TempDir::new().unwrap();
    let (vault_path, data_dir, channel_hex, _) = setup_standalone_crash_fixture(dir.path());
    // Write 6 unknown peer objects (not in `local_chaff_ids`, so never eligible for trimming) -> pool has
    // 14 objects, forcing `ensure_pool_quantized_with_hook` to MINT 2 new decoys (`14 + 2 = 16`),
    // invoke the pre-write hook, pre-record their IDs in SQLite, write 1 decoy, and call `abort()`!
    {
        let pool = BlindSyncPool::new(data_dir.clone()).unwrap();
        for _ in 0..6 {
            let peer_obj = new_chaff_object().unwrap();
            pool.write_object_for_bytes(&channel_hex, &peer_obj, SYNC_OBJECT_BYTES_V1)
                .unwrap();
        }
    }
    spawn_crash_child("mid_quantization", dir.path());

    let key_bytes = fs::read(dir.path().join("device.key")).unwrap();
    let keyfile = derive_keyfile_slices_factor(&[key_bytes.as_slice()]).unwrap();
    let pw = SecretString::from(TEST_PASS);
    {
        let mut vault = Vault::open_with_factors(
            &vault_path,
            UnlockFactors {
                master_password: &pw,
                keyfile_factor: &keyfile,
                hardware_provider: None,
                target_slot_id: None,
            },
        )
        .unwrap();
        let pool = BlindSyncPool::new(data_dir.clone()).unwrap();
        let structured = vault.sync_structured_object_ids().unwrap();
        pool.quantize_pool_for_vault(&mut vault, &channel_hex, &structured, SYNC_OBJECT_BYTES_V1)
            .unwrap();
        assert_eq!(pool.object_paths(&channel_hex).unwrap().len() % 8, 0);
    }

    // 2. Daemon post-commit WAL checkpoint failure during `AddItem`, `RotateMasterPassword`, and `SyncDataDirectory`:
    //    - `AddItem` still succeeds, increments `vault_generation`, and flushes outbound delta.
    //    - `RotateMasterPassword` still activates `ROTATED_PASS` and clears soft-lock capsule so biometric soft-resume is blocked!
    let daemon_dir = TempDir::new().unwrap();
    let bio: Arc<dyn BiometricProvider> = Arc::new(SimulatedBiometricProvider::new());
    let mut cfg = fast_server_config(daemon_dir.path());
    cfg.allow_soft_biometric = true;
    let mut server = DaemonServer::start(cfg, Arc::clone(&bio)).unwrap();
    let client = daemon_client(daemon_dir.path());
    let d_data = daemon_dir.path().join("vault-data");
    let d_key = daemon_dir.path().join("vault.key");
    let (profile_id, _, _) = create_test_vault(&client, &d_data, &d_key, TEST_PASS);

    client
        .request(&DaemonRequest::EnrollBiometricSlot {
            device_label: "TouchID".into(),
            current: human_creds(&d_key, TEST_PASS),
            yubikey_slot: None,
            yubikey_fido2: false,
            new_yubikey_serial: None,
            new_fido2_pin: None,
        })
        .unwrap();

    let cache_db = VaultProfileRegistry::load(&daemon_dir.path().join("state"))
        .unwrap()
        .get(&profile_id)
        .unwrap()
        .cache_vault_path
        .clone();

    let gen_before = match client.request(&DaemonRequest::Status).unwrap() {
        DaemonResponse::Status { ref status } => status.vault_generation,
        _ => panic!("expected Status"),
    };

    // Fail EVERY post-commit WAL checkpoint while executing `AddItem`, `SyncDataDirectory`, and `RotateMasterPassword`!
    let guard = install_failpoint(
        Some(cache_db),
        CoreFailpoint::WalCheckpoint,
        FailpointAction::IoErrorAlways("simulated busy/failing WAL checkpoint"),
    );

    let added_id = add_login_item(
        &client,
        "Checkpoint Resilient Item",
        "ops@example.com",
        "SecretDespiteCheckpointError!",
    );
    let after_add = match client.request(&DaemonRequest::Status).unwrap() {
        DaemonResponse::Status { ref status } => status.clone(),
        _ => panic!("expected Status"),
    };
    assert!(
        after_add.vault_generation > gen_before,
        "vault_generation must advance even when post-commit WAL checkpoint warns"
    );

    // `SyncDataDirectory` commits outbound delta without duplicating or failing on post-commit checkpoint warning.
    client
        .request(&DaemonRequest::SyncDataDirectory {
            folder_id: None,
            shared_dir: None,
        })
        .unwrap();

    // `RotateMasterPassword` under post-commit checkpoint failure still activates `ROTATED_PASS` and clears soft capsule!
    client
        .request(&DaemonRequest::RotateMasterPassword {
            current: human_creds(&d_key, TEST_PASS),
            new_password: SensitiveString::new(ROTATED_PASS),
        })
        .unwrap();
    drop(guard);

    client.request(&DaemonRequest::Lock { hard: true }).unwrap();
    // Old password MUST fail, new password MUST unlock and find exact single item!
    assert!(
        client
            .request(&DaemonRequest::UnlockWithFactors {
                profile_id: Some(profile_id),
                credentials: human_creds(&d_key, TEST_PASS),
                target_slot_id: None,
            })
            .is_err()
    );
    client
        .request(&DaemonRequest::UnlockWithFactors {
            profile_id: Some(profile_id),
            credentials: human_creds(&d_key, ROTATED_PASS),
            target_slot_id: None,
        })
        .unwrap();
    match client
        .request(&DaemonRequest::GetItem {
            id: added_id,
            reveal: true,
        })
        .unwrap()
    {
        DaemonResponse::Item { ref item } => {
            assert_eq!(
                item.password.as_ref().map(SensitiveString::as_str),
                Some("SecretDespiteCheckpointError!")
            );
        }
        _ => panic!("expected Item"),
    }
    server.stop();
}

struct ControllableIdleProvider {
    hang: AtomicBool,
    hang_signal: (Mutex<bool>, Condvar),
    entered_hang: AtomicBool,
    idle_ms: Mutex<Option<u64>>,
    screen_state: AtomicU8, // 0 = Unlocked, 1 = Locked, 2 = Unknown
}

impl ControllableIdleProvider {
    fn new() -> Self {
        Self {
            hang: AtomicBool::new(false),
            hang_signal: (Mutex::new(false), Condvar::new()),
            entered_hang: AtomicBool::new(false),
            idle_ms: Mutex::new(Some(0)),
            screen_state: AtomicU8::new(0),
        }
    }

    fn set_screen_state(&self, state: ScreenLockState) {
        let code = match state {
            ScreenLockState::Unlocked => 0,
            ScreenLockState::Locked => 1,
            ScreenLockState::Unknown => 2,
        };
        self.screen_state.store(code, Ordering::SeqCst);
    }

    fn set_hang(&self, should_hang: bool) {
        self.hang.store(should_hang, Ordering::SeqCst);
        if !should_hang {
            let mut released = self.hang_signal.0.lock().unwrap();
            *released = true;
            self.hang_signal.1.notify_all();
        } else {
            *self.hang_signal.0.lock().unwrap() = false;
        }
    }

    fn wait_if_hanging(&self) {
        if !self.hang.load(Ordering::SeqCst) {
            return;
        }
        self.entered_hang.store(true, Ordering::SeqCst);
        let mut released = self.hang_signal.0.lock().unwrap();
        while self.hang.load(Ordering::SeqCst) && !*released {
            let (next, _) = self
                .hang_signal
                .1
                .wait_timeout(released, Duration::from_millis(250))
                .unwrap();
            released = next;
        }
    }
}

impl SystemIdleProvider for ControllableIdleProvider {
    fn system_idle_duration(&self) -> Option<Duration> {
        self.wait_if_hanging();
        self.idle_ms.lock().unwrap().map(Duration::from_millis)
    }

    fn screen_lock_state(&self) -> ScreenLockState {
        self.wait_if_hanging();
        match self.screen_state.load(Ordering::SeqCst) {
            1 => ScreenLockState::Locked,
            2 => ScreenLockState::Unknown,
            _ => ScreenLockState::Unlocked,
        }
    }
}

#[test]
fn hung_and_failing_screen_lock_probes_never_block_ipc_fail_closed_recover_and_shutdown_fast() {
    let dir = TempDir::new().unwrap();
    let probe = Arc::new(ControllableIdleProvider::new());
    let mut cfg = fast_server_config(dir.path());
    cfg.allow_soft_biometric = false;
    cfg.idle_probe_interval = Duration::from_millis(40);
    cfg.autolock_check_interval = Duration::from_millis(40);
    cfg.screen_lock_probe_grace = Duration::from_millis(450);

    let mut server = DaemonServer::start_with_idle_provider(
        cfg,
        Arc::new(SimulatedBiometricProvider::new()),
        Arc::new(SimulatedKeychainProvider::new()),
        Arc::new(SystemHardwareProviderFactory),
        Arc::clone(&probe) as Arc<dyn SystemIdleProvider>,
    )
    .unwrap();
    let client = daemon_client(dir.path());
    let data_dir = dir.path().join("vault-data");
    let keyfile = dir.path().join("vault.key");
    let (profile_id, _, _) = create_test_vault(&client, &data_dir, &keyfile, TEST_PASS);

    // 1. Failing probe (`ScreenLockState::Unknown`) fails closed after `screen_lock_probe_grace`!
    probe.set_screen_state(ScreenLockState::Unknown);
    let fail_closed_deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let st = match client.request(&DaemonRequest::Status).unwrap() {
            DaemonResponse::Status { ref status } => status.state,
            _ => panic!("expected Status"),
        };
        if st == SessionState::ColdLocked {
            break;
        }
        assert!(
            Instant::now() < fail_closed_deadline,
            "expected ScreenLockState::Unknown to fail closed within grace budget"
        );
        thread::sleep(Duration::from_millis(40));
    }

    // 2. Probe recovers (`ScreenLockState::Unlocked`) WITHOUT restarting `coyoted`!
    probe.set_screen_state(ScreenLockState::Unlocked);
    thread::sleep(Duration::from_millis(120));
    client
        .request(&DaemonRequest::UnlockWithFactors {
            profile_id: Some(profile_id),
            credentials: human_creds(&keyfile, TEST_PASS),
            target_slot_id: None,
        })
        .unwrap();
    thread::sleep(Duration::from_millis(600));
    let recovered_state = match client.request(&DaemonRequest::Status).unwrap() {
        DaemonResponse::Status { ref status } => status.state,
        _ => panic!("expected Status"),
    };
    assert_eq!(
        recovered_state,
        SessionState::Unlocked,
        "healthy recovered probe must keep active session unlocked past grace window"
    );

    // 3. Hung probe: `Ping` and `Status` remain responsive (probe never holds `Session` mutex!),
    //    AND stale snapshot causes auto-lock to fail closed!
    probe.set_hang(true);
    let hang_wait = Instant::now() + Duration::from_secs(2);
    while !probe.entered_hang.load(Ordering::SeqCst) && Instant::now() < hang_wait {
        thread::sleep(Duration::from_millis(10));
    }
    let ping_start = Instant::now();
    let (_, _, _) =
        DaemonClient::probe_liveness(&dir.path().join("runtime"), Duration::from_secs(1)).unwrap();
    let _ = client.request(&DaemonRequest::Status).unwrap();
    assert!(
        ping_start.elapsed() < Duration::from_millis(800),
        "hung screen-lock probe must never block Ping or Status IPC"
    );

    let hung_autolock_deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let st = match client.request(&DaemonRequest::Status).unwrap() {
            DaemonResponse::Status { ref status } => status.state,
            _ => panic!("expected Status"),
        };
        if st == SessionState::ColdLocked {
            break;
        }
        assert!(
            Instant::now() < hung_autolock_deadline,
            "hung screen-lock probe must not prevent fail-closed auto-lock"
        );
        thread::sleep(Duration::from_millis(40));
    }

    // 4. `DaemonServer::stop()` completes within bounded time even while probe thread is still hung!
    let stop_start = Instant::now();
    server.stop();
    assert!(
        stop_start.elapsed() < Duration::from_secs(2),
        "DaemonServer::stop() blocked on hung probe thread: {:?}",
        stop_start.elapsed()
    );
    probe.set_hang(false);
}

#[test]
fn sync_pool_survives_foreign_cloud_files_partial_downloads_and_uniform_first_touch_reads() {
    let dir = TempDir::new().unwrap();
    let shared_data = dir.path().join("cloud-data");

    let alice_root = dir.path().join("alice");
    let mut cfg_a = fast_server_config(&alice_root);
    // Disable background auto-sync timers so deterministic explicit `SyncDataDirectory` and
    // offline partial-file probes cannot race a 250ms background watcher tick.
    cfg_a.auto_sync_interval = Duration::from_secs(3600);
    let mut server_a =
        DaemonServer::start(cfg_a, Arc::new(SimulatedBiometricProvider::new())).unwrap();
    let client_a = daemon_client(&alice_root);
    let alice_key = alice_root.join("alice.key");
    let (_, channel_hex, recovery_kit) =
        create_test_vault(&client_a, &shared_data, &alice_key, TEST_PASS);

    let bob_root = dir.path().join("bob");
    let mut cfg_b = fast_server_config(&bob_root);
    cfg_b.auto_sync_interval = Duration::from_secs(3600);
    let mut server_b =
        DaemonServer::start(cfg_b, Arc::new(SimulatedBiometricProvider::new())).unwrap();
    let client_b = daemon_client(&bob_root);
    client_b
        .request(&DaemonRequest::ConnectVaultDataFolder {
            display_name: Some("Bob".into()),
            data_dir: shared_data.clone(),
            recovery_qr_code: SensitiveString::new(&recovery_kit),
            master_password: SensitiveString::new(TEST_PASS),
            remember_in_keychain: false,
            keyfile_path: Some(bob_root.join("bob.key")),
            enroll_biometric: false,
        })
        .unwrap();

    // Pollute `<shared_data>/<channel_hex>/` with benign OS files, cloud conflict junk, a subdirectory,
    // AND an in-flight partial `<32-hex>.bin` download (`100 KiB` < `524,288` B)!
    let channel_dir = shared_data.join(&channel_hex);
    fs::write(channel_dir.join(".DS_Store"), b"Finder junk").unwrap();
    fs::write(channel_dir.join("Thumbs.db"), b"Explorer junk").unwrap();
    fs::write(channel_dir.join("desktop.ini"), b"[.ShellClassInfo]").unwrap();
    fs::write(channel_dir.join(".tmp-dropbox.part"), b"staging").unwrap();
    fs::write(
        channel_dir.join("0123456789abcdef0123456789abcdef (conflicted copy).bin"),
        b"conflict",
    )
    .unwrap();
    fs::create_dir_all(channel_dir.join(".syncthing-folder")).unwrap();

    // Alice adds a new item and syncs; identify Alice's newly written personal delta `.bin` shard
    // (as distinct from newly minted churn chaff), truncate it temporarily to simulate a partial
    // cloud download on Bob, verify Bob neither fails nor blackholes it, then restore all `524,288`
    // bytes and verify Bob merges it cleanly!
    add_login_item(
        &client_a,
        "Synced Across Cloud Clutter",
        "alice@cloud",
        "CloudSecret!99",
    );
    client_a
        .request(&DaemonRequest::SyncDataDirectory {
            folder_id: None,
            shared_dir: None,
        })
        .unwrap();

    let pool = BlindSyncPool::new(shared_data.clone()).unwrap();
    let b_cache = VaultProfileRegistry::load(&bob_root.join("state"))
        .unwrap()
        .most_recent()
        .unwrap()
        .cache_vault_path
        .clone();
    let b_key_bytes = fs::read(bob_root.join("bob.key")).unwrap();
    let b_keyfile = derive_keyfile_slices_factor(&[b_key_bytes.as_slice()]).unwrap();
    let b_vault = Vault::open_with_factors(
        &b_cache,
        UnlockFactors {
            master_password: &SecretString::from(TEST_PASS),
            keyfile_factor: &b_keyfile,
            hardware_provider: None,
            target_slot_id: None,
        },
    )
    .unwrap();
    let b_state = b_vault.sync_state().unwrap();
    drop(b_vault);

    // Deterministically locate the exact personal delta shard ID (not churn chaff) via a two-tick probe.
    let mut probe_observer = ObservedPeers::default();
    let _ = pool
        .stable_personal_frames(
            &b_state.channel,
            &b_state.applied_op_ids,
            &b_state.ignored_object_ids,
            &mut probe_observer,
        )
        .unwrap();
    let probe_ready = pool
        .stable_personal_frames(
            &b_state.channel,
            &b_state.applied_op_ids,
            &b_state.ignored_object_ids,
            &mut probe_observer,
        )
        .unwrap();
    assert_eq!(probe_ready.frames.len(), 1);
    let delta_id = probe_ready.frames[0].0.id;
    let new_delta_path = probe_ready.frames[0].1.clone();
    let full_delta_bytes = fs::read(&new_delta_path).unwrap();
    assert_eq!(full_delta_bytes.len(), SYNC_OBJECT_BYTES_V1 as usize);

    // Truncate `new_delta_path` to 100 KiB to simulate an in-flight download, and add a fresh peer chaff object!
    fs::write(&new_delta_path, &full_delta_bytes[..100 * 1024]).unwrap();
    let fresh_peer_chaff = new_chaff_object().unwrap();
    pool.write_object_for_bytes(&channel_hex, &fresh_peer_chaff, SYNC_OBJECT_BYTES_V1)
        .unwrap();

    // Tick 1 & Tick 2 while truncated: `stable_personal_frames` must NOT abort, and must NOT emit or ignore the partial file!
    let mut observer = ObservedPeers::default();
    let scan1 = pool
        .stable_personal_frames(
            &b_state.channel,
            &b_state.applied_op_ids,
            &b_state.ignored_object_ids,
            &mut observer,
        )
        .unwrap();
    assert!(scan1.frames.is_empty());
    assert!(!scan1.newly_ignored.contains(&delta_id));
    let scan2 = pool
        .stable_personal_frames(
            &b_state.channel,
            &b_state.applied_op_ids,
            &b_state.ignored_object_ids,
            &mut observer,
        )
        .unwrap();
    assert!(scan2.frames.is_empty());
    assert!(!scan2.newly_ignored.contains(&delta_id));
    // Unclassified peer chaff IDs were read as full `524,288`-byte frames on first touch and recorded into `newly_ignored`!
    assert!(scan2.newly_ignored.contains(&fresh_peer_chaff.id));
    for chaff_id in &scan2.newly_ignored {
        let chaff_path = channel_dir.join(format!(
            "{}.bin",
            coyote_vault_core::sync::hex_lower(chaff_id)
        ));
        let frame = read_sync_object(&chaff_path, *chaff_id).unwrap();
        assert_eq!(frame.bytes.len(), SYNC_OBJECT_BYTES_V1 as usize);
    }

    // Even a full daemon `SyncDataDirectory` tick on Bob while `new_delta_path` is still truncated
    // succeeds cleanly without merging incomplete data or blackholing `delta_id`!
    client_b
        .request(&DaemonRequest::SyncDataDirectory {
            folder_id: None,
            shared_dir: None,
        })
        .unwrap();

    // Complete the `524,288`-byte download and verify `SyncDataDirectory` on Bob merges Alice's item cleanly!
    fs::write(&new_delta_path, &full_delta_bytes).unwrap();

    client_b
        .request(&DaemonRequest::SyncDataDirectory {
            folder_id: None,
            shared_dir: None,
        })
        .unwrap();
    match client_b
        .request(&DaemonRequest::ListItems { folder_id: None })
        .unwrap()
    {
        DaemonResponse::Items { ref items } => {
            assert!(
                items
                    .iter()
                    .any(|item| item.title == "Synced Across Cloud Clutter")
            );
        }
        _ => panic!("expected Items"),
    }
    server_b.stop();
    server_a.stop();
}

#[test]
fn distress_pin_timing_parity_and_similarity_rejection() {
    // Isolate process-wide `global_argon2_evaluations()` from sibling parallel tests in this binary.
    if std::env::var_os("COYOTE_ISOLATED_ARGON2_PARITY_CHILD").is_none() {
        let status = Command::new(std::env::current_exe().unwrap())
            .arg("--exact")
            .arg("distress_pin_timing_parity_and_similarity_rejection")
            .arg("--nocapture")
            .env("COYOTE_ISOLATED_ARGON2_PARITY_CHILD", "1")
            .status()
            .unwrap();
        assert!(
            status.success(),
            "isolated distress_pin_timing_parity_and_similarity_rejection child failed: {status}"
        );
        return;
    }

    let dir = TempDir::new().unwrap();
    let mut server = DaemonServer::start(
        fast_server_config(dir.path()),
        Arc::new(SimulatedBiometricProvider::new()),
    )
    .unwrap();
    let client = daemon_client(dir.path());
    let data_dir = dir.path().join("vault-data");
    let keyfile = dir.path().join("vault.key");
    let (profile_id, _, _) = create_test_vault(&client, &data_dir, &keyfile, TEST_PASS);

    // 1. Similarity guard rejects >= 8-char PINs with Levenshtein distance < 4 or prefix/substring overlap with Master Password.
    for rejected_pin in [
        "resilience",                         // case-insensitive prefix/substring
        "PASSPHRASE",                         // case-insensitive substring of "passphrase"
        "resilience-master-passphrase-2026?", // Levenshtein distance 1
        "Resilience-Master-Passphrase-20",    // prefix + small edit distance
    ] {
        let Err(err) = client.request_detailed(&DaemonRequest::SetDistressPin {
            current: human_creds(&keyfile, TEST_PASS),
            distress_pin: SensitiveString::new(rejected_pin),
        }) else {
            panic!("expected similarity rejection for {rejected_pin:?}");
        };
        assert!(
            err.to_string().to_ascii_lowercase().contains("too similar"),
            "expected similarity rejection for {rejected_pin:?}, got: {err}"
        );
    }

    // Failed human Step-Up (`AuditLookout` / `ReverifyMasterPassword`) while unenrolled ALSO evaluates `2 x Argon2id`!
    let before_step_up_wrong = global_argon2_evaluations();
    assert!(
        client
            .request(&DaemonRequest::AuditLookout {
                auth: StepUpAuth::HumanCredentials {
                    credentials: human_creds(&keyfile, "completely-wrong-step-up-password"),
                },
            })
            .is_err()
    );
    assert_eq!(global_argon2_evaluations() - before_step_up_wrong, 2);

    client.request(&DaemonRequest::Lock { hard: true }).unwrap();

    // 2. Unenrolled healthy unlock evaluates Argon2id ONLY ONCE (zero dummy KDF latency on normal unlock!).
    let before_good = global_argon2_evaluations();
    client
        .request(&DaemonRequest::UnlockWithFactors {
            profile_id: Some(profile_id),
            credentials: human_creds(&keyfile, TEST_PASS),
            target_slot_id: None,
        })
        .unwrap();
    assert_eq!(global_argon2_evaluations() - before_good, 1);

    // 3. Unenrolled FAILED unlock evaluates Argon2id TWICE (`2 x Argon2id` parity!).
    client.request(&DaemonRequest::Lock { hard: true }).unwrap();
    let before_unenrolled_wrong = global_argon2_evaluations();
    assert!(
        client
            .request(&DaemonRequest::UnlockWithFactors {
                profile_id: Some(profile_id),
                credentials: human_creds(&keyfile, "completely-wrong-password-1"),
                target_slot_id: None,
            })
            .is_err()
    );
    assert_eq!(global_argon2_evaluations() - before_unenrolled_wrong, 2);

    // 4. Enroll Distress PIN `"7391-8462"` and verify enrolled wrong password, Distress PIN match,
    //    AND post-shred `.vault` unlock attempt ALL evaluate Argon2id TWICE (`2`)!
    client
        .request(&DaemonRequest::UnlockWithFactors {
            profile_id: Some(profile_id),
            credentials: human_creds(&keyfile, TEST_PASS),
            target_slot_id: None,
        })
        .unwrap();
    client
        .request(&DaemonRequest::SetDistressPin {
            current: human_creds(&keyfile, TEST_PASS),
            distress_pin: SensitiveString::new("7391-8462"),
        })
        .unwrap();
    client.request(&DaemonRequest::Lock { hard: true }).unwrap();

    let before_enrolled_wrong = global_argon2_evaluations();
    assert!(
        client
            .request(&DaemonRequest::UnlockWithFactors {
                profile_id: Some(profile_id),
                credentials: human_creds(&keyfile, "completely-wrong-password-2"),
                target_slot_id: None,
            })
            .is_err()
    );
    assert_eq!(global_argon2_evaluations() - before_enrolled_wrong, 2);

    let before_distress_match = global_argon2_evaluations();
    assert!(
        client
            .request(&DaemonRequest::UnlockWithFactors {
                profile_id: Some(profile_id),
                credentials: human_creds(&keyfile, "7391-8462"),
                target_slot_id: None,
            })
            .is_err()
    );
    assert_eq!(global_argon2_evaluations() - before_distress_match, 2);

    // Post-shred unlock attempt against bricked `.vault` cache (even with a separate backup `.key`) also evaluates `2 x Argon2id`!
    let backup_key = dir.path().join("backup-dummy.key");
    fs::write(&backup_key, generate_keyfile_bytes().unwrap().as_bytes()).unwrap();
    let before_post_shred = global_argon2_evaluations();
    assert!(
        client
            .request(&DaemonRequest::UnlockWithFactors {
                profile_id: Some(profile_id),
                credentials: human_creds(&backup_key, TEST_PASS),
                target_slot_id: None,
            })
            .is_err()
    );
    assert_eq!(global_argon2_evaluations() - before_post_shred, 2);

    server.stop();
}

#[test]
fn malformed_kdbx_or_1pux_worker_abort_never_kills_coyoted() {
    let dir = TempDir::new().unwrap();
    let mut cfg = fast_server_config(dir.path());
    cfg.archive_worker_path = Some(PathBuf::from(env!("CARGO_BIN_EXE_coyoted")));
    let mut server = DaemonServer::start(cfg, Arc::new(SimulatedBiometricProvider::new())).unwrap();
    let client = daemon_client(dir.path());
    let data_dir = dir.path().join("vault-data");
    let keyfile = dir.path().join("vault.key");
    create_test_vault(&client, &data_dir, &keyfile, TEST_PASS);
    let baseline_id = add_login_item(&client, "Survives Worker Crash", "user@ok", "StillAlive!1");

    // 1. Corrupt `.1pux` and `.kdbx` archives parsed inside real `coyoted --internal-parse-archive` child worker.
    let bad_1pux = dir.path().join("corrupt.1pux");
    fs::write(
        &bad_1pux,
        b"PK\x03\x04\xFF\xFFnot-a-valid-zip-central-directory",
    )
    .unwrap();
    assert!(
        client
            .request(&DaemonRequest::Import1PuxFromPath {
                input_path: bad_1pux.clone(),
                create_vault_folders: true,
                include_archived: true,
                include_trashed: false,
                dry_run: true,
            })
            .is_err()
    );

    let bad_kdbx = dir.path().join("corrupt.kdbx");
    fs::write(
        &bad_kdbx,
        b"\x03\xD9\xA2\x9A\x67\xFB\x4B\xB5\x00\x00\x04\x00truncated",
    )
    .unwrap();
    assert!(
        client
            .request(&DaemonRequest::ImportKdbxFromPath {
                input_path: bad_kdbx.clone(),
                kdbx_password: Some(SensitiveString::new("wrong")),
                keyfile_path: None,
                create_group_folders: true,
                include_recycle_bin: false,
                dry_run: true,
            })
            .is_err()
    );
    match client
        .request(&DaemonRequest::GetItem {
            id: baseline_id,
            reveal: true,
        })
        .unwrap()
    {
        DaemonResponse::Item { ref item } => {
            assert_eq!(
                item.password.as_ref().map(SensitiveString::as_str),
                Some("StillAlive!1")
            );
        }
        _ => panic!("expected Item after corrupt worker archive attempts"),
    }
    server.stop();

    // 2. On Unix, point `archive_worker_path` at a script that immediately triggers `SIGABRT` (`kill -ABRT $$`)
    //    and prove `coyoted` stays alive, unlocked, and serves `GetItem` without dropping the session!
    #[cfg(unix)]
    {
        use std::{io::Write, os::unix::fs::PermissionsExt};
        let abort_worker = dir.path().join("abort-worker.sh");
        {
            let mut f = fs::File::create(&abort_worker).unwrap();
            f.write_all(b"#!/bin/sh\nkill -ABRT $$\n").unwrap();
            f.sync_all().unwrap();
        }
        fs::set_permissions(&abort_worker, fs::Permissions::from_mode(0o700)).unwrap();

        let mut cfg2 = fast_server_config(dir.path());
        cfg2.archive_worker_path = Some(abort_worker);
        let mut server2 =
            DaemonServer::start(cfg2, Arc::new(SimulatedBiometricProvider::new())).unwrap();
        let client2 = daemon_client(dir.path());
        client2
            .request(&DaemonRequest::UnlockWithFactors {
                profile_id: None,
                credentials: human_creds(&keyfile, TEST_PASS),
                target_slot_id: None,
            })
            .unwrap();

        assert!(
            client2
                .request(&DaemonRequest::Import1PuxFromPath {
                    input_path: bad_1pux,
                    create_vault_folders: true,
                    include_archived: true,
                    include_trashed: false,
                    dry_run: false,
                })
                .is_err()
        );
        assert!(
            client2
                .request(&DaemonRequest::ImportKdbxFromPath {
                    input_path: bad_kdbx,
                    kdbx_password: Some(SensitiveString::new("pw")),
                    keyfile_path: None,
                    create_group_folders: true,
                    include_recycle_bin: false,
                    dry_run: false,
                })
                .is_err()
        );

        // `coyoted` is STILL unlocked and `baseline_id` decrypts cleanly!
        let st = match client2.request(&DaemonRequest::Status).unwrap() {
            DaemonResponse::Status { ref status } => status.state,
            _ => panic!("expected Status"),
        };
        assert_eq!(st, SessionState::Unlocked);
        match client2
            .request(&DaemonRequest::GetItem {
                id: baseline_id,
                reveal: true,
            })
            .unwrap()
        {
            DaemonResponse::Item { ref item } => {
                assert_eq!(
                    item.password.as_ref().map(SensitiveString::as_str),
                    Some("StillAlive!1")
                );
            }
            _ => panic!("expected Item"),
        }
        server2.stop();
    }
}

#[test]
fn harvest_warning_at_7_and_human_only_incident_dismissal() {
    let dir = TempDir::new().unwrap();
    let mut server = DaemonServer::start(
        fast_server_config(dir.path()),
        Arc::new(SimulatedBiometricProvider::new()),
    )
    .unwrap();
    let client = daemon_client(dir.path());
    let data_dir = dir.path().join("vault-data");
    let keyfile = dir.path().join("vault.key");
    let (profile_id, _, _) = create_test_vault(&client, &data_dir, &keyfile, TEST_PASS);

    let mut ids = Vec::new();
    for i in 0..10 {
        ids.push(add_login_item(
            &client,
            &format!("Target {i}"),
            &format!("u{i}@example.com"),
            &format!("SecretValue#{i}!2026"),
        ));
    }

    for (idx, id) in ids.iter().take(9).enumerate() {
        let _ = client
            .request(&DaemonRequest::CopyItemSecret {
                id: *id,
                field: CopySecretField::PrimarySecret,
            })
            .unwrap();
        let count = match client.request(&DaemonRequest::Status).unwrap() {
            DaemonResponse::Status { ref status } => status.recent_secret_targets_in_window,
            _ => panic!("expected Status"),
        };
        assert_eq!(usize::from(count), idx + 1);
    }

    // 10th distinct secret target within 10s cold-locks BEFORE returning secret #10!
    let Err(tenth_err) = client.request_detailed(&DaemonRequest::CopyItemSecret {
        id: ids[9],
        field: CopySecretField::PrimarySecret,
    }) else {
        panic!("expected 10th distinct secret read in 10s to trigger HarvestLocked");
    };
    assert!(matches!(
        tenth_err,
        DaemonClientError::Remote {
            kind: DaemonErrorKind::HarvestLocked,
            ..
        }
    ));

    // Re-unlock with human factors and verify dismissal requires valid human credentials.
    client
        .request(&DaemonRequest::UnlockWithFactors {
            profile_id: Some(profile_id),
            credentials: human_creds(&keyfile, TEST_PASS),
            target_slot_id: None,
        })
        .unwrap();
    let incident_id = match client.request(&DaemonRequest::Status).unwrap() {
        DaemonResponse::Status { ref status } => {
            status.unacknowledged_harvest_incidents[0].incident_id
        }
        _ => panic!("expected Status"),
    };

    assert!(
        client
            .request(&DaemonRequest::AcknowledgeHarvestIncident {
                incident_id,
                auth: StepUpAuth::Biometric {
                    yubikey_serial: None,
                    fido2_pin: None,
                },
            })
            .is_err()
    );
    assert!(
        client
            .request(&DaemonRequest::AcknowledgeHarvestIncident {
                incident_id,
                auth: StepUpAuth::HumanCredentials {
                    credentials: human_creds(&keyfile, "wrong-password"),
                },
            })
            .is_err()
    );
    client
        .request(&DaemonRequest::AcknowledgeHarvestIncident {
            incident_id,
            auth: StepUpAuth::HumanCredentials {
                credentials: human_creds(&keyfile, TEST_PASS),
            },
        })
        .unwrap();
    server.stop();
}

#[test]
fn offline_dump_network_isolation_and_public_catalog_single_request_contract() {
    let dir = TempDir::new().unwrap();
    let recorded_requests: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let req_sink = Arc::clone(&recorded_requests);
    let http_client = Arc::new(HardenedHttpClient::with_transport_hook(Arc::new(
        move |method, url| {
            req_sink
                .lock()
                .unwrap()
                .push((method.to_owned(), url.to_owned()));
            if url == "https://haveibeenpwned.com/api/v3/breaches" {
                let catalog_json = br#"[{
                    "Name": "AcmeBreach",
                    "Title": "Acme Breach 2026",
                    "Domain": "acme.example",
                    "BreachDate": "2099-01-01",
                    "PwnCount": 42000,
                    "DataClasses": ["Email addresses", "Passwords"]
                }]"#;
                Ok(BoundedHttpResponse {
                    status: 200,
                    content_type: Some("application/json".into()),
                    retry_after_secs: None,
                    body: Zeroizing::new(catalog_json.to_vec()),
                })
            } else {
                Err(IntegrationError::BlockedOrigin(format!(
                    "unexpected outbound URL: {url}"
                )))
            }
        },
    )));

    // Build a sorted offline HIBP raw dump containing SHA-1("password") = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8.
    let digest_hex = "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8";
    let dump_path = dir.path().join("pwnedpasswords.txt");
    let mut lines = [
        "0000000000000000000000000000000000000000:1".to_owned(),
        format!("{digest_hex}:987"),
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:2".to_owned(),
    ];
    lines.sort();
    fs::write(&dump_path, format!("{}\n", lines.join("\n"))).unwrap();

    let mut cfg = fast_server_config(dir.path());
    cfg.provider_registry = ProviderRegistry::with_http_client(Arc::clone(&http_client));
    let mut server = DaemonServer::start(cfg, Arc::new(SimulatedBiometricProvider::new())).unwrap();
    let client = daemon_client(dir.path());
    let data_dir = dir.path().join("vault-data");
    let keyfile = dir.path().join("vault.key");
    create_test_vault(&client, &data_dir, &keyfile, TEST_PASS);
    add_login_item(
        &client,
        "Acme Offline Check",
        "alice@acme.example",
        "password",
    );

    // Case 1: `offline_dump_with_network_checks_disabled_makes_zero_requests`
    client
        .request(&DaemonRequest::UpdateIntegrationSettings {
            simplelogin_mode: ProviderMode::Disabled,
            simplelogin_api_key: None,
            clear_simplelogin_key: false,
            simplelogin_base_url: None,
            simplelogin_default_mailbox_ids: Vec::new(),
            simplelogin_share_hostname: false,
            hibp_account_mode: ProviderMode::Disabled,
            hibp_api_key: None,
            clear_hibp_key: false,
            hibp_rpm_limit: 10,
            hibp_raw_dump_path: Some(dump_path.clone()),
            clear_hibp_raw_dump_path: false,
        })
        .unwrap();

    client
        .request(&DaemonRequest::StartBreachAudit {
            auth: Some(StepUpAuth::HumanCredentials {
                credentials: human_creds(&keyfile, TEST_PASS),
            }),
            force_refresh: true,
        })
        .unwrap();

    let wait_complete = || {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let status = match client
                .request(&DaemonRequest::GetBreachAuditStatus)
                .unwrap()
            {
                DaemonResponse::BreachAuditStatus { ref status } => status.clone(),
                _ => panic!("expected BreachAuditStatus"),
            };
            if !status.running && status.phase == BreachAuditPhase::Completed {
                return status;
            }
            assert!(
                status.phase != BreachAuditPhase::Failed && Instant::now() < deadline,
                "breach audit failed or timed out: {:?}",
                status.error_message
            );
            thread::sleep(Duration::from_millis(30));
        }
    };

    let offline_report = wait_complete();
    assert_eq!(offline_report.compromised_passwords, 1);
    assert_eq!(offline_report.breached_sites, 0);
    assert_eq!(
        http_client.outbound_request_count(),
        0,
        "offline raw dump + Disabled account mode MUST make ZERO outbound HTTP requests"
    );
    assert!(recorded_requests.lock().unwrap().is_empty());

    // Case 2: `offline_dump_with_public_catalog_makes_only_catalog_request`
    client
        .request(&DaemonRequest::UpdateIntegrationSettings {
            simplelogin_mode: ProviderMode::Disabled,
            simplelogin_api_key: None,
            clear_simplelogin_key: false,
            simplelogin_base_url: None,
            simplelogin_default_mailbox_ids: Vec::new(),
            simplelogin_share_hostname: false,
            hibp_account_mode: ProviderMode::PublicDefault,
            hibp_api_key: None,
            clear_hibp_key: false,
            hibp_rpm_limit: 10,
            hibp_raw_dump_path: Some(dump_path),
            clear_hibp_raw_dump_path: false,
        })
        .unwrap();

    client
        .request(&DaemonRequest::StartBreachAudit {
            auth: Some(StepUpAuth::HumanCredentials {
                credentials: human_creds(&keyfile, TEST_PASS),
            }),
            force_refresh: true,
        })
        .unwrap();
    let catalog_report = wait_complete();
    assert_eq!(catalog_report.compromised_passwords, 1);
    assert_eq!(catalog_report.breached_sites, 1);
    assert_eq!(http_client.outbound_request_count(), 1);
    assert_eq!(
        *recorded_requests.lock().unwrap(),
        vec![(
            "GET".to_owned(),
            "https://haveibeenpwned.com/api/v3/breaches".to_owned()
        )]
    );

    server.stop();
}

#[test]
fn finalize_recovery_rotation_retains_pending_state_on_purge_error_and_purges_conflict_artifacts() {
    let dir = TempDir::new().unwrap();
    let mut cfg = fast_server_config(dir.path());
    cfg.auto_sync_interval = Duration::from_secs(3600);
    let mut server = DaemonServer::start(cfg, Arc::new(SimulatedBiometricProvider::new())).unwrap();
    let client = daemon_client(dir.path());
    let data_dir = dir.path().join("vault-data");
    let keyfile = dir.path().join("vault.key");
    let (profile_id, old_channel, _old_kit) =
        create_test_vault(&client, &data_dir, &keyfile, TEST_PASS);
    add_login_item(&client, "Purge Resilient Item", "ops@coyote", "Secret!1");

    let rotated_kit = match client
        .request(&DaemonRequest::RotateRecoveryKit {
            current: human_creds(&keyfile, TEST_PASS),
        })
        .unwrap()
    {
        DaemonResponse::RecoveryKitRotated { ref qr, .. } => qr.grouped_code.as_str().to_owned(),
        _ => panic!("expected RecoveryKitRotated"),
    };

    let old_channel_dir = data_dir.join(&old_channel);
    assert!(old_channel_dir.is_dir());
    // Drop cloud-provider conflict artifacts and a 100-byte partial `.bin` file into `<old_channel>/`.
    fs::write(
        old_channel_dir.join("foo (Conflicted copy).bin"),
        b"dropbox-conflict-bytes",
    )
    .unwrap();
    fs::write(
        old_channel_dir.join("0123456789abcdef0123456789abcdef.bin"),
        vec![0xAA; 100],
    )
    .unwrap();
    fs::write(
        old_channel_dir.join(".syncthing.partial.tmp"),
        b"syncthing-temp",
    )
    .unwrap();

    // 1. Inject `SyncPoolFailpoint::PurgeChannel` during `FinalizeRecoveryKitRotation`:
    //    `FinalizeRecoveryKitRotation` MUST return `Err` and retain `pending_recovery_rotation`!
    {
        let _fp = install_sync_pool_failpoint(&data_dir, SyncPoolFailpoint::PurgeChannel);
        assert!(
            client
                .request(&DaemonRequest::FinalizeRecoveryKitRotation)
                .is_err(),
            "expected FinalizeRecoveryKitRotation to fail when purge_channel fails"
        );
    }
    assert!(old_channel_dir.is_dir());
    let status_after_failed_purge = match client.request(&DaemonRequest::Status).unwrap() {
        DaemonResponse::Status { ref status } => status.clone(),
        _ => panic!("expected Status"),
    };
    assert!(
        status_after_failed_purge.pending_recovery_kit_rotation,
        "pending_recovery_rotation must remain persisted when purge_channel fails"
    );

    // Confirm SQLite `Vault::pending_recovery_rotation()` is still present and `acknowledged == true`.
    let cache_path = VaultProfileRegistry::load(&dir.path().join("state"))
        .unwrap()
        .get(&profile_id)
        .unwrap()
        .cache_vault_path
        .clone();
    let key_bytes = fs::read(&keyfile).unwrap();
    let kf_factor = derive_keyfile_slices_factor(&[key_bytes.as_slice()]).unwrap();
    {
        let direct = Vault::open_with_factors(
            &cache_path,
            UnlockFactors {
                master_password: &SecretString::from(TEST_PASS),
                keyfile_factor: &kf_factor,
                hardware_provider: None,
                target_slot_id: None,
            },
        )
        .unwrap();
        let (pending, persisted_qr) = direct
            .pending_recovery_rotation()
            .unwrap()
            .expect("expected persisted pending_recovery_rotation in Vault");
        assert!(pending.acknowledged);
        assert_eq!(pending.previous_channel_id, old_channel);
        assert_eq!(persisted_qr.grouped_code.as_str(), rotated_kit);
    }

    // 2. With failpoint removed, re-running `FinalizeRecoveryKitRotation` purges `<old_channel>/`
    //    (including the conflict copy and 100-byte partial `.bin`) and clears `pending_recovery_rotation`!
    client
        .request(&DaemonRequest::FinalizeRecoveryKitRotation)
        .unwrap();
    assert!(!old_channel_dir.exists());
    let status_after_retry = match client.request(&DaemonRequest::Status).unwrap() {
        DaemonResponse::Status { ref status } => status.clone(),
        _ => panic!("expected Status"),
    };
    assert!(!status_after_retry.pending_recovery_kit_rotation);
    server.stop();
}

#[test]
fn capsule_rotation_abort_after_each_write_leaves_zero_untracked_orphans() {
    for (scenario, write_idx) in [
        ("capsule_rotate_abort_1", 1usize),
        ("capsule_rotate_abort_2", 2usize),
        ("capsule_rotate_abort_3", 3usize),
    ] {
        let dir = TempDir::new().unwrap();
        let (vault_path, data_dir, channel_hex, recovery_kit) =
            setup_standalone_crash_fixture(dir.path());
        spawn_crash_child(scenario, dir.path());

        let key_bytes = fs::read(dir.path().join("device.key")).unwrap();
        let keyfile = derive_keyfile_slices_factor(&[key_bytes.as_slice()]).unwrap();
        let pw = SecretString::from(TEST_PASS);
        let pool = BlindSyncPool::new(data_dir.clone()).unwrap();

        {
            let mut vault = Vault::open_with_factors(
                &vault_path,
                UnlockFactors {
                    master_password: &pw,
                    keyfile_factor: &keyfile,
                    hardware_provider: None,
                    target_slot_id: None,
                },
            )
            .unwrap();
            let structured_ids = vault.sync_structured_object_ids().unwrap();
            let local_chaff_ids = vault.sync_local_chaff_ids(&channel_hex).unwrap();
            let on_disk_ids = pool.object_ids(&channel_hex).unwrap();
            let tracked: BTreeSet<[u8; 16]> =
                structured_ids.union(&local_chaff_ids).copied().collect();
            assert!(
                on_disk_ids.is_subset(&tracked),
                "abort after write #{write_idx} left untracked orphan(s): on_disk={} tracked={}",
                on_disk_ids.len(),
                tracked.len()
            );

            // Replay/quantize and verify convergence back to Quantum: 8 with zero untracked files.
            if let Some(pending) = vault.pending_sync_capsule().unwrap() {
                let prev = pending
                    .previous_object_id
                    .or_else(|| Some(vault.sync_state().unwrap().capsule_object_id));
                let _ = pool
                    .rotate_capsule_for_vault(
                        &mut vault,
                        &channel_hex,
                        prev,
                        &pending,
                        SYNC_OBJECT_BYTES_V1,
                    )
                    .unwrap();
            }
            let post_structured = vault.sync_structured_object_ids().unwrap();
            pool.quantize_pool_for_vault(
                &mut vault,
                &channel_hex,
                &post_structured,
                SYNC_OBJECT_BYTES_V1,
            )
            .unwrap();

            let final_structured = vault.sync_structured_object_ids().unwrap();
            let final_chaff = vault.sync_local_chaff_ids(&channel_hex).unwrap();
            let final_on_disk = pool.object_ids(&channel_hex).unwrap();
            let final_tracked: BTreeSet<[u8; 16]> =
                final_structured.union(&final_chaff).copied().collect();
            assert_eq!(final_on_disk.len() % 8, 0);
            assert!(final_on_disk.is_subset(&final_tracked));
        }

        // Verify `CYQ1` recovery succeeds cleanly on a fresh peer after `AbortAfterWrites(write_idx)`!
        let peer_root = dir.path().join("peer");
        let mut peer_server = DaemonServer::start(
            fast_server_config(&peer_root),
            Arc::new(SimulatedBiometricProvider::new()),
        )
        .unwrap();
        let peer_client = daemon_client(&peer_root);
        match peer_client
            .request(&DaemonRequest::ConnectVaultDataFolder {
                display_name: Some("Post-Capsule-Abort Peer".into()),
                data_dir,
                recovery_qr_code: SensitiveString::new(&recovery_kit),
                master_password: SensitiveString::new(TEST_PASS),
                remember_in_keychain: false,
                keyfile_path: Some(peer_root.join("peer.key")),
                enroll_biometric: false,
            })
            .unwrap()
        {
            DaemonResponse::VaultConnected { imported_items, .. } => {
                assert_eq!(imported_items, 1);
            }
            _ => panic!("expected VaultConnected after AbortAfterWrites({write_idx})"),
        }
        peer_server.stop();
    }
}

#[test]
fn paged_query_items_linked_edges_incremental_mutations_and_lock_scrub() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    let mut server = DaemonServer::start(
        fast_server_config(root),
        Arc::new(SimulatedBiometricProvider::new()),
    )
    .unwrap();
    let client = daemon_client(root);
    let data_dir = root.join("data");
    let keyfile = root.join("device.key");
    let (_profile_id, _channel, _kit) = create_test_vault(&client, &data_dir, &keyfile, TEST_PASS);

    let ssh_id = add_login_item(&client, "Bastion Key #2", "ops", "secret-2");
    let app_id = match client
        .request(&DaemonRequest::AddItem {
            title: "Bastion Key #10".into(),
            username: "deploy@github.com".into(),
            password: SensitiveString::new("secret-10"),
            item_type: ItemType::Login,
            totp: Some(SensitiveString::new("JBSWY3DPEHPK3PXP")),
            details: None,
            custom_fields: vec![CustomFieldInput {
                label: "Deploy Key".into(),
                kind: coyote_vault_core::envelope::CustomFieldKind::ItemLink,
                value: Some(SensitiveString::new(ssh_id.to_string())),
                existing_index: None,
            }],
            url: Some("https://github.com/coyote".into()),
            notes: None,
            folder_id: None,
            favorite: false,
            personal_folder_id: None,
            tags: vec!["prod".into()],
        })
        .unwrap()
    {
        DaemonResponse::ItemAdded { id } => id,
        _ => panic!("expected ItemAdded"),
    };

    // 1. Natural title sorting ("#2" before "#10") + sidebar metrics + pagination
    let mut q = ItemQueryParams::default();
    q.scope = ItemQueryScope::All;
    q.sort_by = "title_asc".into();
    q.limit = 1;
    q.offset = 0;
    q.selected_id = Some(app_id);
    q.include_sidebar_metrics = true;
    match client
        .request(&DaemonRequest::QueryItems { query: Box::new(q) })
        .unwrap()
    {
        DaemonResponse::QueriedItems { ref page } => {
            assert_eq!(page.total_matched, 2);
            assert_eq!(page.items.len(), 1);
            assert_eq!(page.items[0].id, ssh_id);
            assert_eq!(page.selected_index, Some(1));
            assert_eq!(page.prev_item_id, Some(ssh_id));
            let metrics = page.sidebar_metrics.as_ref().unwrap();
            assert_eq!(metrics.active_count, 2);
            assert_eq!(metrics.favorite_count, 0);
        }
        _ => panic!("expected QueriedItems"),
    }

    // 2. Bidirectional linked-item resolution (`GetLinkedItems`) + batch `GetItemSummaries`
    match client
        .request(&DaemonRequest::GetLinkedItems { id: ssh_id })
        .unwrap()
    {
        DaemonResponse::LinkedItems { ref links } => {
            assert_eq!(links.len(), 1);
            assert!(links[0].incoming);
            assert_eq!(links[0].item.id, app_id);
        }
        _ => panic!("expected LinkedItems"),
    }
    match client
        .request(&DaemonRequest::GetItemSummaries {
            ids: vec![app_id, ssh_id],
        })
        .unwrap()
    {
        DaemonResponse::Items { ref items } => assert_eq!(items.len(), 2),
        _ => panic!("expected Items"),
    }

    // 3. Incremental O(1) favorite + trash + permanent delete update summary index immediately
    client
        .request(&DaemonRequest::SetItemFavorite {
            id: app_id,
            favorite: true,
        })
        .unwrap();
    let mut fav_q = ItemQueryParams::default();
    fav_q.scope = ItemQueryScope::Favorites;
    fav_q.include_sidebar_metrics = true;
    match client
        .request(&DaemonRequest::QueryItems {
            query: Box::new(fav_q),
        })
        .unwrap()
    {
        DaemonResponse::QueriedItems { ref page } => {
            assert_eq!(page.total_matched, 1);
            assert_eq!(page.items[0].id, app_id);
            assert_eq!(page.sidebar_metrics.as_ref().unwrap().favorite_count, 1);
        }
        _ => panic!("expected QueriedItems"),
    }

    client
        .request(&DaemonRequest::TrashItem { id: app_id })
        .unwrap();
    client
        .request(&DaemonRequest::DeleteItem { id: ssh_id })
        .unwrap();
    let mut trash_q = ItemQueryParams::default();
    trash_q.scope = ItemQueryScope::Trash;
    trash_q.include_sidebar_metrics = true;
    match client
        .request(&DaemonRequest::QueryItems {
            query: Box::new(trash_q),
        })
        .unwrap()
    {
        DaemonResponse::QueriedItems { ref page } => {
            assert_eq!(page.total_matched, 1);
            assert_eq!(page.items[0].id, app_id);
            let metrics = page.sidebar_metrics.as_ref().unwrap();
            assert_eq!(metrics.active_count, 0);
            assert_eq!(metrics.trash_count, 1);
        }
        _ => panic!("expected QueriedItems"),
    }

    // 4. Locking drops and zeroizes `VaultSummaryIndex`; paged endpoints reject while locked
    client.request(&DaemonRequest::Lock { hard: true }).unwrap();
    let locked_err = client
        .request(&DaemonRequest::QueryItems {
            query: Box::new(ItemQueryParams::default()),
        })
        .err()
        .expect("QueryItems must fail while locked");
    assert!(matches!(
        locked_err,
        coyote_vault_core::VaultError::AuthenticationFailed
    ));

    server.stop();
}

#[test]
fn autosync_aborts_cleanly_across_profile_switch_and_distress_without_cross_polluting_or_writing_data_dir()
 {
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    let mut cfg = fast_server_config(root);
    cfg.auto_sync_interval = Duration::from_millis(60);
    let mut server = DaemonServer::start(cfg, Arc::new(SimulatedBiometricProvider::new())).unwrap();
    let client = daemon_client(root);

    let data_dir_a = root.join("data-profile-a");
    let key_a = root.join("profile-a.key");
    let (profile_a, channel_a, kit_a) = create_test_vault(&client, &data_dir_a, &key_a, TEST_PASS);
    let synced_baseline_id = add_login_item(
        &client,
        "Baseline Synced A",
        "baseline@a.example",
        "Baseline-Secret-A!",
    );
    client
        .request(&DaemonRequest::SyncDataDirectory {
            folder_id: None,
            shared_dir: None,
        })
        .unwrap();

    let data_dir_b = root.join("data-profile-b");
    let key_b = root.join("profile-b.key");
    let (profile_b, channel_b, _kit_b) =
        create_test_vault(&client, &data_dir_b, &key_b, ROTATED_PASS);

    // Switch back to Profile A and snapshot both blind-channel directories before dirtying Profile A.
    client
        .request(&DaemonRequest::UnlockWithFactors {
            profile_id: Some(profile_a),
            credentials: human_creds(&key_a, TEST_PASS),
            target_slot_id: None,
        })
        .unwrap();
    let cache_a = VaultProfileRegistry::load(&root.join("state"))
        .unwrap()
        .get(&profile_a)
        .unwrap()
        .cache_vault_path
        .clone();

    let list_bin_names = |channel_dir: &Path| -> BTreeSet<String> {
        fs::read_dir(channel_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|name| name.ends_with(".bin"))
            .collect()
    };
    let channel_dir_a = data_dir_a.join(&channel_a);
    let channel_dir_b = data_dir_b.join(&channel_b);
    let baseline_bins_a = list_bin_names(&channel_dir_a);
    let baseline_bins_b = list_bin_names(&channel_dir_b);

    // --- Phase 1: Hard Lock + Profile Switch while `coyoted-autosync` is mid-seal at `BeforeSyncPoolWrite` ---
    let (entered_tx1, entered_rx1) = std::sync::mpsc::channel();
    let (release_tx1, release_rx1) = std::sync::mpsc::channel();
    let release_mutex1 = Mutex::new(release_rx1);
    let fp1 = install_failpoint(
        Some(cache_a.clone()),
        CoreFailpoint::BeforeSyncPoolWrite,
        FailpointAction::Custom(Arc::new(move || {
            let _ = entered_tx1.send(());
            if let Ok(rx) = release_mutex1.lock() {
                let _ = rx.recv_timeout(Duration::from_secs(10));
            }
            Ok(())
        })),
    );

    let _unsynced_a1 = add_login_item(
        &client,
        "Aborted On Switch A",
        "switch@a.example",
        "Switch-Aborted-Secret!",
    );
    entered_rx1
        .recv_timeout(Duration::from_secs(8))
        .expect("coyoted-autosync should seal dirty delta and reach BeforeSyncPoolWrite");

    // Issue `Lock { hard: true }` on a concurrent client: `Session` locks immediately, while the
    // request blocks on `sync_lock` until `coyoted-autosync` aborts and drops its sealed delta!
    let root_for_lock = root.to_path_buf();
    let lock_finished = Arc::new(AtomicBool::new(false));
    let lock_finished_clone = Arc::clone(&lock_finished);
    let lock_thread = thread::spawn(move || {
        let c = daemon_client(&root_for_lock);
        c.request(&DaemonRequest::Lock { hard: true }).unwrap();
        lock_finished_clone.store(true, Ordering::SeqCst);
    });

    let observer = daemon_client(root);
    let lock_observed_deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let st = match observer.request(&DaemonRequest::Status).unwrap() {
            DaemonResponse::Status { ref status } => status.state,
            _ => panic!("expected Status"),
        };
        if st == SessionState::ColdLocked {
            break;
        }
        assert!(
            Instant::now() < lock_observed_deadline,
            "Session should transition to ColdLocked before waiting on sync_lock"
        );
        thread::sleep(Duration::from_millis(15));
    }
    assert!(
        !lock_finished.load(Ordering::SeqCst),
        "Lock {{ hard: true }} must wait on sync_lock until in-flight coyoted-autosync exits"
    );

    let _ = release_tx1.send(());
    lock_thread.join().unwrap();
    drop(fp1);

    assert_eq!(
        list_bin_names(&channel_dir_a),
        baseline_bins_a,
        "aborted coyoted-autosync pass must write zero .bin files to Profile A data_dir after hard lock"
    );

    // Switch immediately to Profile B, write + sync an item on Profile B, and verify zero cross-profile pollution.
    client
        .request(&DaemonRequest::UnlockWithFactors {
            profile_id: Some(profile_b),
            credentials: human_creds(&key_b, ROTATED_PASS),
            target_slot_id: None,
        })
        .unwrap();
    let b_item_id = add_login_item(
        &client,
        "Profile B Exclusive",
        "only@b.example",
        "Profile-B-Only-Secret!",
    );
    client
        .request(&DaemonRequest::SyncDataDirectory {
            folder_id: None,
            shared_dir: None,
        })
        .unwrap();
    match client
        .request(&DaemonRequest::ListItems { folder_id: None })
        .unwrap()
    {
        DaemonResponse::Items { ref items } => {
            assert_eq!(items.len(), 1);
            assert_eq!(items[0].id, b_item_id);
        }
        _ => panic!("expected Items"),
    }
    assert_ne!(list_bin_names(&channel_dir_b), baseline_bins_b);
    assert_eq!(
        list_bin_names(&channel_dir_a),
        baseline_bins_a,
        "Profile B activity must never touch Profile A blind pool"
    );
    match client.request(&DaemonRequest::Status).unwrap() {
        DaemonResponse::Status { ref status } => {
            assert_eq!(
                status.last_sync_error, None,
                "epoch-aborted auto-sync must not surface a stale AuthenticationFailed sync error"
            );
        }
        _ => panic!("expected Status"),
    }

    // --- Phase 2: Emergency Distress PIN while `coyoted-autosync` is paused at `BeforeSyncPoolWrite` ---
    // Lock Profile B cleanly so we don't flush Profile A's new unsynced item prematurely, then unlock Profile A.
    client.request(&DaemonRequest::Lock { hard: true }).unwrap();
    client
        .request(&DaemonRequest::UnlockWithFactors {
            profile_id: Some(profile_a),
            credentials: human_creds(&key_a, TEST_PASS),
            target_slot_id: None,
        })
        .unwrap();
    // Sync the earlier item so we establish a known pre-Distress baseline on `data_dir_a`, then enroll Distress PIN.
    client
        .request(&DaemonRequest::SyncDataDirectory {
            folder_id: None,
            shared_dir: None,
        })
        .unwrap();
    let pre_distress_bins_a = list_bin_names(&channel_dir_a);
    let distress_pin = "duress-abort-9911";
    client
        .request(&DaemonRequest::SetDistressPin {
            current: human_creds(&key_a, TEST_PASS),
            distress_pin: SensitiveString::new(distress_pin),
        })
        .unwrap();

    let (entered_tx2, entered_rx2) = std::sync::mpsc::channel();
    let (release_tx2, release_rx2) = std::sync::mpsc::channel();
    let release_mutex2 = Mutex::new(release_rx2);
    let fp2 = install_failpoint(
        Some(cache_a),
        CoreFailpoint::BeforeSyncPoolWrite,
        FailpointAction::Custom(Arc::new(move || {
            let _ = entered_tx2.send(());
            if let Ok(rx) = release_mutex2.lock() {
                let _ = rx.recv_timeout(Duration::from_secs(10));
            }
            Ok(())
        })),
    );

    let unsynced_pre_distress = add_login_item(
        &client,
        "Never Synced Pre-Distress Secret",
        "secret@a.example",
        "Must-Never-Reach-Cloud-On-Distress!",
    );
    entered_rx2
        .recv_timeout(Duration::from_secs(8))
        .expect("coyoted-autosync should reach BeforeSyncPoolWrite before Distress");

    // Submit Distress PIN inside a human-authenticated security request (`RotateMasterPassword`) while
    // `coyoted-autosync` is paused holding `PreparedSyncDelta` right before `.bin` publication!
    let root_for_distress = root.to_path_buf();
    let key_a_for_distress = key_a.clone();
    let distress_finished = Arc::new(AtomicBool::new(false));
    let distress_finished_clone = Arc::clone(&distress_finished);
    let distress_thread = thread::spawn(move || {
        let c = daemon_client(&root_for_distress);
        let res = c.request(&DaemonRequest::RotateMasterPassword {
            current: human_creds(&key_a_for_distress, distress_pin),
            new_password: SensitiveString::new("unused-new-passphrase-2026!"),
        });
        distress_finished_clone.store(true, Ordering::SeqCst);
        res
    });

    let distress_lock_deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let st = match observer.request(&DaemonRequest::Status).unwrap() {
            DaemonResponse::Status { ref status } => status.state,
            _ => panic!("expected Status"),
        };
        if st == SessionState::ColdLocked && !key_a.exists() {
            break;
        }
        assert!(
            Instant::now() < distress_lock_deadline,
            "Distress match must immediately ColdLock and wipe .key before waiting on sync_lock"
        );
        thread::sleep(Duration::from_millis(20));
    }
    assert!(
        !distress_finished.load(Ordering::SeqCst),
        "Distress execution must synchronize on sync_lock before returning to caller"
    );

    let _ = release_tx2.send(());
    let distress_res = distress_thread.join().unwrap();
    drop(fp2);
    assert!(matches!(
        distress_res,
        Err(coyote_vault_core::VaultError::AuthenticationFailed)
    ));
    assert_eq!(
        list_bin_names(&channel_dir_a),
        pre_distress_bins_a,
        "in-flight coyoted-autosync must abort without writing any .bin to data_dir once Distress fires"
    );
    server.stop();

    // Verify clean-device recovery from `data_dir_a` + `kit_a` + `TEST_PASS` succeeds and does NOT
    // contain `unsynced_pre_distress`!
    let clean_root = root.join("clean-recovery-device");
    let mut clean_cfg = fast_server_config(&clean_root);
    clean_cfg.auto_sync_interval = Duration::from_secs(3600);
    let mut clean_server =
        DaemonServer::start(clean_cfg, Arc::new(SimulatedBiometricProvider::new())).unwrap();
    let clean_client = daemon_client(&clean_root);
    clean_client
        .request(&DaemonRequest::ConnectVaultDataFolder {
            display_name: Some("Recovered A".into()),
            data_dir: data_dir_a,
            recovery_qr_code: SensitiveString::new(&kit_a),
            master_password: SensitiveString::new(TEST_PASS),
            remember_in_keychain: false,
            keyfile_path: Some(clean_root.join("recovered-a.key")),
            enroll_biometric: false,
        })
        .unwrap();
    match clean_client
        .request(&DaemonRequest::ListItems { folder_id: None })
        .unwrap()
    {
        DaemonResponse::Items { ref items } => {
            assert!(items.iter().any(|i| i.id == synced_baseline_id));
            assert!(
                !items.iter().any(|i| i.id == unsynced_pre_distress),
                "pre-Distress in-flight delta must never reach data_dir"
            );
        }
        _ => panic!("expected Items"),
    }
    clean_server.stop();
}
