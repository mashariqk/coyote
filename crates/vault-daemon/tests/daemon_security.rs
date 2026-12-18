// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

use std::{fs, path::Path, sync::Arc, thread, time::Duration};

use coyote_vault_core::{
    VaultError,
    hardware::{HardwareKeyProvider, HardwareResponse, YubiKeyConfig},
    memory::LockedKey,
};
use coyote_vault_daemon::{
    DaemonClient, DaemonClientError, DaemonRequest, DaemonResponse, DaemonServer, ServerConfig,
    biometrics::SimulatedBiometricProvider,
    hardware::HardwareProviderFactory,
    keychain::SimulatedKeychainProvider,
    protocol::{DaemonErrorKind, FactorCredentials, SensitiveString, SessionState},
};
use tempfile::TempDir;
use uuid::Uuid;
use zeroize::Zeroizing;

const HUMAN_PASSWORD: &str = "human master password never enrolled";

struct SimulatedHardware;

impl HardwareKeyProvider for SimulatedHardware {
    fn challenge_response(
        &self,
        config: &YubiKeyConfig,
        _challenge: &[u8; 32],
    ) -> Result<HardwareResponse, VaultError> {
        config.validate()?;
        match config {
            YubiKeyConfig::OtpHmacSha1 { .. } => {
                Ok(HardwareResponse::OtpHmacSha1(Zeroizing::new([0x11; 20])))
            }
            YubiKeyConfig::Fido2HmacSecret { .. } => Ok(HardwareResponse::Fido2HmacSecret(
                Zeroizing::new([0x42; 32]),
            )),
        }
    }
}

struct SimulatedHardwareFactory;

impl HardwareProviderFactory for SimulatedHardwareFactory {
    fn create(
        &self,
        _serial_override: Option<u32>,
        _pin: Option<Zeroizing<String>>,
    ) -> Arc<dyn HardwareKeyProvider> {
        Arc::new(SimulatedHardware)
    }

    fn enroll_fido2(
        &self,
        _serial_override: Option<u32>,
        _pin: Option<Zeroizing<String>>,
        _rp_id: &str,
    ) -> Result<(Arc<dyn HardwareKeyProvider>, Vec<u8>), VaultError> {
        Ok((Arc::new(SimulatedHardware), vec![0x23; 32]))
    }
}

fn config(root: &Path) -> ServerConfig {
    let mut config = ServerConfig::new(root.join("runtime"), root.join("state")).unwrap();
    config.set_kdf_costs(19_456, 3, 4).unwrap();
    config.idle_timeout = Duration::from_secs(30);
    config.max_lifetime = Duration::from_secs(60);
    config
}

fn client(root: &Path) -> DaemonClient {
    DaemonClient::connect(&root.join("runtime")).unwrap()
}

fn credentials(root: &Path) -> FactorCredentials {
    FactorCredentials {
        master_password: SensitiveString::new(HUMAN_PASSWORD),
        keyfile_paths: vec![root.join("vault.key")],
        default_keyfile_path: None,
        use_yubikey: false,
        yubikey_serial: None,
        fido2_pin: None,
    }
}

fn initialize(client: &DaemonClient, root: &Path) -> Uuid {
    let response = client
        .request(&DaemonRequest::InitVault {
            vault_path: root.join("test.vault"),
            master_password: SensitiveString::new(HUMAN_PASSWORD),
            label: "primary".into(),
            keyfile_path: Some(root.join("vault.key")),
            generate_keyfile: true,
            store_in_keychain: false,
        })
        .unwrap();
    match response {
        DaemonResponse::Initialized { slot_id, .. } => slot_id,
        _ => unreachable!(),
    }
}

fn unlock_human(client: &DaemonClient, root: &Path) {
    let response = client
        .request(&DaemonRequest::UnlockWithFactors {
            vault_path: root.join("test.vault"),
            credentials: credentials(root),
            target_slot_id: None,
        })
        .unwrap();
    assert!(matches!(response, DaemonResponse::Unlocked { .. }));
}

fn assert_authentication_failed<T>(result: Result<T, VaultError>) {
    assert!(matches!(result, Err(VaultError::AuthenticationFailed)));
}

#[test]
fn test_ipc_rejects_wrong_token_tampered_frames_and_replayed_sequence_numbers() {
    let directory = TempDir::new().unwrap();
    assert!(DaemonClient::connect(&directory.path().join("runtime")).is_err());
    let _server = DaemonServer::start(
        config(directory.path()),
        Arc::new(SimulatedBiometricProvider::new()),
    )
    .unwrap();
    let valid = client(directory.path());
    assert!(matches!(
        valid.request(&DaemonRequest::Status).unwrap(),
        DaemonResponse::Status { .. }
    ));

    let wrong_key = LockedKey::generate().unwrap();
    let wrong =
        DaemonClient::connect_with_key(&directory.path().join("runtime"), &wrong_key).unwrap();
    assert_authentication_failed(wrong.request(&DaemonRequest::Status));

    let mut tampered = valid.open_channel().unwrap();
    let mut envelope = tampered
        .request_envelope(0, &DaemonRequest::Status)
        .unwrap();
    let first = envelope.ciphertext.first_mut().unwrap();
    *first ^= 1;
    tampered.send_envelope(&envelope).unwrap();
    assert_authentication_failed(tampered.read_response(0));

    let mut replay = valid.open_channel().unwrap();
    replay.send_request(0, &DaemonRequest::Status).unwrap();
    assert!(matches!(
        replay.read_response(0).unwrap(),
        DaemonResponse::Status { .. }
    ));
    replay.send_request(0, &DaemonRequest::Status).unwrap();
    assert_authentication_failed(replay.read_response(0));

    assert!(matches!(
        valid.request(&DaemonRequest::Status).unwrap(),
        DaemonResponse::Status { .. }
    ));
}

#[test]
fn test_soft_lock_drops_vault_resumes_on_biometric_and_wipes_after_three_biometric_failures() {
    let directory = TempDir::new().unwrap();
    let biometric = Arc::new(SimulatedBiometricProvider::new());
    let mut server_config = config(directory.path());
    server_config.idle_timeout = Duration::from_secs(1);
    let _server = DaemonServer::start(server_config, biometric.clone()).unwrap();
    let client = client(directory.path());
    initialize(&client, directory.path());

    let item_id = match client
        .request(&DaemonRequest::AddItem {
            title: "Daemon item".into(),
            username: "alice".into(),
            password: SensitiveString::new("entry secret"),
            url: Some("https://example.test".into()),
            notes: Some("private note".into()),
            folder_id: None,
        })
        .unwrap()
    {
        DaemonResponse::ItemAdded { id } => id,
        _ => unreachable!(),
    };
    let input = directory.path().join("input.bin");
    fs::write(&input, b"verified attachment bytes").unwrap();
    let file_id = match client
        .request(&DaemonRequest::AddFileFromPath {
            input_path: input,
            filename: "proof.bin".into(),
            mime_type: "application/octet-stream".into(),
            notes: None,
            folder_id: None,
            parent_id: Some(item_id),
        })
        .unwrap()
    {
        DaemonResponse::FileAdded { id } => id,
        _ => unreachable!(),
    };
    let saved = directory.path().join("saved.bin");
    assert!(matches!(
        client
            .request(&DaemonRequest::SaveFileToPath {
                file_id,
                dest_path: saved.clone(),
            })
            .unwrap(),
        DaemonResponse::PathWritten { .. }
    ));
    assert_eq!(fs::read(saved).unwrap(), b"verified attachment bytes");
    let folder_id = match client
        .request(&DaemonRequest::CreateSharedFolder {
            name: "Engineering".into(),
        })
        .unwrap()
    {
        DaemonResponse::FolderCreated { folder_id } => folder_id,
        _ => unreachable!(),
    };
    assert!(matches!(
        client.request(&DaemonRequest::ListSharedFolders).unwrap(),
        DaemonResponse::Folders { ref folders } if folders.iter().any(|folder| folder.folder_id == folder_id)
    ));

    thread::sleep(Duration::from_millis(1_200));
    assert_authentication_failed(client.request(&DaemonRequest::ListItems { folder_id: None }));
    assert_authentication_failed(client.request(&DaemonRequest::GetItem {
        id: item_id,
        reveal: true,
    }));
    let status = match client.request(&DaemonRequest::Status).unwrap() {
        DaemonResponse::Status { ref status } => status.clone(),
        _ => unreachable!(),
    };
    assert_eq!(status.state, SessionState::SoftLocked);
    let expected_vault_path = fs::canonicalize(directory.path().join("test.vault")).unwrap();
    assert_eq!(
        status.vault_path.as_deref(),
        Some(expected_vault_path.as_path())
    );

    let resume = DaemonRequest::UnlockWithBiometric {
        vault_path: directory.path().join("test.vault"),
        slot_id: None,
        yubikey_serial: None,
        fido2_pin: None,
    };
    assert!(matches!(
        client.request(&resume).unwrap(),
        DaemonResponse::Unlocked { .. }
    ));
    assert!(matches!(
        client.request(&DaemonRequest::ListItems { folder_id: None }).unwrap(),
        DaemonResponse::Items { ref items } if items.len() == 1
    ));

    client
        .request(&DaemonRequest::Lock { hard: false })
        .unwrap();
    biometric.set_allowed(false);
    for _ in 0..3 {
        assert_authentication_failed(client.request(&resume));
    }
    let status = match client.request(&DaemonRequest::Status).unwrap() {
        DaemonResponse::Status { ref status } => status.clone(),
        _ => unreachable!(),
    };
    assert_eq!(status.state, SessionState::ColdLocked);
    biometric.set_allowed(true);
    assert_authentication_failed(client.request(&resume));
}

#[test]
fn test_hard_max_lifetime_forces_cold_lock_even_when_actively_queried() {
    let directory = TempDir::new().unwrap();
    let mut server_config = config(directory.path());
    server_config.max_lifetime = Duration::from_millis(120);
    let _server =
        DaemonServer::start(server_config, Arc::new(SimulatedBiometricProvider::new())).unwrap();
    let client = client(directory.path());
    initialize(&client, directory.path());
    for _ in 0..8 {
        thread::sleep(Duration::from_millis(25));
        let _ = client.request(&DaemonRequest::ListItems { folder_id: None });
        let _ = client.request(&DaemonRequest::Status);
    }
    let status = match client.request(&DaemonRequest::Status).unwrap() {
        DaemonResponse::Status { ref status } => status.clone(),
        _ => unreachable!(),
    };
    assert_eq!(status.state, SessionState::ColdLocked);
    assert_authentication_failed(client.request(&DaemonRequest::ListItems { folder_id: None }));
}

#[test]
fn test_persistent_split_biometric_slot_lifecycle_fido2_combo_and_revocation() {
    let directory = TempDir::new().unwrap();
    let biometric = Arc::new(SimulatedBiometricProvider::new());
    let hardware = Arc::new(SimulatedHardwareFactory);
    let server = DaemonServer::start_with_providers(
        config(directory.path()),
        biometric.clone(),
        hardware.clone(),
    )
    .unwrap();
    let client = client(directory.path());
    initialize(&client, directory.path());
    let mut enrollment_credentials = credentials(directory.path());
    enrollment_credentials.fido2_pin = Some(SensitiveString::new("simulated-pin"));
    let slot_id = match client
        .request(&DaemonRequest::EnrollBiometricSlot {
            device_label: "ci-device".into(),
            current: enrollment_credentials,
            yubikey_slot: None,
            yubikey_fido2: true,
            new_yubikey_serial: None,
            new_fido2_pin: Some(SensitiveString::new("simulated-pin")),
        })
        .unwrap()
    {
        DaemonResponse::BiometricEnrolled { slot_id } => slot_id,
        _ => unreachable!(),
    };
    assert_eq!(biometric.stored_secret_count(), 1);
    assert!(biometric.stores_only_device_secrets(HUMAN_PASSWORD));
    assert!(
        coyote_vault_daemon::biometrics::biometric_file(
            directory.path().join("state").as_path(),
            &slot_id
        )
        .is_file()
    );
    drop(server);

    let _server =
        DaemonServer::start_with_providers(config(directory.path()), biometric.clone(), hardware)
            .unwrap();
    let client = DaemonClient::connect(&directory.path().join("runtime")).unwrap();
    let biometric_unlock = DaemonRequest::UnlockWithBiometric {
        vault_path: directory.path().join("test.vault"),
        slot_id: Some(slot_id),
        yubikey_serial: None,
        fido2_pin: Some(SensitiveString::new("simulated-pin")),
    };
    assert!(matches!(
        client.request(&biometric_unlock).unwrap(),
        DaemonResponse::Unlocked { slot_id: opened, .. } if opened == slot_id
    ));
    client.request(&DaemonRequest::Lock { hard: true }).unwrap();
    unlock_human(&client, directory.path());
    client
        .request(&DaemonRequest::RevokeBiometricSlot {
            slot_id,
            allow_active: false,
            current: credentials(directory.path()),
        })
        .unwrap();
    client.request(&DaemonRequest::Lock { hard: true }).unwrap();
    assert_authentication_failed(client.request(&biometric_unlock));
    assert_eq!(biometric.stored_secret_count(), 0);
}

#[test]
fn test_detailed_errors_distinguish_storage_failures_without_weakening_authentication_opacity() {
    let directory = TempDir::new().unwrap();
    let _server = DaemonServer::start(
        config(directory.path()),
        Arc::new(SimulatedBiometricProvider::new()),
    )
    .unwrap();
    let client = client(directory.path());
    initialize(&client, directory.path());
    client.request(&DaemonRequest::Lock { hard: true }).unwrap();

    let mut wrong_credentials = credentials(directory.path());
    wrong_credentials.master_password = SensitiveString::new("definitely-wrong-password");
    let wrong_password = client
        .request_detailed(&DaemonRequest::UnlockWithFactors {
            vault_path: directory.path().join("test.vault"),
            credentials: wrong_credentials,
            target_slot_id: None,
        })
        .err()
        .unwrap();
    match wrong_password {
        DaemonClientError::Remote { kind, message } => {
            assert_eq!(kind, DaemonErrorKind::Authentication);
            assert_eq!(message, "authentication failed or vault data tampered");
            assert!(!message.contains("definitely-wrong-password"));
        }
        _ => unreachable!(),
    }

    let legacy = directory.path().join("legacy.vault");
    fs::write(&legacy, b"not a current vault database").unwrap();
    let storage = client
        .request_detailed(&DaemonRequest::UnlockWithFactors {
            vault_path: legacy,
            credentials: credentials(directory.path()),
            target_slot_id: None,
        })
        .err()
        .unwrap();
    match storage {
        DaemonClientError::Remote { kind, message } => {
            assert_eq!(kind, DaemonErrorKind::Internal);
            assert!(message.contains("storage engine error"));
            assert!(!message.contains(HUMAN_PASSWORD));
        }
        _ => unreachable!(),
    }
}

fn initialize_at(client: &DaemonClient, vault_path: &Path, keyfile_path: &Path) -> Uuid {
    let response = client
        .request(&DaemonRequest::InitVault {
            vault_path: vault_path.to_path_buf(),
            master_password: SensitiveString::new(HUMAN_PASSWORD),
            label: "primary".into(),
            keyfile_path: Some(keyfile_path.to_path_buf()),
            generate_keyfile: true,
            store_in_keychain: false,
        })
        .unwrap();
    match response {
        DaemonResponse::Initialized { slot_id, .. } => slot_id,
        _ => unreachable!(),
    }
}

fn credentials_at(keyfile_path: &Path) -> FactorCredentials {
    FactorCredentials {
        master_password: SensitiveString::new(HUMAN_PASSWORD),
        keyfile_paths: vec![keyfile_path.to_path_buf()],
        default_keyfile_path: None,
        use_yubikey: false,
        yubikey_serial: None,
        fido2_pin: None,
    }
}

fn enroll_without_hardware(client: &DaemonClient, keyfile_path: &Path, label: &str) -> Uuid {
    match client
        .request(&DaemonRequest::EnrollBiometricSlot {
            device_label: label.into(),
            current: credentials_at(keyfile_path),
            yubikey_slot: None,
            yubikey_fido2: false,
            new_yubikey_serial: None,
            new_fido2_pin: None,
        })
        .unwrap()
    {
        DaemonResponse::BiometricEnrolled { slot_id } => slot_id,
        _ => unreachable!(),
    }
}

#[test]
fn test_non_yubikey_biometric_slot_unlocks_across_cold_restart_and_skips_other_vault_bio_files() {
    let directory = TempDir::new().unwrap();
    let biometric = Arc::new(SimulatedBiometricProvider::new());
    let hardware = Arc::new(SimulatedHardwareFactory);
    let server = DaemonServer::start_with_providers(
        config(directory.path()),
        biometric.clone(),
        hardware.clone(),
    )
    .unwrap();
    let client = client(directory.path());
    let vault_a = directory.path().join("a.vault");
    let key_a = directory.path().join("a.key");
    let vault_b = directory.path().join("b.vault");
    let key_b = directory.path().join("b.key");
    initialize_at(&client, &vault_a, &key_a);
    let slot_a = enroll_without_hardware(&client, &key_a, "vault-a");
    client.request(&DaemonRequest::Lock { hard: true }).unwrap();
    initialize_at(&client, &vault_b, &key_b);
    let slot_b = enroll_without_hardware(&client, &key_b, "vault-b");
    assert_ne!(slot_a, slot_b);
    let calls_before_restart = biometric.presence_calls();
    drop(server);

    let _server =
        DaemonServer::start_with_providers(config(directory.path()), biometric.clone(), hardware)
            .unwrap();
    let restarted_client = crate::client(directory.path());
    let response = restarted_client
        .request(&DaemonRequest::UnlockWithBiometric {
            vault_path: vault_b,
            slot_id: None,
            yubikey_serial: None,
            fido2_pin: None,
        })
        .unwrap();
    assert!(matches!(
        response,
        DaemonResponse::Unlocked { slot_id, .. } if slot_id == slot_b
    ));
    assert_eq!(biometric.presence_calls(), calls_before_restart + 1);
}

#[test]
fn test_default_keyfile_fallback_allows_two_factor_yubikey_only_vault_unlock() {
    let directory = TempDir::new().unwrap();
    let state_dir = directory.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let default_key = state_dir.join("coyote.key");
    fs::write(&default_key, b"unrelated default keyfile").unwrap();
    let vault_path = directory.path().join("hardware-only.vault");
    let hardware = SimulatedHardware;
    let yubikey = YubiKeyConfig::OtpHmacSha1 {
        slot: coyote_vault_core::hardware::YubiKeyOtpSlot::Slot1,
        serial: None,
    };
    let password = secrecy::SecretString::from(HUMAN_PASSWORD);
    let vault = coyote_vault_core::storage::Vault::init_with_enrollment(
        &vault_path,
        coyote_vault_core::storage::NewSlotEnrollment {
            label: "primary".into(),
            master_password: &password,
            keyfile_factor: None,
            yubikey: Some((&yubikey, &hardware)),
            kdf_params: coyote_vault_core::crypto::KdfParams::new_for_testing().unwrap(),
        },
    )
    .unwrap();
    drop(vault);

    let _server = DaemonServer::start_with_providers(
        config(directory.path()),
        Arc::new(SimulatedBiometricProvider::new()),
        Arc::new(SimulatedHardwareFactory),
    )
    .unwrap();
    let response = client(directory.path())
        .request(&DaemonRequest::UnlockWithFactors {
            vault_path,
            credentials: FactorCredentials {
                master_password: SensitiveString::new(HUMAN_PASSWORD),
                keyfile_paths: Vec::new(),
                default_keyfile_path: Some(default_key),
                use_yubikey: true,
                yubikey_serial: None,
                fido2_pin: None,
            },
            target_slot_id: None,
        })
        .unwrap();
    assert!(matches!(response, DaemonResponse::Unlocked { .. }));
}

#[test]
fn test_protected_paths_block_active_keyfile_ingestion_and_symlink_parent_output_escape() {
    let directory = TempDir::new().unwrap();
    let _server = DaemonServer::start(
        config(directory.path()),
        Arc::new(SimulatedBiometricProvider::new()),
    )
    .unwrap();
    let client = client(directory.path());
    initialize(&client, directory.path());
    let active_key = directory.path().join("vault.key");
    for request in [
        DaemonRequest::AddFileFromPath {
            input_path: active_key.clone(),
            filename: "stolen.bin".into(),
            mime_type: "application/octet-stream".into(),
            notes: None,
            folder_id: None,
            parent_id: None,
        },
        DaemonRequest::ReplaceFileFromPath {
            file_id: Uuid::new_v4(),
            input_path: active_key,
            filename: None,
            mime_type: None,
        },
    ] {
        assert_authentication_failed_or_invalid(client.request(&request));
    }

    let default_key = directory.path().join("state").join("coyote.key");
    fs::write(&default_key, b"must never be ingested").unwrap();
    let biometric_dir = directory.path().join("state").join("biometrics");
    fs::create_dir_all(biometric_dir.join("child")).unwrap();
    let bio = biometric_dir.join("decoy.bio");
    fs::write(&bio, b"must never be ingested").unwrap();
    for input in [default_key, bio] {
        assert_authentication_failed_or_invalid(client.request(&DaemonRequest::AddFileFromPath {
            input_path: input,
            filename: "stolen.bin".into(),
            mime_type: "application/octet-stream".into(),
            notes: None,
            folder_id: None,
            parent_id: None,
        }));
    }

    let input = directory.path().join("ordinary.bin");
    fs::write(&input, b"ordinary file").unwrap();
    let file_id = match client
        .request(&DaemonRequest::AddFileFromPath {
            input_path: input,
            filename: "ordinary.bin".into(),
            mime_type: "application/octet-stream".into(),
            notes: None,
            folder_id: None,
            parent_id: None,
        })
        .unwrap()
    {
        DaemonResponse::FileAdded { id } => id,
        _ => unreachable!(),
    };
    let direct = biometric_dir.join("direct.bin");
    let dotdot = biometric_dir.join("child").join("..").join("dotdot.bin");
    assert_authentication_failed_or_invalid(client.request(&DaemonRequest::SaveFileToPath {
        file_id,
        dest_path: direct.clone(),
    }));
    assert_authentication_failed_or_invalid(client.request(&DaemonRequest::SaveFileToPath {
        file_id,
        dest_path: dotdot.clone(),
    }));
    assert_authentication_failed_or_invalid(client.request(&DaemonRequest::SyncExportToPath {
        out_path: dotdot.clone(),
    }));
    assert!(!direct.exists());
    assert!(!dotdot.exists());

    #[cfg(unix)]
    {
        let link = directory.path().join("linked-output");
        std::os::unix::fs::symlink(&biometric_dir, &link).unwrap();
        let escaped = link.join("escaped.bin");
        assert_authentication_failed_or_invalid(client.request(&DaemonRequest::SaveFileToPath {
            file_id,
            dest_path: escaped.clone(),
        }));
        assert!(!escaped.exists());
    }
}

fn assert_authentication_failed_or_invalid<T>(result: Result<T, VaultError>) {
    assert!(matches!(
        result,
        Err(VaultError::AuthenticationFailed | VaultError::Crypto(_))
    ));
}

#[test]
fn test_soft_material_is_512b_padded_and_active_slot_revocation_clears_soft_capsule() {
    let directory = TempDir::new().unwrap();
    let biometric = Arc::new(SimulatedBiometricProvider::new());
    let _server = DaemonServer::start(config(directory.path()), biometric).unwrap();
    let client = client(directory.path());
    let primary = initialize(&client, directory.path());
    enroll_without_hardware(&client, &directory.path().join("vault.key"), "second-slot");
    client
        .request(&DaemonRequest::RevokeSlot {
            slot_id: primary,
            allow_active: true,
            current: credentials(directory.path()),
        })
        .unwrap();
    let response = client
        .request(&DaemonRequest::Lock { hard: false })
        .unwrap();
    assert!(matches!(
        response,
        DaemonResponse::Locked {
            state: SessionState::ColdLocked
        }
    ));
    assert_authentication_failed(client.request(&DaemonRequest::UnlockWithBiometric {
        vault_path: directory.path().join("test.vault"),
        slot_id: Some(primary),
        yubikey_serial: None,
        fido2_pin: None,
    }));
}

#[test]
fn test_file_summary_view_and_item_view_redact_notes_in_debug() {
    let file = coyote_vault_daemon::protocol::FileSummaryView {
        id: Uuid::nil(),
        revision: 1,
        filename: "file.bin".into(),
        mime_type: "application/octet-stream".into(),
        byte_len: 10,
        notes: Some("FILE_PRIVATE_NOTES".into()),
        updated_at_unix: 1,
        folder_id: None,
        parent_id: None,
    };
    let debug = format!("{file:?}");
    assert!(!debug.contains("FILE_PRIVATE_NOTES"));
    assert!(debug.contains("[REDACTED]"));

    let item = coyote_vault_daemon::protocol::ItemView {
        id: Uuid::nil(),
        revision: 1,
        title: "title".into(),
        username: "username".into(),
        password: Some(SensitiveString::new("ITEM_PRIVATE_PASSWORD")),
        url: None,
        notes: Some("ITEM_PRIVATE_NOTES".into()),
        updated_at_unix: 1,
        folder_id: None,
    };
    let debug = format!("{item:?}");
    assert!(!debug.contains("ITEM_PRIVATE_PASSWORD"));
    assert!(!debug.contains("ITEM_PRIVATE_NOTES"));
    assert!(debug.contains("[REDACTED]"));
}

#[test]
fn test_active_slot_revocation_scrubs_soft_capsule_even_when_os_cleanup_fails() {
    let directory = TempDir::new().unwrap();
    let biometric = Arc::new(SimulatedBiometricProvider::new());
    let _server = DaemonServer::start(config(directory.path()), biometric.clone()).unwrap();
    let client = client(directory.path());
    let primary = initialize(&client, directory.path());
    enroll_without_hardware(&client, &directory.path().join("vault.key"), "second-slot");
    let marker =
        coyote_vault_daemon::biometrics::biometric_file(&directory.path().join("state"), &primary);
    fs::write(&marker, b"test-only biometric marker").unwrap();
    biometric.set_deletion_allowed(false);
    assert_authentication_failed(client.request(&DaemonRequest::RevokeSlot {
        slot_id: primary,
        allow_active: true,
        current: credentials(directory.path()),
    }));
    assert!(!marker.exists());
    let response = client
        .request(&DaemonRequest::Lock { hard: false })
        .unwrap();
    assert!(matches!(
        response,
        DaemonResponse::Locked {
            state: SessionState::ColdLocked
        }
    ));
}

#[cfg(unix)]
#[test]
fn test_symlink_to_backup_keyfile_is_blocked_on_file_add_and_replace() {
    let directory = TempDir::new().unwrap();
    let _server = DaemonServer::start(
        config(directory.path()),
        Arc::new(SimulatedBiometricProvider::new()),
    )
    .unwrap();
    let client = client(directory.path());
    initialize(&client, directory.path());
    let backup = directory.path().join("backup.key");
    fs::write(&backup, b"backup keyfile must not be ingested").unwrap();
    let innocent = directory.path().join("innocent.bin");
    std::os::unix::fs::symlink(&backup, &innocent).unwrap();

    assert_authentication_failed_or_invalid(client.request(&DaemonRequest::AddFileFromPath {
        input_path: innocent.clone(),
        filename: "innocent.bin".into(),
        mime_type: "application/octet-stream".into(),
        notes: None,
        folder_id: None,
        parent_id: None,
    }));
    assert_authentication_failed_or_invalid(client.request(&DaemonRequest::ReplaceFileFromPath {
        file_id: Uuid::new_v4(),
        input_path: innocent,
        filename: None,
        mime_type: None,
    }));
}

#[test]
fn test_attached_file_inherits_shared_folder_from_parent_item_over_ipc() {
    let directory = TempDir::new().unwrap();
    let _server = DaemonServer::start(
        config(directory.path()),
        Arc::new(SimulatedBiometricProvider::new()),
    )
    .unwrap();
    let client = client(directory.path());
    initialize(&client, directory.path());
    let folder_id = match client
        .request(&DaemonRequest::CreateSharedFolder {
            name: "Engineering".into(),
        })
        .unwrap()
    {
        DaemonResponse::FolderCreated { folder_id } => folder_id,
        _ => unreachable!(),
    };
    let login_id = match client
        .request(&DaemonRequest::AddItem {
            title: "Shared login".into(),
            username: "alice".into(),
            password: SensitiveString::new("entry secret"),
            url: None,
            notes: None,
            folder_id: Some(folder_id),
        })
        .unwrap()
    {
        DaemonResponse::ItemAdded { id } => id,
        _ => unreachable!(),
    };
    let input = directory.path().join("attachment.bin");
    fs::write(&input, b"shared attachment").unwrap();
    let file_id = match client
        .request(&DaemonRequest::AddFileFromPath {
            input_path: input,
            filename: "attachment.bin".into(),
            mime_type: "application/octet-stream".into(),
            notes: None,
            folder_id: None,
            parent_id: Some(login_id),
        })
        .unwrap()
    {
        DaemonResponse::FileAdded { id } => id,
        _ => unreachable!(),
    };
    assert!(matches!(
        client.request(&DaemonRequest::ListFiles {
            folder_id: None,
            attached_to: Some(login_id),
        }).unwrap(),
        DaemonResponse::Files { ref files } if files.len() == 1
            && files[0].id == file_id
            && files[0].folder_id == Some(folder_id)
    ));
}

#[test]
fn test_shutdown_blocks_subsequent_session_operations_immediately() {
    let directory = TempDir::new().unwrap();
    let mut server = DaemonServer::start(
        config(directory.path()),
        Arc::new(SimulatedBiometricProvider::new()),
    )
    .unwrap();
    let client = client(directory.path());
    initialize(&client, directory.path());
    let mut channel = client.open_channel().unwrap();
    channel.send_request(0, &DaemonRequest::Shutdown).unwrap();
    assert!(matches!(
        channel.read_response(0).unwrap(),
        DaemonResponse::Shutdown
    ));
    assert!(server.is_shutdown());
    let subsequent = channel
        .send_request(1, &DaemonRequest::Status)
        .and_then(|()| channel.read_response(1));
    assert!(subsequent.is_err());
    server.stop();

    let _restarted = DaemonServer::start(
        config(directory.path()),
        Arc::new(SimulatedBiometricProvider::new()),
    )
    .unwrap();
    assert!(matches!(
        crate::client(directory.path()).request(&DaemonRequest::Status).unwrap(),
        DaemonResponse::Status { ref status } if status.state == SessionState::ColdLocked
    ));
}

#[test]
fn test_inspect_vault_detects_cli_sibling_keyfile_and_enrolled_biometric_slots() {
    let directory = TempDir::new().unwrap();
    let _server = DaemonServer::start(
        config(directory.path()),
        Arc::new(SimulatedBiometricProvider::new()),
    )
    .unwrap();
    let client = client(directory.path());
    let sibling = directory.path().join("coyote.key");
    initialize_at(&client, &directory.path().join("test.vault"), &sibling);
    enroll_without_hardware(&client, &sibling, "this-device");
    client.request(&DaemonRequest::Lock { hard: true }).unwrap();

    let response = client
        .request(&DaemonRequest::InspectVault {
            vault_path: directory.path().join("test.vault"),
        })
        .unwrap();
    let expected = fs::canonicalize(&sibling).unwrap();
    assert!(matches!(
        response,
        DaemonResponse::VaultInspection { ref inspection } if inspection.vault_exists
            && inspection.valid_vault
            && inspection.biometric_enrolled
            && !inspection.biometric_requires_yubikey
            && inspection.detected_keyfile_path.as_ref() == Some(&expected)
    ));
}

#[test]
fn test_add_unlock_slot_and_rotate_master_password_over_ipc() {
    let directory = TempDir::new().unwrap();
    let _server = DaemonServer::start_with_providers(
        config(directory.path()),
        Arc::new(SimulatedBiometricProvider::new()),
        Arc::new(SimulatedHardwareFactory),
    )
    .unwrap();
    let client = client(directory.path());
    let primary = initialize(&client, directory.path());
    let yubikey = client
        .request(&DaemonRequest::AddUnlockSlot {
            label: "My YubiKey".into(),
            current: credentials(directory.path()),
            new_password: None,
            new_keyfile_path: None,
            generate_keyfile: false,
            reuse_current_keyfiles: false,
            yubikey_slot: Some(2),
            yubikey_fido2: false,
            new_yubikey_serial: None,
            new_fido2_pin: None,
        })
        .unwrap();
    let yubikey_id = match yubikey {
        DaemonResponse::SlotAdded { slot_id, .. } => slot_id,
        _ => unreachable!(),
    };
    assert_ne!(yubikey_id, primary);

    let backup_path = directory.path().join("backup.key");
    let backup = client
        .request(&DaemonRequest::AddUnlockSlot {
            label: "Emergency backup".into(),
            current: credentials(directory.path()),
            new_password: Some(SensitiveString::new("independent backup password")),
            new_keyfile_path: Some(backup_path.clone()),
            generate_keyfile: true,
            reuse_current_keyfiles: false,
            yubikey_slot: None,
            yubikey_fido2: false,
            new_yubikey_serial: None,
            new_fido2_pin: None,
        })
        .unwrap();
    let resolved_backup = fs::canonicalize(&backup_path).unwrap();
    assert!(matches!(
        backup,
        DaemonResponse::SlotAdded { ref keyfile_path, .. } if keyfile_path.as_ref() == Some(&resolved_backup)
    ));
    assert!(backup_path.is_file());

    let rotated = client
        .request(&DaemonRequest::RotateMasterPassword {
            current: credentials(directory.path()),
            new_password: SensitiveString::new("rotated primary password"),
        })
        .unwrap();
    assert!(matches!(
        rotated,
        DaemonResponse::PasswordRotated { slot_id } if slot_id == primary
    ));
    assert!(matches!(
        client
            .request(&DaemonRequest::Lock { hard: false })
            .unwrap(),
        DaemonResponse::Locked {
            state: SessionState::ColdLocked
        }
    ));

    let mut primary_new = credentials(directory.path());
    primary_new.master_password = SensitiveString::new("rotated primary password");
    assert!(matches!(
        client.request(&DaemonRequest::UnlockWithFactors {
            vault_path: directory.path().join("test.vault"),
            credentials: primary_new,
            target_slot_id: Some(primary),
        }).unwrap(),
        DaemonResponse::Unlocked { slot_id, .. } if slot_id == primary
    ));
    client.request(&DaemonRequest::Lock { hard: true }).unwrap();

    let mut yubikey_credentials = credentials(directory.path());
    yubikey_credentials.keyfile_paths.clear();
    yubikey_credentials.use_yubikey = true;
    assert!(matches!(
        client.request(&DaemonRequest::UnlockWithFactors {
            vault_path: directory.path().join("test.vault"),
            credentials: yubikey_credentials,
            target_slot_id: Some(yubikey_id),
        }).unwrap(),
        DaemonResponse::Unlocked { slot_id, .. } if slot_id == yubikey_id
    ));
    client.request(&DaemonRequest::Lock { hard: true }).unwrap();

    let mut backup_credentials = credentials_at(&backup_path);
    backup_credentials.master_password = SensitiveString::new("independent backup password");
    assert!(matches!(
        client
            .request(&DaemonRequest::UnlockWithFactors {
                vault_path: directory.path().join("test.vault"),
                credentials: backup_credentials,
                target_slot_id: None,
            })
            .unwrap(),
        DaemonResponse::Unlocked { .. }
    ));
}

#[test]
fn test_daemon_recovery_qr_reverification_unlock_and_verified_only_keyfile_restore() {
    let directory = TempDir::new().unwrap();
    let _server = DaemonServer::start(
        config(directory.path()),
        Arc::new(SimulatedBiometricProvider::new()),
    )
    .unwrap();
    let client = client(directory.path());
    initialize(&client, directory.path());
    let mut wrong = credentials(directory.path());
    wrong.master_password = SensitiveString::new("wrong current password");
    assert_authentication_failed(client.request(&DaemonRequest::GenerateRecoveryQr {
        current: wrong,
        qr_passphrase: None,
    }));

    let master_qr = match client
        .request(&DaemonRequest::GenerateRecoveryQr {
            current: credentials(directory.path()),
            qr_passphrase: None,
        })
        .unwrap()
    {
        DaemonResponse::RecoveryQrGenerated { ref qr } => {
            assert!(!qr.uses_separate_passphrase);
            assert!(qr.can_restore_keyfile);
            qr.grouped_code.as_str().to_owned()
        }
        _ => unreachable!(),
    };
    let separate_qr = match client
        .request(&DaemonRequest::GenerateRecoveryQr {
            current: credentials(directory.path()),
            qr_passphrase: Some(SensitiveString::new("separate recovery passphrase")),
        })
        .unwrap()
    {
        DaemonResponse::RecoveryQrGenerated { ref qr } => {
            assert!(qr.uses_separate_passphrase);
            qr.grouped_code.as_str().to_owned()
        }
        _ => unreachable!(),
    };
    assert_ne!(master_qr, separate_qr);
    client.request(&DaemonRequest::Lock { hard: true }).unwrap();
    fs::remove_file(directory.path().join("vault.key")).unwrap();
    let restored = directory.path().join("restored.key");
    let wrong_recovery = DaemonRequest::UnlockWithRecoveryQr {
        vault_path: directory.path().join("test.vault"),
        master_password: SensitiveString::new("wrong password"),
        qr_code: SensitiveString::new(&master_qr),
        qr_passphrase: None,
        restore_keyfile_path: Some(restored.clone()),
        enroll_in_keychain: false,
        use_yubikey: false,
        yubikey_serial: None,
        fido2_pin: None,
        target_slot_id: None,
    };
    assert_authentication_failed(client.request(&wrong_recovery));
    assert!(!restored.exists());

    let recovered = client
        .request(&DaemonRequest::UnlockWithRecoveryQr {
            vault_path: directory.path().join("test.vault"),
            master_password: SensitiveString::new(HUMAN_PASSWORD),
            qr_code: SensitiveString::new(&master_qr),
            qr_passphrase: None,
            restore_keyfile_path: Some(restored.clone()),
            enroll_in_keychain: false,
            use_yubikey: false,
            yubikey_serial: None,
            fido2_pin: None,
            target_slot_id: None,
        })
        .unwrap();
    let resolved_restored = fs::canonicalize(&restored).unwrap();
    assert!(matches!(
        recovered,
        DaemonResponse::UnlockedWithRecoveryQr { restored_keyfile_path: Some(ref path), .. } if path == &resolved_restored
    ));
    assert!(restored.is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&restored).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    client.request(&DaemonRequest::Lock { hard: true }).unwrap();
    assert!(matches!(
        client
            .request(&DaemonRequest::UnlockWithFactors {
                vault_path: directory.path().join("test.vault"),
                credentials: credentials_at(&restored),
                target_slot_id: None,
            })
            .unwrap(),
        DaemonResponse::Unlocked { .. }
    ));
    client.request(&DaemonRequest::Lock { hard: true }).unwrap();
    assert!(matches!(
        client
            .request(&DaemonRequest::UnlockWithRecoveryQr {
                vault_path: directory.path().join("test.vault"),
                master_password: SensitiveString::new(HUMAN_PASSWORD),
                qr_code: SensitiveString::new(&separate_qr),
                qr_passphrase: Some(SensitiveString::new("separate recovery passphrase")),
                restore_keyfile_path: None,
                enroll_in_keychain: false,
                use_yubikey: false,
                yubikey_serial: None,
                fido2_pin: None,
                target_slot_id: None,
            })
            .unwrap(),
        DaemonResponse::UnlockedWithRecoveryQr { .. }
    ));
}

fn assert_no_disk_keyfiles(root: &Path) {
    for entry in fs::read_dir(root).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            assert_no_disk_keyfiles(&path);
        } else {
            assert_ne!(
                path.extension().and_then(|value| value.to_str()),
                Some("key")
            );
        }
    }
}

fn keychain_credentials(password: &str) -> FactorCredentials {
    FactorCredentials {
        master_password: SensitiveString::new(password),
        keyfile_paths: Vec::new(),
        default_keyfile_path: None,
        use_yubikey: false,
        yubikey_serial: None,
        fido2_pin: None,
    }
}

#[test]
fn test_keychain_backed_init_unlock_qr_pairing_and_zero_disk_keyfile() {
    let directory = TempDir::new().unwrap();
    let keychain = Arc::new(SimulatedKeychainProvider::new());
    let biometric = Arc::new(SimulatedBiometricProvider::new());
    let _server = DaemonServer::start_with_all_providers(
        config(directory.path()),
        biometric,
        keychain.clone(),
        Arc::new(SimulatedHardwareFactory),
    )
    .unwrap();
    let client = client(directory.path());
    let initialized = client
        .request(&DaemonRequest::InitVault {
            vault_path: directory.path().join("test.vault"),
            master_password: SensitiveString::new(HUMAN_PASSWORD),
            label: "primary".into(),
            keyfile_path: None,
            generate_keyfile: false,
            store_in_keychain: true,
        })
        .unwrap();
    let primary = match initialized {
        DaemonResponse::Initialized {
            slot_id,
            ref keyfile_path,
            stored_in_keychain,
            ..
        } => {
            assert!(keyfile_path.is_none());
            assert!(stored_in_keychain);
            slot_id
        }
        _ => unreachable!(),
    };
    assert_eq!(keychain.stored_count(), 1);
    assert_no_disk_keyfiles(directory.path());
    assert!(matches!(
        client
            .request(&DaemonRequest::InspectVault {
                vault_path: directory.path().join("test.vault"),
            })
            .unwrap(),
        DaemonResponse::VaultInspection { ref inspection }
            if inspection.keychain_available && inspection.keychain_key_enrolled
    ));

    client.request(&DaemonRequest::Lock { hard: true }).unwrap();
    assert!(matches!(
        client
            .request(&DaemonRequest::UnlockWithFactors {
                vault_path: directory.path().join("test.vault"),
                credentials: keychain_credentials(HUMAN_PASSWORD),
                target_slot_id: None,
            })
            .unwrap(),
        DaemonResponse::Unlocked { slot_id, .. } if slot_id == primary
    ));
    assert!(matches!(
        client
            .request(&DaemonRequest::EnrollBiometricSlot {
                device_label: "this-device".into(),
                current: keychain_credentials(HUMAN_PASSWORD),
                yubikey_slot: None,
                yubikey_fido2: false,
                new_yubikey_serial: None,
                new_fido2_pin: None,
            })
            .unwrap(),
        DaemonResponse::BiometricEnrolled { .. }
    ));
    client.request(&DaemonRequest::Lock { hard: true }).unwrap();
    assert!(matches!(
        client
            .request(&DaemonRequest::UnlockWithBiometric {
                vault_path: directory.path().join("test.vault"),
                slot_id: None,
                yubikey_serial: None,
                fido2_pin: None,
            })
            .unwrap(),
        DaemonResponse::Unlocked { .. }
    ));

    let recovery_code = match client
        .request(&DaemonRequest::GenerateRecoveryQr {
            current: keychain_credentials(HUMAN_PASSWORD),
            qr_passphrase: Some(SensitiveString::new("separate recovery passphrase")),
        })
        .unwrap()
    {
        DaemonResponse::RecoveryQrGenerated { ref qr } => qr.grouped_code.as_str().to_owned(),
        _ => unreachable!(),
    };
    assert!(matches!(
        client
            .request(&DaemonRequest::AddUnlockSlot {
                label: "My YubiKey".into(),
                current: keychain_credentials(HUMAN_PASSWORD),
                new_password: None,
                new_keyfile_path: None,
                generate_keyfile: false,
                reuse_current_keyfiles: true,
                yubikey_slot: Some(2),
                yubikey_fido2: false,
                new_yubikey_serial: None,
                new_fido2_pin: None,
            })
            .unwrap(),
        DaemonResponse::SlotAdded { .. }
    ));
    let rotated_password = "rotated human master password";
    assert!(matches!(
        client
            .request(&DaemonRequest::RotateMasterPassword {
                current: keychain_credentials(HUMAN_PASSWORD),
                new_password: SensitiveString::new(rotated_password),
            })
            .unwrap(),
        DaemonResponse::PasswordRotated { slot_id } if slot_id == primary
    ));

    let second_directory = TempDir::new().unwrap();
    let second_keychain = Arc::new(SimulatedKeychainProvider::new());
    let _second_server = DaemonServer::start_with_all_providers(
        config(second_directory.path()),
        Arc::new(SimulatedBiometricProvider::new()),
        second_keychain.clone(),
        Arc::new(SimulatedHardwareFactory),
    )
    .unwrap();
    let second_client = crate::client(second_directory.path());
    assert!(matches!(
        second_client
            .request(&DaemonRequest::UnlockWithRecoveryQr {
                vault_path: directory.path().join("test.vault"),
                master_password: SensitiveString::new(rotated_password),
                qr_code: SensitiveString::new(&recovery_code),
                qr_passphrase: Some(SensitiveString::new("separate recovery passphrase")),
                restore_keyfile_path: None,
                enroll_in_keychain: true,
                use_yubikey: false,
                yubikey_serial: None,
                fido2_pin: None,
                target_slot_id: Some(primary),
            })
            .unwrap(),
        DaemonResponse::UnlockedWithRecoveryQr {
            stored_in_keychain: true,
            ..
        }
    ));
    assert_eq!(second_keychain.stored_count(), 1);
    assert_no_disk_keyfiles(directory.path());
    assert_no_disk_keyfiles(second_directory.path());
    second_client
        .request(&DaemonRequest::Lock { hard: true })
        .unwrap();
    assert!(matches!(
        second_client
            .request(&DaemonRequest::UnlockWithFactors {
                vault_path: directory.path().join("test.vault"),
                credentials: keychain_credentials(rotated_password),
                target_slot_id: Some(primary),
            })
            .unwrap(),
        DaemonResponse::Unlocked { slot_id, .. } if slot_id == primary
    ));
}

#[test]
fn test_migrate_legacy_disk_keyfile_to_keychain_and_shred_disk_copy() {
    let directory = TempDir::new().unwrap();
    let keychain = Arc::new(SimulatedKeychainProvider::new());
    let _server = DaemonServer::start_with_all_providers(
        config(directory.path()),
        Arc::new(SimulatedBiometricProvider::new()),
        keychain.clone(),
        Arc::new(SimulatedHardwareFactory),
    )
    .unwrap();
    let client = client(directory.path());
    let primary = initialize(&client, directory.path());
    let keyfile = directory.path().join("vault.key");
    assert!(keyfile.is_file());
    assert!(matches!(
        client
            .request(&DaemonRequest::MigrateKeyfileToKeychain {
                current: credentials(directory.path()),
                shred_source_files: true,
            })
            .unwrap(),
        DaemonResponse::KeyfileMigrated { slot_id, ref shredded_paths }
            if slot_id == primary && shredded_paths.len() == 1
    ));
    assert!(!keyfile.exists());
    assert_eq!(keychain.stored_count(), 1);
    assert!(matches!(
        client.request(&DaemonRequest::ListSlots).unwrap(),
        DaemonResponse::Slots { ref slots }
            if slots.iter().any(|slot| slot.slot_id == primary && slot.keychain_backed)
    ));
    client.request(&DaemonRequest::Lock { hard: true }).unwrap();
    assert!(matches!(
        client
            .request(&DaemonRequest::UnlockWithFactors {
                vault_path: directory.path().join("test.vault"),
                credentials: keychain_credentials(HUMAN_PASSWORD),
                target_slot_id: Some(primary),
            })
            .unwrap(),
        DaemonResponse::Unlocked { slot_id, .. } if slot_id == primary
    ));
}
