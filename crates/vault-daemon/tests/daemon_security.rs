// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

use std::{fs, path::Path, sync::Arc, thread, time::Duration};

use tempfile::TempDir;
use uuid::Uuid;
use vault_core::{
    VaultError,
    hardware::{HardwareKeyProvider, HardwareResponse, YubiKeyConfig},
    memory::LockedKey,
};
use vault_daemon::{
    DaemonClient, DaemonClientError, DaemonRequest, DaemonResponse, DaemonServer, ServerConfig,
    biometrics::SimulatedBiometricProvider,
    hardware::HardwareProviderFactory,
    protocol::{DaemonErrorKind, FactorCredentials, SensitiveString, SessionState},
};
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
    server_config.idle_timeout = Duration::from_millis(100);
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
        DaemonResponse::Folders { folders } if folders.iter().any(|folder| folder.folder_id == folder_id)
    ));

    thread::sleep(Duration::from_millis(140));
    assert_authentication_failed(client.request(&DaemonRequest::ListItems { folder_id: None }));
    assert_authentication_failed(client.request(&DaemonRequest::GetItem {
        id: item_id,
        reveal: true,
    }));
    let status = match client.request(&DaemonRequest::Status).unwrap() {
        DaemonResponse::Status { status } => status,
        _ => unreachable!(),
    };
    assert_eq!(status.state, SessionState::SoftLocked);
    assert_eq!(
        status.vault_path.as_deref(),
        Some(directory.path().join("test.vault").as_path())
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
        DaemonResponse::Items { items } if items.len() == 1
    ));

    client
        .request(&DaemonRequest::Lock { hard: false })
        .unwrap();
    biometric.set_allowed(false);
    for _ in 0..3 {
        assert_authentication_failed(client.request(&resume));
    }
    let status = match client.request(&DaemonRequest::Status).unwrap() {
        DaemonResponse::Status { status } => status,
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
        DaemonResponse::Status { status } => status,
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
        })
        .unwrap()
    {
        DaemonResponse::BiometricEnrolled { slot_id } => slot_id,
        _ => unreachable!(),
    };
    assert_eq!(biometric.stored_secret_count(), 1);
    assert!(biometric.stores_only_device_secrets(HUMAN_PASSWORD));
    assert!(
        vault_daemon::biometrics::biometric_file(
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
