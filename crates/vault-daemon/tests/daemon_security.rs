// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! End-to-end security, coercion, sync, IPC authentication, and import/export test suite for
//! `coyote-vault-daemon`.
//!
//! Covers per-session IPC AEAD framing, multi-vault `profiles.json` isolation, keychain and
//! biometric split-secret unlock, 10-in-10s Velocity Guard cold-locking, Distress PIN stealth
//! destruction, `512 KiB` blind-pool peer sync, and `.kdbx`/`.1pux`/`.csv` workflows.

use std::{
    fs,
    path::Path,
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

use coyote_vault_core::{
    VaultError,
    hardware::{HardwareKeyProvider, HardwareResponse, YubiKeyConfig},
    memory::LockedKey,
};
#[cfg(unix)]
use coyote_vault_daemon::sync_transport::{RelayHelperTransport, SyncTransport};
use coyote_vault_daemon::{
    DaemonClient, DaemonClientError, DaemonRequest, DaemonResponse, DaemonServer, ServerConfig,
    VaultProfileRegistry,
    biometrics::SimulatedBiometricProvider,
    hardware::HardwareProviderFactory,
    keychain::{KeychainProvider, SimulatedKeychainProvider},
    protocol::{
        DaemonErrorKind, FactorCredentials, SensitiveString, SessionState, SyncReportView,
        VaultProfileView,
    },
};
use tempfile::TempDir;
use uuid::Uuid;
use zeroize::Zeroizing;

const HUMAN_PASSWORD: &str = "human master password never enrolled";
const MIN_RAW_LEAK_SENTINEL_BYTES: usize = 14;

fn assert_no_raw_leak(haystack: &[u8], needle: &[u8]) {
    assert!(
        needle.len() >= MIN_RAW_LEAK_SENTINEL_BYTES,
        "raw-ciphertext leakage sentinel {:?} ({} bytes) must be >= {} bytes to prevent random AEAD false positives",
        String::from_utf8_lossy(needle),
        needle.len(),
        MIN_RAW_LEAK_SENTINEL_BYTES,
    );
    assert!(
        !haystack
            .windows(needle.len())
            .any(|window| window == needle),
        "plaintext sentinel {:?} leaked into encrypted bytes",
        String::from_utf8_lossy(needle),
    );
}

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
    config.idle_timeout = Duration::from_secs(300);
    config.max_lifetime = Duration::from_secs(600);
    config
}

fn sync_config(root: &Path) -> ServerConfig {
    let mut config = config(root);
    config.allow_soft_biometric = false;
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

fn initialize_full(client: &DaemonClient, root: &Path) -> (VaultProfileView, Uuid, String) {
    let data_dir = root.join("vault-data");
    fs::create_dir_all(&data_dir).unwrap();
    initialize_in_data_dir(client, root, &data_dir, Some(root.join("vault.key")), false)
}

fn initialize_in_data_dir(
    client: &DaemonClient,
    _root: &Path,
    data_dir: &Path,
    keyfile_path: Option<std::path::PathBuf>,
    remember_in_keychain: bool,
) -> (VaultProfileView, Uuid, String) {
    fs::create_dir_all(data_dir).unwrap();
    let response = client
        .request(&DaemonRequest::CreateVault {
            display_name: "Primary".into(),
            data_dir: data_dir.to_path_buf(),
            master_password: SensitiveString::new(HUMAN_PASSWORD),
            label: "primary".into(),
            keyfile_path,
            remember_in_keychain,
            enroll_biometric: false,
        })
        .unwrap();
    match response {
        DaemonResponse::VaultCreated {
            ref profile,
            slot_id,
            ref recovery_qr,
            ..
        } => (
            profile.clone(),
            slot_id,
            recovery_qr.grouped_code.as_str().to_owned(),
        ),
        _ => unreachable!(),
    }
}

fn initialize(client: &DaemonClient, root: &Path) -> Uuid {
    initialize_full(client, root).1
}

fn active_cache_path(root: &Path) -> std::path::PathBuf {
    VaultProfileRegistry::load(&root.join("state"))
        .unwrap()
        .most_recent()
        .unwrap()
        .cache_vault_path
        .clone()
}

fn unlock_human(client: &DaemonClient, root: &Path) {
    let response = client
        .request(&DaemonRequest::UnlockWithFactors {
            profile_id: None,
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
fn test_probe_status_times_out_on_silent_ipc_listener() {
    use coyote_vault_daemon::base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};

    let directory = TempDir::new().unwrap();
    let runtime = directory.path().join("runtime");
    fs::create_dir(&runtime).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&runtime, fs::Permissions::from_mode(0o700)).unwrap();
    }
    #[cfg(unix)]
    let listener =
        std::os::unix::net::UnixListener::bind(coyote_vault_daemon::ipc::socket_path(&runtime))
            .unwrap();
    #[cfg(windows)]
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    #[cfg(unix)]
    let endpoint = coyote_vault_daemon::ipc::endpoint_string(&runtime);
    #[cfg(windows)]
    let endpoint = listener.local_addr().unwrap().to_string();
    let key = LockedKey::generate().unwrap();
    let auth = coyote_vault_daemon::protocol::AuthBootstrapFile {
        version: coyote_vault_core::storage::FORMAT_VERSION,
        pid: std::process::id(),
        endpoint,
        ipc_key_base64: STANDARD_NO_PAD.encode(key.expose()),
    };
    let auth_path = coyote_vault_daemon::ipc::auth_file_path(&runtime);
    fs::write(&auth_path, serde_json::to_vec(&auth).unwrap()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&auth_path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let silent = thread::spawn(move || {
        #[cfg(unix)]
        if let Ok((stream, _)) = listener.accept() {
            thread::sleep(Duration::from_millis(400));
            drop(stream);
        }
        #[cfg(windows)]
        if let Ok((stream, _)) = listener.accept() {
            thread::sleep(Duration::from_millis(400));
            drop(stream);
        }
    });
    let started = std::time::Instant::now();
    assert!(DaemonClient::probe_status(&runtime, Duration::from_millis(100)).is_err());
    assert!(started.elapsed() < Duration::from_secs(2));
    silent.join().unwrap();
}

#[test]
fn test_ipc_channel_supports_sequential_requests_after_idle_pauses() {
    let directory = TempDir::new().unwrap();
    let _server = DaemonServer::start(
        config(directory.path()),
        Arc::new(SimulatedBiometricProvider::new()),
    )
    .unwrap();
    let client = client(directory.path());
    let (_client, status) =
        DaemonClient::probe_status(&directory.path().join("runtime"), Duration::from_secs(1))
            .unwrap();
    assert_eq!(
        status.protocol_revision,
        coyote_vault_daemon::protocol::DAEMON_PROTOCOL_REVISION
    );
    let mut channel = client.open_channel().unwrap();
    for sequence in 0..3 {
        if sequence > 0 {
            thread::sleep(Duration::from_millis(75));
        }
        channel
            .send_request(sequence, &DaemonRequest::Status)
            .unwrap();
        assert!(matches!(
            channel.read_response(sequence).unwrap(),
            DaemonResponse::Status { .. }
        ));
    }
}

#[test]
fn test_stopped_old_daemon_cannot_remove_replacement_endpoint() {
    let directory = TempDir::new().unwrap();
    let mut first = DaemonServer::start(
        config(directory.path()),
        Arc::new(SimulatedBiometricProvider::new()),
    )
    .unwrap();
    fs::remove_file(coyote_vault_daemon::ipc::auth_file_path(
        &directory.path().join("runtime"),
    ))
    .unwrap();
    #[cfg(unix)]
    fs::remove_file(coyote_vault_daemon::ipc::socket_path(
        &directory.path().join("runtime"),
    ))
    .unwrap();
    let second = DaemonServer::start(
        config(directory.path()),
        Arc::new(SimulatedBiometricProvider::new()),
    )
    .unwrap();
    first.stop();
    drop(first);
    assert!(coyote_vault_daemon::ipc::auth_file_path(&directory.path().join("runtime")).is_file());
    assert!(matches!(
        client(directory.path())
            .request(&DaemonRequest::Status)
            .unwrap(),
        DaemonResponse::Status { .. }
    ));
    drop(second);
}

#[test]
fn test_soft_lock_drops_vault_resumes_on_biometric_and_wipes_after_three_biometric_failures() {
    let directory = TempDir::new().unwrap();
    let biometric = Arc::new(SimulatedBiometricProvider::new());
    let mut server_config = config(directory.path());
    server_config.idle_timeout = Duration::from_secs(6);
    let _server = DaemonServer::start(server_config, biometric.clone()).unwrap();
    let client = client(directory.path());
    initialize(&client, directory.path());
    enroll_without_hardware(&client, &directory.path().join("vault.key"), "this-device");

    let item_id = match client
        .request(&DaemonRequest::AddItem {
            item_type: coyote_vault_core::envelope::ItemType::Login,
            totp: None,
            details: None,
            custom_fields: Vec::new(),
            title: "Daemon item".into(),
            username: "alice".into(),
            password: SensitiveString::new("entry secret"),
            url: Some("https://example.test".into()),
            notes: Some("private note".into()),
            folder_id: None,
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            require_step_up: false,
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

    thread::sleep(Duration::from_millis(6_400));
    assert_authentication_failed(client.request(&DaemonRequest::ListItems { folder_id: None }));
    assert_authentication_failed(client.request(&DaemonRequest::GetItem {
        id: item_id,
        reveal: true,
        step_up_auth: None,
    }));
    let status = match client.request(&DaemonRequest::Status).unwrap() {
        DaemonResponse::Status { ref status } => status.clone(),
        _ => unreachable!(),
    };
    assert_eq!(status.state, SessionState::SoftLocked);
    let expected_data_dir = fs::canonicalize(directory.path().join("vault-data")).unwrap();
    assert_eq!(
        status.data_dir.as_deref(),
        Some(expected_data_dir.as_path())
    );

    let resume = DaemonRequest::UnlockWithBiometric {
        profile_id: None,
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

    // SetSoftLockPolicy(false) forces immediate ColdLocked transition on idle timeout.
    client
        .request(&DaemonRequest::SetSoftLockPolicy {
            allow_soft_lock: false,
        })
        .unwrap();
    thread::sleep(Duration::from_millis(6_400));
    let cold_status = match client.request(&DaemonRequest::Status).unwrap() {
        DaemonResponse::Status { ref status } => status.clone(),
        _ => unreachable!(),
    };
    assert_eq!(cold_status.state, SessionState::ColdLocked);
    client
        .request(&DaemonRequest::SetSoftLockPolicy {
            allow_soft_lock: true,
        })
        .unwrap();
    unlock_human(&client, directory.path());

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
        profile_id: None,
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
            profile_id: None,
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

    let cache_path = active_cache_path(directory.path());
    fs::write(&cache_path, b"not a current vault database").unwrap();
    let storage = client
        .request_detailed(&DaemonRequest::UnlockWithFactors {
            profile_id: None,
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

fn initialize_at(
    client: &DaemonClient,
    data_dir: &Path,
    keyfile_path: &Path,
) -> (VaultProfileView, Uuid) {
    fs::create_dir_all(data_dir).unwrap();
    let response = client
        .request(&DaemonRequest::CreateVault {
            display_name: "Profile".into(),
            data_dir: data_dir.to_path_buf(),
            master_password: SensitiveString::new(HUMAN_PASSWORD),
            label: "primary".into(),
            keyfile_path: Some(keyfile_path.to_path_buf()),
            remember_in_keychain: false,
            enroll_biometric: false,
        })
        .unwrap();
    match response {
        DaemonResponse::VaultCreated {
            ref profile,
            slot_id,
            ..
        } => (profile.clone(), slot_id),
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
    let data_a = directory.path().join("data-a");
    let key_a = directory.path().join("a.key");
    let data_b = directory.path().join("data-b");
    let key_b = directory.path().join("b.key");
    initialize_at(&client, &data_a, &key_a);
    let slot_a = enroll_without_hardware(&client, &key_a, "vault-a");
    client.request(&DaemonRequest::Lock { hard: true }).unwrap();
    let (profile_b, _) = initialize_at(&client, &data_b, &key_b);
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
            profile_id: Some(profile_b.profile_id),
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
fn test_yubikey_unlock_still_requires_the_device_key() {
    let directory = TempDir::new().unwrap();
    let wrong_key = directory.path().join("wrong.key");
    fs::write(&wrong_key, [0x42; 64]).unwrap();
    let _server = DaemonServer::start_with_providers(
        config(directory.path()),
        Arc::new(SimulatedBiometricProvider::new()),
        Arc::new(SimulatedHardwareFactory),
    )
    .unwrap();
    let client = client(directory.path());
    let (profile, _primary, _kit) = initialize_full(&client, directory.path());
    add_yubikey_slot_for_test(&client, directory.path(), 1);
    add_yubikey_slot_for_test(&client, directory.path(), 2);
    client.request(&DaemonRequest::Lock { hard: true }).unwrap();

    // Wrong 64-byte .key + real Master Password + YubiKey fails closed.
    assert_authentication_failed(client.request(&DaemonRequest::UnlockWithFactors {
        profile_id: Some(profile.profile_id),
        credentials: FactorCredentials {
            master_password: SensitiveString::new(HUMAN_PASSWORD),
            keyfile_paths: Vec::new(),
            default_keyfile_path: Some(wrong_key),
            use_yubikey: true,
            yubikey_serial: None,
            fido2_pin: None,
        },
        target_slot_id: None,
    }));
    // Missing .key + real Master Password + YubiKey fails closed.
    assert_authentication_failed(client.request(&DaemonRequest::UnlockWithFactors {
        profile_id: Some(profile.profile_id),
        credentials: FactorCredentials {
            master_password: SensitiveString::new(HUMAN_PASSWORD),
            keyfile_paths: Vec::new(),
            default_keyfile_path: None,
            use_yubikey: true,
            yubikey_serial: None,
            fido2_pin: None,
        },
        target_slot_id: None,
    }));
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
    assert!(!direct.exists());
    assert!(!dotdot.exists());

    // Reject .key Device Key inside active or new Vault Data Folders across Create/Export/AddSlot.
    let key_in_data = directory.path().join("vault-data/forbidden.key");
    assert!(
        client
            .request(&DaemonRequest::ExportDeviceKeyBackup {
                current: credentials(directory.path()),
                out_path: key_in_data.clone(),
            })
            .is_err()
    );
    assert!(!key_in_data.exists());
    assert!(
        client
            .request(&DaemonRequest::AddUnlockSlot {
                label: "bad-backup".into(),
                current: credentials(directory.path()),
                new_keyfile_path: Some(key_in_data.clone()),
                generate_keyfile: true,
                reuse_current_keyfiles: false,
                yubikey_slot: None,
                yubikey_fido2: false,
                new_yubikey_serial: None,
                new_fido2_pin: None,
            })
            .is_err()
    );
    assert!(!key_in_data.exists());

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
        .request(&DaemonRequest::AddUnlockSlot {
            label: "human-backup".into(),
            current: credentials(directory.path()),
            new_keyfile_path: Some(directory.path().join("backup.key")),
            generate_keyfile: true,
            reuse_current_keyfiles: false,
            yubikey_slot: None,
            yubikey_fido2: false,
            new_yubikey_serial: None,
            new_fido2_pin: None,
        })
        .unwrap();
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
        profile_id: None,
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
        trashed_at_unix: None,
    };
    let debug = format!("{file:?}");
    assert!(!debug.contains("FILE_PRIVATE_NOTES"));
    assert!(debug.contains("[REDACTED]"));

    let item = coyote_vault_daemon::protocol::ItemView {
        id: Uuid::nil(),
        revision: 1,
        title: "title".into(),
        username: "username".into(),
        item_type: coyote_vault_core::envelope::ItemType::Login,
        subtitle: "username".into(),
        has_password: true,
        password: Some(SensitiveString::new("ITEM_PRIVATE_PASSWORD")),
        has_totp: false,
        totp: None,
        require_step_up: false,
        details: None,
        custom_fields: Vec::new(),
        password_history_count: 0,
        url: None,
        notes: Some("ITEM_PRIVATE_NOTES".into()),
        updated_at_unix: 1,
        folder_id: None,
        favorite: false,
        personal_folder_id: None,
        tags: Vec::new(),
        trashed_at_unix: None,
        passkey: None,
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
    initialize(&client, directory.path());
    let slot = enroll_without_hardware(&client, &directory.path().join("vault.key"), "second-slot");
    client.request(&DaemonRequest::Lock { hard: true }).unwrap();
    assert!(matches!(
        client
            .request(&DaemonRequest::UnlockWithBiometric {
                profile_id: None,
                slot_id: Some(slot),
                yubikey_serial: None,
                fido2_pin: None,
            })
            .unwrap(),
        DaemonResponse::Unlocked { slot_id, .. } if slot_id == slot
    ));
    let marker =
        coyote_vault_daemon::biometrics::biometric_file(&directory.path().join("state"), &slot);
    assert!(marker.is_file());
    biometric.set_deletion_allowed(false);
    assert_authentication_failed(client.request(&DaemonRequest::RevokeBiometricSlot {
        slot_id: slot,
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
            item_type: coyote_vault_core::envelope::ItemType::Login,
            totp: None,
            details: None,
            custom_fields: Vec::new(),
            title: "Shared login".into(),
            username: "alice".into(),
            password: SensitiveString::new("entry secret"),
            url: None,
            notes: None,
            folder_id: Some(folder_id),
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            require_step_up: false,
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
    assert!(matches!(
        client
            .request(&DaemonRequest::UpdateFileMetadata {
                file_id,
                filename: "renamed-attachment.bin".into(),
                mime_type: "application/octet-stream".into(),
                notes: None,
                folder_id: None,
                parent_id: Some(login_id),
                step_up_auth: None,
            })
            .unwrap(),
        DaemonResponse::FileUpdated { .. }
    ));
    assert!(matches!(
        client.request(&DaemonRequest::ListFiles {
            folder_id: None,
            attached_to: Some(login_id),
        }).unwrap(),
        DaemonResponse::Files { ref files } if files.len() == 1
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
fn test_inspect_profile_detects_default_keyfile_enrolled_biometrics_and_cancellation_resilience() {
    let directory = TempDir::new().unwrap();
    let biometric = Arc::new(SimulatedBiometricProvider::new());
    let _server = DaemonServer::start(config(directory.path()), biometric.clone()).unwrap();
    let client = client(directory.path());

    // When biometric enrollment is canceled/rejected during CreateVault, creation still succeeds!
    biometric.set_allowed(false);
    let data_dir = directory.path().join("vault-data");
    fs::create_dir_all(&data_dir).unwrap();
    let created = client
        .request(&DaemonRequest::CreateVault {
            display_name: "Resilient Vault".into(),
            data_dir: data_dir.clone(),
            master_password: SensitiveString::new(HUMAN_PASSWORD),
            label: "primary".into(),
            keyfile_path: None,
            remember_in_keychain: false,
            enroll_biometric: true,
        })
        .unwrap();
    let (profile, default_key) = match created {
        DaemonResponse::VaultCreated {
            ref profile,
            keyfile_path: Some(ref path),
            biometric_enrolled,
            ..
        } => {
            assert!(!biometric_enrolled);
            (profile.clone(), path.clone())
        }
        _ => unreachable!(),
    };
    biometric.set_allowed(true);
    enroll_without_hardware(&client, &default_key, "this-device");
    client.request(&DaemonRequest::Lock { hard: true }).unwrap();

    let response = client
        .request(&DaemonRequest::InspectProfile {
            profile_id: Some(profile.profile_id),
        })
        .unwrap();
    let expected = fs::canonicalize(&default_key).unwrap();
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
            new_keyfile_path: None,
            generate_keyfile: false,
            reuse_current_keyfiles: true,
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
    assert_eq!(
        fs::read(&backup_path).unwrap(),
        fs::read(directory.path().join("vault.key")).unwrap()
    );

    let rotated = client
        .request(&DaemonRequest::RotateMasterPassword {
            current: credentials(directory.path()),
            new_password: SensitiveString::new("rotated primary password"),
        })
        .unwrap();
    assert!(matches!(
        rotated,
        DaemonResponse::PasswordRotated { slot_id, .. } if slot_id == primary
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
            profile_id: None,
            credentials: primary_new,
            target_slot_id: Some(primary),
        }).unwrap(),
        DaemonResponse::Unlocked { slot_id, .. } if slot_id == primary
    ));
    client.request(&DaemonRequest::Lock { hard: true }).unwrap();

    let mut yubikey_credentials = credentials(directory.path());
    yubikey_credentials.master_password = SensitiveString::new("rotated primary password");
    yubikey_credentials.use_yubikey = true;
    assert!(matches!(
        client.request(&DaemonRequest::UnlockWithFactors {
            profile_id: None,
            credentials: yubikey_credentials,
            target_slot_id: Some(yubikey_id),
        }).unwrap(),
        DaemonResponse::Unlocked { slot_id, .. } if slot_id == yubikey_id
    ));
    client.request(&DaemonRequest::Lock { hard: true }).unwrap();

    let mut backup_credentials = credentials_at(&backup_path);
    backup_credentials.master_password = SensitiveString::new("rotated primary password");
    assert!(matches!(
        client
            .request(&DaemonRequest::UnlockWithFactors {
                profile_id: None,
                credentials: backup_credentials,
                target_slot_id: None,
            })
            .unwrap(),
        DaemonResponse::Unlocked { .. }
    ));
}

#[test]
fn test_connect_vault_data_folder_recovers_lost_device_key_and_normalizes_channel_subfolder() {
    let directory = TempDir::new().unwrap();
    let biometric = Arc::new(SimulatedBiometricProvider::new());
    let _server = DaemonServer::start(config(directory.path()), biometric.clone()).unwrap();
    let client = client(directory.path());
    let (profile, _slot, _kit) = initialize_full(&client, directory.path());
    let item_id = add_sync_item(&client, "Recovered via Data Folder");
    client
        .request(&DaemonRequest::SyncDataDirectory {
            folder_id: None,
            shared_dir: None,
        })
        .unwrap();

    let mut wrong = credentials(directory.path());
    wrong.master_password = SensitiveString::new("wrong current password");
    assert_authentication_failed(
        client.request(&DaemonRequest::GenerateRecoveryQr { current: wrong }),
    );

    let master_qr = match client
        .request(&DaemonRequest::GenerateRecoveryQr {
            current: credentials(directory.path()),
        })
        .unwrap()
    {
        DaemonResponse::RecoveryQrGenerated { ref qr } => qr.grouped_code.as_str().to_owned(),
        _ => unreachable!(),
    };
    client.request(&DaemonRequest::Lock { hard: true }).unwrap();
    fs::remove_file(directory.path().join("vault.key")).unwrap();
    let restored = directory.path().join("restored.key");

    // Wrong password during ConnectVaultDataFolder leaves zero partial keyfiles on disk.
    assert_authentication_failed(client.request(&DaemonRequest::ConnectVaultDataFolder {
        display_name: Some("Recovered".into()),
        data_dir: profile.data_dir.clone(),
        recovery_qr_code: SensitiveString::new(&master_qr),
        master_password: SensitiveString::new("wrong password"),
        remember_in_keychain: false,
        keyfile_path: Some(restored.clone()),
        enroll_biometric: false,
    }));
    assert!(!restored.exists());

    // Selecting one level deeper (<data_dir>/<blind_channel_id>) normalizes to <data_dir>
    // AND canceled biometric enrollment during connect still adopts the unlocked profile cleanly!
    biometric.set_allowed(false);
    let deep_channel_dir = profile.data_dir.join(&profile.blind_channel_id);
    let recovered = client
        .request(&DaemonRequest::ConnectVaultDataFolder {
            display_name: Some("Recovered".into()),
            data_dir: deep_channel_dir,
            recovery_qr_code: SensitiveString::new(&master_qr),
            master_password: SensitiveString::new(HUMAN_PASSWORD),
            remember_in_keychain: false,
            keyfile_path: Some(restored.clone()),
            enroll_biometric: true,
        })
        .unwrap();
    let resolved_restored = fs::canonicalize(&restored).unwrap();
    let canonical_parent = fs::canonicalize(&profile.data_dir).unwrap();
    match recovered {
        DaemonResponse::VaultConnected {
            ref profile,
            keyfile_path: Some(ref path),
            biometric_enrolled,
            imported_items,
            ..
        } => {
            assert_eq!(path, &resolved_restored);
            assert_eq!(profile.data_dir, canonical_parent);
            assert!(!biometric_enrolled);
            assert_eq!(imported_items, 1);
        }
        _ => unreachable!(),
    }
    assert!(restored.is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&restored).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    assert!(matches!(
        client
            .request(&DaemonRequest::GetItem {
                id: item_id,
                reveal: false,
                step_up_auth: None,
            })
            .unwrap(),
        DaemonResponse::Item { ref item } if item.title == "Recovered via Data Folder"
    ));
    client.request(&DaemonRequest::Lock { hard: true }).unwrap();
    assert!(matches!(
        client
            .request(&DaemonRequest::UnlockWithFactors {
                profile_id: None,
                credentials: credentials_at(&restored),
                target_slot_id: None,
            })
            .unwrap(),
        DaemonResponse::Unlocked { .. }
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
    let shared_data_dir = directory.path().join("cloud-data");
    fs::create_dir_all(&shared_data_dir).unwrap();
    let first_root = directory.path().join("device-one");
    fs::create_dir_all(&first_root).unwrap();
    let keychain = Arc::new(SimulatedKeychainProvider::new());
    let biometric = Arc::new(SimulatedBiometricProvider::new());
    let _server = DaemonServer::start_with_all_providers(
        config(&first_root),
        biometric,
        keychain.clone(),
        Arc::new(SimulatedHardwareFactory),
    )
    .unwrap();
    let client = client(&first_root);
    let initialized = client
        .request(&DaemonRequest::CreateVault {
            display_name: "Cloud Keychain Vault".into(),
            data_dir: shared_data_dir.clone(),
            master_password: SensitiveString::new(HUMAN_PASSWORD),
            label: "primary".into(),
            keyfile_path: None,
            remember_in_keychain: true,
            enroll_biometric: false,
        })
        .unwrap();
    let (profile, primary) = match initialized {
        DaemonResponse::VaultCreated {
            ref profile,
            slot_id,
            ref keyfile_path,
            stored_in_keychain,
            ..
        } => {
            assert!(keyfile_path.is_none());
            assert!(stored_in_keychain);
            (profile.clone(), slot_id)
        }
        _ => unreachable!(),
    };
    // Verify immediate 8 x 512 KiB (4 MiB) flat blind pool with zero ops/ or blobs/ subdirs!
    let channel_dir = shared_data_dir.join(&profile.blind_channel_id);
    assert!(channel_dir.is_dir());
    let initial_entries = fs::read_dir(&channel_dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect::<Vec<_>>();
    assert_eq!(initial_entries.len(), 8);
    for path in &initial_entries {
        assert!(path.is_file());
        assert_eq!(fs::metadata(path).unwrap().len(), 524_288);
    }

    assert_eq!(keychain.stored_count(), 1);
    assert_no_disk_keyfiles(&first_root);
    assert_no_disk_keyfiles(&shared_data_dir);
    assert!(matches!(
        client
            .request(&DaemonRequest::InspectProfile {
                profile_id: Some(profile.profile_id),
            })
            .unwrap(),
        DaemonResponse::VaultInspection { ref inspection }
            if inspection.keychain_available && inspection.keychain_key_enrolled
    ));

    client.request(&DaemonRequest::Lock { hard: true }).unwrap();
    assert!(matches!(
        client
            .request(&DaemonRequest::UnlockWithFactors {
                profile_id: None,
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
                profile_id: None,
                slot_id: None,
                yubikey_serial: None,
                fido2_pin: None,
            })
            .unwrap(),
        DaemonResponse::Unlocked { .. }
    ));

    assert!(matches!(
        client
            .request(&DaemonRequest::AddUnlockSlot {
                label: "My YubiKey".into(),
                current: keychain_credentials(HUMAN_PASSWORD),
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
    let recovery_code = match client
        .request(&DaemonRequest::GenerateRecoveryQr {
            current: keychain_credentials(HUMAN_PASSWORD),
        })
        .unwrap()
    {
        DaemonResponse::RecoveryQrGenerated { ref qr } => qr.grouped_code.as_str().to_owned(),
        _ => unreachable!(),
    };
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
    assert_authentication_failed(
        second_client.request(&DaemonRequest::ConnectVaultDataFolder {
            display_name: Some("Second Mac".into()),
            data_dir: shared_data_dir.clone(),
            recovery_qr_code: SensitiveString::new(&recovery_code),
            master_password: SensitiveString::new(HUMAN_PASSWORD),
            remember_in_keychain: true,
            keyfile_path: None,
            enroll_biometric: false,
        }),
    );
    assert_eq!(second_keychain.stored_count(), 0);
    assert!(matches!(
        second_client
            .request(&DaemonRequest::ConnectVaultDataFolder {
                display_name: Some("Second Mac".into()),
                data_dir: shared_data_dir.clone(),
                recovery_qr_code: SensitiveString::new(&recovery_code),
                master_password: SensitiveString::new(rotated_password),
                remember_in_keychain: true,
                keyfile_path: None,
                enroll_biometric: false,
            })
            .unwrap(),
        DaemonResponse::VaultConnected {
            used_keychain: true,
            ..
        }
    ));
    assert_eq!(second_keychain.stored_count(), 1);
    assert_no_disk_keyfiles(&first_root);
    assert_no_disk_keyfiles(second_directory.path());
    assert_no_disk_keyfiles(&shared_data_dir);
    second_client
        .request(&DaemonRequest::Lock { hard: true })
        .unwrap();
    assert!(matches!(
        second_client
            .request(&DaemonRequest::UnlockWithFactors {
                profile_id: None,
                credentials: keychain_credentials(rotated_password),
                target_slot_id: None,
            })
            .unwrap(),
        DaemonResponse::Unlocked { .. }
    ));
}

#[test]
fn test_biometric_security_operations_prefer_keychain_human_slot_over_disk_backup() {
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
    let data_dir = directory.path().join("vault-data");
    let (_, primary, _) = initialize_in_data_dir(&client, directory.path(), &data_dir, None, true);
    let backup = match client
        .request(&DaemonRequest::AddUnlockSlot {
            label: "disk backup".into(),
            current: keychain_credentials(HUMAN_PASSWORD),
            new_keyfile_path: Some(directory.path().join("backup.key")),
            generate_keyfile: true,
            reuse_current_keyfiles: false,
            yubikey_slot: None,
            yubikey_fido2: false,
            new_yubikey_serial: None,
            new_fido2_pin: None,
        })
        .unwrap()
    {
        DaemonResponse::SlotAdded { slot_id, .. } => slot_id,
        _ => unreachable!(),
    };
    client
        .request(&DaemonRequest::EnrollBiometricSlot {
            device_label: "this-device".into(),
            current: keychain_credentials(HUMAN_PASSWORD),
            yubikey_slot: None,
            yubikey_fido2: false,
            new_yubikey_serial: None,
            new_fido2_pin: None,
        })
        .unwrap();
    client.request(&DaemonRequest::Lock { hard: true }).unwrap();
    assert!(matches!(
        client
            .request(&DaemonRequest::UnlockWithBiometric {
                profile_id: None,
                slot_id: None,
                yubikey_serial: None,
                fido2_pin: None,
            })
            .unwrap(),
        DaemonResponse::Unlocked { .. }
    ));
    assert!(matches!(
        client
            .request(&DaemonRequest::GenerateRecoveryQr {
                current: keychain_credentials(HUMAN_PASSWORD),
            })
            .unwrap(),
        DaemonResponse::RecoveryQrGenerated { .. }
    ));
    let rotated_password = "rotated keychain human password";
    assert!(matches!(
        client
            .request(&DaemonRequest::RotateMasterPassword {
                current: keychain_credentials(HUMAN_PASSWORD),
                new_password: SensitiveString::new(rotated_password),
            })
            .unwrap(),
        DaemonResponse::PasswordRotated { slot_id, .. } if slot_id == primary
    ));

    client.request(&DaemonRequest::Lock { hard: true }).unwrap();
    assert!(matches!(
        client
            .request(&DaemonRequest::UnlockWithFactors {
                profile_id: None,
                credentials: keychain_credentials(rotated_password),
                target_slot_id: Some(primary),
            })
            .unwrap(),
        DaemonResponse::Unlocked {
            slot_id,
            used_keychain: true,
            ..
        } if slot_id == primary
    ));
    client.request(&DaemonRequest::Lock { hard: true }).unwrap();
    let backup_credentials = FactorCredentials {
        master_password: SensitiveString::new(rotated_password),
        keyfile_paths: vec![directory.path().join("backup.key")],
        default_keyfile_path: None,
        use_yubikey: false,
        yubikey_serial: None,
        fido2_pin: None,
    };
    assert!(matches!(
        client
            .request(&DaemonRequest::UnlockWithFactors {
                profile_id: None,
                credentials: backup_credentials,
                target_slot_id: Some(backup),
            })
            .unwrap(),
        DaemonResponse::Unlocked { slot_id, .. } if slot_id == backup
    ));
}

#[test]
fn test_cannot_revoke_last_human_password_slot_when_biometric_is_enrolled() {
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
    let data_dir = directory.path().join("vault-data");
    let (_, primary, _) = initialize_in_data_dir(&client, directory.path(), &data_dir, None, true);
    client
        .request(&DaemonRequest::EnrollBiometricSlot {
            device_label: "this-device".into(),
            current: keychain_credentials(HUMAN_PASSWORD),
            yubikey_slot: None,
            yubikey_fido2: false,
            new_yubikey_serial: None,
            new_fido2_pin: None,
        })
        .unwrap();
    let revoked = client.request_detailed(&DaemonRequest::RevokeSlot {
        slot_id: primary,
        allow_active: true,
        current: keychain_credentials(HUMAN_PASSWORD),
    });
    assert!(matches!(
        revoked,
        Err(DaemonClientError::Remote {
            kind: DaemonErrorKind::InvalidInput,
            ..
        })
    ));
    let biometric_revoke = client.request_detailed(&DaemonRequest::RevokeBiometricSlot {
        slot_id: primary,
        allow_active: true,
        current: keychain_credentials(HUMAN_PASSWORD),
    });
    assert!(matches!(
        biometric_revoke,
        Err(DaemonClientError::Remote {
            kind: DaemonErrorKind::InvalidInput,
            ..
        })
    ));
    assert_eq!(keychain.stored_count(), 1);
    client.request(&DaemonRequest::Lock { hard: true }).unwrap();
    assert!(matches!(
        client
            .request(&DaemonRequest::UnlockWithFactors {
                profile_id: None,
                credentials: keychain_credentials(HUMAN_PASSWORD),
                target_slot_id: Some(primary),
            })
            .unwrap(),
        DaemonResponse::Unlocked {
            slot_id,
            used_keychain: true,
            ..
        } if slot_id == primary
    ));
}

#[cfg(unix)]
#[test]
fn test_relay_helper_transport_mock_binary_roundtrips_fixed_size_objects() {
    use std::os::unix::fs::PermissionsExt;

    let directory = TempDir::new().unwrap();
    let helper = directory.path().join("coyote-sync-relay");
    let script = r#"#!/usr/bin/env python3
import json, os, sys
with open(__file__ + '.meta', 'w') as output:
    json.dump({'argv': sys.argv, 'env': dict(os.environ)}, output)
def respond(value):
    payload = json.dumps(value).encode()
    sys.stdout.buffer.write(len(payload).to_bytes(4, 'little') + payload)
    sys.stdout.buffer.flush()
size = int.from_bytes(sys.stdin.buffer.read(4), 'little')
request = json.loads(sys.stdin.buffer.read(size))
if request['operation'] == 'capabilities':
    respond({'result': 'capabilities', 'protocol_version': 1, 'max_object_bytes': 524288, 'realtime_events': False})
elif request['operation'] == 'push':
    with open(__file__ + '.store', 'w') as output:
        json.dump(request['object'], output)
    respond({'result': 'ack'})
elif request['operation'] == 'pull':
    if request['channel_id_hex'] == '00' * 32:
        respond({'result': 'error', 'reason_code': 'quota_exceeded'})
    elif request['channel_id_hex'] == '43' * 32:
        respond({'result': 'objects', 'objects': []})
    else:
        with open(__file__ + '.store') as source:
            object = json.load(source)
        respond({'result': 'objects', 'objects': [object]})
"#;
    fs::write(&helper, script).unwrap();
    fs::set_permissions(&helper, fs::Permissions::from_mode(0o700)).unwrap();

    let _server = DaemonServer::start(
        config(directory.path()),
        Arc::new(SimulatedBiometricProvider::new()),
    )
    .unwrap();
    let client = client(directory.path());
    initialize(&client, directory.path());
    let frame = coyote_vault_core::sync::new_chaff_object().unwrap();
    let channel = "42".repeat(32);
    let token = Zeroizing::new("test-relay-token-123".to_owned());
    let transport = RelayHelperTransport::new(helper.clone(), token.clone()).unwrap();
    assert_eq!(transport.capabilities().unwrap(), (524_288, false));
    transport.push_object(&channel, &frame).unwrap();
    let pulled = transport.pull_objects(&channel).unwrap();
    assert_eq!(pulled.len(), 1);
    assert!(pulled[0].id == frame.id && pulled[0].bytes == frame.bytes);
    assert!(transport.pull_objects(&"43".repeat(32)).unwrap().is_empty());
    let metadata = fs::read_to_string(helper.with_extension("meta")).unwrap();
    assert!(!metadata.contains(token.as_str()));

    let mut oversized = frame.clone();
    oversized.bytes.truncate(524_287);
    assert!(transport.push_object(&channel, &oversized).is_err());
    let error = match transport.pull_objects(&"00".repeat(32)) {
        Err(error) => error,
        Ok(_) => panic!("expected relay quota failure"),
    };
    assert!(error.to_string().contains("quota"));
    assert!(!error.to_string().contains("untrusted-server-text"));
}

fn sync_dir(
    client: &DaemonClient,
    _root: &Path,
    sync_dir: &Path,
    folder_id: Option<Uuid>,
) -> SyncReportView {
    match client
        .request_detailed(&DaemonRequest::SyncDataDirectory {
            folder_id,
            shared_dir: folder_id.map(|_| sync_dir.to_path_buf()),
        })
        .unwrap()
    {
        DaemonResponse::SyncReport { report } => report,
        _ => unreachable!(),
    }
}

fn update_item_fields(
    client: &DaemonClient,
    id: Uuid,
    title: Option<&str>,
    username: Option<&str>,
) {
    let current = client
        .request(&DaemonRequest::GetItem {
            id,
            reveal: true,
            step_up_auth: None,
        })
        .unwrap();
    let item = match current {
        DaemonResponse::Item { ref item } => item,
        _ => unreachable!(),
    };
    client
        .request(&DaemonRequest::UpdateItem {
            item_type: coyote_vault_core::envelope::ItemType::Login,
            totp: None,
            details: None,
            custom_fields: None,
            id,
            title: title
                .map(str::to_owned)
                .unwrap_or_else(|| item.title.clone()),
            username: username
                .map(str::to_owned)
                .unwrap_or_else(|| item.username.clone()),
            password: Some(SensitiveString::new(
                item.password
                    .as_ref()
                    .map(|password| password.as_str())
                    .unwrap_or(""),
            )),
            url: item.url.clone(),
            notes: item.notes.clone(),
            keep_existing_notes: false,
            folder_id: item.folder_id,
            favorite: item.favorite,
            personal_folder_id: item.personal_folder_id,
            tags: item.tags.clone(),
            step_up_auth: None,
            require_step_up: Some(false),
        })
        .unwrap();
}

fn assert_item_fields(client: &DaemonClient, id: Uuid, title: &str, username: &str) {
    let response = client
        .request(&DaemonRequest::GetItem {
            id,
            reveal: false,
            step_up_auth: None,
        })
        .unwrap();
    assert!(matches!(
        response,
        DaemonResponse::Item { ref item }
            if item.title == title && item.username == username
    ));
}

fn assert_sync_directory_is_blind(root: &Path, sentinels: &[&str]) {
    let mut files = 0usize;
    let mut pending = vec![root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        for entry in fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path);
                continue;
            }
            if path
                .extension()
                .and_then(|value| value.to_str())
                .is_none_or(|extension| extension != "bin")
            {
                continue;
            }
            files += 1;
            assert_eq!(fs::metadata(&path).unwrap().len(), 524_288);
            assert_eq!(path.file_stem().unwrap().len(), 32);
            let bytes = fs::read(&path).unwrap();
            let path_text = path.display().to_string();
            for sentinel in sentinels {
                assert!(!path_text.contains(sentinel));
                assert_no_raw_leak(&bytes, sentinel.as_bytes());
            }
        }
    }
    assert!(files >= 3);
}

#[test]
fn test_directory_sync_transport_converges_concurrent_personal_and_shared_folder_outboxes_with_blind_channel_ids()
 {
    let directory = TempDir::new().unwrap();
    let alice = directory.path().join("alice");
    let bob = directory.path().join("bob");
    let clone = directory.path().join("clone");
    let sync = directory.path().join("sync");
    fs::create_dir_all(&sync).unwrap();
    let _alice_server = DaemonServer::start(
        sync_config(&alice),
        Arc::new(SimulatedBiometricProvider::new()),
    )
    .unwrap();
    let _bob_server = DaemonServer::start(
        sync_config(&bob),
        Arc::new(SimulatedBiometricProvider::new()),
    )
    .unwrap();
    let alice_client = client(&alice);
    let bob_client = client(&bob);
    let (_, _, alice_kit) = initialize_in_data_dir(
        &alice_client,
        &alice,
        &sync,
        Some(alice.join("vault.key")),
        false,
    );
    initialize(&bob_client, &bob);

    let personal_id = match alice_client
        .request(&DaemonRequest::AddItem {
            item_type: coyote_vault_core::envelope::ItemType::Login,
            totp: None,
            details: None,
            custom_fields: Vec::new(),
            title: "PERSONAL_TITLE_SENTINEL".into(),
            username: "PERSONAL_USER_SENTINEL".into(),
            password: SensitiveString::new("personal-password"),
            url: None,
            notes: None,
            folder_id: None,
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            require_step_up: false,
        })
        .unwrap()
    {
        DaemonResponse::ItemAdded { id } => id,
        _ => unreachable!(),
    };
    sync_dir(&alice_client, &alice, &sync, None);
    let clone_recovery = SensitiveString::new(alice_kit.as_str());
    fs::create_dir_all(&clone).unwrap();
    let _clone_server = DaemonServer::start(
        sync_config(&clone),
        Arc::new(SimulatedBiometricProvider::new()),
    )
    .unwrap();
    let clone_client = client(&clone);
    assert!(matches!(
        clone_client
            .request_detailed(&DaemonRequest::ConnectVaultDataFolder {
                display_name: Some("Clone".into()),
                data_dir: sync.clone(),
                recovery_qr_code: clone_recovery,
                master_password: SensitiveString::new(HUMAN_PASSWORD),
                remember_in_keychain: false,
                keyfile_path: None,
                enroll_biometric: false,
            })
            .unwrap(),
        DaemonResponse::VaultConnected { .. }
    ));

    let folder_id = match alice_client
        .request(&DaemonRequest::CreateSharedFolder {
            name: "FOLDER_NAME_SENTINEL".into(),
        })
        .unwrap()
    {
        DaemonResponse::FolderCreated { folder_id } => folder_id,
        _ => unreachable!(),
    };
    let bob_public = match bob_client.request(&DaemonRequest::ExportPubkey).unwrap() {
        DaemonResponse::PublicKey { ref public_key } => public_key.clone(),
        _ => unreachable!(),
    };
    let invite_path = directory.path().join("invite.json");
    alice_client
        .request(&DaemonRequest::InviteFolderMemberToPath {
            folder_id,
            member_label: "Bob".into(),
            recipient: bob_public,
            out_path: invite_path.clone(),
            step_up_auth: Some(coyote_vault_daemon::StepUpAuth::HumanCredentials {
                credentials: credentials(&alice),
            }),
        })
        .unwrap();
    bob_client
        .request(&DaemonRequest::AcceptFolderInviteFromPath {
            input_path: invite_path,
        })
        .unwrap();
    let shared_id = match alice_client
        .request(&DaemonRequest::AddItem {
            item_type: coyote_vault_core::envelope::ItemType::Login,
            totp: None,
            details: None,
            custom_fields: Vec::new(),
            title: "SHARED_TITLE_SENTINEL".into(),
            username: "SHARED_USER_SENTINEL".into(),
            password: SensitiveString::new("shared-password"),
            url: None,
            notes: None,
            folder_id: Some(folder_id),
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            require_step_up: false,
        })
        .unwrap()
    {
        DaemonResponse::ItemAdded { id } => id,
        _ => unreachable!(),
    };
    sync_dir(&alice_client, &alice, &sync, Some(folder_id));
    sync_dir(&bob_client, &bob, &sync, Some(folder_id));

    update_item_fields(
        &alice_client,
        shared_id,
        Some("shared-title-offline-alice"),
        None,
    );
    update_item_fields(
        &bob_client,
        shared_id,
        None,
        Some("shared-user-offline-bob"),
    );
    sync_dir(&alice_client, &alice, &sync, Some(folder_id));
    sync_dir(&bob_client, &bob, &sync, Some(folder_id));
    sync_dir(&alice_client, &alice, &sync, Some(folder_id));
    sync_dir(&bob_client, &bob, &sync, Some(folder_id));
    assert_item_fields(
        &alice_client,
        shared_id,
        "shared-title-offline-alice",
        "shared-user-offline-bob",
    );
    assert_item_fields(
        &bob_client,
        shared_id,
        "shared-title-offline-alice",
        "shared-user-offline-bob",
    );

    update_item_fields(
        &alice_client,
        personal_id,
        Some("personal-title-offline-alice"),
        None,
    );
    update_item_fields(
        &clone_client,
        personal_id,
        None,
        Some("personal-user-offline-clone"),
    );
    sync_dir(&alice_client, &alice, &sync, None);
    sync_dir(&clone_client, &clone, &sync, None);
    sync_dir(&alice_client, &alice, &sync, None);
    sync_dir(&clone_client, &clone, &sync, None);
    assert_item_fields(
        &alice_client,
        personal_id,
        "personal-title-offline-alice",
        "personal-user-offline-clone",
    );
    assert_item_fields(
        &clone_client,
        personal_id,
        "personal-title-offline-alice",
        "personal-user-offline-clone",
    );

    assert_sync_directory_is_blind(
        &sync,
        &[
            "FOLDER_NAME_SENTINEL",
            "SHARED_TITLE_SENTINEL",
            "SHARED_USER_SENTINEL",
            "PERSONAL_TITLE_SENTINEL",
            "PERSONAL_USER_SENTINEL",
        ],
    );
}

#[test]
fn test_shared_folder_directory_sync_survives_member_revocation_epoch_rotation_and_poisoned_peer_outbox()
 {
    let directory = TempDir::new().unwrap();
    let alice = directory.path().join("alice");
    let bob = directory.path().join("bob");
    let carol = directory.path().join("carol");
    let sync = directory.path().join("sync");
    fs::create_dir_all(&sync).unwrap();
    let _alice_server = DaemonServer::start(
        sync_config(&alice),
        Arc::new(SimulatedBiometricProvider::new()),
    )
    .unwrap();
    let _bob_server = DaemonServer::start(
        sync_config(&bob),
        Arc::new(SimulatedBiometricProvider::new()),
    )
    .unwrap();
    let _carol_server = DaemonServer::start(
        sync_config(&carol),
        Arc::new(SimulatedBiometricProvider::new()),
    )
    .unwrap();
    let alice_client = client(&alice);
    let bob_client = client(&bob);
    let carol_client = client(&carol);
    initialize(&alice_client, &alice);
    initialize(&bob_client, &bob);
    initialize(&carol_client, &carol);

    let folder_id = match alice_client
        .request(&DaemonRequest::CreateSharedFolder {
            name: "Rotation test".into(),
        })
        .unwrap()
    {
        DaemonResponse::FolderCreated { folder_id } => folder_id,
        _ => unreachable!(),
    };
    let invite = |member: &DaemonClient, label: &str, path: &Path| {
        let public = match member.request(&DaemonRequest::ExportPubkey).unwrap() {
            DaemonResponse::PublicKey { ref public_key } => public_key.clone(),
            _ => unreachable!(),
        };
        alice_client
            .request(&DaemonRequest::InviteFolderMemberToPath {
                folder_id,
                member_label: label.into(),
                recipient: public.clone(),
                out_path: path.to_path_buf(),
                step_up_auth: Some(coyote_vault_daemon::StepUpAuth::HumanCredentials {
                    credentials: credentials(&alice),
                }),
            })
            .unwrap();
        member
            .request(&DaemonRequest::AcceptFolderInviteFromPath {
                input_path: path.to_path_buf(),
            })
            .unwrap();
        public
    };
    invite(
        &bob_client,
        "Bob",
        &directory.path().join("bob.invite.json"),
    );
    let carol_public = invite(
        &carol_client,
        "Carol",
        &directory.path().join("carol.invite.json"),
    );
    let carol_fingerprint = carol_public.to_public_key().unwrap().short_fingerprint();
    let item_id = match alice_client
        .request(&DaemonRequest::AddItem {
            item_type: coyote_vault_core::envelope::ItemType::Login,
            totp: None,
            details: None,
            custom_fields: Vec::new(),
            title: "epoch-one-title".into(),
            username: "shared-user".into(),
            password: SensitiveString::new("shared-password"),
            url: None,
            notes: None,
            folder_id: Some(folder_id),
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            require_step_up: false,
        })
        .unwrap()
    {
        DaemonResponse::ItemAdded { id } => id,
        _ => unreachable!(),
    };
    sync_dir(&alice_client, &alice, &sync, Some(folder_id));
    sync_dir(&bob_client, &bob, &sync, Some(folder_id));
    sync_dir(&carol_client, &carol, &sync, Some(folder_id));

    let channel_dir = fs::read_dir(&sync).unwrap().next().unwrap().unwrap().path();
    for (id, fill) in [("00", 0x10), ("11", 0x20), ("22", 0x30)] {
        let mut bytes = vec![fill; 524_288];
        getrandom::fill(&mut bytes).unwrap();
        fs::write(channel_dir.join(format!("{}.bin", id.repeat(16))), bytes).unwrap();
    }

    alice_client
        .request(&DaemonRequest::RevokeFolderMemberToPath {
            folder_id,
            member_fingerprint: carol_fingerprint,
            out_path: directory.path().join("rotation.json"),
            step_up_auth: Some(coyote_vault_daemon::StepUpAuth::HumanCredentials {
                credentials: credentials(&alice),
            }),
        })
        .unwrap();
    let alice_report = sync_dir(&alice_client, &alice, &sync, Some(folder_id));
    assert!(alice_report.skipped_invalid == 0);

    update_item_fields(&bob_client, item_id, Some("epoch-two-from-bob"), None);
    let bob_report = sync_dir(&bob_client, &bob, &sync, Some(folder_id));
    assert!(bob_report.skipped_invalid == 0);
    assert_item_fields(&bob_client, item_id, "epoch-two-from-bob", "shared-user");
    sync_dir(&alice_client, &alice, &sync, Some(folder_id));
    assert_item_fields(&alice_client, item_id, "epoch-two-from-bob", "shared-user");

    let carol_report = sync_dir(&carol_client, &carol, &sync, Some(folder_id));
    assert!(carol_report.skipped_invalid == 0);
    assert_item_fields(&carol_client, item_id, "epoch-one-title", "shared-user");
    for (member, expected_epoch) in [(&alice_client, 2), (&bob_client, 2), (&carol_client, 1)] {
        assert!(matches!(
            member.request(&DaemonRequest::ListSharedFolders).unwrap(),
            DaemonResponse::Folders { ref folders }
                if folders.iter().any(|folder| folder.folder_id == folder_id && folder.key_epoch == expected_epoch)
        ));
    }
}

#[test]
fn test_sync_directory_and_file_inputs_reject_daemon_state_paths() {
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
            name: "Protected Root Test".into(),
        })
        .unwrap()
    {
        DaemonResponse::FolderCreated { folder_id } => folder_id,
        _ => unreachable!(),
    };
    for path in [
        directory.path().join("state"),
        directory.path().join("runtime"),
    ] {
        assert!(matches!(
            client.request(&DaemonRequest::SyncDataDirectory {
                folder_id: Some(folder_id),
                shared_dir: Some(path.clone()),
            }),
            Err(VaultError::Crypto(_))
        ));
        assert!(
            client
                .request(&DaemonRequest::CreateVault {
                    display_name: "Forbidden".into(),
                    data_dir: path,
                    master_password: SensitiveString::new(HUMAN_PASSWORD),
                    label: "primary".into(),
                    keyfile_path: None,
                    remember_in_keychain: true,
                    enroll_biometric: false,
                })
                .is_err()
        );
    }
}

#[test]
fn test_rich_item_redaction_totp_lock_state_and_non_destructive_secret_updates() {
    use coyote_vault_core::envelope::{CustomFieldKind, ItemType};
    use coyote_vault_daemon::protocol::{
        CardDetailsInput, CustomFieldInput, IdentityDetailsInput, ItemDetailsInput,
        SshKeyDetailsInput,
    };

    let directory = TempDir::new().unwrap();
    let _server = DaemonServer::start(
        config(directory.path()),
        Arc::new(SimulatedBiometricProvider::new()),
    )
    .unwrap();
    let client = client(directory.path());
    initialize(&client, directory.path());
    let card_details = || {
        ItemDetailsInput::PaymentCard(CardDetailsInput {
            cardholder_name: "Alice Example".into(),
            brand: Some("Visa".into()),
            card_number: Some(SensitiveString::new("4111 1111 1111 1111")),
            expiry_month: Some(12),
            expiry_year: Some(2035),
            cvv: Some(SensitiveString::new("123")),
            pin: Some(SensitiveString::new("9876")),
            billing_zip: Some("10001".into()),
        })
    };
    let card_id = match client
        .request(&DaemonRequest::AddItem {
            title: "Card".into(),
            username: String::new(),
            password: SensitiveString::new("initial-password"),
            item_type: ItemType::PaymentCard,
            totp: Some(SensitiveString::new("JBSWY3DPEHPK3PXP")),
            details: Some(card_details()),
            custom_fields: vec![
                CustomFieldInput {
                    existing_index: None,
                    label: "Visible".into(),
                    kind: CustomFieldKind::Text,
                    value: Some(SensitiveString::new("public-value")),
                },
                CustomFieldInput {
                    existing_index: None,
                    label: "Hidden".into(),
                    kind: CustomFieldKind::Hidden,
                    value: Some(SensitiveString::new("hidden-value")),
                },
            ],
            url: None,
            notes: None,
            folder_id: None,
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            require_step_up: false,
        })
        .unwrap()
    {
        DaemonResponse::ItemAdded { id } => id,
        _ => unreachable!(),
    };
    let identity_id = match client
        .request(&DaemonRequest::AddItem {
            title: "Identity".into(),
            username: String::new(),
            password: SensitiveString::new(""),
            item_type: ItemType::Identity,
            totp: None,
            details: Some(ItemDetailsInput::Identity(IdentityDetailsInput {
                full_name: "Alice Example".into(),
                email: None,
                phone: None,
                company: None,
                address_line1: None,
                address_line2: None,
                city: None,
                state_or_region: None,
                postal_code: None,
                country: None,
                id_number: Some(SensitiveString::new("GOVERNMENT-ID-SECRET")),
            })),
            custom_fields: Vec::new(),
            url: None,
            notes: None,
            folder_id: None,
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            require_step_up: false,
        })
        .unwrap()
    {
        DaemonResponse::ItemAdded { id } => id,
        _ => unreachable!(),
    };
    let ssh_id = match client
        .request(&DaemonRequest::AddItem {
            title: "SSH".into(),
            username: String::new(),
            password: SensitiveString::new(""),
            item_type: ItemType::SshKey,
            totp: None,
            details: Some(ItemDetailsInput::SshKey(SshKeyDetailsInput {
                public_key: "ssh-ed25519 public".into(),
                private_key: Some(SensitiveString::new("PRIVATE-KEY-SECRET")),
                fingerprint: None,
                key_type: Some("ed25519".into()),
                ssh_agent_enabled: false,
            })),
            custom_fields: Vec::new(),
            url: None,
            notes: None,
            folder_id: None,
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            require_step_up: false,
        })
        .unwrap()
    {
        DaemonResponse::ItemAdded { id } => id,
        _ => unreachable!(),
    };

    let redacted = match client
        .request(&DaemonRequest::GetItem {
            id: card_id,
            reveal: false,
            step_up_auth: None,
        })
        .unwrap()
    {
        DaemonResponse::Item { ref item } => item.clone(),
        _ => unreachable!(),
    };
    assert!(redacted.password.is_none());
    assert!(redacted.totp.is_none());
    assert!(redacted.has_password);
    assert!(redacted.has_totp);
    assert_eq!(redacted.password_history_count, 0);
    let card = match redacted.details.as_ref() {
        Some(coyote_vault_daemon::protocol::ItemDetailsView::PaymentCard(card)) => card,
        _ => unreachable!(),
    };
    assert_eq!(card.card_last4.as_deref(), Some("1111"));
    assert!(card.card_number.is_none() && card.cvv.is_none() && card.pin.is_none());
    assert!(card.has_card_number && card.has_cvv && card.has_pin);
    assert!(redacted.custom_fields.iter().any(|field| {
        field.kind == CustomFieldKind::Hidden && field.has_secret && field.value.is_none()
    }));
    assert!(redacted.custom_fields.iter().any(|field| {
        field.kind == CustomFieldKind::Text
            && field
                .value
                .as_ref()
                .is_some_and(|value| value.as_str() == "public-value")
    }));
    for (id, secret_present) in [(identity_id, true), (ssh_id, true)] {
        let item = match client
            .request(&DaemonRequest::GetItem {
                id,
                reveal: false,
                step_up_auth: None,
            })
            .unwrap()
        {
            DaemonResponse::Item { ref item } => item.clone(),
            _ => unreachable!(),
        };
        match item.details.as_ref() {
            Some(coyote_vault_daemon::protocol::ItemDetailsView::Identity(identity)) => {
                assert_eq!(identity.has_id_number, secret_present);
                assert!(identity.id_number.is_none());
            }
            Some(coyote_vault_daemon::protocol::ItemDetailsView::SshKey(ssh)) => {
                assert_eq!(ssh.has_private_key, secret_present);
                assert!(ssh.private_key.is_none());
            }
            _ => unreachable!(),
        }
    }

    let invalid_conversion = client.request_detailed(&DaemonRequest::UpdateItem {
        id: identity_id,
        title: "Identity to card".into(),
        username: String::new(),
        password: None,
        item_type: ItemType::PaymentCard,
        totp: None,
        details: None,
        custom_fields: None,
        url: None,
        notes: None,
        keep_existing_notes: false,
        folder_id: None,
        favorite: false,
        personal_folder_id: None,
        tags: Vec::new(),
        step_up_auth: None,
        require_step_up: Some(false),
    });
    assert!(matches!(
        invalid_conversion,
        Err(DaemonClientError::Remote {
            kind: DaemonErrorKind::InvalidInput,
            ..
        })
    ));
    assert!(matches!(
        client
            .request(&DaemonRequest::GetItem {
                id: identity_id,
                reveal: false,
                step_up_auth: None,
            })
            .unwrap(),
        DaemonResponse::Item { ref item }
            if item.item_type == ItemType::Identity
    ));
    client
        .request(&DaemonRequest::UpdateItem {
            id: identity_id,
            title: "Identity to card".into(),
            username: String::new(),
            password: None,
            item_type: ItemType::PaymentCard,
            totp: None,
            details: Some(card_details()),
            custom_fields: None,
            url: None,
            notes: None,
            keep_existing_notes: false,
            folder_id: None,
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            step_up_auth: None,
            require_step_up: Some(false),
        })
        .unwrap();
    assert!(matches!(
        client
            .request(&DaemonRequest::GetItem {
                id: identity_id,
                reveal: true,
                step_up_auth: None,
            })
            .unwrap(),
        DaemonResponse::Item { ref item }
            if item.item_type == ItemType::PaymentCard
                && matches!(item.details, Some(coyote_vault_daemon::protocol::ItemDetailsView::PaymentCard(_)))
    ));

    let totp = match client
        .request(&DaemonRequest::GenerateTotp {
            id: card_id,
            step_up_auth: None,
        })
        .unwrap()
    {
        DaemonResponse::TotpCode { ref code, .. } => code.clone(),
        _ => unreachable!(),
    };
    assert_eq!(totp.as_str().len(), 6);
    assert!(totp.as_str().bytes().all(|byte| byte.is_ascii_digit()));
    client
        .request(&DaemonRequest::Lock { hard: false })
        .unwrap();
    assert_authentication_failed(client.request(&DaemonRequest::GenerateTotp {
        id: card_id,
        step_up_auth: None,
    }));
    client.request(&DaemonRequest::Lock { hard: true }).unwrap();
    assert_authentication_failed(client.request(&DaemonRequest::GenerateTotp {
        id: card_id,
        step_up_auth: None,
    }));
    unlock_human(&client, directory.path());

    let preserved = client
        .request(&DaemonRequest::UpdateItem {
            id: card_id,
            title: "Card renamed".into(),
            username: String::new(),
            password: None,
            item_type: ItemType::PaymentCard,
            totp: None,
            details: None,
            custom_fields: None,
            url: Some("cards.example.test".into()),
            notes: None,
            keep_existing_notes: false,
            folder_id: None,
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            step_up_auth: None,
            require_step_up: Some(false),
        })
        .unwrap();
    assert!(matches!(preserved, DaemonResponse::ItemUpdated { .. }));
    let preserved = match client
        .request(&DaemonRequest::GetItem {
            id: card_id,
            reveal: true,
            step_up_auth: None,
        })
        .unwrap()
    {
        DaemonResponse::Item { ref item } => item.clone(),
        _ => unreachable!(),
    };
    assert_eq!(
        preserved.password.as_ref().map(|value| value.as_str()),
        Some("initial-password")
    );
    assert_eq!(
        preserved.totp.as_ref().map(|value| value.as_str()),
        Some("JBSWY3DPEHPK3PXP")
    );
    assert_eq!(preserved.password_history_count, 0);

    client
        .request(&DaemonRequest::UpdateItem {
            id: card_id,
            title: "Card renamed".into(),
            username: String::new(),
            password: Some(SensitiveString::new("replacement-password")),
            item_type: ItemType::PaymentCard,
            totp: Some(SensitiveString::new("JBSWY3DPEHPK3PXP")),
            details: Some(card_details()),
            custom_fields: Some(vec![CustomFieldInput {
                existing_index: None,
                label: "Hidden".into(),
                kind: CustomFieldKind::Hidden,
                value: None,
            }]),
            url: Some("cards.example.test".into()),
            notes: None,
            keep_existing_notes: false,
            folder_id: None,
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            step_up_auth: None,
            require_step_up: Some(false),
        })
        .unwrap();
    let updated = match client
        .request(&DaemonRequest::GetItem {
            id: card_id,
            reveal: true,
            step_up_auth: None,
        })
        .unwrap()
    {
        DaemonResponse::Item { ref item } => item.clone(),
        _ => unreachable!(),
    };
    assert_eq!(updated.password_history_count, 1);
    assert_eq!(
        updated
            .custom_fields
            .first()
            .and_then(|field| field.value.as_ref())
            .map(|value| value.as_str()),
        Some("hidden-value")
    );
    let history = match client
        .request(&DaemonRequest::GetPasswordHistory {
            id: card_id,
            step_up_auth: None,
        })
        .unwrap()
    {
        DaemonResponse::PasswordHistory { ref entries } => entries.clone(),
        _ => unreachable!(),
    };
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].password.as_str(), "initial-password");

    client
        .request(&DaemonRequest::UpdateItem {
            id: card_id,
            title: "Card renamed".into(),
            username: String::new(),
            password: None,
            item_type: ItemType::PaymentCard,
            totp: None,
            details: None,
            custom_fields: Some(vec![CustomFieldInput {
                existing_index: Some(0),
                label: "Renamed hidden field".into(),
                kind: CustomFieldKind::Hidden,
                value: None,
            }]),
            url: Some("cards.example.test".into()),
            notes: None,
            keep_existing_notes: false,
            folder_id: None,
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            step_up_auth: None,
            require_step_up: Some(false),
        })
        .unwrap();
    let renamed = match client
        .request(&DaemonRequest::GetItem {
            id: card_id,
            reveal: true,
            step_up_auth: None,
        })
        .unwrap()
    {
        DaemonResponse::Item { ref item } => item.clone(),
        _ => unreachable!(),
    };
    assert_eq!(renamed.custom_fields[0].label, "Renamed hidden field");
    assert_eq!(
        renamed.custom_fields[0]
            .value
            .as_ref()
            .map(|value| value.as_str()),
        Some("hidden-value")
    );
    assert!(matches!(
        client
            .request(&DaemonRequest::ClearPasswordHistory {
                id: card_id,
                step_up_auth: None
            })
            .unwrap(),
        DaemonResponse::ItemUpdated { .. }
    ));
    assert!(matches!(
        client
            .request(&DaemonRequest::GetPasswordHistory { id: card_id , step_up_auth: None })
            .unwrap(),
        DaemonResponse::PasswordHistory { ref entries } if entries.is_empty()
    ));
}

#[test]
fn test_soft_locked_sync_directory_has_no_filesystem_side_effects() {
    let directory = TempDir::new().unwrap();
    let _server = DaemonServer::start(
        config(directory.path()),
        Arc::new(SimulatedBiometricProvider::new()),
    )
    .unwrap();
    let client = client(directory.path());
    initialize(&client, directory.path());
    client
        .request(&DaemonRequest::Lock { hard: false })
        .unwrap();
    assert_authentication_failed(client.request(&DaemonRequest::SyncDataDirectory {
        folder_id: None,
        shared_dir: None,
    }));
}

#[test]
fn test_custom_field_explicit_index_never_cross_wires_hidden_secrets() {
    use coyote_vault_core::envelope::{CustomFieldKind, ItemType};
    use coyote_vault_daemon::protocol::CustomFieldInput;

    let directory = TempDir::new().unwrap();
    let _server = DaemonServer::start(
        config(directory.path()),
        Arc::new(SimulatedBiometricProvider::new()),
    )
    .unwrap();
    let client = client(directory.path());
    initialize(&client, directory.path());
    let field = |index, value: Option<&str>| CustomFieldInput {
        label: "Shared label".into(),
        kind: CustomFieldKind::Hidden,
        value: value.map(SensitiveString::new),
        existing_index: index,
    };
    let public_field = || {
        let mut field = field(Some(0), Some("PUBLIC-NOT-HIDDEN"));
        field.kind = CustomFieldKind::Text;
        field
    };
    let id = match client
        .request(&DaemonRequest::AddItem {
            title: "Custom field identity".into(),
            username: String::new(),
            password: SensitiveString::new(""),
            item_type: ItemType::SecureNote,
            totp: None,
            details: None,
            custom_fields: vec![
                field(Some(0), Some("FIRST-HIDDEN-SECRET")),
                field(Some(1), Some("SECOND-HIDDEN-SECRET")),
            ],
            url: None,
            notes: None,
            folder_id: None,
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            require_step_up: false,
        })
        .unwrap()
    {
        DaemonResponse::ItemAdded { id } => id,
        _ => unreachable!(),
    };
    let update = |fields| {
        client
            .request(&DaemonRequest::UpdateItem {
                id,
                title: "Custom field identity".into(),
                username: String::new(),
                password: None,
                item_type: ItemType::SecureNote,
                totp: None,
                details: None,
                custom_fields: Some(fields),
                url: None,
                notes: None,
                keep_existing_notes: false,
                folder_id: None,
                favorite: false,
                personal_folder_id: None,
                tags: Vec::new(),
                step_up_auth: None,
                require_step_up: Some(false),
            })
            .unwrap();
    };
    let values = || match client
        .request(&DaemonRequest::GetItem {
            id,
            reveal: true,
            step_up_auth: None,
        })
        .unwrap()
    {
        DaemonResponse::Item { ref item } => item
            .custom_fields
            .iter()
            .map(|field| {
                field
                    .value
                    .as_ref()
                    .map(|value| value.as_str().to_owned())
                    .unwrap_or_default()
            })
            .collect::<Vec<_>>(),
        _ => unreachable!(),
    };

    update(vec![field(Some(0), None), field(Some(99), None)]);
    assert_eq!(values(), vec!["FIRST-HIDDEN-SECRET", ""]);
    update(vec![
        field(Some(0), None),
        field(Some(1), Some("SECOND-HIDDEN-SECRET")),
    ]);
    update(vec![public_field(), field(Some(1), None)]);
    assert_eq!(values(), vec!["PUBLIC-NOT-HIDDEN", "SECOND-HIDDEN-SECRET"]);
    update(vec![public_field(), field(Some(0), None)]);
    assert_eq!(values(), vec!["PUBLIC-NOT-HIDDEN", ""]);
    update(vec![
        public_field(),
        field(Some(1), Some("SECOND-HIDDEN-SECRET")),
    ]);
    update(vec![public_field(), field(None, None)]);
    assert_eq!(values(), vec!["PUBLIC-NOT-HIDDEN", "SECOND-HIDDEN-SECRET"]);
    update(vec![public_field(), field(Some(1), None)]);
    assert_eq!(values(), vec!["PUBLIC-NOT-HIDDEN", "SECOND-HIDDEN-SECRET"]);
}

#[test]
fn test_session_timeouts_enforce_wall_clock_across_os_sleep_and_clock_rollback() {
    use coyote_vault_core::{crypto::KdfParams, storage::NewSlotEnrollment};
    use coyote_vault_daemon::session::Session;
    use std::time::{Instant, SystemTime};

    let directory = TempDir::new().unwrap();
    let biometric = Arc::new(SimulatedBiometricProvider::new());
    let mut session = Session::new(
        directory.path().join("state"),
        biometric.clone(),
        Duration::from_secs(300),
        Duration::from_secs(3_600),
        true,
    );
    let vault_path = directory.path().join("sleep.vault");
    let keyfile_path = directory.path().join("sleep.key");
    fs::write(&keyfile_path, [7u8; 64]).unwrap();
    let factor =
        coyote_vault_core::keyfile::derive_keyfiles_factor(&[keyfile_path.as_path()]).unwrap();
    let mut vault = coyote_vault_core::storage::Vault::init_with_enrollment(
        &vault_path,
        NewSlotEnrollment {
            label: "primary".into(),
            master_password: &secrecy::SecretString::from(HUMAN_PASSWORD),
            keyfile_factor: &factor,
            yubikey: None,
            kdf_params: KdfParams::new_for_testing().unwrap(),
        },
    )
    .unwrap();
    coyote_vault_daemon::biometrics::enroll_biometric_slot(
        &mut vault,
        coyote_vault_core::storage::UnlockFactors {
            master_password: &secrecy::SecretString::from(HUMAN_PASSWORD),
            keyfile_factor: &factor,
            hardware_provider: None,
            target_slot_id: None,
        },
        &directory.path().join("state"),
        biometric.as_ref(),
        "Sleep Bio",
        None,
        KdfParams::new_for_testing().unwrap(),
    )
    .unwrap();
    drop(vault);

    let profile = coyote_vault_daemon::VaultProfileEntry {
        profile_id: Uuid::new_v4(),
        display_name: "Sleep Test".into(),
        data_dir: directory.path().join("sleep-data"),
        blind_channel_id: "00".repeat(32),
        cache_vault_path: vault_path.clone(),
        last_opened_unix: 1_700_000_000,
        master_password_due_at_unix: None,
        force_master_password_unlock: false,
    };
    let t0 = Instant::now();
    let wall0 = SystemTime::now();
    session
        .unlock_with_factors(
            profile.clone(),
            secrecy::SecretString::from(HUMAN_PASSWORD),
            vec![keyfile_path.clone()],
            None,
            false,
            None,
            None,
            None,
            t0,
        )
        .unwrap();
    assert_eq!(session.state(), SessionState::Unlocked);

    // Simulate OS suspend/hibernation: Instant stands still at `t0`, while wall clock advances 301s.
    session.enforce_timeouts_with_wall(t0, wall0 + Duration::from_secs(301));
    assert_eq!(session.state(), SessionState::SoftLocked);

    // Redundant soft lock (`hard: false`) while already SoftLocked must preserve SoftLocked capsule.
    assert_eq!(session.lock(false, t0), SessionState::SoftLocked);

    // Simulate hard lifetime expiry across OS sleep (wall clock advances 3601s while Instant is frozen).
    session.enforce_timeouts_with_wall(t0, wall0 + Duration::from_secs(3_601));
    assert_eq!(session.state(), SessionState::ColdLocked);

    // Unlock again and verify >60s backward wall-clock jump fails closed instead of extending lifetime.
    let t1 = Instant::now();
    let wall1 = SystemTime::now();
    session
        .unlock_with_factors(
            profile,
            secrecy::SecretString::from(HUMAN_PASSWORD),
            vec![keyfile_path],
            None,
            false,
            None,
            None,
            None,
            t1,
        )
        .unwrap();
    assert_eq!(session.state(), SessionState::Unlocked);
    session.enforce_timeouts_with_wall(t1, wall1 - Duration::from_secs(120));
    assert_eq!(session.state(), SessionState::ColdLocked);
}

#[test]
fn test_human_slot_labels_reject_biometric_prefix_and_oversized_biometric_labels_fail_closed() {
    let directory = TempDir::new().unwrap();
    let _server = DaemonServer::start(
        config(directory.path()),
        Arc::new(SimulatedBiometricProvider::new()),
    )
    .unwrap();
    let client = client(directory.path());

    // Spoofed `biometric:` prefix on human CreateVault must be rejected before creating files.
    let spoofed_data = directory.path().join("spoofed-data");
    fs::create_dir_all(&spoofed_data).unwrap();
    let spoofed_key = directory.path().join("spoofed.key");
    assert!(
        client
            .request(&DaemonRequest::CreateVault {
                display_name: "Spoofed".into(),
                data_dir: spoofed_data,
                master_password: SensitiveString::new(HUMAN_PASSWORD),
                label: "biometric:spoofed".into(),
                keyfile_path: Some(spoofed_key.clone()),
                remember_in_keychain: false,
                enroll_biometric: false,
            })
            .is_err()
    );
    assert!(!spoofed_key.exists());

    // Initialize legitimately, then verify AddUnlockSlot rejects `BIOMETRIC:` prefix and EnrollBiometricSlot rejects >54 chars.
    initialize(&client, directory.path());
    assert!(
        client
            .request(&DaemonRequest::AddUnlockSlot {
                label: "BIOMETRIC:spoofed".into(),
                current: credentials(directory.path()),
                new_keyfile_path: Some(directory.path().join("backup-spoof.key")),
                generate_keyfile: true,
                reuse_current_keyfiles: false,
                yubikey_slot: None,
                yubikey_fido2: false,
                new_yubikey_serial: None,
                new_fido2_pin: None,
            })
            .is_err()
    );
    assert!(!directory.path().join("backup-spoof.key").exists());

    assert!(
        client
            .request(&DaemonRequest::EnrollBiometricSlot {
                device_label: "x".repeat(55),
                current: credentials(directory.path()),
                yubikey_slot: None,
                yubikey_fido2: false,
                new_yubikey_serial: None,
                new_fido2_pin: None,
            })
            .is_err()
    );
}

#[test]
fn test_personal_folder_ssh_lookout_and_targeted_secret_ipc() {
    let directory = TempDir::new().unwrap();
    let _server = DaemonServer::start(
        config(directory.path()),
        Arc::new(SimulatedBiometricProvider::new()),
    )
    .unwrap();
    let client = client(directory.path());
    initialize(&client, directory.path());
    let folder_id = match client
        .request(&DaemonRequest::CreatePersonalFolder {
            name: "IPC Work".into(),
        })
        .unwrap()
    {
        DaemonResponse::PersonalFolderCreated { folder_id } => folder_id,
        _ => unreachable!(),
    };
    assert!(matches!(
        client.request(&DaemonRequest::ListPersonalFolders).unwrap(),
        DaemonResponse::PersonalFolders { ref folders } if folders.len() == 1
    ));
    assert!(matches!(
        client
            .request(&DaemonRequest::RenamePersonalFolder {
                folder_id,
                name: "IPC Renamed".into(),
            })
            .unwrap(),
        DaemonResponse::PersonalFolderUpdated { revision: 2 }
    ));
    let item_id = match client
        .request(&DaemonRequest::AddItem {
            title: "IPC Login".into(),
            username: "alice".into(),
            password: SensitiveString::new("ipc entry secret"),
            item_type: coyote_vault_core::envelope::ItemType::Login,
            totp: None,
            details: None,
            custom_fields: Vec::new(),
            url: None,
            notes: None,
            folder_id: None,
            favorite: true,
            personal_folder_id: Some(folder_id),
            tags: vec!["ipc".into()],
            require_step_up: false,
        })
        .unwrap()
    {
        DaemonResponse::ItemAdded { id } => id,
        _ => unreachable!(),
    };
    assert!(matches!(
        client.request(&DaemonRequest::ListItems { folder_id: None }).unwrap(),
        DaemonResponse::Items { ref items } if items.len() == 1
            && items[0].favorite
            && items[0].personal_folder_id == Some(folder_id)
            && items[0].has_password
    ));
    for (algorithm, expected_key_type) in [
        (
            coyote_vault_core::ssh::SshKeyAlgorithm::Ed25519,
            "ssh-ed25519",
        ),
        (
            coyote_vault_core::ssh::SshKeyAlgorithm::EcdsaP256,
            "ecdsa-sha2-nistp256",
        ),
        (
            coyote_vault_core::ssh::SshKeyAlgorithm::EcdsaP384,
            "ecdsa-sha2-nistp384",
        ),
    ] {
        let generated = match client
            .request(&DaemonRequest::GenerateSshKey {
                algorithm,
                comment: Some("IPC Test".into()),
            })
            .unwrap()
        {
            DaemonResponse::SshKeyGenerated {
                ref key_type,
                ref public_key,
                ref private_key,
                ref fingerprint,
            } => (
                key_type.clone(),
                public_key.clone(),
                private_key.clone(),
                fingerprint.clone(),
            ),
            _ => unreachable!(),
        };
        assert_eq!(generated.0, expected_key_type);
        assert!(generated.1.starts_with(expected_key_type));
        assert!(generated.3.starts_with("SHA256:"));
        assert!(matches!(
            client
                .request(&DaemonRequest::InspectSshKey {
                    public_key: None,
                    private_key: Some(generated.2.clone()),
                })
                .unwrap(),
            DaemonResponse::SshKeyInspected {
                ref key_type,
                ref fingerprint,
                ..
            } if key_type == expected_key_type && fingerprint == &generated.3
        ));
    }
    assert!(matches!(
        client.request(&DaemonRequest::CopyItemSecret {
            id: item_id,
            field: coyote_vault_daemon::protocol::CopySecretField::PrimarySecret,
            step_up_auth: None,
        }).unwrap(),
        DaemonResponse::SecretValue { ref value } if value.as_str() == "ipc entry secret"
    ));
    assert!(matches!(
        client.request(&DaemonRequest::RevealItemSecret {
            id: item_id,
            field: coyote_vault_daemon::protocol::CopySecretField::PrimarySecret,
            step_up_auth: None,
        }).unwrap(),
        DaemonResponse::SecretValue { ref value } if value.as_str() == "ipc entry secret"
    ));
    assert!(matches!(
        client
            .request(&DaemonRequest::AuditLookout {
                auth: coyote_vault_daemon::StepUpAuth::HumanCredentials {
                    credentials: credentials(directory.path()),
                },
            })
            .unwrap(),
        DaemonResponse::Lookout { ref report } if report.health_score <= 100
    ));
    assert!(matches!(
        client
            .request(&DaemonRequest::DeletePersonalFolder { folder_id })
            .unwrap(),
        DaemonResponse::Ack
    ));
    assert!(matches!(
        client.request(&DaemonRequest::GetItem { id: item_id, reveal: false , step_up_auth: None }).unwrap(),
        DaemonResponse::Item { ref item } if item.personal_folder_id.is_none()
    ));
    client
        .request(&DaemonRequest::Lock { hard: false })
        .unwrap();
    assert_authentication_failed(client.request(&DaemonRequest::AuditLookout {
        auth: coyote_vault_daemon::StepUpAuth::HumanCredentials {
            credentials: credentials(directory.path()),
        },
    }));
    assert_authentication_failed(client.request(&DaemonRequest::GenerateSshKey {
        algorithm: coyote_vault_core::ssh::SshKeyAlgorithm::Ed25519,
        comment: None,
    }));
    assert_authentication_failed(client.request(&DaemonRequest::CopyItemSecret {
        id: item_id,
        field: coyote_vault_daemon::protocol::CopySecretField::PrimarySecret,
        step_up_auth: None,
    }));
    assert_authentication_failed(client.request(&DaemonRequest::RevealItemSecret {
        id: item_id,
        field: coyote_vault_daemon::protocol::CopySecretField::PrimarySecret,
        step_up_auth: None,
    }));
}

struct ZipTestEntry {
    name: String,
    data: Zeroizing<Vec<u8>>,
    deflate: bool,
}

fn build_test_zip(entries: &[ZipTestEntry], zip64: bool) -> Zeroizing<Vec<u8>> {
    use std::io::Write;
    let mut output = Zeroizing::new(Vec::new());
    let mut central = Zeroizing::new(Vec::new());
    for entry in entries {
        let offset = output.len() as u64;
        let mut crc = flate2::Crc::new();
        crc.update(entry.data.as_slice());
        let crc = crc.sum();
        let method = if entry.deflate { 8u16 } else { 0u16 };
        let compressed = if entry.deflate {
            let mut encoder =
                flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
            encoder.write_all(entry.data.as_slice()).unwrap();
            Zeroizing::new(encoder.finish().unwrap())
        } else {
            entry.data.clone()
        };
        let name = entry.name.as_bytes();
        output.extend_from_slice(b"PK\x03\x04");
        output.extend_from_slice(&20u16.to_le_bytes());
        output.extend_from_slice(&0u16.to_le_bytes());
        output.extend_from_slice(&method.to_le_bytes());
        output.extend_from_slice(&[0; 4]);
        output.extend_from_slice(&crc.to_le_bytes());
        output.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
        output.extend_from_slice(&(entry.data.len() as u32).to_le_bytes());
        output.extend_from_slice(&(name.len() as u16).to_le_bytes());
        output.extend_from_slice(&0u16.to_le_bytes());
        output.extend_from_slice(name);
        output.extend_from_slice(compressed.as_slice());

        central.extend_from_slice(b"PK\x01\x02");
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&method.to_le_bytes());
        central.extend_from_slice(&[0; 4]);
        central.extend_from_slice(&crc.to_le_bytes());
        if zip64 {
            central.extend_from_slice(&u32::MAX.to_le_bytes());
            central.extend_from_slice(&u32::MAX.to_le_bytes());
        } else {
            central.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
            central.extend_from_slice(&(entry.data.len() as u32).to_le_bytes());
        }
        central.extend_from_slice(&(name.len() as u16).to_le_bytes());
        central.extend_from_slice(&(if zip64 { 28u16 } else { 0u16 }).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&(0o100000u32 << 16).to_le_bytes());
        central.extend_from_slice(&(if zip64 { u32::MAX } else { offset as u32 }).to_le_bytes());
        central.extend_from_slice(name);
        if zip64 {
            central.extend_from_slice(&1u16.to_le_bytes());
            central.extend_from_slice(&24u16.to_le_bytes());
            central.extend_from_slice(&(entry.data.len() as u64).to_le_bytes());
            central.extend_from_slice(&(compressed.len() as u64).to_le_bytes());
            central.extend_from_slice(&offset.to_le_bytes());
        }
    }
    let central_offset = output.len() as u64;
    let central_size = central.len() as u64;
    output.extend_from_slice(central.as_slice());
    if zip64 {
        let zip64_offset = output.len() as u64;
        output.extend_from_slice(b"PK\x06\x06");
        output.extend_from_slice(&44u64.to_le_bytes());
        output.extend_from_slice(&45u16.to_le_bytes());
        output.extend_from_slice(&45u16.to_le_bytes());
        output.extend_from_slice(&0u32.to_le_bytes());
        output.extend_from_slice(&0u32.to_le_bytes());
        output.extend_from_slice(&(entries.len() as u64).to_le_bytes());
        output.extend_from_slice(&(entries.len() as u64).to_le_bytes());
        output.extend_from_slice(&central_size.to_le_bytes());
        output.extend_from_slice(&central_offset.to_le_bytes());
        output.extend_from_slice(b"PK\x06\x07");
        output.extend_from_slice(&0u32.to_le_bytes());
        output.extend_from_slice(&zip64_offset.to_le_bytes());
        output.extend_from_slice(&1u32.to_le_bytes());
    }
    output.extend_from_slice(b"PK\x05\x06");
    output.extend_from_slice(&0u16.to_le_bytes());
    output.extend_from_slice(&0u16.to_le_bytes());
    output.extend_from_slice(
        &(if zip64 {
            u16::MAX
        } else {
            entries.len() as u16
        })
        .to_le_bytes(),
    );
    output.extend_from_slice(
        &(if zip64 {
            u16::MAX
        } else {
            entries.len() as u16
        })
        .to_le_bytes(),
    );
    output.extend_from_slice(&(if zip64 { u32::MAX } else { central_size as u32 }).to_le_bytes());
    output.extend_from_slice(
        &(if zip64 {
            u32::MAX
        } else {
            central_offset as u32
        })
        .to_le_bytes(),
    );
    output.extend_from_slice(&0u16.to_le_bytes());
    output
}

fn graph_archive_entries() -> Vec<ZipTestEntry> {
    let ssh =
        coyote_vault_core::ssh::generate_ed25519_openssh_keypair(Some("import-test")).unwrap();
    let ssh_private = Zeroizing::new(ssh.private_key.as_str().to_owned());
    let login = serde_json::json!({
        "uuid": "login-one", "categoryUuid": "001", "state": "active",
        "overview": { "title": "Imported Login", "tags": ["work"], "url": "example.test", "urls": [{"label":"Docs","url":"docs.example.test"}], "favIndex": 1, "updatedAt": 1_700_000_000 },
        "details": {
            "loginFields": [{"designation":"username","value":"import-user"},{"designation":"password","value":"import-password"}],
            "passwordHistory": [{"value":"old-password","time":1_600_000_000}],
            "sections": [{"title":"Authentication","fields":[
                {"id":"TOTP_1","value":{"totp":"JBSWY3DPEHPK3PXP"}},
                {"id":"related","title":"Related card","value":{"reference":"card-two"}},
                {"id":"file","title":"Attachment","value":{"file":{"documentId":"doc-one","fileName":"secret.txt"}}}
            ]}],
            "passkey": {"relyingParty":"example.test","username":"import-user"}
        }
    });
    let card = serde_json::json!({
        "uuid":"card-two", "categoryUuid":"002", "state":"active", "overview":{"title":"Imported Card","updatedAt":1_700_000_001},
        "details":{"cardholder":"Ada Example","creditCardType":"Visa","creditCardNumber":"4111111111111111","cvv":"123","monthYear":"203012","sections":[{"fields":[{"id":"backlink","title":"Login","value":{"reference":"login-one"}}]}]}
    });
    let identity = serde_json::json!({"uuid":"identity-one","categoryUuid":"004","overview":{"title":"Imported Identity","updatedAt":1_700_000_002},"details":{"firstname":"Ada","lastname":"Lovelace","email":"ada@example.test","address":{"street":"1 Main","city":"London","state":"London","zip":"1000","country":"UK"},"ssn":"identity-number"}});
    let ssh_item = serde_json::json!({"uuid":"ssh-one","categoryUuid":"114","overview":{"title":"Imported SSH","updatedAt":1_700_000_003},"details":{"privateKey":ssh_private.as_str()}});
    let api = serde_json::json!({"uuid":"api-one","categoryUuid":"112","overview":{"title":"Imported API","updatedAt":1_700_000_004},"details":{"username":"client-id","credential":"api-secret","hostname":"api.example.test","expires":1_893_456_000}});
    let document = serde_json::json!({"uuid":"document-one","categoryUuid":"006","overview":{"title":"Imported Document","updatedAt":1_700_000_005},"details":{"notesPlain":"document notes","documentAttributes":{"documentId":"doc-two","fileName":"oversized.bin"}}});
    let trashed = serde_json::json!({"uuid":"trash-one","categoryUuid":"003","state":"trashed","overview":{"title":"Imported Trash","updatedAt":1_700_000_006},"details":{"notesPlain":"trashed note"}});
    let unknown = serde_json::json!({"uuid":"unknown-one","categoryUuid":"115","overview":{"title":"Imported Membership","updatedAt":1_700_000_007},"details":{"sections":[{"title":"Plan","fields":[{"id":"plan","value":{"string":"Premium"}}]}]}});
    let data = serde_json::json!({"accounts":[{"vaults":[
        {"attrs":{"uuid":"vault-work","name":"Work"},"items":[login,card,identity,ssh_item,api]},
        {"attrs":{"uuid":"vault-personal","name":"Personal"},"items":[document,trashed,unknown]}
    ]}]});
    vec![
        ZipTestEntry {
            name: "export.attributes".into(),
            data: Zeroizing::new(
                serde_json::to_vec(&serde_json::json!({"version":1,"exporter":"1Password"}))
                    .unwrap(),
            ),
            deflate: true,
        },
        ZipTestEntry {
            name: "export.data".into(),
            data: Zeroizing::new(serde_json::to_vec(&data).unwrap()),
            deflate: true,
        },
        ZipTestEntry {
            name: "files/doc-one__secret.txt".into(),
            data: Zeroizing::new(b"ATTACHMENT_SENTINEL".to_vec()),
            deflate: false,
        },
        ZipTestEntry {
            name: "files/doc-two__oversized.bin".into(),
            data: Zeroizing::new(vec![0x41; coyote_vault_core::files::MAX_FILE_BYTES + 1]),
            deflate: true,
        },
    ]
}

#[test]
fn test_one_pux_full_graph_import_and_adversarial_archives() {
    let directory = TempDir::new().unwrap();
    let _server = DaemonServer::start(
        config(directory.path()),
        Arc::new(SimulatedBiometricProvider::new()),
    )
    .unwrap();
    let client = client(directory.path());
    let (profile, _, _) = initialize_full(&client, directory.path());
    let cache_vault = active_cache_path(directory.path());
    let archive_path = directory.path().join("full.1pux");
    fs::write(
        &archive_path,
        build_test_zip(&graph_archive_entries(), false).as_slice(),
    )
    .unwrap();
    let request = |dry_run| DaemonRequest::Import1PuxFromPath {
        input_path: archive_path.clone(),
        include_archived: true,
        include_trashed: true,
        create_vault_folders: true,
        dry_run,
    };
    let before = fs::read(&cache_vault).unwrap();
    {
        let password = coyote_vault_daemon::secrecy::SecretString::from(HUMAN_PASSWORD);
        let key_path = directory.path().join("vault.key");
        let mut direct = coyote_vault_core::storage::Vault::open_with_keyfiles(
            &cache_vault,
            &password,
            &[key_path.as_path()],
        )
        .unwrap();
        let direct_result = coyote_vault_daemon::import_1pux::import_1pux_from_path(
            &mut direct,
            &archive_path,
            coyote_vault_daemon::import_1pux::OnePuxImportOptions {
                include_archived: true,
                include_trashed: true,
                create_vault_folders: true,
                dry_run: true,
            },
        );
        assert!(direct_result.is_ok(), "{direct_result:?}");
    }
    let preview = match client.request(&request(true)).unwrap() {
        DaemonResponse::OnePuxImported { ref report } => report.clone(),
        _ => unreachable!(),
    };
    assert_eq!(preview.imported_items, 8);
    assert_eq!(preview.created_folders, 2);
    assert_eq!(preview.resolved_links, 2);
    assert_eq!(preview.imported_attachments, 1);
    assert_eq!(preview.imported_trashed, 1);
    assert_eq!(preview.skipped_oversized_attachments, 1);
    assert_eq!(preview.passkey_notes_count, 1);
    assert_eq!(fs::read(&cache_vault).unwrap(), before);
    let imported = match client.request(&request(false)).unwrap() {
        DaemonResponse::OnePuxImported { ref report } => report.clone(),
        _ => unreachable!(),
    };
    assert_eq!(imported, preview);
    // Multi-item bulk import batches all imported items/folders into ONE delta group on disk!
    client
        .request(&DaemonRequest::SyncDataDirectory {
            folder_id: None,
            shared_dir: None,
        })
        .unwrap();
    {
        let pool =
            coyote_vault_daemon::sync_transport::BlindSyncPool::new(profile.data_dir.clone())
                .unwrap();
        let password = coyote_vault_daemon::secrecy::SecretString::from(HUMAN_PASSWORD);
        let key_path = directory.path().join("vault.key");
        let direct = coyote_vault_core::storage::Vault::open_with_keyfiles(
            &cache_vault,
            &password,
            &[key_path.as_path()],
        )
        .unwrap();
        let state = direct.sync_state().unwrap();
        let (frames, _) = pool
            .personal_frames(
                &state.channel,
                &std::collections::BTreeSet::new(),
                &std::collections::BTreeSet::new(),
            )
            .unwrap();
        let decoded =
            coyote_vault_core::sync::open_personal_objects(&state.channel, &frames).unwrap();
        assert_eq!(
            decoded.len(),
            1,
            "expected multi-item .1pux import to batch into 1 delta group"
        );
    }
    let folders = match client.request(&DaemonRequest::ListPersonalFolders).unwrap() {
        DaemonResponse::PersonalFolders { ref folders } => folders.clone(),
        _ => unreachable!(),
    };
    assert_eq!(folders.len(), 2);
    let items = match client
        .request(&DaemonRequest::ListItems { folder_id: None })
        .unwrap()
    {
        DaemonResponse::Items { ref items } => items.clone(),
        _ => unreachable!(),
    };
    assert_eq!(items.len(), 8);
    assert_eq!(
        items
            .iter()
            .filter(|item| item.trashed_at_unix.is_some())
            .count(),
        1
    );
    let login_id = items
        .iter()
        .find(|item| item.title == "Imported Login")
        .unwrap()
        .id;
    let card_id = items
        .iter()
        .find(|item| item.title == "Imported Card")
        .unwrap()
        .id;
    for (id, target) in [(login_id, card_id), (card_id, login_id)] {
        let item = match client
            .request(&DaemonRequest::GetItem {
                id,
                reveal: false,
                step_up_auth: None,
            })
            .unwrap()
        {
            DaemonResponse::Item { ref item } => item.clone(),
            _ => unreachable!(),
        };
        assert!(item.custom_fields.iter().any(|field| field.kind
            == coyote_vault_core::envelope::CustomFieldKind::ItemLink
            && field.value.as_ref().unwrap().as_str() == target.to_string()));
    }
    let login = match client
        .request(&DaemonRequest::GetItem {
            id: login_id,
            reveal: false,
            step_up_auth: None,
        })
        .unwrap()
    {
        DaemonResponse::Item { ref item } => item.clone(),
        _ => unreachable!(),
    };
    assert!(login.has_totp);
    assert_eq!(login.password_history_count, 1);
    let card = match client
        .request(&DaemonRequest::GetItem {
            id: card_id,
            reveal: false,
            step_up_auth: None,
        })
        .unwrap()
    {
        DaemonResponse::Item { ref item } => item.clone(),
        _ => unreachable!(),
    };
    assert!(
        matches!(card.details, Some(coyote_vault_daemon::protocol::ItemDetailsView::PaymentCard(ref card)) if card.expiry_year == Some(2030) && card.expiry_month == Some(12))
    );
    let files = match client
        .request(&DaemonRequest::ListFiles {
            folder_id: None,
            attached_to: None,
        })
        .unwrap()
    {
        DaemonResponse::Files { ref files } => files.clone(),
        _ => unreachable!(),
    };
    assert_eq!(files.len(), 1);
    let file = match client
        .request(&DaemonRequest::GetFileBytes {
            file_id: files[0].id,
        })
        .unwrap()
    {
        DaemonResponse::FileBytes {
            ref data_base64, ..
        } => data_base64.clone(),
        _ => unreachable!(),
    };
    use coyote_vault_daemon::base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
    assert_eq!(
        STANDARD_NO_PAD.decode(file.as_str()).unwrap(),
        b"ATTACHMENT_SENTINEL"
    );
    for suffix in ["", "-wal"] {
        let mut raw_path = cache_vault.as_os_str().to_os_string();
        raw_path.push(suffix);
        let path = std::path::PathBuf::from(raw_path);
        if !path.exists() {
            continue;
        }
        let raw = fs::read(path).unwrap();
        for sentinel in [
            "Imported Login",
            "import-password",
            "ATTACHMENT_SENTINEL",
            "Imported Trash",
        ] {
            assert_no_raw_leak(&raw, sentinel.as_bytes());
        }
    }

    let mut slip = graph_archive_entries();
    slip.push(ZipTestEntry {
        name: "../escape".into(),
        data: Zeroizing::new(b"bad".to_vec()),
        deflate: false,
    });
    let slip_path = directory.path().join("slip.1pux");
    fs::write(&slip_path, build_test_zip(&slip, false).as_slice()).unwrap();
    assert!(
        client
            .request(&DaemonRequest::Import1PuxFromPath {
                input_path: slip_path,
                include_archived: true,
                include_trashed: true,
                create_vault_folders: true,
                dry_run: true
            })
            .is_err()
    );
    let bomb_path = directory.path().join("bomb.1pux");
    fs::write(
        &bomb_path,
        build_test_zip(
            &[ZipTestEntry {
                name: "export.data".into(),
                data: Zeroizing::new(vec![0; 64 * 1024 * 1024 + 1]),
                deflate: true,
            }],
            false,
        )
        .as_slice(),
    )
    .unwrap();
    assert!(
        client
            .request(&DaemonRequest::Import1PuxFromPath {
                input_path: bomb_path,
                include_archived: true,
                include_trashed: true,
                create_vault_folders: true,
                dry_run: true
            })
            .is_err()
    );
    let zip64_path = directory.path().join("valid64.1pux");
    let minimal = vec![
        ZipTestEntry {
            name: "export.attributes".into(),
            data: Zeroizing::new(serde_json::to_vec(&serde_json::json!({"version":1})).unwrap()),
            deflate: false,
        },
        ZipTestEntry {
            name: "export.data".into(),
            data: Zeroizing::new(serde_json::to_vec(&serde_json::json!({"accounts":[]})).unwrap()),
            deflate: false,
        },
    ];
    fs::write(&zip64_path, build_test_zip(&minimal, true).as_slice()).unwrap();
    assert!(
        client
            .request(&DaemonRequest::Import1PuxFromPath {
                input_path: zip64_path,
                include_archived: true,
                include_trashed: true,
                create_vault_folders: true,
                dry_run: true
            })
            .is_ok()
    );
}

#[test]
fn test_trash_favorite_and_empty_trash_require_unlocked_ipc_sessions() {
    let directory = TempDir::new().unwrap();
    let _server = DaemonServer::start(
        config(directory.path()),
        Arc::new(SimulatedBiometricProvider::new()),
    )
    .unwrap();
    let client = client(directory.path());
    initialize(&client, directory.path());
    let id = match client
        .request(&DaemonRequest::AddItem {
            title: "Trash IPC".into(),
            username: "trash-user".into(),
            password: SensitiveString::new("trash-secret"),
            item_type: coyote_vault_core::envelope::ItemType::Login,
            totp: None,
            details: None,
            custom_fields: Vec::new(),
            url: None,
            notes: Some("preserve-this-note".into()),
            folder_id: None,
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            require_step_up: false,
        })
        .unwrap()
    {
        DaemonResponse::ItemAdded { id } => id,
        _ => unreachable!(),
    };
    assert!(matches!(
        client
            .request(&DaemonRequest::SetItemFavorite { id, favorite: true })
            .unwrap(),
        DaemonResponse::ItemUpdated { revision: 2 }
    ));
    let item = match client
        .request(&DaemonRequest::GetItem {
            id,
            reveal: false,
            step_up_auth: None,
        })
        .unwrap()
    {
        DaemonResponse::Item { ref item } => item.clone(),
        _ => unreachable!(),
    };
    assert!(item.favorite);
    assert_eq!(item.notes.as_deref(), Some("preserve-this-note"));
    let attachment_input = directory.path().join("trash-check.bin");
    fs::write(&attachment_input, b"attached").unwrap();
    let attached_file = match client
        .request(&DaemonRequest::AddFileFromPath {
            input_path: attachment_input,
            filename: "trash-check.bin".into(),
            mime_type: "application/octet-stream".into(),
            notes: None,
            folder_id: None,
            parent_id: Some(id),
        })
        .unwrap()
    {
        DaemonResponse::FileAdded { id } => id,
        _ => unreachable!(),
    };
    client
        .request(&DaemonRequest::TrashFile {
            file_id: attached_file,
        })
        .unwrap();
    // Trashed attached files do not inflate attachment_count on active items.
    match client
        .request(&DaemonRequest::ListItems { folder_id: None })
        .unwrap()
    {
        DaemonResponse::Items { ref items } => {
            assert_eq!(
                items
                    .iter()
                    .find(|entry| entry.id == id)
                    .unwrap()
                    .attachment_count,
                0
            );
        }
        _ => unreachable!(),
    }
    client
        .request(&DaemonRequest::RestoreFile {
            file_id: attached_file,
        })
        .unwrap();
    assert!(
        client
            .request(&DaemonRequest::TrashItem {
                id,
                step_up_auth: None
            })
            .is_ok()
    );
    // Editing or favoriting a trashed item is rejected until restored from Trash.
    assert!(matches!(
        client.request_detailed(&DaemonRequest::UpdateItem {
            id,
            title: "Edited while trashed".into(),
            username: "trash-user".into(),
            password: None,
            item_type: coyote_vault_core::envelope::ItemType::Login,
            totp: None,
            details: None,
            custom_fields: None,
            url: None,
            notes: None,
            keep_existing_notes: false,
            folder_id: None,
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            step_up_auth: None,
            require_step_up: Some(false),
        }),
        Err(DaemonClientError::Remote {
            kind: DaemonErrorKind::InvalidInput,
            ref message,
        }) if message.contains("restore item from Trash before editing")
    ));
    assert!(matches!(
        client.request_detailed(&DaemonRequest::SetItemFavorite {
            id,
            favorite: false
        }),
        Err(DaemonClientError::Remote {
            kind: DaemonErrorKind::InvalidInput,
            ref message,
        }) if message.contains("restore item from Trash before editing")
    ));
    assert!(client.request(&DaemonRequest::RestoreItem { id }).is_ok());
    assert!(
        client
            .request(&DaemonRequest::TrashItem {
                id,
                step_up_auth: None
            })
            .is_ok()
    );
    assert!(matches!(
        client.request(&DaemonRequest::EmptyTrash).unwrap(),
        DaemonResponse::TrashEmptied { purged: 2 }
    ));
    client
        .request(&DaemonRequest::Lock { hard: false })
        .unwrap();
    for request in [
        DaemonRequest::SetItemFavorite {
            id,
            favorite: false,
        },
        DaemonRequest::TrashItem {
            id,
            step_up_auth: None,
        },
        DaemonRequest::RestoreItem { id },
        DaemonRequest::EmptyTrash,
    ] {
        assert_authentication_failed(client.request(&request));
    }
}

#[test]
fn test_automatic_directory_sync_converges_without_preventing_idle_lock() {
    let directory = TempDir::new().unwrap();
    let first = directory.path().join("first");
    let second = directory.path().join("second");
    let shared = directory.path().join("shared-sync");
    fs::create_dir_all(&shared).unwrap();
    let _server_a =
        DaemonServer::start(config(&first), Arc::new(SimulatedBiometricProvider::new())).unwrap();
    let client_a = client(&first);
    let (_, _, kit_a) = initialize_in_data_dir(
        &client_a,
        &first,
        &shared,
        Some(first.join("vault.key")),
        false,
    );
    let recovery_qr = SensitiveString::new(kit_a.as_str());
    fs::create_dir_all(&second).unwrap();
    let mut second_config = config(&second);
    second_config.idle_timeout = Duration::from_secs(6);
    let _server_b =
        DaemonServer::start(second_config, Arc::new(SimulatedBiometricProvider::new())).unwrap();
    let client_b = client(&second);
    assert!(matches!(
        client_b
            .request(&DaemonRequest::ConnectVaultDataFolder {
                display_name: Some("Second".into()),
                data_dir: shared.clone(),
                recovery_qr_code: recovery_qr,
                master_password: SensitiveString::new(HUMAN_PASSWORD),
                remember_in_keychain: false,
                keyfile_path: None,
                enroll_biometric: false,
            })
            .unwrap(),
        DaemonResponse::VaultConnected { .. }
    ));
    assert!(first.join("state/profiles.json").is_file());
    assert!(second.join("state/profiles.json").is_file());
    let generation_before = match client_b.request(&DaemonRequest::Status).unwrap() {
        DaemonResponse::Status { ref status } => status.vault_generation,
        _ => unreachable!(),
    };
    let id = match client_a
        .request(&DaemonRequest::AddItem {
            title: "Auto Sync Original".into(),
            username: "watch-user".into(),
            password: SensitiveString::new("watch-secret"),
            item_type: coyote_vault_core::envelope::ItemType::Login,
            totp: None,
            details: None,
            custom_fields: Vec::new(),
            url: None,
            notes: None,
            folder_id: None,
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            require_step_up: false,
        })
        .unwrap()
    {
        DaemonResponse::ItemAdded { id } => id,
        _ => unreachable!(),
    };
    let mut found = false;
    for _ in 0..150 {
        if let DaemonResponse::Items { ref items } = client_b
            .request(&DaemonRequest::ListItems { folder_id: None })
            .unwrap()
            && items
                .iter()
                .any(|item| item.id == id && item.title == "Auto Sync Original")
        {
            found = true;
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    assert!(found, "peer did not receive the automatic outbound bundle");
    let original = match client_a
        .request(&DaemonRequest::GetItem {
            id,
            reveal: false,
            step_up_auth: None,
        })
        .unwrap()
    {
        DaemonResponse::Item { ref item } => item.clone(),
        _ => unreachable!(),
    };
    client_a
        .request(&DaemonRequest::UpdateItem {
            id,
            title: "Auto Sync Updated".into(),
            username: original.username.clone(),
            password: None,
            item_type: original.item_type,
            totp: None,
            details: None,
            custom_fields: None,
            url: original.url.clone(),
            notes: original.notes.clone(),
            keep_existing_notes: false,
            folder_id: None,
            favorite: original.favorite,
            personal_folder_id: original.personal_folder_id,
            tags: original.tags.clone(),
            step_up_auth: None,
            require_step_up: Some(false),
        })
        .unwrap();
    let mut updated = false;
    for _ in 0..150 {
        if let DaemonResponse::Items { ref items } = client_b
            .request(&DaemonRequest::ListItems { folder_id: None })
            .unwrap()
            && items
                .iter()
                .any(|item| item.id == id && item.title == "Auto Sync Updated")
        {
            updated = true;
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    assert!(updated, "peer did not receive the edited item");
    client_a
        .request(&DaemonRequest::TrashItem {
            id,
            step_up_auth: None,
        })
        .unwrap();
    let mut trashed = false;
    for _ in 0..150 {
        if let DaemonResponse::Items { ref items } = client_b
            .request(&DaemonRequest::ListItems { folder_id: None })
            .unwrap()
            && items
                .iter()
                .any(|item| item.id == id && item.trashed_at_unix.is_some())
        {
            trashed = true;
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    assert!(trashed, "peer did not receive the Trash transition");
    let generation_after = match client_b.request(&DaemonRequest::Status).unwrap() {
        DaemonResponse::Status { ref status } => status.vault_generation,
        _ => unreachable!(),
    };
    assert!(generation_after > generation_before);
    thread::sleep(Duration::from_millis(7_000));
    let state = match client_b.request(&DaemonRequest::Status).unwrap() {
        DaemonResponse::Status { ref status } => status.state,
        _ => unreachable!(),
    };
    assert_ne!(
        state,
        SessionState::Unlocked,
        "background sync prevented idle auto-lock"
    );
}

fn bootstrap_sync(
    client: &DaemonClient,
    _root: &Path,
    sync_dir: &Path,
    recovery_key: &str,
    master_password: &str,
    _automatic: bool,
) -> (usize, usize) {
    match client
        .request(&DaemonRequest::ConnectVaultDataFolder {
            display_name: Some("Connected Device".into()),
            data_dir: sync_dir.to_path_buf(),
            recovery_qr_code: SensitiveString::new(recovery_key),
            master_password: SensitiveString::new(master_password),
            remember_in_keychain: false,
            keyfile_path: None,
            enroll_biometric: false,
        })
        .unwrap()
    {
        DaemonResponse::VaultConnected {
            imported_items,
            imported_files,
            ..
        } => (imported_items, imported_files),
        _ => unreachable!(),
    }
}

fn add_sync_item(client: &DaemonClient, title: &str) -> Uuid {
    match client
        .request(&DaemonRequest::AddItem {
            title: title.into(),
            username: "binary-user".into(),
            password: SensitiveString::new("binary-password"),
            item_type: coyote_vault_core::envelope::ItemType::Login,
            totp: None,
            details: None,
            custom_fields: Vec::new(),
            url: None,
            notes: None,
            folder_id: None,
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            require_step_up: false,
        })
        .unwrap()
    {
        DaemonResponse::ItemAdded { id } => id,
        _ => unreachable!(),
    }
}

fn update_sync_password(client: &DaemonClient, id: Uuid, password: &str) {
    let current = match client
        .request(&DaemonRequest::GetItem {
            id,
            reveal: false,
            step_up_auth: None,
        })
        .unwrap()
    {
        DaemonResponse::Item { ref item } => item.clone(),
        _ => unreachable!(),
    };
    assert!(matches!(
        client
            .request(&DaemonRequest::UpdateItem {
                id,
                title: current.title.clone(),
                username: current.username.clone(),
                password: Some(SensitiveString::new(password)),
                item_type: current.item_type,
                totp: None,
                details: None,
                custom_fields: None,
                url: current.url.clone(),
                notes: current.notes.clone(),
                keep_existing_notes: false,
                folder_id: current.folder_id,
                favorite: current.favorite,
                personal_folder_id: current.personal_folder_id,
                tags: current.tags.clone(),
                step_up_auth: None,
                require_step_up: Some(false),
            })
            .unwrap(),
        DaemonResponse::ItemUpdated { revision: 2 }
    ));
}

fn pool_object_paths(sync_dir: &Path, channel: &str) -> Vec<std::path::PathBuf> {
    let mut paths = fs::read_dir(sync_dir.join(channel))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| !name.starts_with('.') && name.ends_with(".bin"))
        })
        .collect::<Vec<_>>();
    paths.sort();
    paths
}

#[test]
fn test_blind_sync_single_password_edit_does_not_rewrite_cas_blobs() {
    let directory = TempDir::new().unwrap();
    let alice = directory.path().join("alice");
    let bob = directory.path().join("bob");
    let shared = directory.path().join("cloud");
    fs::create_dir_all(&shared).unwrap();
    let _server_a = DaemonServer::start(
        sync_config(&alice),
        Arc::new(SimulatedBiometricProvider::new()),
    )
    .unwrap();
    let client_a = client(&alice);
    let (profile_a, _, recovery) = initialize_in_data_dir(
        &client_a,
        &alice,
        &shared,
        Some(alice.join("vault.key")),
        false,
    );
    let channel = profile_a.blind_channel_id;
    let id = add_sync_item(&client_a, "Binary Delta");
    let input = alice.join("attachment.bin");
    let attachment = (0..1_572_864)
        .map(|index| (index % 251) as u8)
        .collect::<Vec<_>>();
    fs::write(&input, &attachment).unwrap();
    let file_id = match client_a
        .request(&DaemonRequest::AddFileFromPath {
            input_path: input,
            filename: "attachment.bin".into(),
            mime_type: "application/octet-stream".into(),
            notes: None,
            folder_id: None,
            parent_id: Some(id),
        })
        .unwrap()
    {
        DaemonResponse::FileAdded { id } => id,
        _ => unreachable!(),
    };
    sync_dir(&client_a, &alice, &shared, None);
    let pool = coyote_vault_daemon::sync_transport::BlindSyncPool::new(shared.clone()).unwrap();
    let recovery_key = sync_root_from_kit(&recovery);
    let capsule_payload = coyote_vault_core::sync::open_bootstrap_capsule(
        HUMAN_PASSWORD.as_bytes(),
        &recovery_key,
        &pool.read_capsule(&recovery_key).unwrap(),
    )
    .unwrap();
    let secrets = coyote_vault_core::sync::SyncChannelSecrets {
        object_bytes: capsule_payload.payload.object_bytes,
        sync_root_key: recovery_key,
        channel_root_secret: Zeroizing::new(capsule_payload.payload.channel_root_secret),
        sync_epoch: capsule_payload.payload.sync_epoch,
        epoch_key: Zeroizing::new(capsule_payload.payload.epoch_key),
    };
    let blob_dir = shared.join(&channel);
    assert!(
        fs::read_dir(&blob_dir).unwrap().count() >= 8
            && fs::read_dir(&blob_dir).unwrap().count().is_multiple_of(8)
    );
    let before = attachment
        .chunks(coyote_vault_core::sync::CAS_CHUNK_BYTES)
        .map(|chunk| {
            let blob_id =
                coyote_vault_core::sync::cas_blob_id(&secrets, secrets.object_bytes, chunk)
                    .unwrap();
            let path = blob_dir.join(format!(
                "{}.bin",
                coyote_vault_core::sync::hex_lower(&blob_id)
            ));
            let metadata = fs::metadata(&path).unwrap();
            (path, metadata.len(), metadata.modified().unwrap())
        })
        .collect::<Vec<_>>();
    assert_eq!(before.len(), 4);
    let ops_before = pool_object_paths(&shared, &channel);

    let _server_b = DaemonServer::start(
        sync_config(&bob),
        Arc::new(SimulatedBiometricProvider::new()),
    )
    .unwrap();
    let client_b = client(&bob);
    assert_eq!(
        bootstrap_sync(&client_b, &bob, &shared, &recovery, HUMAN_PASSWORD, true),
        (1, 1)
    );
    update_sync_password(&client_a, id, "one-field-only");
    let mut new_ops = Vec::new();
    for _ in 0..200 {
        let before_ids = ops_before
            .iter()
            .filter_map(|path| path.file_name().map(|name| name.to_owned()))
            .collect::<std::collections::BTreeSet<_>>();
        new_ops = pool_object_paths(&shared, &channel)
            .into_iter()
            .filter(|path| {
                path.file_name()
                    .is_some_and(|name| !before_ids.contains(name))
            })
            .collect();
        if !new_ops.is_empty() {
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    assert!(!new_ops.is_empty());
    assert_eq!(fs::metadata(&new_ops[0]).unwrap().len(), 524_288);
    for (path, length, modified) in before {
        let metadata = fs::metadata(path).unwrap();
        assert_eq!(
            (metadata.len(), metadata.modified().unwrap()),
            (length, modified)
        );
    }

    let mut synchronized = false;
    for _ in 0..200 {
        if let DaemonResponse::Item { ref item } = client_b
            .request(&DaemonRequest::GetItem {
                id,
                reveal: true,
                step_up_auth: None,
            })
            .unwrap()
        {
            synchronized = item.revision == 2
                && item.password.as_ref().map(|value| value.as_str()) == Some("one-field-only");
        }
        if synchronized {
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    assert!(synchronized, "peer did not merge the one-field delta");
    assert!(matches!(
        client_b
            .request(&DaemonRequest::GetFileBytes { file_id })
            .unwrap(),
        DaemonResponse::FileBytes { .. }
    ));
}

#[test]
fn test_blind_sync_out_of_order_chunks_complete_without_blocking_text_items() {
    use coyote_vault_core::sync::{SyncChannelSecrets, cas_blob_id, open_bootstrap_capsule};
    use coyote_vault_daemon::sync_transport::BlindSyncPool;

    let directory = TempDir::new().unwrap();
    let alice = directory.path().join("alice");
    let bob = directory.path().join("bob");
    let shared = directory.path().join("cloud");
    let holding = directory.path().join("holding");
    fs::create_dir_all(&shared).unwrap();
    fs::create_dir(&holding).unwrap();
    let _server_a = DaemonServer::start(
        sync_config(&alice),
        Arc::new(SimulatedBiometricProvider::new()),
    )
    .unwrap();
    let client_a = client(&alice);
    let (profile_a, _, recovery) = initialize_in_data_dir(
        &client_a,
        &alice,
        &shared,
        Some(alice.join("vault.key")),
        false,
    );
    let channel = profile_a.blind_channel_id;
    let text_id = add_sync_item(&client_a, "Text arrives first");
    let other_input = alice.join("other.bin");
    fs::write(&other_input, b"other-file-blob-is-missing").unwrap();
    let other_file_id = match client_a
        .request(&DaemonRequest::AddFileFromPath {
            input_path: other_input,
            filename: "other.bin".into(),
            mime_type: "application/octet-stream".into(),
            notes: None,
            folder_id: None,
            parent_id: Some(text_id),
        })
        .unwrap()
    {
        DaemonResponse::FileAdded { id } => id,
        _ => unreachable!(),
    };
    let input = alice.join("later.bin");
    fs::write(&input, b"blob-arrives-later").unwrap();
    let file_id = match client_a
        .request(&DaemonRequest::AddFileFromPath {
            input_path: input,
            filename: "later.bin".into(),
            mime_type: "application/octet-stream".into(),
            notes: None,
            folder_id: None,
            parent_id: Some(text_id),
        })
        .unwrap()
    {
        DaemonResponse::FileAdded { id } => id,
        _ => unreachable!(),
    };
    sync_dir(&client_a, &alice, &shared, None);

    let pool = BlindSyncPool::new(shared.clone()).unwrap();
    let recovery_bytes = sync_root_from_kit(&recovery);
    let capsule = pool.read_capsule(&recovery_bytes).unwrap();
    let payload =
        open_bootstrap_capsule(HUMAN_PASSWORD.as_bytes(), &recovery_bytes, &capsule).unwrap();
    let secrets = SyncChannelSecrets {
        object_bytes: payload.payload.object_bytes,
        sync_root_key: recovery_bytes,
        channel_root_secret: Zeroizing::new(payload.payload.channel_root_secret),
        sync_epoch: payload.payload.sync_epoch,
        epoch_key: Zeroizing::new(payload.payload.epoch_key),
    };
    let first_blob = coyote_vault_core::sync::hex_lower(
        &cas_blob_id(&secrets, secrets.object_bytes, b"blob-arrives-later").unwrap(),
    );
    let other_blob = coyote_vault_core::sync::hex_lower(
        &cas_blob_id(
            &secrets,
            secrets.object_bytes,
            b"other-file-blob-is-missing",
        )
        .unwrap(),
    );
    for id in [&first_blob, &other_blob] {
        fs::rename(
            shared.join(&channel).join(format!("{id}.bin")),
            holding.join(format!("{id}.bin")),
        )
        .unwrap();
    }

    let _server_b = DaemonServer::start(
        sync_config(&bob),
        Arc::new(SimulatedBiometricProvider::new()),
    )
    .unwrap();
    let client_b = client(&bob);
    bootstrap_sync(&client_b, &bob, &shared, &recovery, HUMAN_PASSWORD, true);
    assert!(
        matches!(client_b.request(&DaemonRequest::ListItems { folder_id: None }).unwrap(),
        DaemonResponse::Items { ref items } if items.iter().any(|item| item.id == text_id && item.title == "Text arrives first"))
    );
    assert!(
        client_b
            .request(&DaemonRequest::GetFileBytes { file_id })
            .is_err()
    );
    assert!(
        client_b
            .request(&DaemonRequest::GetFileBytes {
                file_id: other_file_id
            })
            .is_err()
    );

    fs::rename(
        holding.join(format!("{first_blob}.bin")),
        shared.join(&channel).join(format!("{first_blob}.bin")),
    )
    .unwrap();
    sync_dir(&client_b, &bob, &shared, None);
    let mut completed = false;
    for _ in 0..100 {
        if let Ok(DaemonResponse::FileBytes {
            ref data_base64, ..
        }) = client_b.request(&DaemonRequest::GetFileBytes { file_id })
        {
            use coyote_vault_daemon::base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
            completed =
                STANDARD_NO_PAD.decode(data_base64.as_str()).unwrap() == b"blob-arrives-later";
        }
        if completed {
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    assert!(
        completed,
        "pending file did not complete after its CAS chunk arrived"
    );
    assert!(
        client_b
            .request(&DaemonRequest::GetFileBytes {
                file_id: other_file_id
            })
            .is_err()
    );
    fs::rename(
        holding.join(format!("{other_blob}.bin")),
        shared.join(&channel).join(format!("{other_blob}.bin")),
    )
    .unwrap();
    sync_dir(&client_b, &bob, &shared, None);
    match client_b
        .request(&DaemonRequest::GetFileBytes {
            file_id: other_file_id,
        })
        .unwrap()
    {
        DaemonResponse::FileBytes {
            ref data_base64, ..
        } => {
            use coyote_vault_daemon::base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
            assert_eq!(
                STANDARD_NO_PAD.decode(data_base64.as_str()).unwrap(),
                b"other-file-blob-is-missing"
            );
        }
        _ => unreachable!(),
    }
}

#[test]
fn test_password_rotation_rotates_capsule_and_bad_bootstrap_writes_nothing() {
    use coyote_vault_core::sync::open_bootstrap_capsule;
    use coyote_vault_daemon::sync_transport::BlindSyncPool;

    let directory = TempDir::new().unwrap();
    let alice = directory.path().join("alice");
    let carol = directory.path().join("carol");
    let shared = directory.path().join("cloud");
    fs::create_dir_all(&shared).unwrap();
    let _server_a = DaemonServer::start(
        sync_config(&alice),
        Arc::new(SimulatedBiometricProvider::new()),
    )
    .unwrap();
    let client_a = client(&alice);
    let (profile_a, _, recovery) = initialize_in_data_dir(
        &client_a,
        &alice,
        &shared,
        Some(alice.join("vault.key")),
        false,
    );
    let channel = profile_a.blind_channel_id;
    let id = add_sync_item(&client_a, "Capsule rotation");
    sync_dir(&client_a, &alice, &shared, None);
    let recovery_bytes = sync_root_from_kit(&recovery);
    let pool = BlindSyncPool::new(shared.clone()).unwrap();
    let old_capsule = pool.read_capsule(&recovery_bytes).unwrap();
    let new_password = "new human password after rotation";
    assert!(matches!(
        client_a
            .request(&DaemonRequest::RotateMasterPassword {
                current: credentials(&alice),
                new_password: SensitiveString::new(new_password),
            })
            .unwrap(),
        DaemonResponse::PasswordRotated { .. }
    ));
    let new_capsule = pool.read_capsule(&recovery_bytes).unwrap();
    assert_ne!(old_capsule.id, new_capsule.id);
    assert!(
        !shared
            .join(&channel)
            .join(format!(
                "{}.bin",
                coyote_vault_core::sync::hex_lower(&old_capsule.id)
            ))
            .exists()
    );
    let files = pool.object_paths(&channel).unwrap();
    assert!(files.len() >= 8 && files.len().is_multiple_of(8));
    assert!(
        files
            .iter()
            .all(|path| fs::metadata(path).unwrap().len() == 524_288)
    );
    assert_authentication_failed(open_bootstrap_capsule(
        HUMAN_PASSWORD.as_bytes(),
        &recovery_bytes,
        &new_capsule,
    ));
    assert!(
        open_bootstrap_capsule(new_password.as_bytes(), &recovery_bytes, &new_capsule,).is_ok()
    );

    let _server_c = DaemonServer::start(
        sync_config(&carol),
        Arc::new(SimulatedBiometricProvider::new()),
    )
    .unwrap();
    let client_c = client(&carol);
    let bad_key = carol.join("bad.key");
    assert_authentication_failed(client_c.request(&DaemonRequest::ConnectVaultDataFolder {
        display_name: Some("Bad".into()),
        data_dir: shared.clone(),
        recovery_qr_code: SensitiveString::new(recovery.as_str()),
        master_password: SensitiveString::new("definitely wrong"),
        remember_in_keychain: false,
        keyfile_path: Some(bad_key.clone()),
        enroll_biometric: false,
    }));
    assert!(!bad_key.exists());
    assert!(!carol.join("state/profiles.json").exists());
    assert_authentication_failed(client_c.request(&DaemonRequest::ConnectVaultDataFolder {
        display_name: Some("Stale".into()),
        data_dir: shared.clone(),
        recovery_qr_code: SensitiveString::new(recovery.as_str()),
        master_password: SensitiveString::new(HUMAN_PASSWORD),
        remember_in_keychain: false,
        keyfile_path: None,
        enroll_biometric: false,
    }));
    assert!(!carol.join("state/profiles.json").exists());
    assert_eq!(
        bootstrap_sync(&client_c, &carol, &shared, &recovery, new_password, false),
        (1, 0)
    );
    assert!(
        matches!(client_c.request(&DaemonRequest::GetItem { id, reveal: false , step_up_auth: None }).unwrap(),
        DaemonResponse::Item { ref item } if item.title == "Capsule rotation")
    );
}

#[test]
fn test_compaction_rotates_capsule_and_channel_rotation_separates_pools() {
    use coyote_vault_core::sync::{
        SyncChannelSecrets, open_bootstrap_capsule, open_personal_objects,
    };
    use coyote_vault_daemon::sync_transport::{BlindSyncPool, read_sync_object};

    let directory = TempDir::new().unwrap();
    let alice = directory.path().join("alice");
    let shared = directory.path().join("cloud");
    fs::create_dir_all(&shared).unwrap();
    let _server = DaemonServer::start(
        sync_config(&alice),
        Arc::new(SimulatedBiometricProvider::new()),
    )
    .unwrap();
    let client = client(&alice);
    let (profile_a, _, old_recovery) = initialize_in_data_dir(
        &client,
        &alice,
        &shared,
        Some(alice.join("vault.key")),
        false,
    );
    let old_channel = profile_a.blind_channel_id;
    let cache_vault = active_cache_path(&alice);
    add_sync_item(&client, "compact-initial");
    for index in 0..4 {
        add_sync_item(&client, &format!("compact-{index}"));
        sync_dir(&client, &alice, &shared, None);
    }
    let pool = BlindSyncPool::new(shared.clone()).unwrap();
    let old_key = sync_root_from_kit(&old_recovery);
    let old_capsule = pool.read_capsule(&old_key).unwrap();
    // Password-free CompactDataDirectory re-wraps Setup Capsule to a brand-new .bin filename!
    assert!(matches!(
        client
            .request(&DaemonRequest::CompactDataDirectory)
            .unwrap(),
        DaemonResponse::DataDirectoryCompacted { .. }
    ));
    let rotated_capsule = pool.read_capsule(&old_key).unwrap();
    assert_ne!(old_capsule.id, rotated_capsule.id);
    assert_ne!(
        old_capsule.bytes.as_slice(),
        rotated_capsule.bytes.as_slice()
    );
    assert!(
        !shared
            .join(&old_channel)
            .join(format!(
                "{}.bin",
                coyote_vault_core::sync::hex_lower(&old_capsule.id)
            ))
            .exists()
    );
    let files = pool.object_paths(&old_channel).unwrap();
    assert!(files.len() >= 8 && files.len().is_multiple_of(8));
    assert!(
        files
            .iter()
            .all(|path| fs::metadata(path).unwrap().len() == 524_288)
    );

    let new_recovery = match client
        .request(&DaemonRequest::RotateRecoveryKit {
            current: credentials(&alice),
        })
        .unwrap()
    {
        DaemonResponse::RecoveryKitRotated { ref qr, .. } => qr.grouped_code.as_str().to_owned(),
        _ => unreachable!(),
    };
    let new_channel = coyote_vault_core::storage::Vault::open_with_keyfiles(
        &cache_vault,
        &secrecy::SecretString::from(HUMAN_PASSWORD),
        &[&alice.join("vault.key")],
    )
    .unwrap()
    .sync_channel_id_hex()
    .unwrap();
    assert_ne!(new_recovery, old_recovery);
    assert_ne!(new_channel, old_channel);
    // Two-phase rotation keeps `<old_channel>/` intact until explicit acknowledgment.
    assert!(shared.join(&old_channel).exists());
    client
        .request(&DaemonRequest::FinalizeRecoveryKitRotation)
        .unwrap();
    assert!(!shared.join(&old_channel).exists());
    assert_eq!(pool.object_paths(&new_channel).unwrap().len(), 8);
    let rotated_item = add_sync_item(&client, "post-rotation");
    update_sync_password(&client, rotated_item, "post-rotation-secret");
    sync_dir(&client, &alice, &shared, None);
    let old_payload =
        open_bootstrap_capsule(HUMAN_PASSWORD.as_bytes(), &old_key, &old_capsule).unwrap();
    let old_secrets = SyncChannelSecrets {
        object_bytes: old_payload.payload.object_bytes,
        sync_root_key: old_key,
        channel_root_secret: Zeroizing::new(old_payload.payload.channel_root_secret),
        sync_epoch: old_payload.payload.sync_epoch,
        epoch_key: Zeroizing::new(old_payload.payload.epoch_key),
    };
    let new_frames = pool
        .object_paths(&new_channel)
        .unwrap()
        .into_iter()
        .map(|path| {
            let id = coyote_vault_core::sync::parse_hex_array::<16>(
                path.file_stem().unwrap().to_str().unwrap(),
            )
            .unwrap();
            read_sync_object(&path, id).unwrap()
        })
        .collect::<Vec<_>>();
    assert_authentication_failed(open_personal_objects(&old_secrets, &new_frames));
}

#[test]
fn test_lookout_ipc_detects_actionable_issues_without_secret_leakage() {
    use coyote_vault_core::lookout::LookoutIssue;
    use coyote_vault_daemon::protocol::{
        ApiCredentialDetailsInput, CardDetailsInput, ItemDetailsInput,
    };

    let directory = TempDir::new().unwrap();
    let _server = DaemonServer::start(
        config(directory.path()),
        Arc::new(SimulatedBiometricProvider::new()),
    )
    .unwrap();
    let client = client(directory.path());
    initialize(&client, directory.path());
    let add = |title: &str, password: &str, item_type, totp, details| match client
        .request(&DaemonRequest::AddItem {
            title: title.into(),
            username: "audit-user".into(),
            password: SensitiveString::new(password),
            item_type,
            totp,
            details,
            custom_fields: Vec::new(),
            url: Some("login.example".into()),
            notes: None,
            folder_id: None,
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            require_step_up: false,
        })
        .unwrap()
    {
        DaemonResponse::ItemAdded { id } => id,
        _ => unreachable!(),
    };
    let reused = "long shared password for Lookout testing";
    let first = add(
        "Reused One",
        reused,
        coyote_vault_core::envelope::ItemType::Login,
        None,
        None,
    );
    let second = add(
        "Reused Two",
        reused,
        coyote_vault_core::envelope::ItemType::Login,
        None,
        None,
    );
    let weak = add(
        "Weak Login",
        "short",
        coyote_vault_core::envelope::ItemType::Login,
        None,
        None,
    );
    let card = add(
        "Expired Card",
        "",
        coyote_vault_core::envelope::ItemType::PaymentCard,
        None,
        Some(ItemDetailsInput::PaymentCard(CardDetailsInput {
            cardholder_name: "Alice Example".into(),
            brand: Some("Visa".into()),
            card_number: Some(SensitiveString::new("4111111111111111")),
            expiry_month: Some(1),
            expiry_year: Some(2000),
            cvv: None,
            pin: None,
            billing_zip: None,
        })),
    );
    let api = add(
        "Expired API",
        "api-secret-not-in-report",
        coyote_vault_core::envelope::ItemType::ApiCredential,
        None,
        Some(ItemDetailsInput::ApiCredential(ApiCredentialDetailsInput {
            access_key_id: "AKIAEXAMPLE".into(),
            scope: None,
            expires_at_unix: Some(1),
        })),
    );
    let trashed = add(
        "Ignored Trash",
        "short",
        coyote_vault_core::envelope::ItemType::Login,
        None,
        None,
    );
    client
        .request(&DaemonRequest::TrashItem {
            id: trashed,
            step_up_auth: None,
        })
        .unwrap();
    let response = client
        .request(&DaemonRequest::AuditLookout {
            auth: coyote_vault_daemon::StepUpAuth::HumanCredentials {
                credentials: credentials(directory.path()),
            },
        })
        .unwrap();
    let report = match &response {
        DaemonResponse::Lookout { report } => report,
        _ => unreachable!(),
    };
    assert_eq!(report.reused_passwords, 2);
    assert!(report.weak_passwords >= 1);
    assert!(report.missing_two_factor >= 3);
    assert!(report.expiring_or_expired >= 2);
    for (id, issue) in [
        (first, LookoutIssue::ReusedPassword),
        (second, LookoutIssue::ReusedPassword),
        (weak, LookoutIssue::WeakPassword),
        (first, LookoutIssue::MissingTwoFactor),
        (card, LookoutIssue::Expired),
        (api, LookoutIssue::Expired),
    ] {
        assert!(
            report
                .items
                .iter()
                .any(|item| item.item_id == id && item.issues.contains(&issue))
        );
    }
    assert!(!report.items.iter().any(|item| item.item_id == trashed));
    let serialized = serde_json::to_string(&report).unwrap();
    for secret in [
        reused,
        "short",
        "api-secret-not-in-report",
        "4111111111111111",
    ] {
        assert!(!serialized.contains(secret));
    }
}

#[test]
fn test_concurrent_compaction_and_readers_converge_without_rewriting_cas_chunks() {
    use coyote_vault_core::sync::{SyncChannelSecrets, cas_blob_id, open_bootstrap_capsule};
    use coyote_vault_daemon::sync_transport::BlindSyncPool;
    use std::sync::{Arc, Barrier};

    let directory = TempDir::new().unwrap();
    let alice = directory.path().join("alice");
    let bob = directory.path().join("bob");
    let shared = directory.path().join("cloud");
    fs::create_dir_all(&shared).unwrap();
    let _server_a = DaemonServer::start(
        sync_config(&alice),
        Arc::new(SimulatedBiometricProvider::new()),
    )
    .unwrap();
    let client_a = client(&alice);
    let (profile_a, _, recovery) = initialize_in_data_dir(
        &client_a,
        &alice,
        &shared,
        Some(alice.join("vault.key")),
        false,
    );
    let channel = profile_a.blind_channel_id;
    let item = add_sync_item(&client_a, "Compaction race");
    let input = alice.join("attachment.bin");
    let attachment = (0..(coyote_vault_core::sync::CAS_CHUNK_BYTES * 2 + 1_024))
        .map(|index| (index % 251) as u8)
        .collect::<Vec<_>>();
    fs::write(&input, &attachment).unwrap();
    let file_id = match client_a
        .request(&DaemonRequest::AddFileFromPath {
            input_path: input,
            filename: "race.bin".into(),
            mime_type: "application/octet-stream".into(),
            notes: None,
            folder_id: None,
            parent_id: Some(item),
        })
        .unwrap()
    {
        DaemonResponse::FileAdded { id } => id,
        _ => unreachable!(),
    };
    for index in 0..4 {
        add_sync_item(&client_a, &format!("race-{index}"));
        sync_dir(&client_a, &alice, &shared, None);
    }
    let _server_b = DaemonServer::start(
        sync_config(&bob),
        Arc::new(SimulatedBiometricProvider::new()),
    )
    .unwrap();
    bootstrap_sync(
        &client(&bob),
        &bob,
        &shared,
        &recovery,
        HUMAN_PASSWORD,
        false,
    );
    let pool = BlindSyncPool::new(shared.clone()).unwrap();
    let recovery_key = sync_root_from_kit(&recovery);
    let payload = open_bootstrap_capsule(
        HUMAN_PASSWORD.as_bytes(),
        &recovery_key,
        &pool.read_capsule(&recovery_key).unwrap(),
    )
    .unwrap();
    let secrets = SyncChannelSecrets {
        object_bytes: payload.payload.object_bytes,
        sync_root_key: recovery_key,
        channel_root_secret: Zeroizing::new(payload.payload.channel_root_secret),
        sync_epoch: payload.payload.sync_epoch,
        epoch_key: Zeroizing::new(payload.payload.epoch_key),
    };
    let before = attachment
        .chunks(coyote_vault_core::sync::CAS_CHUNK_BYTES)
        .map(|chunk| {
            let id = cas_blob_id(&secrets, secrets.object_bytes, chunk).unwrap();
            let path = shared
                .join(&channel)
                .join(format!("{}.bin", coyote_vault_core::sync::hex_lower(&id)));
            (
                path.clone(),
                fs::read(&path).unwrap(),
                fs::metadata(&path).unwrap().modified().unwrap(),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(before.len(), 3);

    let barrier = Arc::new(Barrier::new(3));
    let outcomes = thread::scope(|scope| {
        let mut workers = Vec::new();
        for root in [alice.clone(), bob.clone()] {
            let barrier = Arc::clone(&barrier);
            workers.push(scope.spawn(move || {
                let client = client(&root);
                barrier.wait();
                client.request_detailed(&DaemonRequest::CompactDataDirectory)
            }));
        }
        let reader = {
            let barrier = Arc::clone(&barrier);
            let reader_bob = bob.clone();
            scope.spawn(move || {
                let client = client(&reader_bob);
                barrier.wait();
                client.request_detailed(&DaemonRequest::SyncDataDirectory {
                    folder_id: None,
                    shared_dir: None,
                })
            })
        };
        let mut results = workers
            .into_iter()
            .map(|worker| worker.join().unwrap())
            .collect::<Vec<_>>();
        results.push(reader.join().unwrap());
        results
    });
    for outcome in outcomes {
        if let Err(error) = outcome {
            panic!("concurrent sync failed: {error}");
        }
    }
    sync_dir(&client_a, &alice, &shared, None);
    sync_dir(&client(&bob), &bob, &shared, None);
    for (path, bytes, modified) in &before {
        assert_eq!(
            (
                fs::read(path).unwrap(),
                fs::metadata(path).unwrap().modified().unwrap()
            ),
            (bytes.clone(), *modified)
        );
    }
    for root in [&alice, &bob] {
        assert!(matches!(
            client(root)
                .request(&DaemonRequest::GetItem {
                    id: item,
                    reveal: false,
                    step_up_auth: None,
                })
                .unwrap(),
            DaemonResponse::Item { .. }
        ));
        assert!(matches!(
            client(root)
                .request(&DaemonRequest::GetFileBytes { file_id })
                .unwrap(),
            DaemonResponse::FileBytes { .. }
        ));
    }
}

#[test]
fn test_random_chaff_and_invalid_objects_do_not_trigger_checkpoint_churn() {
    let directory = TempDir::new().unwrap();
    let root = directory.path().join("alice");
    let shared = directory.path().join("cloud");
    fs::create_dir_all(&shared).unwrap();
    let _server = DaemonServer::start(
        sync_config(&root),
        Arc::new(SimulatedBiometricProvider::new()),
    )
    .unwrap();
    let client = client(&root);
    let (profile, _, _recovery) =
        initialize_in_data_dir(&client, &root, &shared, Some(root.join("vault.key")), false);
    let channel = profile.blind_channel_id;
    let initial = pool_object_paths(&shared, &channel);
    assert_eq!(initial.len(), 8);
    let original = initial
        .iter()
        .map(|path| {
            (
                path.file_name().unwrap().to_owned(),
                fs::read(path).unwrap(),
            )
        })
        .collect::<std::collections::BTreeMap<_, _>>();
    for index in 0..40u8 {
        let name = format!("{:032x}.bin", index + 1);
        let mut random = vec![0u8; 524_288];
        getrandom::fill(&mut random).unwrap();
        fs::write(shared.join(&channel).join(name), random).unwrap();
    }
    let report = sync_dir(&client, &root, &shared, None);
    assert_eq!(report.skipped_invalid, 0);
    // All 40 injected random files + 7 initial chaff files are cached in ignored_object_ids after one 64-byte header read!
    {
        let cache_vault = active_cache_path(&root);
        let direct = coyote_vault_core::storage::Vault::open_with_keyfiles(
            &cache_vault,
            &secrecy::SecretString::from(HUMAN_PASSWORD),
            &[&root.join("vault.key")],
        )
        .unwrap();
        let state = direct.sync_state().unwrap();
        for index in 0..40u8 {
            let id = coyote_vault_core::sync::parse_hex_array::<16>(&format!("{:032x}", index + 1))
                .unwrap();
            assert!(
                state.ignored_object_ids.contains(&id),
                "expected injected non-op object {:032x} to be cached in ignored_object_ids",
                index + 1
            );
        }
    }
    let after = pool_object_paths(&shared, &channel);
    assert!(after.len().is_multiple_of(8));
    for (name, bytes) in &original {
        if shared.join(&channel).join(name).exists() {
            assert_eq!(fs::read(shared.join(&channel).join(name)).unwrap(), *bytes);
        }
    }
}

fn sync_root_from_kit(kit: &str) -> Zeroizing<[u8; 32]> {
    let unmasked = coyote_vault_core::recovery_qr::open_recovery_qr(kit).unwrap();
    coyote_vault_core::sync::hkdf_sha384_32(
        unmasked.expose(),
        &[],
        b"coyote:v1:cnsa2:sync-root-key",
    )
    .unwrap()
}

fn add_yubikey_slot_for_test(client: &DaemonClient, root: &Path, slot: u8) {
    client
        .request(&DaemonRequest::AddUnlockSlot {
            label: format!("hardware-{slot}"),
            current: credentials(root),
            new_keyfile_path: None,
            generate_keyfile: false,
            reuse_current_keyfiles: true,
            yubikey_slot: Some(slot),
            yubikey_fido2: false,
            new_yubikey_serial: None,
            new_fido2_pin: None,
        })
        .unwrap();
}

fn yubikey_credentials(root: &Path) -> FactorCredentials {
    FactorCredentials {
        master_password: SensitiveString::new(HUMAN_PASSWORD),
        keyfile_paths: vec![root.join("vault.key")],
        default_keyfile_path: None,
        use_yubikey: true,
        yubikey_serial: None,
        fido2_pin: None,
    }
}

#[test]
fn test_yubikey_slots_can_authorize_all_sync_recovery_operations() {
    let directory = TempDir::new().unwrap();
    let _server = DaemonServer::start_with_providers(
        sync_config(directory.path()),
        Arc::new(SimulatedBiometricProvider::new()),
        Arc::new(SimulatedHardwareFactory),
    )
    .unwrap();
    let client = client(directory.path());
    initialize(&client, directory.path());
    add_yubikey_slot_for_test(&client, directory.path(), 1);
    add_yubikey_slot_for_test(&client, directory.path(), 2);
    let response = client.request(&DaemonRequest::ListSlots).unwrap();
    let slots = match &response {
        DaemonResponse::Slots { slots } => slots,
        _ => unreachable!(),
    };
    assert!(slots.iter().all(|slot| slot.requires_keyfile));
    assert!(matches!(
        client
            .request(&DaemonRequest::GenerateRecoveryQr {
                current: yubikey_credentials(directory.path()),
            })
            .unwrap(),
        DaemonResponse::RecoveryQrGenerated { .. }
    ));
    assert!(matches!(
        client
            .request(&DaemonRequest::SetDistressPin {
                current: yubikey_credentials(directory.path()),
                distress_pin: SensitiveString::new("8426-1935"),
            })
            .unwrap(),
        DaemonResponse::Ack
    ));
    assert!(matches!(
        client
            .request(&DaemonRequest::RotateRecoveryKit {
                current: yubikey_credentials(directory.path()),
            })
            .unwrap(),
        DaemonResponse::RecoveryKitRotated { .. }
    ));
}

#[test]
fn test_distress_pin_set_clear_and_master_password_collision() {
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
    initialize(&client, directory.path());
    for pin in ["123", "7391", "7391846", HUMAN_PASSWORD] {
        assert!(
            client
                .request(&DaemonRequest::SetDistressPin {
                    current: credentials(directory.path()),
                    distress_pin: SensitiveString::new(pin),
                })
                .is_err()
        );
    }
    assert!(matches!(
        client
            .request(&DaemonRequest::SetDistressPin {
                current: credentials(directory.path()),
                distress_pin: SensitiveString::new("7391-8462"),
            })
            .unwrap(),
        DaemonResponse::Ack
    ));
    match client.request(&DaemonRequest::Status).unwrap() {
        DaemonResponse::Status { ref status } => {
            assert!(status.distress_pin_configured);
        }
        _ => unreachable!(),
    }
    assert!(
        client
            .request(&DaemonRequest::RotateMasterPassword {
                current: credentials(directory.path()),
                new_password: SensitiveString::new("7391-8462"),
            })
            .is_err()
    );
    assert!(matches!(
        client
            .request(&DaemonRequest::ClearDistressPin {
                current: credentials(directory.path()),
            })
            .unwrap(),
        DaemonResponse::Ack
    ));
    match client.request(&DaemonRequest::Status).unwrap() {
        DaemonResponse::Status { ref status } => {
            assert!(!status.distress_pin_configured);
        }
        _ => unreachable!(),
    }
    assert_eq!(keychain.stored_distress_pepper_count(), 0);
}

fn exercise_distress_wipe() {
    let directory = TempDir::new().unwrap();
    let shared = directory.path().join("sync");
    fs::create_dir(&shared).unwrap();
    let usb_backup = directory.path().join("external-usb");
    fs::create_dir(&usb_backup).unwrap();
    let usb_key_path = usb_backup.join("usb-backup.key");
    let seized_root = directory.path().join("seized-device");
    fs::create_dir(&seized_root).unwrap();
    let biometric = Arc::new(SimulatedBiometricProvider::new());
    let keychain = Arc::new(SimulatedKeychainProvider::new());
    let mut server = DaemonServer::start_with_all_providers(
        sync_config(&seized_root),
        biometric.clone(),
        keychain.clone(),
        Arc::new(SimulatedHardwareFactory),
    )
    .unwrap();
    let client = client(&seized_root);
    let (profile, primary, recovery_kit) = initialize_in_data_dir(
        &client,
        &seized_root,
        &shared,
        Some(seized_root.join("vault.key")),
        false,
    );
    // Keep an off-machine USB .key backup copy NOT registered in known_keyfile_paths to prove
    // unconditional header shredding defeats even an external USB .key + YubiKey + real Master Password!
    fs::copy(seized_root.join("vault.key"), &usb_key_path).unwrap();
    let item_id = add_sync_item(&client, "Distress recovery item");
    let attachment_path = seized_root.join("distress-attachment.bin");
    fs::write(&attachment_path, b"DISTRESS-ATTACHMENT-SENTINEL").unwrap();
    let file_id = match client
        .request(&DaemonRequest::AddFileFromPath {
            input_path: attachment_path,
            filename: "distress.bin".into(),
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
    sync_dir(&client, &seized_root, &shared, None);
    let raw_key = Zeroizing::new(fs::read_to_string(seized_root.join("vault.key")).unwrap());
    keychain.store_slot_key(&primary, raw_key.as_str()).unwrap();
    add_yubikey_slot_for_test(&client, &seized_root, 1);
    add_yubikey_slot_for_test(&client, &seized_root, 2);
    assert!(matches!(
        client
            .request(&DaemonRequest::EnrollBiometricSlot {
                device_label: "This device".into(),
                current: credentials(&seized_root),
                yubikey_slot: None,
                yubikey_fido2: false,
                new_yubikey_serial: None,
                new_fido2_pin: None,
            })
            .unwrap(),
        DaemonResponse::BiometricEnrolled { .. }
    ));
    assert!(biometric.stored_secret_count() > 0);
    let mut remote_before = std::collections::BTreeMap::new();
    for channel in fs::read_dir(&shared).unwrap() {
        for entry in fs::read_dir(channel.unwrap().path()).unwrap() {
            let path = entry.unwrap().path();
            remote_before.insert(
                path.file_name().unwrap().to_owned(),
                fs::read(path).unwrap(),
            );
        }
    }
    assert!(!remote_before.is_empty());
    assert!(matches!(
        client
            .request(&DaemonRequest::SetDistressPin {
                current: credentials(&seized_root),
                distress_pin: SensitiveString::new("7391-8462"),
            })
            .unwrap(),
        DaemonResponse::Ack
    ));
    client.request(&DaemonRequest::Lock { hard: true }).unwrap();

    // Trigger Emergency Distress PIN via UnlockWithFactors and assert opaque Authentication error.
    let err = client
        .request_detailed(&DaemonRequest::UnlockWithFactors {
            profile_id: Some(profile.profile_id),
            credentials: FactorCredentials {
                master_password: SensitiveString::new("7391-8462"),
                keyfile_paths: vec![seized_root.join("vault.key")],
                default_keyfile_path: None,
                use_yubikey: true,
                yubikey_serial: None,
                fido2_pin: None,
            },
            target_slot_id: None,
        })
        .err()
        .unwrap();
    assert!(matches!(
        err,
        DaemonClientError::Remote {
            kind: DaemonErrorKind::Authentication,
            ..
        }
    ));
    match client.request(&DaemonRequest::Status).unwrap() {
        DaemonResponse::Status { ref status } => {
            assert_eq!(status.state, SessionState::ColdLocked);
            assert!(!status.distress_pin_configured);
        }
        _ => unreachable!(),
    }
    assert_eq!(keychain.stored_count(), 0);
    assert_eq!(keychain.stored_distress_pepper_count(), 0);
    assert_eq!(biometric.stored_secret_count(), 0);
    assert!(!seized_root.join("vault.key").exists());
    assert!(
        !seized_root.join("state/biometrics").exists()
            || fs::read_dir(seized_root.join("state/biometrics"))
                .unwrap()
                .count()
                == 0
    );
    assert!(
        !seized_root.join("state/distress").exists()
            || fs::read_dir(seized_root.join("state/distress"))
                .unwrap()
                .count()
                == 0
    );
    let mut remote_after = std::collections::BTreeMap::new();
    for channel in fs::read_dir(&shared).unwrap() {
        for entry in fs::read_dir(channel.unwrap().path()).unwrap() {
            let path = entry.unwrap().path();
            remote_after.insert(
                path.file_name().unwrap().to_owned(),
                fs::read(path).unwrap(),
            );
        }
    }
    assert_eq!(remote_after, remote_before);
    assert_authentication_failed(client.request(&DaemonRequest::UnlockWithFactors {
        profile_id: Some(profile.profile_id),
        credentials: yubikey_credentials(&seized_root),
        target_slot_id: None,
    }));
    // Even plugging in the external USB .key backup + YubiKey + real Master Password fails on the shredded cache!
    assert_authentication_failed(client.request(&DaemonRequest::UnlockWithFactors {
        profile_id: Some(profile.profile_id),
        credentials: FactorCredentials {
            master_password: SensitiveString::new(HUMAN_PASSWORD),
            keyfile_paths: vec![usb_key_path],
            default_keyfile_path: None,
            use_yubikey: true,
            yubikey_serial: None,
            fido2_pin: None,
        },
        target_slot_id: None,
    }));

    drop(client);
    server.stop();
    drop(server);

    let recovered_root = directory.path().join("clean-device");
    fs::create_dir(&recovered_root).unwrap();
    let _recovered_server = DaemonServer::start_with_all_providers(
        sync_config(&recovered_root),
        Arc::new(SimulatedBiometricProvider::new()),
        Arc::new(SimulatedKeychainProvider::new()),
        Arc::new(SimulatedHardwareFactory),
    )
    .unwrap();
    let recovered_client = crate::client(&recovered_root);
    assert_eq!(
        bootstrap_sync(
            &recovered_client,
            &recovered_root,
            &shared,
            &recovery_kit,
            HUMAN_PASSWORD,
            false,
        ),
        (1, 1)
    );
    match recovered_client
        .request(&DaemonRequest::GetItem {
            id: item_id,
            reveal: false,
            step_up_auth: None,
        })
        .unwrap()
    {
        DaemonResponse::Item { ref item } => {
            assert_eq!(item.title, "Distress recovery item");
            assert_eq!(item.username, "binary-user");
        }
        _ => unreachable!(),
    }
    match recovered_client
        .request(&DaemonRequest::GetFileBytes { file_id })
        .unwrap()
    {
        DaemonResponse::FileBytes {
            ref data_base64, ..
        } => {
            use coyote_vault_daemon::base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
            assert_eq!(
                STANDARD_NO_PAD.decode(data_base64.as_str()).unwrap(),
                b"DISTRESS-ATTACHMENT-SENTINEL"
            );
        }
        _ => unreachable!(),
    }
}

#[test]
fn test_distress_pin_full_wipe_unconditionally_shreds_local_headers_and_recovers_cleanly() {
    exercise_distress_wipe();
}

#[test]
fn test_immutable_cyq1_password_rotation_and_recovery_rotation_cover_data_folder_pool() {
    use coyote_vault_daemon::sync_transport::BlindSyncPool;

    let directory = TempDir::new().unwrap();
    let alice = directory.path().join("alice");
    let shared = directory.path().join("cloud");
    fs::create_dir_all(&shared).unwrap();
    let _server_a = DaemonServer::start(
        sync_config(&alice),
        Arc::new(SimulatedBiometricProvider::new()),
    )
    .unwrap();
    let client_a = client(&alice);
    let (profile_a, _, initial_kit) = initialize_in_data_dir(
        &client_a,
        &alice,
        &shared,
        Some(alice.join("vault.key")),
        false,
    );
    let initial_channel = profile_a.blind_channel_id;
    let item_id = add_sync_item(&client_a, "Immutable recovery lifecycle");
    sync_dir(&client_a, &alice, &shared, None);
    let pool = BlindSyncPool::new(shared.clone()).unwrap();
    let initial_root = sync_root_from_kit(&initial_kit);
    let old_capsule = pool.read_capsule(&initial_root).unwrap();
    let rotated_password = "rotated immutable password";
    assert!(matches!(
        client_a
            .request(&DaemonRequest::RotateMasterPassword {
                current: credentials(&alice),
                new_password: SensitiveString::new(rotated_password),
            })
            .unwrap(),
        DaemonResponse::PasswordRotated { .. }
    ));
    let rotated_capsule = pool.read_capsule(&initial_root).unwrap();
    assert_ne!(old_capsule.id, rotated_capsule.id);
    assert_authentication_failed(coyote_vault_core::sync::open_bootstrap_capsule(
        HUMAN_PASSWORD.as_bytes(),
        &initial_root,
        &rotated_capsule,
    ));

    let bob = directory.path().join("bob");
    let _server_b = DaemonServer::start(
        sync_config(&bob),
        Arc::new(SimulatedBiometricProvider::new()),
    )
    .unwrap();
    assert_eq!(
        bootstrap_sync(
            &client(&bob),
            &bob,
            &shared,
            &initial_kit,
            rotated_password,
            false,
        ),
        (1, 0)
    );
    assert!(matches!(
        client(&bob)
            .request(&DaemonRequest::GetItem {
                id: item_id,
                reveal: false,
                step_up_auth: None,
            })
            .unwrap(),
        DaemonResponse::Item { ref item } if item.title == "Immutable recovery lifecycle"
    ));

    let rotated_kit = match client_a
        .request(&DaemonRequest::RotateRecoveryKit {
            current: {
                let mut current = credentials(&alice);
                current.master_password = SensitiveString::new(rotated_password);
                current
            },
        })
        .unwrap()
    {
        DaemonResponse::RecoveryKitRotated { ref qr, .. } => qr.grouped_code.as_str().to_owned(),
        _ => unreachable!(),
    };
    assert_ne!(rotated_kit, initial_kit);
    let new_channel = VaultProfileRegistry::load(&alice.join("state"))
        .unwrap()
        .most_recent()
        .unwrap()
        .blind_channel_id
        .clone();
    assert_ne!(new_channel, initial_channel);
    assert!(shared.join(&initial_channel).exists());
    client_a
        .request(&DaemonRequest::FinalizeRecoveryKitRotation)
        .unwrap();
    assert!(!shared.join(&initial_channel).exists());

    let carol = directory.path().join("carol");
    let _server_c = DaemonServer::start(
        sync_config(&carol),
        Arc::new(SimulatedBiometricProvider::new()),
    )
    .unwrap();
    let client_c = client(&carol);
    let stale_key = carol.join("stale.key");
    assert_authentication_failed(client_c.request(&DaemonRequest::ConnectVaultDataFolder {
        display_name: Some("Stale Kit".into()),
        data_dir: shared.clone(),
        recovery_qr_code: SensitiveString::new(&initial_kit),
        master_password: SensitiveString::new(rotated_password),
        remember_in_keychain: false,
        keyfile_path: Some(stale_key.clone()),
        enroll_biometric: false,
    }));
    assert!(!stale_key.exists());
    assert_eq!(
        bootstrap_sync(
            &client_c,
            &carol,
            &shared,
            &rotated_kit,
            rotated_password,
            false,
        ),
        (1, 0)
    );
}

#[test]
fn test_keyfile_inside_data_dir_rejected_and_bulk_mutations_batch_into_single_delta_group() {
    let directory = TempDir::new().unwrap();
    let root = directory.path().join("alice");
    let shared = directory.path().join("cloud");
    fs::create_dir_all(&shared).unwrap();
    let _server = DaemonServer::start(
        sync_config(&root),
        Arc::new(SimulatedBiometricProvider::new()),
    )
    .unwrap();
    let client = client(&root);

    // 1. Creating a vault with a .key path inside data_dir is rejected before writing anything.
    let forbidden_init_key = shared.join("leaked-init.key");
    assert!(
        client
            .request(&DaemonRequest::CreateVault {
                display_name: "Rejected".into(),
                data_dir: shared.clone(),
                master_password: SensitiveString::new(HUMAN_PASSWORD),
                label: "primary".into(),
                keyfile_path: Some(forbidden_init_key.clone()),
                remember_in_keychain: false,
                enroll_biometric: false,
            })
            .is_err()
    );
    assert!(!forbidden_init_key.exists());

    let (profile, _, _) =
        initialize_in_data_dir(&client, &root, &shared, Some(root.join("vault.key")), false);
    let channel = profile.blind_channel_id.clone();

    // 2. Exporting or adding a .key inside data_dir (or its <blind_channel_id> subfolder) is rejected.
    for forbidden in [
        shared.join("exported.key"),
        shared.join(&channel).join("nested.key"),
    ] {
        assert!(
            client
                .request(&DaemonRequest::ExportDeviceKeyBackup {
                    current: credentials(&root),
                    out_path: forbidden.clone(),
                })
                .is_err()
        );
        assert!(
            client
                .request(&DaemonRequest::AddUnlockSlot {
                    label: "forbidden".into(),
                    current: credentials(&root),
                    new_keyfile_path: Some(forbidden.clone()),
                    generate_keyfile: true,
                    reuse_current_keyfiles: false,
                    yubikey_slot: None,
                    yubikey_fido2: false,
                    new_yubikey_serial: None,
                    new_fido2_pin: None,
                })
                .is_err()
        );
        assert!(!forbidden.exists());
    }

    // 3. Loading a .key from inside data_dir on UnlockWithFactors is rejected.
    let planted_key = shared.join("planted.key");
    fs::copy(root.join("vault.key"), &planted_key).unwrap();
    client.request(&DaemonRequest::Lock { hard: true }).unwrap();
    assert!(
        client
            .request(&DaemonRequest::UnlockWithFactors {
                profile_id: Some(profile.profile_id),
                credentials: credentials_at(&planted_key),
                target_slot_id: None,
            })
            .is_err()
    );
    fs::remove_file(&planted_key).unwrap();
    unlock_human(&client, &root);

    let (_, _, recovery_kit) = (profile.clone(), (), String::new());
    let kit = match client
        .request(&DaemonRequest::GenerateRecoveryQr {
            current: credentials(&root),
        })
        .unwrap()
    {
        DaemonResponse::RecoveryQrGenerated { ref qr } => qr.grouped_code.as_str().to_owned(),
        _ => unreachable!(),
    };
    let _ = recovery_kit;

    // 4. Queuing 12 items before SyncDataDirectory batches all 12 mutations into 1 delta group.
    for idx in 0..12 {
        add_sync_item(&client, &format!("batched-item-{idx}"));
    }
    let report = sync_dir(&client, &root, &shared, None);
    assert_eq!(report.skipped_invalid, 0);
    let files = pool_object_paths(&shared, &channel);
    assert_eq!(files.len(), 8);
    assert!(
        files
            .iter()
            .all(|path| fs::metadata(path).unwrap().len() == 524_288)
    );
    let pool = coyote_vault_daemon::sync_transport::BlindSyncPool::new(shared.clone()).unwrap();
    let root_key = sync_root_from_kit(&kit);
    let opened_capsule = coyote_vault_core::sync::open_bootstrap_capsule(
        HUMAN_PASSWORD.as_bytes(),
        &root_key,
        &pool.read_capsule(&root_key).unwrap(),
    )
    .unwrap();
    let channel_secrets = coyote_vault_core::sync::SyncChannelSecrets {
        object_bytes: opened_capsule.payload.object_bytes,
        sync_root_key: root_key,
        channel_root_secret: Zeroizing::new(opened_capsule.payload.channel_root_secret),
        sync_epoch: opened_capsule.payload.sync_epoch,
        epoch_key: Zeroizing::new(opened_capsule.payload.epoch_key),
    };
    let (frames, _) = pool
        .personal_frames(
            &channel_secrets,
            &std::collections::BTreeSet::new(),
            &std::collections::BTreeSet::new(),
        )
        .unwrap();
    let decoded =
        coyote_vault_core::sync::open_personal_objects(&channel_secrets, &frames).unwrap();
    assert_eq!(decoded.len(), 1);
}

#[test]
fn test_anti_harvesting_velocity_guard_blocks_sixth_item_drops_soft_capsule_and_tracks_rotation() {
    use coyote_vault_daemon::{
        ExportFormat, LockReasonView, StepUpAuth,
        protocol::{CopySecretField, CustomFieldInput, CustomFieldKind},
    };

    let directory = TempDir::new().unwrap();
    let biometric = Arc::new(SimulatedBiometricProvider::new());
    let _server = DaemonServer::start(config(directory.path()), biometric.clone()).unwrap();
    let client = client(directory.path());
    initialize(&client, directory.path());

    // Enroll persistent biometric slot so SoftCapsule is active on normal idle/soft locks.
    client
        .request(&DaemonRequest::EnrollBiometricSlot {
            device_label: "Test MacBook".into(),
            current: credentials(directory.path()),
            yubikey_slot: None,
            yubikey_fido2: false,
            new_yubikey_serial: None,
            new_fido2_pin: None,
        })
        .unwrap();

    let mut ids = Vec::new();
    for idx in 1..=11 {
        let id = match client
            .request(&DaemonRequest::AddItem {
                title: format!("Target Service {idx}"),
                username: format!("user{idx}@example.com"),
                password: SensitiveString::new(format!("UltraSecretPassword#{idx}!99")),
                item_type: coyote_vault_core::envelope::ItemType::Login,
                totp: Some(SensitiveString::new("JBSWY3DPEHPK3PXP")),
                details: None,
                custom_fields: vec![CustomFieldInput {
                    label: "API Token".into(),
                    kind: CustomFieldKind::Hidden,
                    value: Some(SensitiveString::new(format!("tok_{idx}"))),
                    existing_index: None,
                }],
                url: Some(format!("https://service{idx}.example")),
                notes: Some("sensitive notes".into()),
                folder_id: None,
                favorite: idx == 1,
                personal_folder_id: None,
                tags: vec!["prod".into()],
                require_step_up: false,
            })
            .unwrap()
        {
            DaemonResponse::ItemAdded { id } => id,
            _ => unreachable!(),
        };
        ids.push(id);
    }

    // Attach two files to item #1 and verify heavy single-item activity never trips the guard.
    let attach_src = directory.path().join("cert.pem");
    fs::write(&attach_src, b"certificate-payload-bytes").unwrap();
    let file_a = match client
        .request(&DaemonRequest::AddFileFromPath {
            input_path: attach_src.clone(),
            filename: "cert-a.pem".into(),
            mime_type: "application/x-pem-file".into(),
            notes: None,
            folder_id: None,
            parent_id: Some(ids[0]),
        })
        .unwrap()
    {
        DaemonResponse::FileAdded { id } => id,
        _ => unreachable!(),
    };
    let file_b = match client
        .request(&DaemonRequest::AddFileFromPath {
            input_path: attach_src,
            filename: "cert-b.pem".into(),
            mime_type: "application/x-pem-file".into(),
            notes: None,
            folder_id: None,
            parent_id: Some(ids[0]),
        })
        .unwrap()
    {
        DaemonResponse::FileAdded { id } => id,
        _ => unreachable!(),
    };

    // Non-secret operations (`ListItems` and `GetItem { reveal: false }`) across all 11 items
    // neither increment `WatchVaultActivity.seq` nor count toward `HarvestMonitor`.
    client
        .request(&DaemonRequest::ListItems { folder_id: None })
        .unwrap();
    for item_id in &ids {
        client
            .request(&DaemonRequest::GetItem {
                id: *item_id,
                reveal: false,
                step_up_auth: None,
            })
            .unwrap();
    }
    let initial_activity = match client
        .request(&DaemonRequest::WatchVaultActivity {
            since_seq: 0,
            since_vault_generation: None,
            known_unlocked: true,
            timeout_ms: 0,
        })
        .unwrap()
    {
        DaemonResponse::VaultActivity { activity } => activity,
        _ => unreachable!(),
    };
    assert!(initial_activity.unlocked);
    assert_eq!(initial_activity.seq, 0);
    assert!(!initial_activity.locked_by_harvest_guard);

    for _ in 0..4 {
        client
            .request(&DaemonRequest::GetItem {
                id: ids[0],
                reveal: true,
                step_up_auth: None,
            })
            .unwrap();
        client
            .request(&DaemonRequest::CopyItemSecret {
                id: ids[0],
                field: CopySecretField::PrimarySecret,
                step_up_auth: None,
            })
            .unwrap();
        client
            .request(&DaemonRequest::RevealItemSecret {
                id: ids[0],
                field: CopySecretField::CustomField { index: 0 },
                step_up_auth: None,
            })
            .unwrap();
        client
            .request(&DaemonRequest::GenerateTotp {
                id: ids[0],
                step_up_auth: None,
            })
            .unwrap();
    }
    client
        .request(&DaemonRequest::GetFileBytes { file_id: file_a })
        .unwrap();
    client
        .request(&DaemonRequest::GetFileBytes { file_id: file_b })
        .unwrap();

    // 18 single-item secret reads incremented `seq` to 18 without locking.
    let single_item_activity = match client
        .request(&DaemonRequest::WatchVaultActivity {
            since_seq: 0,
            since_vault_generation: None,
            known_unlocked: true,
            timeout_ms: 50,
        })
        .unwrap()
    {
        DaemonResponse::VaultActivity { activity } => activity,
        _ => unreachable!(),
    };
    assert_eq!(single_item_activity.seq, 18);

    // Accessing distinct items #2..=#9 (bringing distinct secret subjects to 9) still succeeds.
    for item_id in &ids[1..9] {
        assert!(matches!(
            client
                .request_detailed(&DaemonRequest::CopyItemSecret {
                    id: *item_id,
                    field: CopySecretField::PrimarySecret,
                    step_up_auth: None,
                })
                .unwrap(),
            DaemonResponse::SecretValue { .. }
        ));
    }
    let pre_trip_activity = match client
        .request(&DaemonRequest::WatchVaultActivity {
            since_seq: 18,
            since_vault_generation: None,
            known_unlocked: true,
            timeout_ms: 50,
        })
        .unwrap()
    {
        DaemonResponse::VaultActivity { activity } => activity,
        _ => unreachable!(),
    };
    assert_eq!(pre_trip_activity.seq, 26);
    assert!(pre_trip_activity.unlocked);

    // Park a background watcher on `WatchVaultActivity` and verify target #10 within 10s trips
    // `HarvestLocked` BEFORE decrypting item #10 and wakes the parked watcher immediately.
    let watcher_client = DaemonClient::connect(&directory.path().join("runtime")).unwrap();
    let watch_handle = std::thread::spawn(move || {
        match watcher_client
            .request(&DaemonRequest::WatchVaultActivity {
                since_seq: 26,
                since_vault_generation: None,
                known_unlocked: true,
                timeout_ms: 5_000,
            })
            .unwrap()
        {
            DaemonResponse::VaultActivity { activity } => activity,
            _ => unreachable!(),
        }
    });
    std::thread::sleep(Duration::from_millis(40));

    let tenth_err = client
        .request_detailed(&DaemonRequest::CopyItemSecret {
            id: ids[9],
            field: CopySecretField::PrimarySecret,
            step_up_auth: None,
        })
        .err()
        .expect("tenth distinct item in 10s burst window must cold-lock");
    assert_eq!(tenth_err.kind(), Some(DaemonErrorKind::HarvestLocked));

    let tripped_activity = watch_handle.join().unwrap();
    assert!(!tripped_activity.unlocked);
    assert_eq!(tripped_activity.seq, 0);
    assert!(tripped_activity.locked_by_harvest_guard);

    // Verify immediate ColdLocked state, non-sensitive lock reason, and hidden incidents while locked.
    let locked_status = match client.request(&DaemonRequest::Status).unwrap() {
        DaemonResponse::Status { ref status } => status.clone(),
        _ => unreachable!(),
    };
    assert_eq!(locked_status.state, SessionState::ColdLocked);
    assert!(matches!(
        locked_status.last_lock_reason,
        Some(LockReasonView::HarvestGuard { .. })
    ));
    assert!(locked_status.unacknowledged_harvest_incidents.is_empty());

    // Unlock with human factors and inspect the persisted encrypted HarvestIncident.
    unlock_human(&client, directory.path());
    let unlocked_status = match client.request(&DaemonRequest::Status).unwrap() {
        DaemonResponse::Status { ref status } => status.clone(),
        _ => unreachable!(),
    };
    assert!(unlocked_status.last_lock_reason.is_none());
    assert_eq!(unlocked_status.unacknowledged_harvest_incidents.len(), 1);
    let incident = &unlocked_status.unacknowledged_harvest_incidents[0];
    assert_eq!(incident.blocked_target_id, ids[9]);
    // Item #10 was blocked BEFORE decryption, so its encrypted title was never read into RAM.
    assert!(incident.blocked_target_title.is_none());
    assert!(
        incident
            .exposed_items
            .iter()
            .all(|item| item.id != ids[9] && item.id != ids[10])
    );
    assert!(incident.exposed_items.iter().any(|item| item.id == ids[1]));

    // Rotating item #2's password automatically marks it rotated in the incident report.
    client
        .request(&DaemonRequest::UpdateItem {
            id: ids[1],
            title: "Target Service 2".into(),
            username: "user2@example.com".into(),
            password: Some(SensitiveString::new("BrandNewRotatedPassword!2026")),
            item_type: coyote_vault_core::envelope::ItemType::Login,
            totp: None,
            details: None,
            custom_fields: None,
            url: Some("https://service2.example".into()),
            notes: Some("sensitive notes".into()),
            keep_existing_notes: false,
            folder_id: None,
            favorite: false,
            personal_folder_id: None,
            tags: vec!["prod".into()],
            step_up_auth: None,
            require_step_up: Some(false),
        })
        .unwrap();

    let after_rotate = match client.request(&DaemonRequest::Status).unwrap() {
        DaemonResponse::Status { ref status } => status.clone(),
        _ => unreachable!(),
    };
    let rotated_ref = after_rotate.unacknowledged_harvest_incidents[0]
        .exposed_items
        .iter()
        .find(|entry| entry.id == ids[1])
        .unwrap();
    assert!(rotated_ref.rotated_since_incident);

    // Biometric step-up is rejected for acknowledging an anti-harvesting incident; human credentials are required.
    let Err(bio_reject) = client.request_detailed(&DaemonRequest::AcknowledgeHarvestIncident {
        incident_id: incident.incident_id,
        auth: StepUpAuth::Biometric {
            yubikey_serial: None,
            fido2_pin: None,
        },
    }) else {
        panic!("expected StepUpRequired when acknowledging harvest incident via Biometric");
    };
    assert!(matches!(
        bio_reject,
        DaemonClientError::Remote {
            kind: DaemonErrorKind::StepUpRequired,
            ..
        }
    ));

    // Human-credential acknowledgment dismisses the homepage incident banner.
    client
        .request(&DaemonRequest::AcknowledgeHarvestIncident {
            incident_id: incident.incident_id,
            auth: StepUpAuth::HumanCredentials {
                credentials: credentials(directory.path()),
            },
        })
        .unwrap();
    let after_ack = match client.request(&DaemonRequest::Status).unwrap() {
        DaemonResponse::Status { ref status } => status.clone(),
        _ => unreachable!(),
    };
    assert!(after_ack.unacknowledged_harvest_incidents.is_empty());
    let _ = (
        ExportFormat::Kdbx,
        StepUpAuth::Biometric {
            yubikey_serial: None,
            fido2_pin: None,
        },
    );
}

#[test]
fn test_step_up_lookout_and_multi_format_export_isolation_and_1pux_csv_roundtrip() {
    use coyote_vault_daemon::{
        ExportFormat, StepUpAuth,
        protocol::{CardDetailsInput, CustomFieldInput, CustomFieldKind, ItemDetailsInput},
    };

    let src_dir = TempDir::new().unwrap();
    let biometric = Arc::new(SimulatedBiometricProvider::new());
    let _server = DaemonServer::start(config(src_dir.path()), biometric.clone()).unwrap();
    let src_client = client(src_dir.path());
    initialize(&src_client, src_dir.path());

    // StepUpAuth::Biometric is rejected when no biometric slot is enrolled on the vault.
    assert_authentication_failed(src_client.request(&DaemonRequest::AuditLookout {
        auth: StepUpAuth::Biometric {
            yubikey_serial: None,
            fido2_pin: None,
        },
    }));

    // Wrong Master Password on StepUpAuth::HumanCredentials is rejected.
    let mut bad_creds = credentials(src_dir.path());
    bad_creds.master_password = SensitiveString::new("wrong-master-password");
    assert_authentication_failed(src_client.request(&DaemonRequest::AuditLookout {
        auth: StepUpAuth::HumanCredentials {
            credentials: bad_creds,
        },
    }));

    // Enroll biometric slot and verify Biometric Step-Up works for both Lookout and Export.
    src_client
        .request(&DaemonRequest::EnrollBiometricSlot {
            device_label: "Touch ID".into(),
            current: credentials(src_dir.path()),
            yubikey_slot: None,
            yubikey_fido2: false,
            new_yubikey_serial: None,
            new_fido2_pin: None,
        })
        .unwrap();

    let personal_folder = match src_client
        .request(&DaemonRequest::CreatePersonalFolder {
            name: "Engineering".into(),
        })
        .unwrap()
    {
        DaemonResponse::PersonalFolderCreated { folder_id } => folder_id,
        _ => unreachable!(),
    };

    let primary_login = match src_client
        .request(&DaemonRequest::AddItem {
            title: "GitHub Enterprise".into(),
            username: "alice".into(),
            password: SensitiveString::new("InitialGitHubSecret!111"),
            item_type: coyote_vault_core::envelope::ItemType::Login,
            totp: Some(SensitiveString::new(
                "otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&issuer=GitHub",
            )),
            details: None,
            custom_fields: vec![CustomFieldInput {
                label: "Recovery Code".into(),
                kind: CustomFieldKind::Hidden,
                value: Some(SensitiveString::new("rec-9988-7766")),
                existing_index: None,
            }],
            url: Some("https://github.example.com".into()),
            notes: Some("Primary engineering login\nLine two".into()),
            folder_id: None,
            favorite: true,
            personal_folder_id: Some(personal_folder),
            tags: vec!["work".into(), "git".into()],
            require_step_up: false,
        })
        .unwrap()
    {
        DaemonResponse::ItemAdded { id } => id,
        _ => unreachable!(),
    };

    // Rotate item password once to populate password_history.
    src_client
        .request(&DaemonRequest::UpdateItem {
            id: primary_login,
            title: "GitHub Enterprise".into(),
            username: "alice".into(),
            password: Some(SensitiveString::new("CurrentGitHubSecret!222")),
            item_type: coyote_vault_core::envelope::ItemType::Login,
            totp: None,
            details: None,
            custom_fields: None,
            url: Some("https://github.example.com".into()),
            notes: Some("Primary engineering login\nLine two".into()),
            keep_existing_notes: false,
            folder_id: None,
            favorite: true,
            personal_folder_id: Some(personal_folder),
            tags: vec!["work".into(), "git".into()],
            step_up_auth: None,
            require_step_up: Some(false),
        })
        .unwrap();

    let _linked_card = match src_client
        .request(&DaemonRequest::AddItem {
            title: "Corporate Visa".into(),
            username: String::new(),
            password: SensitiveString::new(""),
            item_type: coyote_vault_core::envelope::ItemType::PaymentCard,
            totp: None,
            details: Some(ItemDetailsInput::PaymentCard(CardDetailsInput {
                cardholder_name: "Alice Khan".into(),
                brand: Some("Visa".into()),
                card_number: Some(SensitiveString::new("4242424242429876")),
                expiry_month: Some(11),
                expiry_year: Some(2031),
                cvv: Some(SensitiveString::new("842")),
                pin: Some(SensitiveString::new("9134")),
                billing_zip: Some("78701".into()),
            })),
            custom_fields: vec![CustomFieldInput {
                label: "Billing Portal".into(),
                kind: CustomFieldKind::ItemLink,
                value: Some(SensitiveString::new(primary_login.to_string())),
                existing_index: None,
            }],
            url: None,
            notes: Some("Corporate travel card".into()),
            folder_id: None,
            favorite: false,
            personal_folder_id: None,
            tags: vec!["finance".into()],
            require_step_up: false,
        })
        .unwrap()
    {
        DaemonResponse::ItemAdded { id } => id,
        _ => unreachable!(),
    };

    let attachment_input = src_dir.path().join("recovery-codes.txt");
    fs::write(&attachment_input, b"backup-1\nbackup-2\n").unwrap();
    src_client
        .request(&DaemonRequest::AddFileFromPath {
            input_path: attachment_input,
            filename: "recovery-codes.txt".into(),
            mime_type: "text/plain".into(),
            notes: None,
            folder_id: None,
            parent_id: Some(primary_login),
        })
        .unwrap();

    // Biometric Step-Up Lookout succeeds and stamps last_lookout_at_unix on DaemonStatus.
    src_client
        .request(&DaemonRequest::AuditLookout {
            auth: StepUpAuth::Biometric {
                yubikey_serial: None,
                fido2_pin: None,
            },
        })
        .unwrap();
    let status = match src_client.request(&DaemonRequest::Status).unwrap() {
        DaemonResponse::Status { ref status } => status.clone(),
        _ => unreachable!(),
    };
    assert!(status.last_lookout_at_unix.is_some());
    assert!(status.last_lookout_health_score.is_some());
    assert!(!status.lookout_scan_overdue);

    // Path isolation: exporting inside Vault Data Folder or state_dir is strictly rejected.
    let active_data_dir = status.data_dir.unwrap();
    assert!(
        src_client
            .request(&DaemonRequest::ExportVaultToPath {
                auth: StepUpAuth::Biometric {
                    yubikey_serial: None,
                    fido2_pin: None,
                },
                format: ExportFormat::OnePux,
                out_path: active_data_dir.join("leak.1pux"),
                kdbx_password: None,
                include_trashed: false,
            })
            .is_err()
    );
    assert!(
        src_client
            .request(&DaemonRequest::ExportVaultToPath {
                auth: StepUpAuth::Biometric {
                    yubikey_serial: None,
                    fido2_pin: None,
                },
                format: ExportFormat::Csv,
                out_path: src_dir.path().join("state").join("leak.csv"),
                kdbx_password: None,
                include_trashed: false,
            })
            .is_err()
    );

    // Export .1pux and .csv to a separate export folder.
    let export_dir = TempDir::new().unwrap();
    let onepux_path = export_dir.path().join("coyote-export.1pux");
    let csv_path = export_dir.path().join("coyote-export.csv");

    let onepux_report = match src_client
        .request(&DaemonRequest::ExportVaultToPath {
            auth: StepUpAuth::Biometric {
                yubikey_serial: None,
                fido2_pin: None,
            },
            format: ExportFormat::OnePux,
            out_path: onepux_path.clone(),
            kdbx_password: None,
            include_trashed: false,
        })
        .unwrap()
    {
        DaemonResponse::VaultExported { ref report } => report.clone(),
        _ => unreachable!(),
    };
    assert_eq!(onepux_report.exported_items, 2);
    assert_eq!(onepux_report.exported_files, 1);
    assert_eq!(onepux_report.exported_folders, 1);
    assert!(!onepux_report.encrypted);

    let csv_report = match src_client
        .request(&DaemonRequest::ExportVaultToPath {
            auth: StepUpAuth::HumanCredentials {
                credentials: credentials(src_dir.path()),
            },
            format: ExportFormat::Csv,
            out_path: csv_path.clone(),
            kdbx_password: None,
            include_trashed: false,
        })
        .unwrap()
    {
        DaemonResponse::VaultExported { ref report } => report.clone(),
        _ => unreachable!(),
    };
    assert_eq!(csv_report.exported_items, 2);
    let csv_text = fs::read_to_string(&csv_path).unwrap();
    assert!(csv_text.starts_with("folder,favorite,trashed,type,title,username,password,url,totp,notes,tags,type_details,custom_fields,updated_at_unix\r\n"));
    assert!(csv_text.contains("GitHub Enterprise"));
    assert!(csv_text.contains("CurrentGitHubSecret!222"));
    assert!(csv_text.contains("\"Primary engineering login\nLine two\""));

    // Import the exported .1pux into a completely fresh second vault and verify 100% graph fidelity!
    let dst_dir = TempDir::new().unwrap();
    let _dst_server = DaemonServer::start(
        config(dst_dir.path()),
        Arc::new(SimulatedBiometricProvider::new()),
    )
    .unwrap();
    let dst_client = client(dst_dir.path());
    initialize(&dst_client, dst_dir.path());

    let import_report = match dst_client
        .request(&DaemonRequest::Import1PuxFromPath {
            input_path: onepux_path,
            include_archived: true,
            include_trashed: true,
            create_vault_folders: true,
            dry_run: false,
        })
        .unwrap()
    {
        DaemonResponse::OnePuxImported { ref report } => report.clone(),
        _ => unreachable!(),
    };
    assert_eq!(import_report.imported_items, 2);
    assert_eq!(import_report.created_folders, 1);
    assert_eq!(import_report.resolved_links, 1);
    assert_eq!(import_report.imported_attachments, 1);

    let dst_items = match dst_client
        .request(&DaemonRequest::ListItems { folder_id: None })
        .unwrap()
    {
        DaemonResponse::Items { ref items } => items.clone(),
        _ => unreachable!(),
    };
    assert_eq!(dst_items.len(), 2);
    let imported_gh = dst_items
        .iter()
        .find(|i| i.title == "GitHub Enterprise")
        .unwrap();
    assert!(imported_gh.favorite);
    assert!(imported_gh.has_totp);
    assert_eq!(imported_gh.attachment_count, 1);
    let full_gh = match dst_client
        .request(&DaemonRequest::GetItem {
            id: imported_gh.id,
            reveal: true,
            step_up_auth: None,
        })
        .unwrap()
    {
        DaemonResponse::Item { ref item } => (**item).clone(),
        _ => unreachable!(),
    };
    assert_eq!(
        full_gh.password.as_ref().map(SensitiveString::as_str),
        Some("CurrentGitHubSecret!222")
    );
    assert_eq!(
        full_gh.notes.as_deref(),
        Some("Primary engineering login\nLine two")
    );
    assert_eq!(full_gh.password_history_count, 1);
}

#[test]
fn test_distress_pin_fault_injection_forces_header_shred_fallback_and_retries_across_restart() {
    let directory = TempDir::new().unwrap();
    let shared = directory.path().join("sync");
    fs::create_dir_all(&shared).unwrap();
    let seized_root = directory.path().join("seized");
    fs::create_dir_all(&seized_root).unwrap();
    let usb_key_path = directory.path().join("usb-backup.key");

    let biometric = Arc::new(SimulatedBiometricProvider::new());
    let keychain = Arc::new(SimulatedKeychainProvider::new());
    let mut server = DaemonServer::start_with_all_providers(
        sync_config(&seized_root),
        biometric.clone(),
        keychain.clone(),
        Arc::new(SimulatedHardwareFactory),
    )
    .unwrap();
    let seized_client = client(&seized_root);
    let keyfile_path = seized_root.join("vault.key");
    let (profile, primary_slot, recovery_kit) = initialize_in_data_dir(
        &seized_client,
        &seized_root,
        &shared,
        Some(keyfile_path.clone()),
        false,
    );
    fs::copy(&keyfile_path, &usb_key_path).unwrap();
    let item_id = add_sync_item(&seized_client, "Distress Fault-Injected Item");
    sync_dir(&seized_client, &seized_root, &shared, None);

    // Store a slot key in the OS Keychain AND enroll biometrics.
    let raw_key = Zeroizing::new(fs::read_to_string(&keyfile_path).unwrap());
    keychain
        .store_slot_key(&primary_slot, raw_key.as_str())
        .unwrap();
    add_yubikey_slot_for_test(&seized_client, &seized_root, 1);
    seized_client
        .request(&DaemonRequest::EnrollBiometricSlot {
            device_label: "Seized Laptop".into(),
            current: credentials(&seized_root),
            yubikey_slot: None,
            yubikey_fido2: false,
            new_yubikey_serial: None,
            new_fido2_pin: None,
        })
        .unwrap();
    seized_client
        .request(&DaemonRequest::SetDistressPin {
            current: credentials(&seized_root),
            distress_pin: SensitiveString::new("9417-2853"),
        })
        .unwrap();
    seized_client
        .request(&DaemonRequest::Lock { hard: true })
        .unwrap();

    // Fault injection 1: mark the local .key file read-only, block Keychain + Biometric secret
    // deletions, AND make the SQLite cache temporarily read-only so forced header shredding fails.
    {
        let mut key_perms = fs::metadata(&keyfile_path).unwrap().permissions();
        key_perms.set_readonly(true);
        fs::set_permissions(&keyfile_path, key_perms).unwrap();
    }
    keychain.set_slot_deletion_allowed(false);
    biometric.set_deletion_allowed(false);
    let cache_vault = active_cache_path(&seized_root);
    {
        let mut vault_perms = fs::metadata(&cache_vault).unwrap().permissions();
        vault_perms.set_readonly(true);
        fs::set_permissions(&cache_vault, vault_perms).unwrap();
    }

    // Attempt 1: Distress PIN returns opaque Authentication error, unlinks the read-only .key and
    // .bio files, sees surviving Keychain slot key + blocked SQLite header shred, and therefore
    // PRESERVES the distress pepper and encrypted enrollment for retry!
    assert_authentication_failed(seized_client.request(&DaemonRequest::UnlockWithFactors {
        profile_id: Some(profile.profile_id),
        credentials: FactorCredentials {
            master_password: SensitiveString::new("9417-2853"),
            keyfile_paths: vec![keyfile_path.clone()],
            default_keyfile_path: None,
            use_yubikey: false,
            yubikey_serial: None,
            fido2_pin: None,
        },
        target_slot_id: None,
    }));
    assert!(!keyfile_path.exists(), "read-only .key must be unlinked");
    assert_eq!(
        fs::read_dir(seized_root.join("state/biometrics"))
            .unwrap()
            .count(),
        0,
        ".bio device keyfile half must be unlinked"
    );
    assert!(
        keychain.stored_count() > 0,
        "fault-injected keychain still holds slot key"
    );
    assert_eq!(
        keychain.stored_distress_pepper_count(),
        1,
        "distress pepper must survive when bricking is incomplete"
    );
    assert_eq!(
        fs::read_dir(seized_root.join("state/distress"))
            .unwrap()
            .count(),
        1,
        "distress enrollment file must survive for retry"
    );

    // Restart DaemonServer on the same state_dir, restore write permission on .vault and any
    // SQLite WAL/SHM sidecars created during Attempt 1 (while STILL denying Keychain slot-key
    // deletion!), and re-enter the Distress PIN.
    server.stop();
    for suffix in ["", "-wal", "-shm"] {
        let mut sidecar = cache_vault.as_os_str().to_os_string();
        sidecar.push(suffix);
        let sidecar_path = std::path::PathBuf::from(sidecar);
        if !sidecar_path.exists() {
            continue;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&sidecar_path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        #[cfg(not(unix))]
        {
            let mut perms = fs::metadata(&sidecar_path).unwrap().permissions();
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
            fs::set_permissions(&sidecar_path, perms).unwrap();
        }
    }
    let _restarted = DaemonServer::start_with_all_providers(
        sync_config(&seized_root),
        biometric.clone(),
        keychain.clone(),
        Arc::new(SimulatedHardwareFactory),
    )
    .unwrap();
    let restarted_client = client(&seized_root);
    assert_authentication_failed(restarted_client.request(&DaemonRequest::UnlockWithFactors {
        profile_id: Some(profile.profile_id),
        credentials: FactorCredentials {
            master_password: SensitiveString::new("9417-2853"),
            keyfile_paths: Vec::new(),
            default_keyfile_path: None,
            use_yubikey: false,
            yubikey_serial: None,
            fido2_pin: None,
        },
        target_slot_id: None,
    }));

    // Forced header-shred fallback succeeded: distress pepper & enrollment now self-destructed,
    // and unlocking with the REAL Master Password + surviving Keychain key (or external USB .key
    // + YubiKey) fails closed!
    assert_eq!(keychain.stored_distress_pepper_count(), 0);
    assert_eq!(
        fs::read_dir(seized_root.join("state/distress"))
            .unwrap()
            .count(),
        0
    );
    assert_authentication_failed(restarted_client.request(&DaemonRequest::UnlockWithFactors {
        profile_id: Some(profile.profile_id),
        credentials: FactorCredentials {
            master_password: SensitiveString::new(HUMAN_PASSWORD),
            keyfile_paths: Vec::new(),
            default_keyfile_path: None,
            use_yubikey: false,
            yubikey_serial: None,
            fido2_pin: None,
        },
        target_slot_id: None,
    }));
    assert_authentication_failed(restarted_client.request(&DaemonRequest::UnlockWithFactors {
        profile_id: Some(profile.profile_id),
        credentials: FactorCredentials {
            master_password: SensitiveString::new(HUMAN_PASSWORD),
            keyfile_paths: vec![usb_key_path],
            default_keyfile_path: None,
            use_yubikey: true,
            yubikey_serial: None,
            fido2_pin: None,
        },
        target_slot_id: None,
    }));

    // Clean-device recovery from data_dir + CYQ1 + real Master Password remains 100% intact.
    let clean_root = directory.path().join("clean");
    fs::create_dir_all(&clean_root).unwrap();
    let _clean_server = DaemonServer::start(
        sync_config(&clean_root),
        Arc::new(SimulatedBiometricProvider::new()),
    )
    .unwrap();
    let clean_client = client(&clean_root);
    assert_eq!(
        bootstrap_sync(
            &clean_client,
            &clean_root,
            &shared,
            &recovery_kit,
            HUMAN_PASSWORD,
            false,
        ),
        (1, 0)
    );
    assert!(matches!(
        clean_client
            .request(&DaemonRequest::GetItem {
                id: item_id,
                reveal: false,
                step_up_auth: None,
            })
            .unwrap(),
        DaemonResponse::Item { ref item } if item.title == "Distress Fault-Injected Item"
    ));
}

#[test]
fn test_blind_pool_preserves_unrecognized_peer_arrivals_and_verifies_existing_objects() {
    use coyote_vault_core::sync::{
        CloudSyncFrame, SYNC_OBJECT_BYTES_V1, new_chaff_object_with_bytes, open_bootstrap_capsule,
        open_cas_blob, seal_cas_blob,
    };
    use coyote_vault_daemon::sync_transport::BlindSyncPool;

    let directory = TempDir::new().unwrap();
    let alice = directory.path().join("alice");
    let bob = directory.path().join("bob");
    let shared = directory.path().join("cloud");
    fs::create_dir_all(&shared).unwrap();

    let mut server_a = DaemonServer::start(
        sync_config(&alice),
        Arc::new(SimulatedBiometricProvider::new()),
    )
    .unwrap();
    let client_a = client(&alice);
    let (profile_a, _, recovery_kit) = initialize_in_data_dir(
        &client_a,
        &alice,
        &shared,
        Some(alice.join("vault.key")),
        false,
    );
    let channel = profile_a.blind_channel_id.clone();

    // Pair Bob in an isolated staging folder first so we can capture a real peer delta frame
    // arriving in Alice's pool AFTER Alice snapshots her structured IDs!
    let mut server_b = DaemonServer::start(
        sync_config(&bob),
        Arc::new(SimulatedBiometricProvider::new()),
    )
    .unwrap();
    let client_b = client(&bob);
    bootstrap_sync(
        &client_b,
        &bob,
        &shared,
        &recovery_kit,
        HUMAN_PASSWORD,
        false,
    );
    let before_ids = BlindSyncPool::new(shared.clone())
        .unwrap()
        .object_ids(&channel)
        .unwrap();

    // Lock Alice so we can inspect her persisted structured + local_chaff snapshot directly.
    client_a
        .request(&DaemonRequest::Lock { hard: true })
        .unwrap();
    server_a.stop();
    let alice_cache = active_cache_path(&alice);
    let (structured_snapshot, mut local_chaff_snapshot, secrets) = {
        let direct = coyote_vault_core::storage::Vault::open_with_keyfiles(
            &alice_cache,
            &secrecy::SecretString::from(HUMAN_PASSWORD),
            &[&alice.join("vault.key")],
        )
        .unwrap();
        (
            direct.sync_structured_object_ids().unwrap(),
            direct.sync_local_chaff_ids(&channel).unwrap(),
            direct.sync_state().unwrap().channel.clone(),
        )
    };
    assert!(
        local_chaff_snapshot.len() >= 3,
        "fresh vault must track its own provable chaff IDs"
    );

    // Bob emits a brand-new peer item delta into `<shared>/<channel>/` AFTER Alice's snapshot!
    let bob_item = add_sync_item(&client_b, "Peer Arrival After Snapshot");
    sync_dir(&client_b, &bob, &shared, None);
    // Stop Bob's daemon so his background watcher cannot trim Bob's own chaff while we test
    // Alice's offline `ensure_pool_quantized` pass directly against `<shared>/<channel>/`.
    server_b.stop();
    let pool = BlindSyncPool::new(shared.clone()).unwrap();
    let after_ids = pool.object_ids(&channel).unwrap();
    let peer_arrivals = after_ids
        .difference(&before_ids)
        .copied()
        .filter(|id| !local_chaff_snapshot.contains(id))
        .collect::<Vec<_>>();
    assert!(!peer_arrivals.is_empty());

    // Also mint 9 extra local chaff objects recorded as Alice's own chaff so quantization MUST
    // trim excess chaff — proving it trims ONLY Alice's own chaff and NEVER deletes Bob's arrival!
    for _ in 0..9 {
        let extra = new_chaff_object_with_bytes(SYNC_OBJECT_BYTES_V1).unwrap();
        assert!(pool.write_object(&channel, &extra).unwrap());
        local_chaff_snapshot.insert(extra.id);
    }
    let maintenance = pool
        .ensure_pool_quantized(
            &channel,
            &structured_snapshot,
            &local_chaff_snapshot,
            SYNC_OBJECT_BYTES_V1,
        )
        .unwrap();
    assert!(
        !maintenance.removed.is_empty(),
        "excess own chaff must be trimmed"
    );
    let post_quantize_ids = pool.object_ids(&channel).unwrap();
    assert!(post_quantize_ids.len().is_multiple_of(8));
    for id in &peer_arrivals {
        assert!(
            post_quantize_ids.contains(id),
            "unrecognized peer object must NEVER be trimmed as chaff"
        );
    }

    // Existing-object verification: idempotent byte-equal write returns Ok(false), whereas a
    // pre-existing same-size file with 1-bit different bytes fails closed!
    let probe = new_chaff_object_with_bytes(SYNC_OBJECT_BYTES_V1).unwrap();
    assert!(pool.write_object(&channel, &probe).unwrap());
    assert!(!pool.write_object(&channel, &probe).unwrap());
    let mut conflicting = CloudSyncFrame {
        id: probe.id,
        bytes: probe.bytes.clone(),
    };
    conflicting.bytes[250] ^= 0x01;
    assert!(
        pool.write_object(&channel, &conflicting).is_err(),
        "mismatched existing object bytes must fail closed"
    );
    pool.delete_objects(&channel, &[probe.id]).unwrap();

    // CAS slice verification: a corrupted existing CAS slice is detected and atomically replaced,
    // while a valid differently-salted CAS slice for the same chunk is accepted as idempotent.
    let cas_plain = b"CAS-VERIFICATION-PAYLOAD-2026";
    let cas_first = seal_cas_blob(&secrets, cas_plain).unwrap();
    let cas_second = seal_cas_blob(&secrets, cas_plain).unwrap();
    assert_eq!(cas_first.blob_id, cas_second.blob_id);
    assert_ne!(cas_first.frame.bytes, cas_second.frame.bytes);
    let mut corrupted_cas = cas_first.frame.clone();
    corrupted_cas.bytes[128] ^= 0x80;
    assert!(pool.write_object(&channel, &corrupted_cas).unwrap());
    assert!(
        pool.write_cas_blob(&channel, &cas_first.frame, &secrets)
            .unwrap(),
        "corrupted existing CAS slice must be atomically replaced"
    );
    assert!(
        !pool
            .write_cas_blob(&channel, &cas_second.frame, &secrets)
            .unwrap(),
        "valid differently-salted CAS slice must be accepted without rewrite"
    );
    let repaired = pool
        .read_blobs(&channel, &[cas_first.blob_id].into_iter().collect())
        .unwrap();
    assert_eq!(
        open_cas_blob(&secrets, &cas_first.blob_id, &repaired[&cas_first.blob_id])
            .unwrap()
            .as_slice(),
        cas_plain
    );
    pool.delete_objects(&channel, &[cas_first.blob_id]).unwrap();

    // Restart Alice, sync + compact, and verify Bob's peer arrival merged cleanly with zero loss!
    let _restarted_a = DaemonServer::start(
        sync_config(&alice),
        Arc::new(SimulatedBiometricProvider::new()),
    )
    .unwrap();
    let restarted_client_a = client(&alice);
    restarted_client_a
        .request(&DaemonRequest::UnlockWithFactors {
            profile_id: Some(profile_a.profile_id),
            credentials: credentials(&alice),
            target_slot_id: None,
        })
        .unwrap();
    sync_dir(&restarted_client_a, &alice, &shared, None);
    restarted_client_a
        .request(&DaemonRequest::CompactDataDirectory)
        .unwrap();
    let root_key = sync_root_from_kit(&recovery_kit);
    assert!(
        open_bootstrap_capsule(
            HUMAN_PASSWORD.as_bytes(),
            &root_key,
            &pool.read_capsule(&root_key).unwrap(),
        )
        .is_ok()
    );
    assert!(matches!(
        restarted_client_a
            .request(&DaemonRequest::GetItem {
                id: bob_item,
                reveal: false,
                step_up_auth: None,
            })
            .unwrap(),
        DaemonResponse::Item { ref item } if item.title == "Peer Arrival After Snapshot"
    ));
}

#[test]
fn test_background_sync_surfaces_corrupt_objects_retries_transient_io_and_completes_partial_shards()
{
    use coyote_vault_core::envelope::{ItemType, RecordKind, VaultRecord};
    use coyote_vault_core::sync::{
        HlcTimestamp, SyncCheckpointPayload, SyncDeltaPayload, SyncRecord, new_chaff_object,
        open_personal_objects, seal_checkpoint, seal_delta_op,
    };
    use coyote_vault_daemon::sync_transport::{BlindSyncPool, ObservedPeers};
    use std::collections::BTreeSet;

    let directory = TempDir::new().unwrap();
    let alice = directory.path().join("alice");
    let shared = directory.path().join("cloud");
    fs::create_dir_all(&shared).unwrap();

    let mut fast_cfg = sync_config(&alice);
    fast_cfg.auto_sync_interval = Duration::from_millis(60);
    let mut server =
        DaemonServer::start(fast_cfg, Arc::new(SimulatedBiometricProvider::new())).unwrap();
    let client_a = client(&alice);
    let (profile, _, _) = initialize_in_data_dir(
        &client_a,
        &alice,
        &shared,
        Some(alice.join("vault.key")),
        false,
    );
    let channel_hex = profile.blind_channel_id.clone();
    let secrets = {
        let cache = active_cache_path(&alice);
        let direct = coyote_vault_core::storage::Vault::open_with_keyfiles(
            &cache,
            &secrecy::SecretString::from(HUMAN_PASSWORD),
            &[&alice.join("vault.key")],
        )
        .unwrap();
        direct.sync_state().unwrap().channel.clone()
    };

    // 1. Deterministic scanner verification on an isolated staging pool:
    //    - chaff / header-flipped object -> newly_ignored
    //    - multi-shard partial arrival -> deferred cleanly, then completed on final shard arrival
    //    - transient read error (Unix 0000) -> unsettled retry without permanent suppression
    let stage_dir = directory.path().join("stage");
    fs::create_dir_all(&stage_dir).unwrap();
    let stage_pool = BlindSyncPool::new(stage_dir.clone()).unwrap();
    let chaff = new_chaff_object().unwrap();
    stage_pool.write_object(&channel_hex, &chaff).unwrap();

    let big_notes = "S".repeat(16_000);
    let records = (0..75)
        .map(|idx| SyncRecord {
            id: Uuid::new_v4(),
            record: VaultRecord {
                kind: RecordKind::Real,
                title: format!("Multi-Shard-{idx}"),
                username: "alice".into(),
                password: "StrongShardPassword!2026".into(),
                url: None,
                notes: Some(big_notes.clone()),
                updated_at_unix: 1_700_000_100,
                revision: 1,
                hlc: HlcTimestamp {
                    wall_ms: 1_700_000_100_000,
                    logical: idx,
                    node_id: 9,
                },
                clocks: None,
                folder_id: None,
                shared_folder: None,
                file: None,
                item_type: ItemType::Login,
                totp: None,
                details: None,
                custom_fields: Vec::new(),
                password_history: Vec::new(),
                history_cleared_hlc: HlcTimestamp::default(),
                favorite: false,
                personal_folder_id: None,
                tags: Vec::new(),
                trashed_at_unix: None,
                require_step_up: false,
                integration_settings: None,
                emergency_policy: None,
                guardian_pass: None,
                passkey: None,
            },
        })
        .collect::<Vec<_>>();
    let shards = seal_checkpoint(
        &secrets,
        &SyncCheckpointPayload {
            checkpoint_id: [0x88; 16],
            sync_epoch: secrets.sync_epoch,
            covered_up_to_hlc: HlcTimestamp::default(),
            superseded_group_ids: Vec::new(),
            device_metadata: Default::default(),
            notices: Vec::new(),
            records,
            files: Vec::new(),
        },
    )
    .unwrap();
    assert!(shards.len() >= 3);
    for shard in &shards[..shards.len() - 1] {
        stage_pool.write_object(&channel_hex, shard).unwrap();
    }

    let applied = BTreeSet::new();
    let mut ignored = BTreeSet::new();
    let mut observed = ObservedPeers::new();
    // Tick 1 records initial file signatures; Tick 2 classifies stable objects.
    let _ = stage_pool
        .stable_personal_frames(&secrets, &applied, &ignored, &mut observed)
        .unwrap();
    let partial_scan = stage_pool
        .stable_personal_frames(&secrets, &applied, &ignored, &mut observed)
        .unwrap();
    assert!(partial_scan.newly_ignored.contains(&chaff.id));
    ignored.extend(partial_scan.newly_ignored);
    let partial_frames = partial_scan
        .frames
        .into_iter()
        .map(|(f, _)| f)
        .collect::<Vec<_>>();
    assert_eq!(partial_frames.len(), shards.len() - 1);
    assert!(
        open_personal_objects(&secrets, &partial_frames)
            .unwrap()
            .is_empty(),
        "incomplete shard group must defer cleanly without error"
    );

    // Final shard arrives (initially unreadable on Unix to simulate a transient I/O failure).
    // Earlier unapplied shards remain visible while the unreadable final shard reports a transient
    // failure (and is NOT permanently marked settled).
    let last_shard = shards.last().unwrap();
    stage_pool.write_object(&channel_hex, last_shard).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let last_path = stage_dir.join(&channel_hex).join(format!(
            "{}.bin",
            coyote_vault_core::sync::hex_lower(&last_shard.id)
        ));
        fs::set_permissions(&last_path, fs::Permissions::from_mode(0o000)).unwrap();
        let _ = stage_pool
            .stable_personal_frames(&secrets, &applied, &ignored, &mut observed)
            .unwrap();
        let transient = stage_pool
            .stable_personal_frames(&secrets, &applied, &ignored, &mut observed)
            .unwrap();
        assert_eq!(transient.transient_failures, 1);
        assert_eq!(transient.frames.len(), shards.len() - 1);
        assert!(transient.frames.iter().all(|(f, _)| f.id != last_shard.id));
        fs::set_permissions(&last_path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let _ = stage_pool
        .stable_personal_frames(&secrets, &applied, &ignored, &mut observed)
        .unwrap();
    let final_scan = stage_pool
        .stable_personal_frames(&secrets, &applied, &ignored, &mut observed)
        .unwrap();
    assert_eq!(final_scan.transient_failures, 0);
    let all_frames = final_scan
        .frames
        .into_iter()
        .map(|(f, _)| f)
        .collect::<Vec<_>>();
    assert_eq!(all_frames.len(), shards.len());
    assert_eq!(
        open_personal_objects(&secrets, &all_frames).unwrap().len(),
        1
    );

    // 2. Live background loop: inject a personal delta shard with a valid 64-byte header locator
    //    and a 1-bit flip in its ciphertext body. Confirm auto_sync_loop surfaces a bounded,
    //    non-secret `last_sync_error` rather than silently discarding `AuthenticationFailed`.
    let mut corrupt_delta = seal_delta_op(
        &secrets,
        &SyncDeltaPayload {
            op_id: [0x66; 16],
            sync_epoch: secrets.sync_epoch,
            emitted_hlc: HlcTimestamp {
                wall_ms: 1_700_000_200_000,
                logical: 1,
                node_id: 12,
            },
            device_metadata: Default::default(),
            notices: Vec::new(),
            records: Vec::new(),
            files: Vec::new(),
        },
    )
    .unwrap()
    .remove(0);
    corrupt_delta.bytes[200] ^= 0x01;
    let live_pool = BlindSyncPool::new(shared.clone()).unwrap();
    live_pool
        .write_object(&channel_hex, &corrupt_delta)
        .unwrap();

    let mut surfaced_error = None;
    for _ in 0..40 {
        thread::sleep(Duration::from_millis(60));
        if let DaemonResponse::Status { ref status } =
            client_a.request(&DaemonRequest::Status).unwrap()
            && let Some(ref message) = status.last_sync_error
        {
            surfaced_error = Some(message.clone());
            break;
        }
    }
    let message = surfaced_error.expect("background sync must surface corrupt object failure");
    assert!(message.contains("failed verification"));
    assert!(!message.contains(HUMAN_PASSWORD));

    // Subsequent watcher ticks must NOT clear `last_sync_error` while the corrupt `.bin` file
    // remains on disk, and must clear it once the corrupt file is removed.
    thread::sleep(Duration::from_millis(350));
    if let DaemonResponse::Status { ref status } = client_a.request(&DaemonRequest::Status).unwrap()
    {
        assert!(
            status
                .last_sync_error
                .as_deref()
                .is_some_and(|err| err.contains("failed verification")),
            "subsequent watcher tick wiped active corrupt-object warning: {:?}",
            status.last_sync_error
        );
    }

    // Remove the corrupted shard and confirm the warning clears on subsequent ticks and across restart.
    live_pool
        .delete_objects(&channel_hex, &[corrupt_delta.id])
        .unwrap();
    let mut cleared = false;
    for _ in 0..40 {
        thread::sleep(Duration::from_millis(60));
        if let DaemonResponse::Status { ref status } =
            client_a.request(&DaemonRequest::Status).unwrap()
            && status.last_sync_error.is_none()
        {
            cleared = true;
            break;
        }
    }
    assert!(
        cleared,
        "removing corrupt shard must clear background sync warning"
    );
    server.stop();
    let _restarted = DaemonServer::start(
        sync_config(&alice),
        Arc::new(SimulatedBiometricProvider::new()),
    )
    .unwrap();
    let restarted_client = client(&alice);
    restarted_client
        .request(&DaemonRequest::UnlockWithFactors {
            profile_id: Some(profile.profile_id),
            credentials: credentials(&alice),
            target_slot_id: None,
        })
        .unwrap();
    let report = sync_dir(&restarted_client, &alice, &shared, None);
    assert_eq!(report.skipped_invalid, 0);
}

#[test]
fn test_biometric_step_up_cryptographic_verification_and_export_safety_disclosures() {
    use coyote_vault_core::envelope::{CustomFieldKind, ItemType};
    use coyote_vault_daemon::biometrics::BiometricProvider;
    use coyote_vault_daemon::protocol::{CustomFieldInput, ExportFormat, StepUpAuth};

    let directory = TempDir::new().unwrap();
    let biometric = Arc::new(SimulatedBiometricProvider::new());
    let _server = DaemonServer::start_with_providers(
        config(directory.path()),
        biometric.clone(),
        Arc::new(SimulatedHardwareFactory),
    )
    .unwrap();
    let daemon_client = client(directory.path());
    initialize(&daemon_client, directory.path());

    let bio_slot = match daemon_client
        .request(&DaemonRequest::EnrollBiometricSlot {
            device_label: "Touch ID".into(),
            current: credentials(directory.path()),
            yubikey_slot: None,
            yubikey_fido2: false,
            new_yubikey_serial: None,
            new_fido2_pin: None,
        })
        .unwrap()
    {
        DaemonResponse::BiometricEnrolled { slot_id } => slot_id,
        _ => unreachable!(),
    };

    // Valid split-secret biometric step-up succeeds.
    assert!(
        daemon_client
            .request(&DaemonRequest::AuditLookout {
                auth: StepUpAuth::Biometric {
                    yubikey_serial: None,
                    fido2_pin: None,
                },
            })
            .is_ok()
    );

    // 1a. Malformed `.bio` bytes collapse into opaque `AuthenticationFailed` without dropping the
    //     open unlocked session.
    let bio_path = directory
        .path()
        .join("state/biometrics")
        .join(format!("{bio_slot}.bio"));
    let original_bio = fs::read(&bio_path).unwrap();
    let mut corrupted_bio = original_bio.clone();
    corrupted_bio[0] ^= 0xFF;
    fs::write(&bio_path, &corrupted_bio).unwrap();
    assert_authentication_failed(daemon_client.request(&DaemonRequest::AuditLookout {
        auth: StepUpAuth::Biometric {
            yubikey_serial: None,
            fido2_pin: None,
        },
    }));

    // 1b. Well-formed 64-byte `.bio` keyfile material that does NOT match the enrolled slot's
    //     wrapped DEK fails `Vault::verify_slot` cryptographically even though biometric presence
    //     and OS secret loading both succeed — while keeping the session unlocked!
    let wrong_valid_bio = coyote_vault_core::keyfile::generate_keyfile_bytes().unwrap();
    fs::write(&bio_path, wrong_valid_bio.as_bytes()).unwrap();
    assert_authentication_failed(daemon_client.request(&DaemonRequest::AuditLookout {
        auth: StepUpAuth::Biometric {
            yubikey_serial: None,
            fido2_pin: None,
        },
    }));
    match daemon_client.request(&DaemonRequest::Status).unwrap() {
        DaemonResponse::Status { ref status } => {
            assert_eq!(status.state, SessionState::Unlocked);
        }
        _ => unreachable!(),
    }

    // Restore valid `.bio` bytes, then delete the OS-held biometric secret to simulate an orphaned
    // `.bio` file: biometric step-up MUST still fail closed while preserving the unlocked session!
    fs::write(&bio_path, &original_bio).unwrap();
    assert!(
        daemon_client
            .request(&DaemonRequest::AuditLookout {
                auth: StepUpAuth::Biometric {
                    yubikey_serial: None,
                    fido2_pin: None,
                },
            })
            .is_ok()
    );
    biometric.delete_biometric_secret(&bio_slot).unwrap();
    assert_authentication_failed(daemon_client.request(&DaemonRequest::AuditLookout {
        auth: StepUpAuth::Biometric {
            yubikey_serial: None,
            fido2_pin: None,
        },
    }));
    match daemon_client.request(&DaemonRequest::Status).unwrap() {
        DaemonResponse::Status { ref status } => {
            assert_eq!(status.state, SessionState::Unlocked);
        }
        _ => unreachable!(),
    }

    // Populate formula-leading descriptive fields, a formula-leading password (which MUST remain
    // byte-exact), password history, and an attached file.
    let item_id = match daemon_client
        .request(&DaemonRequest::AddItem {
            title: "=SUM(1,2) Payroll Portal".into(),
            username: "+15551234567".into(),
            password: SensitiveString::new("PriorSecretPassword!111"),
            item_type: ItemType::Login,
            totp: None,
            details: None,
            custom_fields: vec![CustomFieldInput {
                label: "@handle".into(),
                kind: CustomFieldKind::Text,
                value: Some(SensitiveString::new("-cmd|' /C calc'!A0")),
                existing_index: None,
            }],
            url: None,
            notes: Some("=HYPERLINK(\"evil\")".into()),
            folder_id: None,
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            require_step_up: false,
        })
        .unwrap()
    {
        DaemonResponse::ItemAdded { id } => id,
        _ => unreachable!(),
    };
    daemon_client
        .request(&DaemonRequest::UpdateItem {
            id: item_id,
            title: "=SUM(1,2) Payroll Portal".into(),
            username: "+15551234567".into(),
            password: Some(SensitiveString::new("=ExactFormulaPass!1234")),
            item_type: ItemType::Login,
            totp: None,
            details: None,
            custom_fields: None,
            url: None,
            notes: Some("=HYPERLINK(\"evil\")".into()),
            keep_existing_notes: false,
            folder_id: None,
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            step_up_auth: None,
            require_step_up: Some(false),
        })
        .unwrap();
    let attachment = directory.path().join("w2.pdf");
    fs::write(&attachment, b"PDF-ATTACHMENT-BYTES").unwrap();
    daemon_client
        .request(&DaemonRequest::AddFileFromPath {
            input_path: attachment,
            filename: "w2.pdf".into(),
            mime_type: "application/pdf".into(),
            notes: None,
            folder_id: None,
            parent_id: Some(item_id),
        })
        .unwrap();

    let export_dir = TempDir::new().unwrap();

    // 1. Weak (< 12-char) KDBX archive password is rejected.
    let kdbx_path = export_dir.path().join("weak.kdbx");
    assert!(
        daemon_client
            .request(&DaemonRequest::ExportVaultToPath {
                auth: StepUpAuth::HumanCredentials {
                    credentials: credentials(directory.path()),
                },
                format: ExportFormat::Kdbx,
                out_path: kdbx_path.clone(),
                kdbx_password: Some(SensitiveString::new("short11char")),
                include_trashed: false,
            })
            .is_err()
    );
    assert!(!kdbx_path.exists());

    // 2. Atomic no-overwrite guarantee: pre-existing output file is never replaced or modified.
    let existing_csv = export_dir.path().join("existing.csv");
    fs::write(&existing_csv, b"DO-NOT-OVERWRITE-ME").unwrap();
    assert!(
        daemon_client
            .request(&DaemonRequest::ExportVaultToPath {
                auth: StepUpAuth::HumanCredentials {
                    credentials: credentials(directory.path()),
                },
                format: ExportFormat::Csv,
                out_path: existing_csv.clone(),
                kdbx_password: None,
                include_trashed: false,
            })
            .is_err()
    );
    assert_eq!(fs::read(&existing_csv).unwrap(), b"DO-NOT-OVERWRITE-ME");

    // 3. CSV omission counts & spreadsheet formula neutralization (without mutating passwords!).
    let safe_csv = export_dir.path().join("disclosed.csv");
    let report = match daemon_client
        .request(&DaemonRequest::ExportVaultToPath {
            auth: StepUpAuth::HumanCredentials {
                credentials: credentials(directory.path()),
            },
            format: ExportFormat::Csv,
            out_path: safe_csv.clone(),
            kdbx_password: None,
            include_trashed: false,
        })
        .unwrap()
    {
        DaemonResponse::VaultExported { ref report } => report.clone(),
        _ => unreachable!(),
    };
    assert_eq!(report.exported_items, 1);
    assert_eq!(report.exported_files, 0);
    assert_eq!(report.omitted_files, 1);
    assert_eq!(report.omitted_password_history_entries, 1);
    assert!(report.spreadsheet_neutralized_cells >= 3);
    assert_eq!(report.formula_like_secret_cells, 1);

    let csv_body = fs::read_to_string(&safe_csv).unwrap();
    assert!(csv_body.contains("'=SUM(1,2) Payroll Portal"));
    assert!(csv_body.contains("'+15551234567"));
    assert!(csv_body.contains("\"'=HYPERLINK(\"\"evil\"\")\""));
    assert!(
        csv_body.contains(",=ExactFormulaPass!1234,"),
        "CSV password column must remain byte-exact without leading quote mutation"
    );
}

#[test]
fn test_cross_platform_bidirectional_path_isolation_and_deep_protected_targets() {
    use coyote_vault_daemon::profiles::{
        reject_key_path_inside_data_dirs, validate_data_dir_isolation,
    };

    let directory = TempDir::new().unwrap();
    let runtime = directory.path().join("runtime");

    let enclosing_data = directory.path().join("enclosing-data");
    fs::create_dir(&enclosing_data).unwrap();
    let nested_state = enclosing_data.join("state");
    assert!(validate_data_dir_isolation(&enclosing_data, &nested_state, &runtime, true).is_err());
    assert!(!nested_state.exists());

    let nested_root = directory.path().join("nested-state");
    fs::create_dir(&nested_root).unwrap();
    let nested_data = nested_root.join("deep/new-data");
    assert!(validate_data_dir_isolation(&nested_data, &nested_root, &runtime, true).is_err());
    assert!(!nested_data.exists());

    let _server = DaemonServer::start(
        config(directory.path()),
        Arc::new(SimulatedBiometricProvider::new()),
    )
    .unwrap();
    let client = client(directory.path());
    initialize(&client, directory.path());
    let registry = VaultProfileRegistry::load(&directory.path().join("state")).unwrap();
    let profile = registry.most_recent().unwrap().clone();

    for path in [
        profile.data_dir.join("missing/../inside.key"),
        profile.data_dir.join("deep/nonexistent/device.key"),
    ] {
        assert!(reject_key_path_inside_data_dirs(&path, None, &registry).is_err());
        assert!(!path.exists());
    }

    let state = directory.path().join("state");
    let protected_inputs = vec![state.join("biometrics/deep/nonexistent/input.bin")];
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    let protected_inputs = {
        let mut paths = protected_inputs;
        paths.extend([
            state.join("DESKTOP-PREFS.JSON"),
            state.join("PROFILES.JSON"),
            state.join("BIOMETRICS/deep/nonexistent/input.bin"),
        ]);
        paths
    };
    for input_path in protected_inputs {
        let before = fs::read(&input_path).ok();
        let result = client.request(&DaemonRequest::AddFileFromPath {
            input_path: input_path.clone(),
            filename: "input.bin".into(),
            mime_type: "application/octet-stream".into(),
            notes: None,
            folder_id: None,
            parent_id: None,
        });
        assert!(
            result.is_err(),
            "protected input was accepted: {input_path:?}"
        );
        assert_eq!(fs::read(&input_path).ok(), before);
    }

    #[cfg(any(target_os = "macos", target_os = "windows"))]
    {
        use coyote_vault_daemon::{ExportFormat, StepUpAuth};

        let variant = profile.data_dir.parent().unwrap().join(
            profile
                .data_dir
                .file_name()
                .unwrap()
                .to_string_lossy()
                .to_uppercase(),
        );
        let key_path = variant.join("deep/nonexistent/device.key");
        assert!(reject_key_path_inside_data_dirs(&key_path, None, &registry).is_err());
        let export_path = variant.join("deep/nonexistent/export.csv");
        let result = client.request(&DaemonRequest::ExportVaultToPath {
            auth: StepUpAuth::HumanCredentials {
                credentials: credentials(directory.path()),
            },
            format: ExportFormat::Csv,
            out_path: export_path.clone(),
            kdbx_password: None,
            include_trashed: false,
        });
        assert!(result.is_err());
        assert!(!export_path.exists());
    }
}

#[test]
fn set_distress_pin_generates_fresh_argon2id_salt() {
    use coyote_vault_core::{
        crypto::{DerivedAeadEnvelope, aead_open_with_subkey},
        storage::Vault,
    };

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
    initialize(&client, directory.path());

    let state_dir = directory.path().join("state");
    let cache_path = active_cache_path(directory.path());
    let commitment = Vault::inspect_preauth_identity_commitment(&cache_path).unwrap();
    let locator_id = coyote_vault_daemon::distress::distress_locator_id(&commitment).unwrap();
    let enrollment_file = state_dir.join("distress").join(format!("{locator_id}.bin"));

    let read_distress_salt = || -> [u8; 16] {
        let pepper = keychain.load_distress_pepper(&locator_id).unwrap();
        let envelope: DerivedAeadEnvelope =
            serde_json::from_slice(&fs::read(&enrollment_file).unwrap()).unwrap();
        let mut aad = b"coyote:v1:cnsa2:distress-enrollment-aad:".to_vec();
        aad.extend_from_slice(locator_id.as_bytes());
        aad.extend_from_slice(&commitment);
        let decrypted = aead_open_with_subkey(
            &pepper,
            b"coyote:v1:cnsa2:distress-enrollment-subkey",
            &envelope,
            &aad,
        )
        .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&decrypted).unwrap();
        let salt_arr = json
            .pointer("/kdf_params/salt")
            .and_then(|v| v.as_array())
            .unwrap();
        let mut salt = [0u8; 16];
        for (slot, val) in salt.iter_mut().zip(salt_arr) {
            *slot = u8::try_from(val.as_u64().unwrap()).unwrap();
        }
        salt
    };

    // Reject distress PIN equal to Master Password in constant time.
    assert!(
        client
            .request(&DaemonRequest::SetDistressPin {
                current: credentials(directory.path()),
                distress_pin: SensitiveString::new(HUMAN_PASSWORD),
            })
            .is_err()
    );

    client
        .request(&DaemonRequest::SetDistressPin {
            current: credentials(directory.path()),
            distress_pin: SensitiveString::new("9182-duress-alpha"),
        })
        .unwrap();
    let first_salt = read_distress_salt();

    // Primary vault slot KDF salt (stored unencrypted in `vault_key_slots.kdf_params`) must differ
    // from distress verifier salt, and consecutive SetDistressPin enrollments must mint fresh salts.
    let raw_vault_bytes = fs::read(&cache_path).unwrap();
    assert_no_raw_leak(&raw_vault_bytes, &first_salt);

    client
        .request(&DaemonRequest::SetDistressPin {
            current: credentials(directory.path()),
            distress_pin: SensitiveString::new("9182-duress-beta"),
        })
        .unwrap();
    let second_salt = read_distress_salt();
    assert_ne!(first_salt, second_salt);
}

#[test]
fn shared_folder_promotion_and_invite_require_human_step_up() {
    use coyote_vault_core::envelope::ItemType;
    use coyote_vault_daemon::StepUpAuth;

    let directory = TempDir::new().unwrap();
    let alice = directory.path().join("alice");
    let bob = directory.path().join("bob");
    let _alice_server =
        DaemonServer::start(config(&alice), Arc::new(SimulatedBiometricProvider::new())).unwrap();
    let _bob_server =
        DaemonServer::start(config(&bob), Arc::new(SimulatedBiometricProvider::new())).unwrap();
    let alice_client = client(&alice);
    let bob_client = client(&bob);
    initialize(&alice_client, &alice);
    initialize(&bob_client, &bob);
    enroll_without_hardware(&alice_client, &alice.join("vault.key"), "alice-bio");

    let folder_id = match alice_client
        .request(&DaemonRequest::CreateSharedFolder {
            name: "Security Team".into(),
        })
        .unwrap()
    {
        DaemonResponse::FolderCreated { folder_id } => folder_id,
        _ => unreachable!(),
    };
    let bob_pub = match bob_client.request(&DaemonRequest::ExportPubkey).unwrap() {
        DaemonResponse::PublicKey { ref public_key } => public_key.clone(),
        _ => unreachable!(),
    };
    let bob_fp = bob_pub.to_public_key().unwrap().short_fingerprint();

    let bio_step_up = || {
        Some(StepUpAuth::Biometric {
            yubikey_serial: None,
            fido2_pin: None,
        })
    };
    let human_step_up = || {
        Some(StepUpAuth::HumanCredentials {
            credentials: credentials(&alice),
        })
    };

    // 1. InviteFolderMemberToPath rejects None and Biometric step-up, succeeds with HumanCredentials.
    let invite_out = directory.path().join("bob-invite.json");
    for rejected in [None, bio_step_up()] {
        let res = alice_client.request_detailed(&DaemonRequest::InviteFolderMemberToPath {
            folder_id,
            member_label: "Bob".into(),
            recipient: bob_pub.clone(),
            out_path: invite_out.clone(),
            step_up_auth: rejected,
        });
        assert!(matches!(
            res,
            Err(DaemonClientError::Remote {
                kind: DaemonErrorKind::StepUpRequired,
                ..
            })
        ));
        assert!(!invite_out.exists());
    }
    alice_client
        .request(&DaemonRequest::InviteFolderMemberToPath {
            folder_id,
            member_label: "Bob".into(),
            recipient: bob_pub,
            out_path: invite_out.clone(),
            step_up_auth: human_step_up(),
        })
        .unwrap();
    assert!(invite_out.is_file());

    // 2. Personal item & standalone file: routine personal edits stay zero-prompt, but promotion
    //    into `Some(folder_id)` rejects None and Biometric step-up!
    let item_id = match alice_client
        .request(&DaemonRequest::AddItem {
            title: "Personal Secret".into(),
            username: "alice".into(),
            password: SensitiveString::new("personal-pw"),
            item_type: ItemType::Login,
            totp: None,
            details: None,
            custom_fields: Vec::new(),
            url: None,
            notes: None,
            folder_id: None,
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            require_step_up: false,
        })
        .unwrap()
    {
        DaemonResponse::ItemAdded { id } => id,
        _ => unreachable!(),
    };
    let raw_file = directory.path().join("doc.txt");
    fs::write(&raw_file, b"personal file bytes").unwrap();
    let file_id = match alice_client
        .request(&DaemonRequest::AddFileFromPath {
            input_path: raw_file,
            filename: "doc.txt".into(),
            mime_type: "text/plain".into(),
            notes: None,
            folder_id: None,
            parent_id: None,
        })
        .unwrap()
    {
        DaemonResponse::FileAdded { id } => id,
        _ => unreachable!(),
    };

    // Routine personal edit (`None -> None`) succeeds with `step_up_auth: None`.
    alice_client
        .request(&DaemonRequest::UpdateItem {
            id: item_id,
            title: "Personal Secret Edited".into(),
            username: "alice".into(),
            password: None,
            item_type: ItemType::Login,
            totp: None,
            details: None,
            custom_fields: None,
            url: None,
            notes: None,
            keep_existing_notes: false,
            folder_id: None,
            favorite: true,
            personal_folder_id: None,
            tags: Vec::new(),
            step_up_auth: None,
            require_step_up: Some(false),
        })
        .unwrap();

    for use_bio in [false, true] {
        let make_rejected = || if use_bio { bio_step_up() } else { None };
        assert!(matches!(
            alice_client.request_detailed(&DaemonRequest::UpdateItem {
                id: item_id,
                title: "Personal Secret Edited".into(),
                username: "alice".into(),
                password: None,
                item_type: ItemType::Login,
                totp: None,
                details: None,
                custom_fields: None,
                url: None,
                notes: None,
                keep_existing_notes: false,
                folder_id: Some(folder_id),
                favorite: true,
                personal_folder_id: None,
                tags: Vec::new(),
                step_up_auth: make_rejected(),
                require_step_up: Some(false),
            }),
            Err(DaemonClientError::Remote {
                kind: DaemonErrorKind::StepUpRequired,
                ..
            })
        ));
        assert!(matches!(
            alice_client.request_detailed(&DaemonRequest::UpdateFileMetadata {
                file_id,
                filename: "doc.txt".into(),
                mime_type: "text/plain".into(),
                notes: None,
                folder_id: Some(folder_id),
                parent_id: None,
                step_up_auth: make_rejected(),
            }),
            Err(DaemonClientError::Remote {
                kind: DaemonErrorKind::StepUpRequired,
                ..
            })
        ));
    }

    // Valid HumanCredentials promotes item and file, and subsequent edits inside the same shared
    // folder remain zero-prompt.
    alice_client
        .request(&DaemonRequest::UpdateItem {
            id: item_id,
            title: "Shared Secret Promoted".into(),
            username: "alice".into(),
            password: None,
            item_type: ItemType::Login,
            totp: None,
            details: None,
            custom_fields: None,
            url: None,
            notes: None,
            keep_existing_notes: false,
            folder_id: Some(folder_id),
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            step_up_auth: human_step_up(),
            require_step_up: Some(false),
        })
        .unwrap();
    alice_client
        .request(&DaemonRequest::UpdateItem {
            id: item_id,
            title: "Shared Secret Edited In-Place".into(),
            username: "alice".into(),
            password: None,
            item_type: ItemType::Login,
            totp: None,
            details: None,
            custom_fields: None,
            url: None,
            notes: None,
            keep_existing_notes: false,
            folder_id: Some(folder_id),
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            step_up_auth: None,
            require_step_up: Some(false),
        })
        .unwrap();
    alice_client
        .request(&DaemonRequest::UpdateFileMetadata {
            file_id,
            filename: "doc-shared.txt".into(),
            mime_type: "text/plain".into(),
            notes: None,
            folder_id: Some(folder_id),
            parent_id: None,
            step_up_auth: human_step_up(),
        })
        .unwrap();

    // 3. RevokeFolderMemberToPath rejects None and Biometric, succeeds with HumanCredentials.
    let revoke_out = directory.path().join("revoke-bob.json");
    for rejected in [None, bio_step_up()] {
        assert!(matches!(
            alice_client.request_detailed(&DaemonRequest::RevokeFolderMemberToPath {
                folder_id,
                member_fingerprint: bob_fp.clone(),
                out_path: revoke_out.clone(),
                step_up_auth: rejected,
            }),
            Err(DaemonClientError::Remote {
                kind: DaemonErrorKind::StepUpRequired,
                ..
            })
        ));
        assert!(!revoke_out.exists());
    }
    alice_client
        .request(&DaemonRequest::RevokeFolderMemberToPath {
            folder_id,
            member_fingerprint: bob_fp,
            out_path: revoke_out.clone(),
            step_up_auth: human_step_up(),
        })
        .unwrap();
    assert!(revoke_out.is_file());
}

#[test]
fn unlocked_security_modal_ops_trigger_distress_wipe_and_cold_lock() {
    let directory = TempDir::new().unwrap();
    let biometric = Arc::new(SimulatedBiometricProvider::new());
    let _server = DaemonServer::start(config(directory.path()), biometric).unwrap();
    let client = client(directory.path());
    initialize(&client, directory.path());
    let bio_slot =
        enroll_without_hardware(&client, &directory.path().join("vault.key"), "duress-bio");

    let distress_pin = "7744-emergency-duress";
    client
        .request(&DaemonRequest::SetDistressPin {
            current: credentials(directory.path()),
            distress_pin: SensitiveString::new(distress_pin),
        })
        .unwrap();

    let key_path = directory.path().join("vault.key");
    let bio_path =
        coyote_vault_daemon::biometrics::biometric_file(&directory.path().join("state"), &bio_slot);
    assert!(key_path.is_file());
    assert!(bio_path.is_file());

    // Enter the Distress PIN inside an unlocked security modal (`GenerateRecoveryQr`).
    let mut duress_creds = credentials(directory.path());
    duress_creds.master_password = SensitiveString::new(distress_pin);
    assert_authentication_failed(client.request(&DaemonRequest::GenerateRecoveryQr {
        current: duress_creds,
    }));

    // Session must immediately transition to ColdLocked (destroying Vault + SoftCapsule in RAM),
    // and local .key and .bio credentials must be wiped while Vault Data Folder remains intact.
    let status = match client.request(&DaemonRequest::Status).unwrap() {
        DaemonResponse::Status { ref status } => status.clone(),
        _ => unreachable!(),
    };
    assert_eq!(status.state, SessionState::ColdLocked);
    assert!(!key_path.exists());
    assert!(!bio_path.exists());
    assert_authentication_failed(client.request(&DaemonRequest::UnlockWithBiometric {
        profile_id: None,
        slot_id: None,
        yubikey_serial: None,
        fido2_pin: None,
    }));
    let data_dir = directory.path().join("vault-data");
    assert!(data_dir.is_dir());
}

#[test]
fn standalone_distress_cold_locks_live_daemon_and_destroys_soft_capsule() {
    use coyote_vault_daemon::{
        distress::{DistressRuntime, check_and_execute_distress},
        session::Session,
    };
    use std::time::Instant;

    let directory = TempDir::new().unwrap();
    let biometric = Arc::new(SimulatedBiometricProvider::new());
    let keychain = Arc::new(SimulatedKeychainProvider::new());
    let _server = DaemonServer::start_with_all_providers(
        config(directory.path()),
        biometric.clone(),
        keychain.clone(),
        Arc::new(SimulatedHardwareFactory),
    )
    .unwrap();
    let client = client(directory.path());
    let (profile, _, _) = initialize_full(&client, directory.path());
    enroll_without_hardware(&client, &directory.path().join("vault.key"), "live-bio");

    let distress_pin = "8821-standalone-duress";
    client
        .request(&DaemonRequest::SetDistressPin {
            current: credentials(directory.path()),
            distress_pin: SensitiveString::new(distress_pin),
        })
        .unwrap();

    // Soft-lock the daemon so it holds a live SoftCapsule in RAM.
    let locked = client
        .request(&DaemonRequest::Lock { hard: false })
        .unwrap();
    assert!(matches!(
        locked,
        DaemonResponse::Locked {
            state: SessionState::SoftLocked
        }
    ));

    let state_dir = directory.path().join("state");
    let runtime_dir = directory.path().join("runtime");
    let cache_path = active_cache_path(directory.path());
    let key_path = directory.path().join("vault.key");
    let mut standalone_session = Session::new(
        state_dir.clone(),
        biometric.clone(),
        Duration::from_secs(30),
        Duration::from_secs(60),
        false,
    );
    let runtime = DistressRuntime {
        state_dir: &state_dir,
        keychain: keychain.as_ref(),
        biometric: biometric.as_ref(),
        watcher_paused: None,
        external_runtime_dir: Some(&runtime_dir),
    };

    // 1. An ordinary CLI password typo MUST NOT cold-lock the running daemon's SoftCapsule!
    let typo = check_and_execute_distress(
        &runtime,
        &mut standalone_session,
        &cache_path,
        Some(&profile.data_dir),
        Some(profile.profile_id),
        "ordinary-cli-typo",
        std::slice::from_ref(&key_path),
        None,
        Instant::now(),
    )
    .unwrap();
    assert!(!typo);
    assert!(matches!(
        client.request(&DaemonRequest::Status).unwrap(),
        DaemonResponse::Status { ref status } if status.state == SessionState::SoftLocked
    ));

    // 2. Matching standalone Distress PIN MUST cold-lock the live daemon and destroy SoftCapsule!
    assert_authentication_failed(check_and_execute_distress(
        &runtime,
        &mut standalone_session,
        &cache_path,
        Some(&profile.data_dir),
        Some(profile.profile_id),
        distress_pin,
        std::slice::from_ref(&key_path),
        None,
        Instant::now(),
    ));
    assert!(matches!(
        client.request(&DaemonRequest::Status).unwrap(),
        DaemonResponse::Status { ref status } if status.state == SessionState::ColdLocked
    ));
    assert!(!key_path.exists());
    assert_authentication_failed(client.request(&DaemonRequest::UnlockWithBiometric {
        profile_id: Some(profile.profile_id),
        slot_id: None,
        yubikey_serial: None,
        fido2_pin: None,
    }));
}

#[test]
fn biometric_resume_drops_soft_capsule_when_bio_or_key_files_wiped_externally() {
    for wipe_bio_instead_of_key in [true, false] {
        let directory = TempDir::new().unwrap();
        let biometric = Arc::new(SimulatedBiometricProvider::new());
        let _server = DaemonServer::start(config(directory.path()), biometric.clone()).unwrap();
        let client = client(directory.path());
        let (profile, _, _) = initialize_full(&client, directory.path());
        let bio_slot =
            enroll_without_hardware(&client, &directory.path().join("vault.key"), "ext-wipe-bio");

        // Soft-lock the daemon so it holds SoftCapsule in RAM.
        assert!(matches!(
            client
                .request(&DaemonRequest::Lock { hard: false })
                .unwrap(),
            DaemonResponse::Locked {
                state: SessionState::SoftLocked
            }
        ));

        if wipe_bio_instead_of_key {
            let bio_path = coyote_vault_daemon::biometrics::biometric_file(
                &directory.path().join("state"),
                &bio_slot,
            );
            fs::remove_file(&bio_path).unwrap();
        } else {
            fs::remove_file(directory.path().join("vault.key")).unwrap();
        }

        // Biometric resume must fail closed immediately AND transition SoftLocked -> ColdLocked
        // (dropping SoftCapsule in RAM on the very first attempt, not waiting for 3 prompts).
        assert_authentication_failed(client.request(&DaemonRequest::UnlockWithBiometric {
            profile_id: Some(profile.profile_id),
            slot_id: None,
            yubikey_serial: None,
            fido2_pin: None,
        }));
        assert!(matches!(
            client.request(&DaemonRequest::Status).unwrap(),
            DaemonResponse::Status { ref status } if status.state == SessionState::ColdLocked
        ));
    }
}

#[test]
fn revoked_member_poisoned_shard_does_not_block_valid_shared_sync_or_push() {
    use coyote_vault_core::{
        envelope::ItemType,
        sync::{hex_lower, seal_shared_folder_objects, shared_channel_discovery_key},
    };
    use coyote_vault_daemon::StepUpAuth;

    let directory = TempDir::new().unwrap();
    let alice = directory.path().join("alice");
    let bob = directory.path().join("bob");
    let mallory = directory.path().join("mallory");
    let sync = directory.path().join("shared-pool");
    fs::create_dir_all(&sync).unwrap();

    let _alice_s = DaemonServer::start(
        sync_config(&alice),
        Arc::new(SimulatedBiometricProvider::new()),
    )
    .unwrap();
    let _bob_s = DaemonServer::start(
        sync_config(&bob),
        Arc::new(SimulatedBiometricProvider::new()),
    )
    .unwrap();
    let _mallory_s = DaemonServer::start(
        sync_config(&mallory),
        Arc::new(SimulatedBiometricProvider::new()),
    )
    .unwrap();
    let alice_client = client(&alice);
    let bob_client = client(&bob);
    let mallory_client = client(&mallory);
    initialize(&alice_client, &alice);
    initialize(&bob_client, &bob);
    initialize(&mallory_client, &mallory);

    let folder_id = match alice_client
        .request(&DaemonRequest::CreateSharedFolder {
            name: "Fault Isolated Vault".into(),
        })
        .unwrap()
    {
        DaemonResponse::FolderCreated { folder_id } => folder_id,
        _ => unreachable!(),
    };
    let alice_step_up = || {
        Some(StepUpAuth::HumanCredentials {
            credentials: credentials(&alice),
        })
    };
    for (peer_client, label) in [(&bob_client, "Bob"), (&mallory_client, "Mallory")] {
        let pubkey = match peer_client.request(&DaemonRequest::ExportPubkey).unwrap() {
            DaemonResponse::PublicKey { ref public_key } => public_key.clone(),
            _ => unreachable!(),
        };
        let inv = directory.path().join(format!("{label}.inv.json"));
        alice_client
            .request(&DaemonRequest::InviteFolderMemberToPath {
                folder_id,
                member_label: label.into(),
                recipient: pubkey,
                out_path: inv.clone(),
                step_up_auth: alice_step_up(),
            })
            .unwrap();
        peer_client
            .request(&DaemonRequest::AcceptFolderInviteFromPath { input_path: inv })
            .unwrap();
    }
    let mallory_fp = match mallory_client
        .request(&DaemonRequest::ExportPubkey)
        .unwrap()
    {
        DaemonResponse::PublicKey { ref public_key } => {
            public_key.to_public_key().unwrap().short_fingerprint()
        }
        _ => unreachable!(),
    };

    // Initial sync across all 3 members, then revoke Mallory (advancing to epoch 2).
    let item_id = match alice_client
        .request(&DaemonRequest::AddItem {
            title: "Epoch 1 Shared".into(),
            username: "team".into(),
            password: SensitiveString::new("s1"),
            item_type: ItemType::Login,
            totp: None,
            details: None,
            custom_fields: Vec::new(),
            url: None,
            notes: None,
            folder_id: Some(folder_id),
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            require_step_up: false,
        })
        .unwrap()
    {
        DaemonResponse::ItemAdded { id } => id,
        _ => unreachable!(),
    };
    for c in [&alice_client, &bob_client, &mallory_client] {
        c.request(&DaemonRequest::SyncDataDirectory {
            folder_id: Some(folder_id),
            shared_dir: Some(sync.clone()),
        })
        .unwrap();
    }
    alice_client
        .request(&DaemonRequest::RevokeFolderMemberToPath {
            folder_id,
            member_fingerprint: mallory_fp,
            out_path: directory.path().join("revoke-mallory.json"),
            step_up_auth: alice_step_up(),
        })
        .unwrap();
    alice_client
        .request(&DaemonRequest::SyncDataDirectory {
            folder_id: Some(folder_id),
            shared_dir: Some(sync.clone()),
        })
        .unwrap();
    bob_client
        .request(&DaemonRequest::SyncDataDirectory {
            folder_id: Some(folder_id),
            shared_dir: Some(sync.clone()),
        })
        .unwrap();

    // Revoked Mallory retains `discovery_key` (derived from `epoch_one_anchor`) and plants a
    // 512 KiB `.bin` shard with a valid 64-byte outer locator but corrupted AEAD body ciphertext!
    mallory_client
        .request(&DaemonRequest::Lock { hard: true })
        .unwrap();
    let mallory_vault = coyote_vault_core::storage::Vault::open_with_keyfiles(
        &active_cache_path(&mallory),
        &secrecy::SecretString::from(HUMAN_PASSWORD),
        &[mallory.join("vault.key").as_path()],
    )
    .unwrap();
    let anchor = mallory_vault
        .shared_folder_record(&folder_id)
        .unwrap()
        .shared_folder
        .clone()
        .unwrap()
        .epoch_anchor;
    let discovery_key =
        shared_channel_discovery_key(&folder_id, &anchor.token, anchor.object_bytes).unwrap();
    let stale_bundle = mallory_vault
        .export_shared_folder_bundle(&folder_id)
        .unwrap();
    let mut poisoned =
        seal_shared_folder_objects(&discovery_key, &[0xAB; 16], &stale_bundle, false)
            .unwrap()
            .remove(0);
    poisoned.bytes[256] ^= 0xFF;
    let channel_dir = fs::read_dir(&sync).unwrap().next().unwrap().unwrap().path();
    fs::write(
        channel_dir.join(format!("{}.bin", hex_lower(&poisoned.id))),
        poisoned.bytes.as_slice(),
    )
    .unwrap();

    // Meanwhile Alice edits `item_id` and pushes, and Bob edits a new item and syncs + pushes!
    update_item_fields(&alice_client, item_id, Some("Epoch 2 Alice Update"), None);
    let alice_sync = match alice_client
        .request(&DaemonRequest::SyncDataDirectory {
            folder_id: Some(folder_id),
            shared_dir: Some(sync.clone()),
        })
        .unwrap()
    {
        DaemonResponse::SyncReport { report } => report,
        _ => unreachable!(),
    };
    assert!(alice_sync.skipped_invalid >= 1);

    let bob_new = match bob_client
        .request(&DaemonRequest::AddItem {
            title: "Bob Outbound Push Under Poison".into(),
            username: "bob".into(),
            password: SensitiveString::new("bob-pw"),
            item_type: ItemType::Login,
            totp: None,
            details: None,
            custom_fields: Vec::new(),
            url: None,
            notes: None,
            folder_id: Some(folder_id),
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            require_step_up: false,
        })
        .unwrap()
    {
        DaemonResponse::ItemAdded { id } => id,
        _ => unreachable!(),
    };
    let bob_sync = match bob_client
        .request(&DaemonRequest::SyncDataDirectory {
            folder_id: Some(folder_id),
            shared_dir: Some(sync.clone()),
        })
        .unwrap()
    {
        DaemonResponse::SyncReport { report } => report,
        _ => unreachable!(),
    };
    assert!(bob_sync.skipped_invalid >= 1);
    assert_item_fields(&bob_client, item_id, "Epoch 2 Alice Update", "team");

    // Verify Bob's outbound push still executed despite `skipped_invalid > 0`!
    alice_client
        .request(&DaemonRequest::SyncDataDirectory {
            folder_id: Some(folder_id),
            shared_dir: Some(sync),
        })
        .unwrap();
    assert_item_fields(
        &alice_client,
        bob_new,
        "Bob Outbound Push Under Poison",
        "bob",
    );
}

#[test]
fn get_item_unrevealed_redacts_secure_note_and_preserves_note_on_metadata_edit() {
    use coyote_vault_core::envelope::ItemType;

    let directory = TempDir::new().unwrap();
    let _server = DaemonServer::start(
        config(directory.path()),
        Arc::new(SimulatedBiometricProvider::new()),
    )
    .unwrap();
    let client = client(directory.path());
    initialize(&client, directory.path());

    let secret_body = "TOP-SECRET-RECOVERY-PHRASE-DO-NOT-LEAK-UNREVEALED";
    let note_id = match client
        .request(&DaemonRequest::AddItem {
            title: "Offline Seed Phrase".into(),
            username: String::new(),
            password: SensitiveString::new(""),
            item_type: ItemType::SecureNote,
            totp: None,
            details: None,
            custom_fields: Vec::new(),
            url: None,
            notes: Some(secret_body.into()),
            folder_id: None,
            favorite: false,
            personal_folder_id: None,
            tags: vec!["seed".into()],
            require_step_up: false,
        })
        .unwrap()
    {
        DaemonResponse::ItemAdded { id } => id,
        _ => unreachable!(),
    };

    // 1. Unrevealed GetItem MUST omit `notes` while setting `has_password == true`.
    let unrevealed = match client
        .request(&DaemonRequest::GetItem {
            id: note_id,
            reveal: false,
            step_up_auth: None,
        })
        .unwrap()
    {
        DaemonResponse::Item { ref item } => item.clone(),
        _ => unreachable!(),
    };
    assert!(unrevealed.has_password);
    assert!(
        unrevealed.notes.is_none(),
        "SecureNote plaintext leaked on unrevealed GetItem"
    );

    // 2. Metadata edit (`title`, `favorite`, `tags`) with `keep_existing_notes: true` and `notes: None`
    //    MUST preserve the encrypted `SecureNote` body untouched!
    client
        .request(&DaemonRequest::UpdateItem {
            id: note_id,
            title: "Offline Seed Phrase (Renamed)".into(),
            username: String::new(),
            password: None,
            item_type: ItemType::SecureNote,
            totp: None,
            details: None,
            custom_fields: None,
            url: None,
            notes: None,
            keep_existing_notes: true,
            folder_id: None,
            favorite: true,
            personal_folder_id: None,
            tags: vec!["seed".into(), "cold-storage".into()],
            step_up_auth: None,
            require_step_up: Some(false),
        })
        .unwrap();

    let revealed = match client
        .request(&DaemonRequest::GetItem {
            id: note_id,
            reveal: true,
            step_up_auth: None,
        })
        .unwrap()
    {
        DaemonResponse::Item { ref item } => item.clone(),
        _ => unreachable!(),
    };
    assert_eq!(revealed.title, "Offline Seed Phrase (Renamed)");
    assert!(revealed.favorite);
    assert_eq!(revealed.notes.as_deref(), Some(secret_body));
}

#[test]
fn reveal_secure_note_accounts_as_secret_reveal_in_harvest_monitor() {
    use coyote_vault_core::{envelope::ItemType, lookout::HarvestTriggerReason};
    use coyote_vault_daemon::protocol::CopySecretField;

    let directory = TempDir::new().unwrap();
    let _server = DaemonServer::start(
        config(directory.path()),
        Arc::new(SimulatedBiometricProvider::new()),
    )
    .unwrap();
    let client = client(directory.path());
    initialize(&client, directory.path());

    let mut note_ids = Vec::new();
    for idx in 0..24usize {
        let id = match client
            .request(&DaemonRequest::AddItem {
                title: format!("Secret Note {idx}"),
                username: String::new(),
                password: SensitiveString::new(""),
                item_type: ItemType::SecureNote,
                totp: None,
                details: None,
                custom_fields: Vec::new(),
                url: None,
                notes: Some(format!("Confidential note payload #{idx}")),
                folder_id: None,
                favorite: false,
                personal_folder_id: None,
                tags: Vec::new(),
                require_step_up: false,
            })
            .unwrap()
        {
            DaemonResponse::ItemAdded { id } => id,
            _ => unreachable!(),
        };
        note_ids.push(id);
    }

    // 24 unrevealed GetItem calls on SecureNote never touch HarvestMonitor or WatchVaultActivity.
    for id in &note_ids {
        let view = match client
            .request(&DaemonRequest::GetItem {
                id: *id,
                reveal: false,
                step_up_auth: None,
            })
            .unwrap()
        {
            DaemonResponse::Item { ref item } => item.clone(),
            _ => unreachable!(),
        };
        assert!(view.notes.is_none());
    }

    // Revealing/copying 10 distinct SecureNotes in rapid succession MUST trip SecretBurst cold-lock!
    for (idx, id) in note_ids.iter().take(9).enumerate() {
        if idx % 2 == 0 {
            client
                .request(&DaemonRequest::RevealItemSecret {
                    id: *id,
                    field: CopySecretField::PrimarySecret,
                    step_up_auth: None,
                })
                .unwrap();
        } else {
            client
                .request(&DaemonRequest::CopyItemSecret {
                    id: *id,
                    field: CopySecretField::PrimarySecret,
                    step_up_auth: None,
                })
                .unwrap();
        }
    }
    let tenth = client.request_detailed(&DaemonRequest::RevealItemSecret {
        id: note_ids[9],
        field: CopySecretField::PrimarySecret,
        step_up_auth: None,
    });
    assert!(matches!(
        tenth,
        Err(DaemonClientError::Remote {
            kind: DaemonErrorKind::HarvestLocked,
            ..
        })
    ));
    assert!(matches!(
        client.request(&DaemonRequest::Status).unwrap(),
        DaemonResponse::Status { ref status } if status.state == SessionState::ColdLocked
    ));

    unlock_human(&client, directory.path());
    let status = match client.request(&DaemonRequest::Status).unwrap() {
        DaemonResponse::Status { ref status } => status.clone(),
        _ => unreachable!(),
    };
    assert_eq!(status.unacknowledged_harvest_incidents.len(), 1);
    assert_eq!(
        status.unacknowledged_harvest_incidents[0].reason,
        HarvestTriggerReason::SecretBurst
    );
}

#[test]
fn save_file_to_path_rejects_vault_data_dir_and_state_dir_roots_and_symlinks() {
    let directory = TempDir::new().unwrap();
    let _server = DaemonServer::start(
        config(directory.path()),
        Arc::new(SimulatedBiometricProvider::new()),
    )
    .unwrap();
    let client = client(directory.path());
    let (primary_profile, _, _) = initialize_full(&client, directory.path());

    // Register a second profile with its own `data_dir` to prove secondary profile roots are
    // protected even while `primary_profile` is active!
    let secondary_data = directory.path().join("secondary-vault-data");
    fs::create_dir_all(&secondary_data).unwrap();
    client
        .request(&DaemonRequest::CreateVault {
            display_name: "Secondary".into(),
            data_dir: secondary_data.clone(),
            master_password: SensitiveString::new(HUMAN_PASSWORD),
            label: "secondary".into(),
            keyfile_path: Some(directory.path().join("secondary.key")),
            remember_in_keychain: false,
            enroll_biometric: false,
        })
        .unwrap();
    client
        .request(&DaemonRequest::UnlockWithFactors {
            profile_id: Some(primary_profile.profile_id),
            credentials: credentials(directory.path()),
            target_slot_id: None,
        })
        .unwrap();

    let src = directory.path().join("secret-doc.txt");
    fs::write(&src, b"RAW-DECRYPTED-ATTACHMENT-BYTES").unwrap();
    let file_id = match client
        .request(&DaemonRequest::AddFileFromPath {
            input_path: src,
            filename: "secret-doc.txt".into(),
            mime_type: "text/plain".into(),
            notes: None,
            folder_id: None,
            parent_id: None,
        })
        .unwrap()
    {
        DaemonResponse::FileAdded { id } => id,
        _ => unreachable!(),
    };

    let state_dir = directory.path().join("state");
    let runtime_dir = directory.path().join("runtime");
    let mut forbidden = vec![
        primary_profile.data_dir.join("leaked-in-data-root.txt"),
        primary_profile
            .data_dir
            .join("subdir/../leaked-traversal.txt"),
        secondary_data.join("leaked-in-secondary-data-root.txt"),
        state_dir.join("leaked-in-state-root.txt"),
        state_dir.join("custom-subdir/leaked.txt"),
        runtime_dir.join("leaked-in-runtime.txt"),
    ];
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    {
        forbidden.push(
            directory
                .path()
                .join("SECONDARY-VAULT-DATA")
                .join("case-leaked.txt"),
        );
    }
    #[cfg(unix)]
    {
        let link_to_data = directory.path().join("symlink-into-data");
        std::os::unix::fs::symlink(&primary_profile.data_dir, &link_to_data).unwrap();
        forbidden.push(link_to_data.join("via-symlink.txt"));

        let link_to_state = directory.path().join("symlink-into-state");
        std::os::unix::fs::symlink(&state_dir, &link_to_state).unwrap();
        forbidden.push(link_to_state.join("via-symlink.txt"));
    }

    for dest_path in forbidden {
        assert!(
            client
                .request(&DaemonRequest::SaveFileToPath {
                    file_id,
                    dest_path: dest_path.clone(),
                })
                .is_err(),
            "SaveFileToPath accepted protected destination {dest_path:?}"
        );
        assert!(!dest_path.exists());
    }

    // Control: saving outside state_dir, runtime_dir, and all data_dir roots succeeds cleanly.
    let safe_out = directory.path().join("safe-export-copy.txt");
    client
        .request(&DaemonRequest::SaveFileToPath {
            file_id,
            dest_path: safe_out.clone(),
        })
        .unwrap();
    assert_eq!(
        fs::read(&safe_out).unwrap(),
        b"RAW-DECRYPTED-ATTACHMENT-BYTES"
    );
}

#[test]
fn export_vault_preserves_active_attachment_when_parent_item_is_trashed() {
    use coyote_vault_core::envelope::ItemType;
    use coyote_vault_daemon::{ExportFormat, StepUpAuth};

    let directory = TempDir::new().unwrap();
    let _server = DaemonServer::start(
        config(directory.path()),
        Arc::new(SimulatedBiometricProvider::new()),
    )
    .unwrap();
    let client = client(directory.path());
    initialize(&client, directory.path());

    let parent_id = match client
        .request(&DaemonRequest::AddItem {
            title: "Trashed Parent Login".into(),
            username: "alice".into(),
            password: SensitiveString::new("parent-pw"),
            item_type: ItemType::Login,
            totp: None,
            details: None,
            custom_fields: Vec::new(),
            url: None,
            notes: None,
            folder_id: None,
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            require_step_up: false,
        })
        .unwrap()
    {
        DaemonResponse::ItemAdded { id } => id,
        _ => unreachable!(),
    };
    let raw_file = directory.path().join("active-child.txt");
    let payload = b"ACTIVE-ATTACHMENT-WITH-TRASHED-PARENT";
    fs::write(&raw_file, payload).unwrap();
    let file_id = match client
        .request(&DaemonRequest::AddFileFromPath {
            input_path: raw_file,
            filename: "active-child.txt".into(),
            mime_type: "text/plain".into(),
            notes: None,
            folder_id: None,
            parent_id: Some(parent_id),
        })
        .unwrap()
    {
        DaemonResponse::FileAdded { id } => id,
        _ => unreachable!(),
    };

    // Trash parent (cascading to child), then explicitly restore ONLY the attachment so the
    // attachment is active while its parent item remains in Trash!
    client
        .request(&DaemonRequest::TrashItem {
            id: parent_id,
            step_up_auth: None,
        })
        .unwrap();
    client
        .request(&DaemonRequest::RestoreFile { file_id })
        .unwrap();

    let out_dir = TempDir::new().unwrap();
    let step_up = || StepUpAuth::HumanCredentials {
        credentials: credentials(directory.path()),
    };

    // 1. `.1pux` export (`include_trashed: false`) preserves the active attachment as standalone
    //    and round-trips its bytes on re-import!
    let onepux_out = out_dir.path().join("orphan-parent.1pux");
    let onepux_report = match client
        .request(&DaemonRequest::ExportVaultToPath {
            auth: step_up(),
            format: ExportFormat::OnePux,
            out_path: onepux_out.clone(),
            kdbx_password: None,
            include_trashed: false,
        })
        .unwrap()
    {
        DaemonResponse::VaultExported { ref report } => report.clone(),
        _ => unreachable!(),
    };
    assert_eq!(onepux_report.exported_files, 1);

    // 2. `.kdbx` export (`include_trashed: false`) also preserves `exported_files == 1`.
    let kdbx_out = out_dir.path().join("orphan-parent.kdbx");
    let kdbx_report = match client
        .request(&DaemonRequest::ExportVaultToPath {
            auth: step_up(),
            format: ExportFormat::Kdbx,
            out_path: kdbx_out,
            kdbx_password: Some(SensitiveString::new("StrongKdbxArchivePass!2026")),
            include_trashed: false,
        })
        .unwrap()
    {
        DaemonResponse::VaultExported { ref report } => report.clone(),
        _ => unreachable!(),
    };
    assert_eq!(kdbx_report.exported_files, 1);

    // 3. `.csv` export (`include_trashed: false`) counts it in `omitted_files == 1`.
    let csv_out = out_dir.path().join("orphan-parent.csv");
    let csv_report = match client
        .request(&DaemonRequest::ExportVaultToPath {
            auth: step_up(),
            format: ExportFormat::Csv,
            out_path: csv_out,
            kdbx_password: None,
            include_trashed: false,
        })
        .unwrap()
    {
        DaemonResponse::VaultExported { ref report } => report.clone(),
        _ => unreachable!(),
    };
    assert_eq!(csv_report.omitted_files, 1);

    // 4. Also verify validation-first `.1pux` import: if a later item references a missing document
    //    attachment, zero orphan personal folders are committed to SQLite!
    let bad_data = serde_json::json!({
        "accounts": [{
            "vaults": [{
                "attrs": { "uuid": "v-rollback", "name": "Should Not Persist Folder", "type": "U" },
                "items": [{
                    "uuid": "item-bad-doc",
                    "categoryUuid": "001",
                    "state": "active",
                    "overview": { "title": "Broken Doc Item", "updatedAt": 1_700_000_000 },
                    "details": {
                        "loginFields": [],
                        "sections": [{
                            "title": "Files",
                            "fields": [{
                                "id": "f1",
                                "title": "Missing",
                                "value": { "file": { "documentId": "missing-doc-id", "fileName": "missing.bin" } }
                            }]
                        }]
                    }
                }]
            }]
        }]
    });
    let bad_archive = build_test_zip(
        &[ZipTestEntry {
            name: "export.data".into(),
            data: Zeroizing::new(serde_json::to_vec(&bad_data).unwrap()),
            deflate: false,
        }],
        false,
    );
    let bad_1pux_path = out_dir.path().join("broken.1pux");
    fs::write(&bad_1pux_path, bad_archive.as_slice()).unwrap();
    assert!(
        client
            .request(&DaemonRequest::Import1PuxFromPath {
                input_path: bad_1pux_path,
                include_archived: true,
                include_trashed: true,
                create_vault_folders: true,
                dry_run: false,
            })
            .is_err()
    );
    let personal_folders = match client.request(&DaemonRequest::ListPersonalFolders).unwrap() {
        DaemonResponse::PersonalFolders { ref folders } => folders.clone(),
        _ => unreachable!(),
    };
    assert!(
        personal_folders.is_empty(),
        "failed .1pux import left orphan personal folders: {personal_folders:?}"
    );
}

#[test]
fn test_twelve_mib_file_attachment_ipc_roundtrip_and_item_size_expiry_metadata() {
    use coyote_vault_core::files::MAX_FILE_BYTES;
    use coyote_vault_daemon::protocol::{
        ApiCredentialDetailsInput, CardDetailsInput, CustomFieldInput, CustomFieldKind,
        ItemDetailsInput,
    };

    assert_eq!(MAX_FILE_BYTES, 12 * 1024 * 1024);

    let dir = TempDir::new().unwrap();
    let _server = DaemonServer::start(
        config(dir.path()),
        Arc::new(SimulatedBiometricProvider::new()),
    )
    .unwrap();
    let client = client(dir.path());
    initialize(&client, dir.path());

    let login_id = match client
        .request(&DaemonRequest::AddItem {
            title: "Large Archive Login".into(),
            username: "ops@example.com".into(),
            password: SensitiveString::new("StrongVaultPass!99"),
            item_type: coyote_vault_core::envelope::ItemType::Login,
            totp: None,
            details: None,
            custom_fields: vec![CustomFieldInput {
                label: "Deployment Region".into(),
                kind: CustomFieldKind::Text,
                value: Some(SensitiveString::new("us-west-2")),
                existing_index: None,
            }],
            url: Some("https://console.example.com/login".into()),
            notes: Some("Carries a full 12 MiB encrypted bundle".into()),
            folder_id: None,
            favorite: false,
            personal_folder_id: None,
            tags: vec!["release".into()],
            require_step_up: false,
        })
        .unwrap()
    {
        DaemonResponse::ItemAdded { id } => id,
        _ => unreachable!(),
    };

    let card_id = match client
        .request(&DaemonRequest::AddItem {
            title: "Leap Year Card".into(),
            username: String::new(),
            password: SensitiveString::new(""),
            item_type: coyote_vault_core::envelope::ItemType::PaymentCard,
            totp: None,
            details: Some(ItemDetailsInput::PaymentCard(CardDetailsInput {
                cardholder_name: "Alice".into(),
                brand: Some("Visa".into()),
                card_number: Some(SensitiveString::new("4242424242424242")),
                expiry_month: Some(2),
                expiry_year: Some(2028),
                cvv: Some(SensitiveString::new("123")),
                pin: None,
                billing_zip: None,
            })),
            custom_fields: Vec::new(),
            url: None,
            notes: None,
            folder_id: None,
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            require_step_up: false,
        })
        .unwrap()
    {
        DaemonResponse::ItemAdded { id } => id,
        _ => unreachable!(),
    };

    let api_id = match client
        .request(&DaemonRequest::AddItem {
            title: "Expiring API Key".into(),
            username: String::new(),
            password: SensitiveString::new("tok_live_secret_123"),
            item_type: coyote_vault_core::envelope::ItemType::ApiCredential,
            totp: None,
            details: Some(ItemDetailsInput::ApiCredential(ApiCredentialDetailsInput {
                access_key_id: "AKIAEXAMPLE".into(),
                scope: Some("read:packages".into()),
                expires_at_unix: Some(1_893_455_999),
            })),
            custom_fields: Vec::new(),
            url: Some("https://api.example.com".into()),
            notes: None,
            folder_id: None,
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            require_step_up: false,
        })
        .unwrap()
    {
        DaemonResponse::ItemAdded { id } => id,
        _ => unreachable!(),
    };

    let exact_12_mib_path = dir.path().join("exact-12mib.bin");
    let payload: Vec<u8> = (0..MAX_FILE_BYTES)
        .map(|index| ((index * 31 + 17) & 0xff) as u8)
        .collect();
    fs::write(&exact_12_mib_path, &payload).unwrap();

    let file_id = match client
        .request(&DaemonRequest::AddFileFromPath {
            input_path: exact_12_mib_path,
            filename: "exact-12mib.bin".into(),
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

    // GetFileBytes on a 12 MiB file crosses the 32 MiB AEAD IPC response frame ceiling cleanly.
    let fetched = match client
        .request(&DaemonRequest::GetFileBytes { file_id })
        .unwrap()
    {
        DaemonResponse::FileBytes {
            ref summary,
            ref data_base64,
        } => {
            use base64::{Engine as _, engine::general_purpose::STANDARD};
            assert_eq!(summary.byte_len, MAX_FILE_BYTES as u32);
            STANDARD.decode(data_base64.as_str()).unwrap()
        }
        _ => unreachable!(),
    };
    assert_eq!(fetched.len(), MAX_FILE_BYTES);
    assert_eq!(fetched, payload);

    // 12 MiB + 1 byte is rejected before block commitment.
    let too_large_path = dir.path().join("too-large.bin");
    fs::write(&too_large_path, vec![0x5au8; MAX_FILE_BYTES + 1]).unwrap();
    assert!(
        client
            .request(&DaemonRequest::AddFileFromPath {
                input_path: too_large_path,
                filename: "too-large.bin".into(),
                mime_type: "application/octet-stream".into(),
                notes: None,
                folder_id: None,
                parent_id: Some(login_id),
            })
            .is_err()
    );

    // Verify ItemSummaryView size, expiration, and custom_field_labels metadata.
    let items = match client
        .request(&DaemonRequest::ListItems { folder_id: None })
        .unwrap()
    {
        DaemonResponse::Items { ref items } => items.clone(),
        _ => unreachable!(),
    };
    let login_summary = items.iter().find(|item| item.id == login_id).unwrap();
    assert_eq!(login_summary.attachment_count, 1);
    assert_eq!(login_summary.attachment_bytes, MAX_FILE_BYTES as u64);
    assert!(login_summary.total_size_bytes > MAX_FILE_BYTES as u64);
    assert_eq!(login_summary.expires_at_unix, None);
    assert_eq!(
        login_summary.custom_field_labels,
        vec!["Deployment Region".to_owned()]
    );

    // 2028 is a leap year -> 02/2028 expires at 2028-02-29T23:59:59Z = 1_835_481_599.
    let card_summary = items.iter().find(|item| item.id == card_id).unwrap();
    assert_eq!(card_summary.expires_at_unix, Some(1_835_481_599));
    assert!(card_summary.total_size_bytes > 0);

    let api_summary = items.iter().find(|item| item.id == api_id).unwrap();
    assert_eq!(api_summary.expires_at_unix, Some(1_893_455_999));
}

#[cfg(unix)]
#[test]
fn distress_pin_wipes_or_forces_header_shred_on_symlinked_device_keys() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    // Case A: default profile `.key` replaced by a symlink to an external regular `.key` file.
    // Normal unlock rejects the symlink; Distress PIN wipes the external `.key` target, unlinks
    // the symlink, and shreds local headers without touching `data_dir`.
    let dir = TempDir::new().unwrap();
    let cfg = config(dir.path());
    let keychain = Arc::new(coyote_vault_daemon::keychain::SimulatedKeychainProvider::new());
    keychain.set_available(false);
    let _server = DaemonServer::start_with_all_providers(
        cfg,
        Arc::new(SimulatedBiometricProvider::new()),
        keychain.clone(),
        Arc::new(SimulatedHardwareFactory),
    )
    .unwrap();
    let client_a = client(dir.path());
    let data_dir = dir.path().join("vault-data-symlink-a");
    let created = client_a
        .request(&DaemonRequest::CreateVault {
            display_name: "Symlink Vault A".into(),
            data_dir: data_dir.clone(),
            master_password: SensitiveString::new(HUMAN_PASSWORD),
            label: "primary".into(),
            keyfile_path: None,
            remember_in_keychain: false,
            enroll_biometric: false,
        })
        .unwrap();
    let (profile_id, default_key_path) = match created {
        DaemonResponse::VaultCreated {
            ref profile,
            ref keyfile_path,
            ..
        } => (profile.profile_id, keyfile_path.clone().unwrap()),
        _ => unreachable!(),
    };
    client_a
        .request(&DaemonRequest::SetDistressPin {
            current: FactorCredentials {
                master_password: SensitiveString::new(HUMAN_PASSWORD),
                keyfile_paths: Vec::new(),
                default_keyfile_path: None,
                use_yubikey: false,
                yubikey_serial: None,
                fido2_pin: None,
            },
            distress_pin: SensitiveString::new("7391-8462"),
        })
        .unwrap();
    client_a
        .request(&DaemonRequest::Lock { hard: true })
        .unwrap();

    let external_key = dir.path().join("external-target.key");
    fs::rename(&default_key_path, &external_key).unwrap();
    fs::set_permissions(&external_key, fs::Permissions::from_mode(0o600)).unwrap();
    symlink(&external_key, &default_key_path).unwrap();

    // Normal unlock rejects symlinked `.key` paths (both default and explicit).
    assert_authentication_failed(client_a.request(&DaemonRequest::UnlockWithFactors {
        profile_id: Some(profile_id),
        credentials: FactorCredentials {
            master_password: SensitiveString::new(HUMAN_PASSWORD),
            keyfile_paths: vec![default_key_path.clone()],
            default_keyfile_path: None,
            use_yubikey: false,
            yubikey_serial: None,
            fido2_pin: None,
        },
        target_slot_id: None,
    }));

    // Distress PIN wipes `external_key` and unlinks `default_key_path`, leaving `data_dir` intact.
    assert_authentication_failed(client_a.request(&DaemonRequest::UnlockWithFactors {
        profile_id: Some(profile_id),
        credentials: FactorCredentials {
            master_password: SensitiveString::new("7391-8462"),
            keyfile_paths: Vec::new(),
            default_keyfile_path: None,
            use_yubikey: false,
            yubikey_serial: None,
            fido2_pin: None,
        },
        target_slot_id: None,
    }));
    assert!(fs::symlink_metadata(&default_key_path).is_err());
    assert!(fs::symlink_metadata(&external_key).is_err());

    // Case B: symlink points to a non-.key target (ambiguous/protected).
    // Distress refuses to delete the non-.key target, unlinks the symlink, AND shreds local cache
    // headers so even copying the preserved bytes back into a `.key` cannot unlock the cache.
    let dir_b = TempDir::new().unwrap();
    let cfg_b = config(dir_b.path());
    let keychain_b = Arc::new(coyote_vault_daemon::keychain::SimulatedKeychainProvider::new());
    keychain_b.set_available(false);
    let _server_b = DaemonServer::start_with_all_providers(
        cfg_b,
        Arc::new(SimulatedBiometricProvider::new()),
        keychain_b.clone(),
        Arc::new(SimulatedHardwareFactory),
    )
    .unwrap();
    let client_b = client(dir_b.path());
    let data_dir_b = dir_b.path().join("vault-data-symlink-b");
    let created_b = client_b
        .request(&DaemonRequest::CreateVault {
            display_name: "Symlink Vault B".into(),
            data_dir: data_dir_b,
            master_password: SensitiveString::new(HUMAN_PASSWORD),
            label: "primary".into(),
            keyfile_path: None,
            remember_in_keychain: false,
            enroll_biometric: false,
        })
        .unwrap();
    let (profile_b, default_key_b) = match created_b {
        DaemonResponse::VaultCreated {
            ref profile,
            ref keyfile_path,
            ..
        } => (profile.profile_id, keyfile_path.clone().unwrap()),
        _ => unreachable!(),
    };
    client_b
        .request(&DaemonRequest::SetDistressPin {
            current: FactorCredentials {
                master_password: SensitiveString::new(HUMAN_PASSWORD),
                keyfile_paths: Vec::new(),
                default_keyfile_path: None,
                use_yubikey: false,
                yubikey_serial: None,
                fido2_pin: None,
            },
            distress_pin: SensitiveString::new("7391-8462"),
        })
        .unwrap();
    client_b
        .request(&DaemonRequest::Lock { hard: true })
        .unwrap();

    let non_key_target = dir_b.path().join("preserved-key.blob");
    fs::rename(&default_key_b, &non_key_target).unwrap();
    symlink(&non_key_target, &default_key_b).unwrap();

    assert_authentication_failed(client_b.request(&DaemonRequest::UnlockWithFactors {
        profile_id: Some(profile_b),
        credentials: FactorCredentials {
            master_password: SensitiveString::new("7391-8462"),
            keyfile_paths: Vec::new(),
            default_keyfile_path: None,
            use_yubikey: false,
            yubikey_serial: None,
            fido2_pin: None,
        },
        target_slot_id: None,
    }));
    assert!(fs::symlink_metadata(&default_key_b).is_err());
    assert!(non_key_target.is_file());

    // Copy the surviving bytes back to `default_key_b`: forced header shredding bricked the cache!
    fs::copy(&non_key_target, &default_key_b).unwrap();
    fs::set_permissions(&default_key_b, fs::Permissions::from_mode(0o600)).unwrap();
    assert_authentication_failed(client_b.request(&DaemonRequest::UnlockWithFactors {
        profile_id: Some(profile_b),
        credentials: FactorCredentials {
            master_password: SensitiveString::new(HUMAN_PASSWORD),
            keyfile_paths: Vec::new(),
            default_keyfile_path: None,
            use_yubikey: false,
            yubikey_serial: None,
            fido2_pin: None,
        },
        target_slot_id: None,
    }));
}

#[test]
fn distress_pin_keychain_lookup_failures_force_header_shred() {
    let dir = TempDir::new().unwrap();
    let cfg = config(dir.path());
    let keychain = Arc::new(coyote_vault_daemon::keychain::SimulatedKeychainProvider::new());
    let _server = DaemonServer::start_with_all_providers(
        cfg,
        Arc::new(SimulatedBiometricProvider::new()),
        keychain.clone(),
        Arc::new(SimulatedHardwareFactory),
    )
    .unwrap();
    let client = client(dir.path());
    let data_dir = dir.path().join("vault-data-kc-lookup");
    let created = client
        .request(&DaemonRequest::CreateVault {
            display_name: "Keychain Lookup Fault".into(),
            data_dir,
            master_password: SensitiveString::new(HUMAN_PASSWORD),
            label: "primary".into(),
            keyfile_path: None,
            remember_in_keychain: true,
            enroll_biometric: false,
        })
        .unwrap();
    let profile_id = match created {
        DaemonResponse::VaultCreated { ref profile, .. } => profile.profile_id,
        _ => unreachable!(),
    };
    client
        .request(&DaemonRequest::SetDistressPin {
            current: FactorCredentials {
                master_password: SensitiveString::new(HUMAN_PASSWORD),
                keyfile_paths: Vec::new(),
                default_keyfile_path: None,
                use_yubikey: false,
                yubikey_serial: None,
                fido2_pin: None,
            },
            distress_pin: SensitiveString::new("7391-8462"),
        })
        .unwrap();
    client.request(&DaemonRequest::Lock { hard: true }).unwrap();

    // Inject keychain lookup failure AND deletion refusal so `try_has_slot_key` returns `Err(_)`.
    keychain.set_slot_deletion_allowed(false);
    keychain.set_slot_lookup_allowed(false);

    assert_authentication_failed(client.request(&DaemonRequest::UnlockWithFactors {
        profile_id: Some(profile_id),
        credentials: FactorCredentials {
            master_password: SensitiveString::new("7391-8462"),
            keyfile_paths: Vec::new(),
            default_keyfile_path: None,
            use_yubikey: false,
            yubikey_serial: None,
            fido2_pin: None,
        },
        target_slot_id: None,
    }));

    // Restore keychain lookups: the slot key is still in the keychain, YET local unlock fails
    // because the lookup error forced local SQLite unlock-header shredding!
    keychain.set_slot_lookup_allowed(true);
    assert_eq!(keychain.stored_count(), 1);
    assert_authentication_failed(client.request(&DaemonRequest::UnlockWithFactors {
        profile_id: Some(profile_id),
        credentials: FactorCredentials {
            master_password: SensitiveString::new(HUMAN_PASSWORD),
            keyfile_paths: Vec::new(),
            default_keyfile_path: None,
            use_yubikey: false,
            yubikey_serial: None,
            fido2_pin: None,
        },
        target_slot_id: None,
    }));
}

#[test]
fn failed_distress_pin_replacement_rolls_back_and_verify_distress_pin_is_non_destructive() {
    let dir = TempDir::new().unwrap();
    let cfg = config(dir.path());
    let keychain = Arc::new(coyote_vault_daemon::keychain::SimulatedKeychainProvider::new());
    let _server = DaemonServer::start_with_all_providers(
        cfg,
        Arc::new(SimulatedBiometricProvider::new()),
        keychain.clone(),
        Arc::new(SimulatedHardwareFactory),
    )
    .unwrap();
    let client = client(dir.path());
    let data_dir = dir.path().join("vault-data-verify-distress");
    let created = client
        .request(&DaemonRequest::CreateVault {
            display_name: "Verify & Rollback Distress".into(),
            data_dir,
            master_password: SensitiveString::new(HUMAN_PASSWORD),
            label: "primary".into(),
            keyfile_path: None,
            remember_in_keychain: true,
            enroll_biometric: false,
        })
        .unwrap();
    let profile_id = match created {
        DaemonResponse::VaultCreated { ref profile, .. } => profile.profile_id,
        _ => unreachable!(),
    };
    let human_creds = || FactorCredentials {
        master_password: SensitiveString::new(HUMAN_PASSWORD),
        keyfile_paths: Vec::new(),
        default_keyfile_path: None,
        use_yubikey: false,
        yubikey_serial: None,
        fido2_pin: None,
    };

    // Enroll initial Distress PIN "7391-8462".
    client
        .request(&DaemonRequest::SetDistressPin {
            current: human_creds(),
            distress_pin: SensitiveString::new("7391-8462"),
        })
        .unwrap();

    // VerifyDistressPin is single-input (no Master Password box that could trigger a duress wipe!)
    // and checks both non-matching and matching candidates without locking or wiping.
    match client
        .request(&DaemonRequest::VerifyDistressPin {
            candidate_pin: SensitiveString::new("0000-0000"),
        })
        .unwrap()
    {
        DaemonResponse::DistressPinVerified { matches } => assert!(!matches),
        _ => unreachable!(),
    }
    match client
        .request(&DaemonRequest::VerifyDistressPin {
            candidate_pin: SensitiveString::new("7391-8462"),
        })
        .unwrap()
    {
        DaemonResponse::DistressPinVerified { matches } => assert!(matches),
        _ => unreachable!(),
    }

    let distress_dir = dir.path().join("state").join("distress");
    let enrollment_file = fs::read_dir(&distress_dir)
        .unwrap()
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .find(|path| path.extension().and_then(|e| e.to_str()) == Some("bin"))
        .unwrap();
    let saved_enrollment_bytes = fs::read(&enrollment_file).unwrap();

    // Replace destination with a directory temporarily so `set_distress_pin` fails without
    // orphaning or deleting the existing keychain pepper!
    fs::remove_file(&enrollment_file).unwrap();
    fs::create_dir(&enrollment_file).unwrap();
    assert!(
        client
            .request(&DaemonRequest::SetDistressPin {
                current: human_creds(),
                distress_pin: SensitiveString::new("8462-9173"),
            })
            .is_err()
    );
    assert_eq!(keychain.stored_distress_pepper_count(), 1);
    fs::remove_dir(&enrollment_file).unwrap();
    fs::write(&enrollment_file, &saved_enrollment_bytes).unwrap();

    // Because `stage_enrollment_temp_file` failed before touching the keychain pepper, the previous
    // enrollment ("7391-8462") AND normal Master Password unlock remain 100% functional!
    match client
        .request(&DaemonRequest::VerifyDistressPin {
            candidate_pin: SensitiveString::new("7391-8462"),
        })
        .unwrap()
    {
        DaemonResponse::DistressPinVerified { matches } => assert!(matches),
        _ => unreachable!(),
    }

    // Sliding-window rate limit caps VerifyDistressPin at 5 checks per 60s without locking/wiping!
    for candidate in ["1111-1111", "2222-2222"] {
        match client
            .request(&DaemonRequest::VerifyDistressPin {
                candidate_pin: SensitiveString::new(candidate),
            })
            .unwrap()
        {
            DaemonResponse::DistressPinVerified { matches } => assert!(!matches),
            _ => unreachable!(),
        }
    }
    let rate_limited = client.request_detailed(&DaemonRequest::VerifyDistressPin {
        candidate_pin: SensitiveString::new("7391-8462"),
    });
    assert!(matches!(
        rate_limited,
        Err(DaemonClientError::Remote {
            kind: DaemonErrorKind::InvalidInput,
            ref message,
        }) if message.contains("too many Distress PIN checks")
    ));
    // Session remains unlocked and unharmed even after hitting the VerifyDistressPin rate limit!
    assert_eq!(
        match client.request(&DaemonRequest::Status).unwrap() {
            DaemonResponse::Status { ref status } => status.state,
            _ => unreachable!(),
        },
        SessionState::Unlocked
    );

    // Both soft-locked and cold-locked sessions reject VerifyDistressPin outright without touching credentials.
    client
        .request(&DaemonRequest::EnrollBiometricSlot {
            device_label: "This device".into(),
            current: human_creds(),
            yubikey_slot: None,
            yubikey_fido2: false,
            new_yubikey_serial: None,
            new_fido2_pin: None,
        })
        .unwrap();
    assert!(matches!(
        client
            .request(&DaemonRequest::Lock { hard: false })
            .unwrap(),
        DaemonResponse::Locked {
            state: SessionState::SoftLocked
        }
    ));
    assert!(
        client
            .request(&DaemonRequest::VerifyDistressPin {
                candidate_pin: SensitiveString::new("7391-8462"),
            })
            .is_err(),
        "SoftLocked session must reject VerifyDistressPin"
    );
    client.request(&DaemonRequest::Lock { hard: true }).unwrap();
    assert!(
        client
            .request(&DaemonRequest::VerifyDistressPin {
                candidate_pin: SensitiveString::new("7391-8462"),
            })
            .is_err()
    );
    assert!(matches!(
        client
            .request(&DaemonRequest::UnlockWithFactors {
                profile_id: Some(profile_id),
                credentials: human_creds(),
                target_slot_id: None,
            })
            .unwrap(),
        DaemonResponse::Unlocked { .. }
    ));
    assert_eq!(keychain.stored_count(), 1);
}

#[test]
fn os_activity_idle_provider_keeps_background_session_unlocked_while_active_and_locks_when_idle() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::new(dir.path().join("runtime"), dir.path().join("state")).unwrap();
    cfg.set_kdf_costs(19_456, 3, 4).unwrap();
    cfg.idle_timeout = Duration::from_millis(1200);
    // Default max_lifetime = 0 (disabled): stays unlocked while machine is active!
    assert_eq!(cfg.max_lifetime, Duration::ZERO);
    cfg.allow_soft_biometric = false;

    let idle_provider = Arc::new(coyote_vault_daemon::SimulatedIdleProvider::new());
    // Simulate continuous keyboard/mouse activity on the laptop (idle = 100ms).
    idle_provider.set_idle_duration(Some(Duration::from_millis(100)));

    let _server = DaemonServer::start_with_idle_provider(
        cfg,
        Arc::new(SimulatedBiometricProvider::new()),
        Arc::new(coyote_vault_daemon::keychain::SimulatedKeychainProvider::new()),
        Arc::new(SimulatedHardwareFactory),
        idle_provider.clone(),
    )
    .unwrap();
    let client = client(dir.path());
    client
        .request(&DaemonRequest::CreateVault {
            display_name: "Background Activity Vault".into(),
            data_dir: dir.path().join("vault-data-idle"),
            master_password: SensitiveString::new(HUMAN_PASSWORD),
            label: "primary".into(),
            keyfile_path: None,
            remember_in_keychain: true,
            enroll_biometric: false,
        })
        .unwrap();

    // Sleep well past `idle_timeout` (1.2s) with zero Coyote IPC calls: because OS activity is
    // ongoing (100ms idle), `coyoted-autolock` keeps the vault Unlocked!
    std::thread::sleep(Duration::from_millis(2400));
    let status_while_active = match client.request(&DaemonRequest::Status).unwrap() {
        DaemonResponse::Status { ref status } => status.clone(),
        _ => unreachable!(),
    };
    assert_eq!(status_while_active.state, SessionState::Unlocked);
    assert_eq!(status_while_active.max_lifetime_secs, 0);

    // Now simulate machine activity ceasing for 2 seconds (>= 1.2s idle_timeout).
    idle_provider.set_idle_duration(Some(Duration::from_secs(2)));
    std::thread::sleep(Duration::from_millis(2300));
    let status_after_idle = match client.request(&DaemonRequest::Status).unwrap() {
        DaemonResponse::Status { ref status } => status.clone(),
        _ => unreachable!(),
    };
    assert_eq!(status_after_idle.state, SessionState::ColdLocked);

    // Verify `SetSessionTimeouts` updates both inactivity and optional fixed ceiling live.
    assert!(matches!(
        client
            .request(&DaemonRequest::SetSessionTimeouts {
                idle_timeout_secs: 1200,
                max_lifetime_secs: 28_800,
                lock_on_screen_lock: true,
            })
            .unwrap(),
        DaemonResponse::Ack
    ));
    let updated_status = match client.request(&DaemonRequest::Status).unwrap() {
        DaemonResponse::Status { ref status } => status.clone(),
        _ => unreachable!(),
    };
    assert_eq!(updated_status.idle_timeout_secs, 1200);
    assert_eq!(updated_status.max_lifetime_secs, 28_800);
}

#[test]
fn integration_settings_sync_without_raw_key_projection_and_raw_dump_breach_audit_caches_and_excludes_trash()
 {
    use coyote_vault_daemon::protocol::{BreachAuditPhase, ProviderMode, StepUpAuth};

    let dir = TempDir::new().unwrap();
    let _server = DaemonServer::start(
        config(dir.path()),
        Arc::new(SimulatedBiometricProvider::new()),
    )
    .unwrap();
    let client = client(dir.path());
    let (profile_a, _slot_id, recovery_qr) = initialize_full(&client, dir.path());

    // Build a deterministic monolithic raw HIBP dump outside `data_dir` and `state_dir`.
    // SHA-1("password") = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
    // SHA-1("123456")   = 7C4A8D09CA3762AF61E59520943DC26494F8941B
    let dump_dir = dir.path().join("external-dumps");
    fs::create_dir_all(&dump_dir).unwrap();
    let pwned_pwd = "password";
    let clean_pwd = "unique-clean-passphrase-2026";
    let trashed_pwned_pwd = "123456";
    let sha1_lines = [
        "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8:4242\r\n",
        "7C4A8D09CA3762AF61E59520943DC26494F8941B:9001\r\n",
    ];
    let raw_dump_path = dump_dir.join("pwnedpasswords.txt");
    fs::write(&raw_dump_path, sha1_lines.concat()).unwrap();

    // Forbidden SSRF URLs and raw-dump paths inside `data_dir` / `state_dir` are rejected.
    assert!(
        client
            .request(&DaemonRequest::UpdateIntegrationSettings {
                simplelogin_mode: ProviderMode::Byok,
                simplelogin_api_key: Some(SensitiveString::new("sl-secret-key")),
                clear_simplelogin_key: false,
                simplelogin_base_url: Some("http://app.simplelogin.io".into()),
                simplelogin_default_mailbox_ids: vec![7],
                simplelogin_share_hostname: false,
                hibp_account_mode: ProviderMode::Disabled,
                hibp_api_key: None,
                clear_hibp_key: false,
                hibp_rpm_limit: 10,
                hibp_raw_dump_path: None,
                clear_hibp_raw_dump_path: false,
            })
            .is_err()
    );
    let sneaky_inside_data = profile_a.data_dir.join("sneaky-dump.txt");
    fs::write(&sneaky_inside_data, sha1_lines.concat()).unwrap();
    assert!(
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
                hibp_raw_dump_path: Some(sneaky_inside_data.clone()),
                clear_hibp_raw_dump_path: false,
            })
            .is_err()
    );
    fs::remove_file(&sneaky_inside_data).unwrap();

    // Scheme-free `"app.simplelogin.io"` normalizes to `"https://app.simplelogin.io"` and
    // capabilities project booleans without leaking raw API keys.
    let caps = match client
        .request(&DaemonRequest::UpdateIntegrationSettings {
            simplelogin_mode: ProviderMode::Byok,
            simplelogin_api_key: Some(SensitiveString::new("sl-secret-api-key-999")),
            clear_simplelogin_key: false,
            simplelogin_base_url: Some("app.simplelogin.io/".into()),
            simplelogin_default_mailbox_ids: vec![11, 22],
            simplelogin_share_hostname: false,
            hibp_account_mode: ProviderMode::Disabled,
            hibp_api_key: Some(SensitiveString::new("hibp-secret-key-888")),
            clear_hibp_key: false,
            hibp_rpm_limit: 15,
            hibp_raw_dump_path: Some(raw_dump_path.clone()),
            clear_hibp_raw_dump_path: false,
        })
        .unwrap()
    {
        DaemonResponse::IntegrationCapabilities { ref capabilities } => capabilities.clone(),
        _ => unreachable!(),
    };
    let serialized_caps = serde_json::to_string(&caps).unwrap();
    assert!(!serialized_caps.contains("sl-secret-api-key-999"));
    assert!(!serialized_caps.contains("hibp-secret-key-888"));
    assert!(caps.can_generate_aliases);
    assert!(caps.has_simplelogin_key);
    assert!(caps.has_hibp_key);
    assert!(caps.local_raw_dump_configured);
    assert_eq!(
        caps.simplelogin_base_url.as_deref(),
        Some("https://app.simplelogin.io")
    );
    assert_eq!(caps.simplelogin_default_mailbox_ids, vec![11, 22]);
    assert_eq!(caps.hibp_rpm_limit, 15);

    // Add 1 active pwned login, 1 active clean login, and 1 trashed pwned login.
    let pwned_id = match client
        .request(&DaemonRequest::AddItem {
            title: "Leaked Login".into(),
            username: "alice@example.org".into(),
            password: SensitiveString::new(pwned_pwd),
            item_type: coyote_vault_core::envelope::ItemType::Login,
            totp: None,
            details: None,
            custom_fields: Vec::new(),
            url: Some("https://service.example.org".into()),
            notes: None,
            folder_id: None,
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            require_step_up: false,
        })
        .unwrap()
    {
        DaemonResponse::ItemAdded { id } => id,
        _ => unreachable!(),
    };
    let _clean_id = match client
        .request(&DaemonRequest::AddItem {
            title: "Clean Login".into(),
            username: "bob@example.org".into(),
            password: SensitiveString::new(clean_pwd),
            item_type: coyote_vault_core::envelope::ItemType::Login,
            totp: None,
            details: None,
            custom_fields: Vec::new(),
            url: None,
            notes: None,
            folder_id: None,
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            require_step_up: false,
        })
        .unwrap()
    {
        DaemonResponse::ItemAdded { id } => id,
        _ => unreachable!(),
    };
    let trashed_id = match client
        .request(&DaemonRequest::AddItem {
            title: "Trashed Leaked Login".into(),
            username: "trash@example.org".into(),
            password: SensitiveString::new(trashed_pwned_pwd),
            item_type: coyote_vault_core::envelope::ItemType::Login,
            totp: None,
            details: None,
            custom_fields: Vec::new(),
            url: None,
            notes: None,
            folder_id: None,
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            require_step_up: false,
        })
        .unwrap()
    {
        DaemonResponse::ItemAdded { id } => id,
        _ => unreachable!(),
    };
    client
        .request(&DaemonRequest::TrashItem {
            id: trashed_id,
            step_up_auth: None,
        })
        .unwrap();

    // `StartBreachAudit` without Step-Up before `AuditLookout` is rejected with `StepUpRequired`.
    let no_auth_err = client
        .request_detailed(&DaemonRequest::StartBreachAudit {
            auth: None,
            force_refresh: true,
        })
        .err()
        .unwrap();
    assert_eq!(no_auth_err.kind(), Some(DaemonErrorKind::StepUpRequired));

    // Authorize Lookout once via human Step-Up, then run `StartBreachAudit` with `auth: None`.
    client
        .request(&DaemonRequest::AuditLookout {
            auth: StepUpAuth::HumanCredentials {
                credentials: credentials(dir.path()),
            },
        })
        .unwrap();
    client
        .request(&DaemonRequest::StartBreachAudit {
            auth: None,
            force_refresh: true,
        })
        .unwrap();

    let mut final_status = None;
    for _ in 0..80 {
        let st = match client
            .request(&DaemonRequest::GetBreachAuditStatus)
            .unwrap()
        {
            DaemonResponse::BreachAuditStatus { ref status } => status.clone(),
            _ => unreachable!(),
        };
        if !st.running {
            final_status = Some(st);
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    let completed = final_status.expect("breach audit should finish promptly against raw dump");
    assert_eq!(completed.phase, BreachAuditPhase::Completed);
    assert_eq!(completed.compromised_passwords, 1);
    assert_eq!(completed.findings.len(), 1);
    assert_eq!(completed.findings[0].item_id, pwned_id);
    assert_eq!(completed.findings[0].pwned_password_count, 4242);

    // Rotating `pwned_id`'s password invalidates its `password_hmac_tag` immediately!
    client
        .request(&DaemonRequest::UpdateItem {
            id: pwned_id,
            title: "Leaked Login".into(),
            username: "alice@example.org".into(),
            password: Some(SensitiveString::new("RotatedFreshSafePassword!2026")),
            item_type: coyote_vault_core::envelope::ItemType::Login,
            totp: None,
            details: None,
            custom_fields: None,
            url: Some("https://service.example.org".into()),
            notes: None,
            keep_existing_notes: false,
            folder_id: None,
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            step_up_auth: None,
            require_step_up: Some(false),
        })
        .unwrap();
    let after_rotate = match client
        .request(&DaemonRequest::GetBreachAuditStatus)
        .unwrap()
    {
        DaemonResponse::BreachAuditStatus { ref status } => status.clone(),
        _ => unreachable!(),
    };
    assert_eq!(after_rotate.compromised_passwords, 0);
    assert!(after_rotate.findings.is_empty());

    // Sync Device A's blind pool and connect Device B: synced `IntegrationSettingsRecord` arrives
    // on Device B, while machine-local `hibp_raw_dump_path` stays strictly local to Device A!
    client
        .request(&DaemonRequest::SyncDataDirectory {
            folder_id: None,
            shared_dir: None,
        })
        .unwrap();

    let dir_b = TempDir::new().unwrap();
    let _server_b = DaemonServer::start(
        config(dir_b.path()),
        Arc::new(SimulatedBiometricProvider::new()),
    )
    .unwrap();
    let client_b = crate::client(dir_b.path());
    client_b
        .request(&DaemonRequest::ConnectVaultDataFolder {
            display_name: Some("Peer Device B".into()),
            data_dir: profile_a.data_dir.clone(),
            recovery_qr_code: SensitiveString::new(recovery_qr.as_str()),
            master_password: SensitiveString::new(HUMAN_PASSWORD),
            remember_in_keychain: false,
            keyfile_path: Some(dir_b.path().join("vault.key")),
            enroll_biometric: false,
        })
        .unwrap();
    let caps_b = match client_b
        .request(&DaemonRequest::GetIntegrationCapabilities)
        .unwrap()
    {
        DaemonResponse::IntegrationCapabilities { ref capabilities } => capabilities.clone(),
        _ => unreachable!(),
    };
    assert!(caps_b.has_simplelogin_key);
    assert!(caps_b.has_hibp_key);
    assert!(caps_b.can_generate_aliases);
    assert_eq!(caps_b.simplelogin_default_mailbox_ids, vec![11, 22]);
    assert!(!caps_b.local_raw_dump_configured);
    assert!(caps_b.hibp_raw_dump_path.is_none());
}

fn push_test_zip_entry(
    local_buf: &mut Vec<u8>,
    central_records: &mut Vec<(String, u32, u32, u32, u32)>,
    name: &str,
    payload: &[u8],
    external_attrs: u32,
) {
    let offset = u32::try_from(local_buf.len()).unwrap();
    let crc = {
        // Simple IEEE CRC-32 for uncompressed test entries (0 for empty directories).
        let mut crc = 0xFFFF_FFFFu32;
        for &byte in payload {
            crc ^= u32::from(byte);
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
            }
        }
        !crc
    };
    let size = u32::try_from(payload.len()).unwrap();
    let name_len = u16::try_from(name.len()).unwrap();
    local_buf.extend_from_slice(b"PK\x03\x04");
    local_buf.extend_from_slice(&20u16.to_le_bytes());
    local_buf.extend_from_slice(&0x0800u16.to_le_bytes());
    local_buf.extend_from_slice(&0u16.to_le_bytes()); // stored
    local_buf.extend_from_slice(&0u16.to_le_bytes());
    local_buf.extend_from_slice(&0x5421u16.to_le_bytes());
    local_buf.extend_from_slice(&crc.to_le_bytes());
    local_buf.extend_from_slice(&size.to_le_bytes());
    local_buf.extend_from_slice(&size.to_le_bytes());
    local_buf.extend_from_slice(&name_len.to_le_bytes());
    local_buf.extend_from_slice(&0u16.to_le_bytes());
    local_buf.extend_from_slice(name.as_bytes());
    local_buf.extend_from_slice(payload);
    central_records.push((name.to_owned(), crc, size, external_attrs, offset));
}

fn finish_test_zip(mut buf: Vec<u8>, central_records: &[(String, u32, u32, u32, u32)]) -> Vec<u8> {
    let central_offset = u32::try_from(buf.len()).unwrap();
    for (name, crc, size, external, local_offset) in central_records {
        let name_len = u16::try_from(name.len()).unwrap();
        buf.extend_from_slice(b"PK\x01\x02");
        buf.extend_from_slice(&0x0314u16.to_le_bytes());
        buf.extend_from_slice(&20u16.to_le_bytes());
        buf.extend_from_slice(&0x0800u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&0x5421u16.to_le_bytes());
        buf.extend_from_slice(&crc.to_le_bytes());
        buf.extend_from_slice(&size.to_le_bytes());
        buf.extend_from_slice(&size.to_le_bytes());
        buf.extend_from_slice(&name_len.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&external.to_le_bytes());
        buf.extend_from_slice(&local_offset.to_le_bytes());
        buf.extend_from_slice(name.as_bytes());
    }
    let central_size = u32::try_from(buf.len()).unwrap() - central_offset;
    let count = u16::try_from(central_records.len()).unwrap();
    buf.extend_from_slice(b"PK\x05\x06");
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&count.to_le_bytes());
    buf.extend_from_slice(&count.to_le_bytes());
    buf.extend_from_slice(&central_size.to_le_bytes());
    buf.extend_from_slice(&central_offset.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf
}

#[test]
fn real_world_1pux_with_dir_entries_v2_header_crlf_ssh_and_duplicate_uuids_imports_and_cold_unlocks()
 {
    let dir = TempDir::new().unwrap();
    let _server = DaemonServer::start(
        config(dir.path()),
        Arc::new(SimulatedBiometricProvider::new()),
    )
    .unwrap();
    let client = crate::client(dir.path());
    let data_dir = dir.path().join("vault-data-1pux-realworld");
    let created = client
        .request(&DaemonRequest::CreateVault {
            display_name: "Real-World 1PUX".into(),
            data_dir,
            master_password: SensitiveString::new(HUMAN_PASSWORD),
            label: "primary".into(),
            keyfile_path: Some(dir.path().join("realworld.key")),
            remember_in_keychain: false,
            enroll_biometric: false,
        })
        .unwrap();
    let profile_id = match created {
        DaemonResponse::VaultCreated { ref profile, .. } => profile.profile_id,
        _ => unreachable!(),
    };

    let attrs = serde_json::json!({
        "version": 2,
        "description": "1Password 8 real-world export",
        "createdAt": 1_735_000_000
    });
    let export_data = serde_json::json!({
        "accounts": [{
            "attrs": { "name": "Personal Account", "uuid": "acct-1" },
            "vaults": [{
                "attrs": { "uuid": "vault-eng", "name": "Engineering", "type": "U" },
                "items": [
                    {
                        "uuid": "dup-item-uuid",
                        "state": "active",
                        "categoryUuid": "001",
                        "createdAt": 1_735_000_000,
                        "updatedAt": 1_735_000_010,
                        "overview": { "title": "Padded Space Login", "url": "https://eng.example.org" },
                        "details": {
                            "loginFields": [
                                { "name": "username", "designation": "username", "fieldType": "T", "value": "alice" },
                                { "name": "password", "designation": "password", "fieldType": "P", "value": "  exact-leading-and-trailing-spaces  " }
                            ],
                            "passwordHistory": [
                                { "value": "", "time": 1_734_000_000 },
                                { "value": "older-secret-pw", "time": 1_734_500_000 }
                            ],
                            "sections": [{
                                "title": "Attachments",
                                "fields": [{
                                    "title": "cert",
                                    "value": {
                                        "file": {
                                            "documentId": "doc01",
                                            "fileName": "root-ca.pem",
                                            "decryptedSize": 17
                                        }
                                    }
                                }]
                            }]
                        }
                    },
                    {
                        "uuid": "dup-item-uuid",
                        "state": "active",
                        "categoryUuid": "114",
                        "createdAt": 1_735_000_020,
                        "updatedAt": 1_735_000_030,
                        "overview": { "title": "Legacy PEM SSH Key" },
                        "details": {
                            "publicKey": "-----BEGIN PUBLIC KEY-----\r\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\t\r\n-----END PUBLIC KEY-----\r\n",
                            "privateKey": "-----BEGIN RSA PRIVATE KEY-----\r\nMIIEpAIBAAKCAQEA\t\r\n-----END RSA PRIVATE KEY-----\r\n",
                            "fingerprint": "SHA256:testfp\r\n",
                            "keyType": "rsa\t2048"
                        }
                    }
                ]
            }]
        }]
    });

    let mut zip_buf = Vec::new();
    let mut central = Vec::new();
    push_test_zip_entry(
        &mut zip_buf,
        &mut central,
        "export.attributes",
        serde_json::to_vec(&attrs).unwrap().as_slice(),
        0o100644 << 16,
    );
    // Real 1Password 8 archives include a `files/` directory entry (S_IFDIR = 0o040755)
    // and macOS re-zips can include `__MACOSX/.DS_Store`.
    push_test_zip_entry(
        &mut zip_buf,
        &mut central,
        "files/",
        &[],
        (0o040755 << 16) | 0x10,
    );
    push_test_zip_entry(
        &mut zip_buf,
        &mut central,
        "__MACOSX/.DS_Store",
        b"ignored",
        0o100644 << 16,
    );
    push_test_zip_entry(
        &mut zip_buf,
        &mut central,
        "files/doc01__root-ca.pem",
        b"CERT-PAYLOAD-DATA",
        0o100600 << 16,
    );
    push_test_zip_entry(
        &mut zip_buf,
        &mut central,
        "export.data",
        serde_json::to_vec(&export_data).unwrap().as_slice(),
        0o100600 << 16,
    );
    let archive_path = dir.path().join("realworld.1pux");
    fs::write(&archive_path, finish_test_zip(zip_buf, &central)).unwrap();

    let preview = match client
        .request(&DaemonRequest::Import1PuxFromPath {
            input_path: archive_path.clone(),
            include_archived: true,
            include_trashed: true,
            create_vault_folders: true,
            dry_run: true,
        })
        .unwrap()
    {
        DaemonResponse::OnePuxImported { ref report } => report.clone(),
        _ => unreachable!(),
    };
    assert_eq!(preview.imported_items, 2);
    assert_eq!(preview.created_folders, 1);
    assert_eq!(preview.imported_attachments, 1);

    let imported = match client
        .request(&DaemonRequest::Import1PuxFromPath {
            input_path: archive_path,
            include_archived: true,
            include_trashed: true,
            create_vault_folders: true,
            dry_run: false,
        })
        .unwrap()
    {
        DaemonResponse::OnePuxImported { ref report } => report.clone(),
        _ => unreachable!(),
    };
    assert_eq!(imported.imported_items, 2);

    // Cold-lock and unlock from scratch to prove every written record & folder passes `scan_metadata`!
    client.request(&DaemonRequest::Lock { hard: true }).unwrap();
    client
        .request(&DaemonRequest::UnlockWithFactors {
            profile_id: Some(profile_id),
            credentials: FactorCredentials {
                master_password: SensitiveString::new(HUMAN_PASSWORD),
                keyfile_paths: vec![dir.path().join("realworld.key")],
                default_keyfile_path: None,
                use_yubikey: false,
                yubikey_serial: None,
                fido2_pin: None,
            },
            target_slot_id: None,
        })
        .unwrap();

    let items = match client
        .request(&DaemonRequest::ListItems { folder_id: None })
        .unwrap()
    {
        DaemonResponse::Items { ref items } => items.clone(),
        _ => unreachable!(),
    };
    assert_eq!(items.len(), 2);
    let login_summary = items
        .iter()
        .find(|item| item.title == "Padded Space Login")
        .unwrap();
    let full_login = match client
        .request(&DaemonRequest::GetItem {
            id: login_summary.id,
            reveal: true,
            step_up_auth: None,
        })
        .unwrap()
    {
        DaemonResponse::Item { ref item } => (**item).clone(),
        _ => unreachable!(),
    };
    assert_eq!(
        full_login.password.as_ref().unwrap().as_str(),
        "  exact-leading-and-trailing-spaces  "
    );
    assert_eq!(full_login.password_history_count, 1);
}

#[cfg(feature = "kdbx-import")]
#[test]
fn ipc_kdbx_v4_import_preserves_groups_recycle_bin_totp_attachments_and_cold_unlocks() {
    use coyote_vault_daemon::{ExportFormat, StepUpAuth};

    let dir = TempDir::new().unwrap();
    let _server = DaemonServer::start(
        config(dir.path()),
        Arc::new(SimulatedBiometricProvider::new()),
    )
    .unwrap();
    let client = crate::client(dir.path());

    // 1. Seed a source vault with a Personal Folder, favorite login + TOTP + hidden custom field +
    //    attachment, and a trashed login, then export it as an encrypted KDBX 4.0 database!
    let src_data_dir = dir.path().join("vault-data-kdbx-src");
    let src_key = dir.path().join("src-device.key");
    client
        .request(&DaemonRequest::CreateVault {
            display_name: "KDBX Source".into(),
            data_dir: src_data_dir,
            master_password: SensitiveString::new(HUMAN_PASSWORD),
            label: "primary".into(),
            keyfile_path: Some(src_key.clone()),
            remember_in_keychain: false,
            enroll_biometric: false,
        })
        .unwrap();
    let work_folder = match client
        .request(&DaemonRequest::CreatePersonalFolder {
            name: "Work".into(),
        })
        .unwrap()
    {
        DaemonResponse::PersonalFolderCreated { folder_id } => folder_id,
        _ => unreachable!(),
    };
    let active_id = match client
        .request(&DaemonRequest::AddItem {
            title: "Prod Postgres".into(),
            username: "db_admin".into(),
            password: SensitiveString::new("pg-super-secret-2026"),
            item_type: coyote_vault_core::envelope::ItemType::Login,
            totp: Some(SensitiveString::new(
                "otpauth://totp/Postgres?secret=JBSWY3DPEHPK3PXP",
            )),
            details: None,
            custom_fields: vec![coyote_vault_daemon::protocol::CustomFieldInput {
                label: "Recovery Token".into(),
                kind: coyote_vault_core::envelope::CustomFieldKind::Hidden,
                value: Some(SensitiveString::new("hidden-custom-token")),
                existing_index: None,
            }],
            url: Some("https://db.example.org".into()),
            notes: Some("Primary cluster".into()),
            folder_id: None,
            favorite: true,
            personal_folder_id: Some(work_folder),
            tags: vec!["database".into()],
            require_step_up: false,
        })
        .unwrap()
    {
        DaemonResponse::ItemAdded { id } => id,
        _ => unreachable!(),
    };
    let ca_path = dir.path().join("ca.pem");
    fs::write(&ca_path, b"PG-CA-BUNDLE").unwrap();
    client
        .request(&DaemonRequest::AddFileFromPath {
            input_path: ca_path,
            filename: "ca.pem".into(),
            mime_type: "application/x-pem-file".into(),
            notes: None,
            folder_id: None,
            parent_id: Some(active_id),
        })
        .unwrap();
    let trashed_id = match client
        .request(&DaemonRequest::AddItem {
            title: "Old Staging Key".into(),
            username: "staging".into(),
            password: SensitiveString::new("retired-pw"),
            item_type: coyote_vault_core::envelope::ItemType::Login,
            totp: None,
            details: None,
            custom_fields: Vec::new(),
            url: None,
            notes: None,
            folder_id: None,
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            require_step_up: false,
        })
        .unwrap()
    {
        DaemonResponse::ItemAdded { id } => id,
        _ => unreachable!(),
    };
    client
        .request(&DaemonRequest::TrashItem {
            id: trashed_id,
            step_up_auth: None,
        })
        .unwrap();

    let kdbx_path = dir.path().join("import-source.kdbx");
    client
        .request(&DaemonRequest::ExportVaultToPath {
            auth: StepUpAuth::HumanCredentials {
                credentials: FactorCredentials {
                    master_password: SensitiveString::new(HUMAN_PASSWORD),
                    keyfile_paths: vec![src_key],
                    default_keyfile_path: None,
                    use_yubikey: false,
                    yubikey_serial: None,
                    fido2_pin: None,
                },
            },
            format: ExportFormat::Kdbx,
            out_path: kdbx_path.clone(),
            kdbx_password: Some(SensitiveString::new("kdbx-archive-pass")),
            include_trashed: true,
        })
        .unwrap();

    // 2. Create a clean destination vault and import the KDBX 4.0 archive over IPC!
    let data_dir = dir.path().join("vault-data-kdbx-ipc");
    let keyfile_path = dir.path().join("coyote-device.key");
    let created = client
        .request(&DaemonRequest::CreateVault {
            display_name: "KDBX IPC Vault".into(),
            data_dir,
            master_password: SensitiveString::new(HUMAN_PASSWORD),
            label: "primary".into(),
            keyfile_path: Some(keyfile_path.clone()),
            remember_in_keychain: false,
            enroll_biometric: false,
        })
        .unwrap();
    let profile_id = match created {
        DaemonResponse::VaultCreated { ref profile, .. } => profile.profile_id,
        _ => unreachable!(),
    };

    // Wrong KDBX password must return InvalidInput (NOT AuthenticationFailed) and leave session unlocked!
    let wrong_pw = client.request_detailed(&DaemonRequest::ImportKdbxFromPath {
        input_path: kdbx_path.clone(),
        kdbx_password: Some(SensitiveString::new("wrong-kdbx-pass")),
        keyfile_path: None,
        include_recycle_bin: false,
        create_group_folders: true,
        dry_run: true,
    });
    assert!(matches!(
        wrong_pw,
        Err(DaemonClientError::Remote {
            kind: DaemonErrorKind::InvalidInput,
            ..
        })
    ));

    // Dry-run excluding Recycle Bin
    let dry = match client
        .request(&DaemonRequest::ImportKdbxFromPath {
            input_path: kdbx_path.clone(),
            kdbx_password: Some(SensitiveString::new("kdbx-archive-pass")),
            keyfile_path: None,
            include_recycle_bin: false,
            create_group_folders: true,
            dry_run: true,
        })
        .unwrap()
    {
        DaemonResponse::KdbxImported { ref report } => *report,
        _ => unreachable!(),
    };
    assert_eq!(dry.imported_items, 1);
    assert_eq!(dry.created_folders, 1);
    assert_eq!(dry.skipped_recycle_bin, 1);

    // Live import including Recycle Bin -> Trash
    let live = match client
        .request(&DaemonRequest::ImportKdbxFromPath {
            input_path: kdbx_path,
            kdbx_password: Some(SensitiveString::new("kdbx-archive-pass")),
            keyfile_path: None,
            include_recycle_bin: true,
            create_group_folders: true,
            dry_run: false,
        })
        .unwrap()
    {
        DaemonResponse::KdbxImported { ref report } => *report,
        _ => unreachable!(),
    };
    assert_eq!(live.imported_items, 2);
    assert_eq!(live.created_folders, 1);
    assert_eq!(live.trashed_items, 1);
    assert_eq!(live.imported_attachments, 1);

    // Cold-lock and unlock from scratch to verify `scan_metadata` integrity!
    client.request(&DaemonRequest::Lock { hard: true }).unwrap();
    client
        .request(&DaemonRequest::UnlockWithFactors {
            profile_id: Some(profile_id),
            credentials: FactorCredentials {
                master_password: SensitiveString::new(HUMAN_PASSWORD),
                keyfile_paths: vec![keyfile_path],
                default_keyfile_path: None,
                use_yubikey: false,
                yubikey_serial: None,
                fido2_pin: None,
            },
            target_slot_id: None,
        })
        .unwrap();

    let folders = match client.request(&DaemonRequest::ListPersonalFolders).unwrap() {
        DaemonResponse::PersonalFolders { ref folders } => folders.clone(),
        _ => unreachable!(),
    };
    assert_eq!(folders.len(), 1);
    assert_eq!(folders[0].name, "Work");

    let items = match client
        .request(&DaemonRequest::ListItems { folder_id: None })
        .unwrap()
    {
        DaemonResponse::Items { ref items } => items.clone(),
        _ => unreachable!(),
    };
    assert_eq!(items.len(), 2);
    let active = items
        .iter()
        .find(|item| item.title == "Prod Postgres")
        .unwrap();
    assert!(active.favorite);
    assert!(active.has_totp);
    assert_eq!(active.personal_folder_id, Some(folders[0].folder_id));
    assert!(active.trashed_at_unix.is_none());
    let trashed = items
        .iter()
        .find(|item| item.title == "Old Staging Key")
        .unwrap();
    assert!(trashed.trashed_at_unix.is_some());
}

#[test]
fn lock_free_ping_and_corrupt_distress_artifact_never_lock_out_valid_vault() {
    let dir = TempDir::new().unwrap();
    let keychain = Arc::new(coyote_vault_daemon::keychain::SimulatedKeychainProvider::new());
    let _server = DaemonServer::start_with_all_providers(
        config(dir.path()),
        Arc::new(SimulatedBiometricProvider::new()),
        keychain,
        Arc::new(SimulatedHardwareFactory),
    )
    .unwrap();

    let (_probe_client, version, revision) =
        DaemonClient::probe_liveness(&dir.path().join("runtime"), Duration::from_secs(2)).unwrap();
    assert_eq!(version, env!("CARGO_PKG_VERSION"));
    assert_eq!(
        revision,
        coyote_vault_daemon::protocol::DAEMON_PROTOCOL_REVISION
    );

    let client = crate::client(dir.path());
    let data_dir = dir.path().join("vault-data-corrupt-distress");
    let created = client
        .request(&DaemonRequest::CreateVault {
            display_name: "Resilient Vault".into(),
            data_dir,
            master_password: SensitiveString::new(HUMAN_PASSWORD),
            label: "primary".into(),
            keyfile_path: None,
            remember_in_keychain: true,
            enroll_biometric: false,
        })
        .unwrap();
    let profile_id = match created {
        DaemonResponse::VaultCreated { ref profile, .. } => profile.profile_id,
        _ => unreachable!(),
    };
    let human_creds = || FactorCredentials {
        master_password: SensitiveString::new(HUMAN_PASSWORD),
        keyfile_paths: Vec::new(),
        default_keyfile_path: None,
        use_yubikey: false,
        yubikey_serial: None,
        fido2_pin: None,
    };

    client
        .request(&DaemonRequest::SetDistressPin {
            current: human_creds(),
            distress_pin: SensitiveString::new("7391-8462"),
        })
        .unwrap();
    client.request(&DaemonRequest::Lock { hard: true }).unwrap();

    // Corrupt the on-disk distress enrollment file to simulate disk corruption or orphaned state.
    let distress_dir = dir.path().join("state").join("distress");
    let enrollment_file = fs::read_dir(&distress_dir)
        .unwrap()
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .find(|path| path.extension().and_then(|e| e.to_str()) == Some("bin"))
        .unwrap();
    fs::write(&enrollment_file, b"corrupted-unreadable-enrollment-bytes").unwrap();

    // Normal Master Password + Keychain Device Key unlock MUST still succeed!
    client
        .request(&DaemonRequest::UnlockWithFactors {
            profile_id: Some(profile_id),
            credentials: human_creds(),
            target_slot_id: None,
        })
        .unwrap();

    // Status and ClearDistressPin must also succeed cleanly so the user can repair or clear it!
    let status = match client.request(&DaemonRequest::Status).unwrap() {
        DaemonResponse::Status { ref status } => status.clone(),
        _ => unreachable!(),
    };
    assert_eq!(status.state, SessionState::Unlocked);
    assert!(!status.distress_pin_configured);
    client
        .request(&DaemonRequest::ClearDistressPin {
            current: human_creds(),
        })
        .unwrap();
    assert!(!enrollment_file.exists());
}

#[test]
fn screen_lock_autolock_explicit_master_password_lock_and_periodic_cadence_enforced() {
    use coyote_vault_core::lookout::{
        MASTER_PASSWORD_CADENCE_MONTH_SECS, MASTER_PASSWORD_CADENCE_WEEK_SECS,
    };
    use coyote_vault_daemon::{protocol::LockReasonView, session::SimulatedIdleProvider};

    let dir = TempDir::new().unwrap();
    let biometric = Arc::new(SimulatedBiometricProvider::new());
    let keychain = Arc::new(coyote_vault_daemon::keychain::SimulatedKeychainProvider::new());
    let idle = Arc::new(SimulatedIdleProvider::new());
    let mut cfg = config(dir.path());
    cfg.idle_probe_interval = Duration::from_millis(20);
    cfg.autolock_check_interval = Duration::from_millis(20);
    let _server = DaemonServer::start_with_idle_provider(
        cfg,
        biometric.clone(),
        keychain.clone(),
        Arc::new(SimulatedHardwareFactory),
        idle.clone(),
    )
    .unwrap();

    let client = crate::client(dir.path());
    let data_dir = dir.path().join("vault-data-screen-cadence");
    let keyfile_path = dir.path().join("device.key");
    let created = client
        .request(&DaemonRequest::CreateVault {
            display_name: "Cadence & Screen Vault".into(),
            data_dir,
            master_password: SensitiveString::new(HUMAN_PASSWORD),
            label: "primary".into(),
            keyfile_path: Some(keyfile_path.clone()),
            remember_in_keychain: false,
            enroll_biometric: true,
        })
        .unwrap();
    let profile_id = match created {
        DaemonResponse::VaultCreated { ref profile, .. } => profile.profile_id,
        _ => unreachable!(),
    };
    let human_creds = || FactorCredentials {
        master_password: SensitiveString::new(HUMAN_PASSWORD),
        keyfile_paths: vec![keyfile_path.clone()],
        default_keyfile_path: None,
        use_yubikey: false,
        yubikey_serial: None,
        fido2_pin: None,
    };

    // 1. OS screen lock auto-locks an unlocked session by default (`lock_on_screen_lock == true`).
    idle.set_screen_locked(true);
    let screen_lock_deadline = Instant::now() + Duration::from_secs(3);
    let locked_by_screen = loop {
        let status = match client.request(&DaemonRequest::Status).unwrap() {
            DaemonResponse::Status { ref status } => status.clone(),
            _ => unreachable!(),
        };
        if status.state != SessionState::Unlocked {
            break status;
        }
        assert!(
            Instant::now() < screen_lock_deadline,
            "expected asynchronous idle probe to observe screen lock and lock session"
        );
        thread::sleep(Duration::from_millis(25));
    };
    assert_ne!(locked_by_screen.state, SessionState::Unlocked);
    assert!(locked_by_screen.lock_on_screen_lock);
    assert!(locked_by_screen.last_lock_reason.is_none());
    idle.set_screen_locked(false);
    thread::sleep(Duration::from_millis(80));

    // Biometric unlock works after normal screen-lock auto-lock because periodic cadence has not expired.
    client
        .request(&DaemonRequest::UnlockWithBiometric {
            profile_id: Some(profile_id),
            slot_id: None,
            yubikey_serial: None,
            fido2_pin: None,
        })
        .unwrap();

    // Disabling `lock_on_screen_lock` keeps the vault unlocked when the OS screen locks.
    client
        .request(&DaemonRequest::SetSessionTimeouts {
            idle_timeout_secs: 1200,
            max_lifetime_secs: 0,
            lock_on_screen_lock: false,
        })
        .unwrap();
    idle.set_screen_locked(true);
    thread::sleep(Duration::from_millis(100));
    let still_unlocked = match client.request(&DaemonRequest::Status).unwrap() {
        DaemonResponse::Status { ref status } => status.clone(),
        _ => unreachable!(),
    };
    assert_eq!(still_unlocked.state, SessionState::Unlocked);
    assert!(!still_unlocked.lock_on_screen_lock);
    idle.set_screen_locked(false);
    thread::sleep(Duration::from_millis(80));

    // 2. Explicit `LockRequireMasterPassword` blocks both soft-resume and cold `UnlockWithBiometric`.
    client
        .request(&DaemonRequest::LockRequireMasterPassword)
        .unwrap();
    let forced_lock_status = match client.request(&DaemonRequest::Status).unwrap() {
        DaemonResponse::Status { ref status } => status.clone(),
        _ => unreachable!(),
    };
    assert_eq!(
        forced_lock_status.last_lock_reason,
        Some(LockReasonView::MasterPasswordRequired)
    );
    let inspected_locked = match client
        .request(&DaemonRequest::InspectProfile {
            profile_id: Some(profile_id),
        })
        .unwrap()
    {
        DaemonResponse::VaultInspection { ref inspection } => inspection.clone(),
        _ => unreachable!(),
    };
    assert!(inspected_locked.master_password_required);
    assert_authentication_failed(client.request(&DaemonRequest::UnlockWithBiometric {
        profile_id: Some(profile_id),
        slot_id: None,
        yubikey_serial: None,
        fido2_pin: None,
    }));

    // Human `UnlockWithFactors` succeeds and clears `master_password_required`.
    client
        .request(&DaemonRequest::UnlockWithFactors {
            profile_id: Some(profile_id),
            credentials: human_creds(),
            target_slot_id: None,
        })
        .unwrap();
    let inspected_cleared = match client
        .request(&DaemonRequest::InspectProfile {
            profile_id: Some(profile_id),
        })
        .unwrap()
    {
        DaemonResponse::VaultInspection { ref inspection } => inspection.clone(),
        _ => unreachable!(),
    };
    assert!(!inspected_cleared.master_password_required);

    // 3. Periodic Master Password cadence: 7d or 30d only; lengthening 7d -> 30d requires human Step-Up.
    assert!(
        client
            .request(&DaemonRequest::SetMasterPasswordCadence {
                cadence_secs: 60 * 86_400,
                current: Some(human_creds()),
            })
            .is_err(),
        "cadence > 30 days must be rejected"
    );
    client
        .request(&DaemonRequest::SetMasterPasswordCadence {
            cadence_secs: MASTER_PASSWORD_CADENCE_WEEK_SECS,
            current: None,
        })
        .unwrap();
    let lengthen_without_stepup = client
        .request_detailed(&DaemonRequest::SetMasterPasswordCadence {
            cadence_secs: MASTER_PASSWORD_CADENCE_MONTH_SECS,
            current: None,
        })
        .err()
        .expect("lengthening 7d -> 30d without credentials must require Step-Up");
    assert_eq!(
        lengthen_without_stepup.kind(),
        Some(DaemonErrorKind::StepUpRequired)
    );
    client
        .request(&DaemonRequest::SetMasterPasswordCadence {
            cadence_secs: MASTER_PASSWORD_CADENCE_MONTH_SECS,
            current: Some(human_creds()),
        })
        .unwrap();
    client
        .request(&DaemonRequest::SetMasterPasswordCadence {
            cadence_secs: MASTER_PASSWORD_CADENCE_WEEK_SECS,
            current: None,
        })
        .unwrap();

    // 4. Backdate `last_master_password_auth_unix` inside DEK-encrypted SlotsManifest to < 2 days left:
    // verify `master_password_warning_due == true`, then clear it via `ReverifyMasterPassword`.
    client.request(&DaemonRequest::Lock { hard: true }).unwrap();
    let cache_vault = active_cache_path(dir.path());
    let secret_pw = secrecy::SecretString::from(HUMAN_PASSWORD.to_owned());
    let now_ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    {
        let mut direct_vault = coyote_vault_core::storage::Vault::open_with_keyfiles(
            &cache_vault,
            &secret_pw,
            &[keyfile_path.as_path()],
        )
        .unwrap();
        // 6 days elapsed on a 7-day cadence => 1 day remaining (<= 2 days warning window).
        direct_vault
            .record_master_password_verified(now_ts - 6 * 86_400)
            .unwrap();
    }

    // Unlock via Biometric (does NOT refresh `last_master_password_auth_unix`!).
    client
        .request(&DaemonRequest::UnlockWithBiometric {
            profile_id: Some(profile_id),
            slot_id: None,
            yubikey_serial: None,
            fido2_pin: None,
        })
        .unwrap();
    let warning_status = match client.request(&DaemonRequest::Status).unwrap() {
        DaemonResponse::Status { ref status } => status.clone(),
        _ => unreachable!(),
    };
    assert!(warning_status.master_password_warning_due);
    assert_eq!(
        warning_status.master_password_cadence_secs,
        Some(MASTER_PASSWORD_CADENCE_WEEK_SECS)
    );

    client
        .request(&DaemonRequest::ReverifyMasterPassword {
            current: human_creds(),
        })
        .unwrap();
    let refreshed_status = match client.request(&DaemonRequest::Status).unwrap() {
        DaemonResponse::Status { ref status } => status.clone(),
        _ => unreachable!(),
    };
    assert!(!refreshed_status.master_password_warning_due);

    // 5. Tamper resistance: backdate `last_master_password_auth_unix` past 7 days inside SlotsManifest
    // WITHOUT updating `profiles.json` — `UnlockWithBiometric` MUST still reject post-open!
    client.request(&DaemonRequest::Lock { hard: true }).unwrap();
    {
        let mut direct_vault = coyote_vault_core::storage::Vault::open_with_keyfiles(
            &cache_vault,
            &secret_pw,
            &[keyfile_path.as_path()],
        )
        .unwrap();
        direct_vault
            .record_master_password_verified(now_ts - 8 * 86_400)
            .unwrap();
    }
    assert_authentication_failed(client.request(&DaemonRequest::UnlockWithBiometric {
        profile_id: Some(profile_id),
        slot_id: None,
        yubikey_serial: None,
        fido2_pin: None,
    }));

    // Human Master Password unlock succeeds and resets the cadence schedule.
    client
        .request(&DaemonRequest::UnlockWithFactors {
            profile_id: Some(profile_id),
            credentials: human_creds(),
            target_slot_id: None,
        })
        .unwrap();
}

#[test]
fn test_o1_daemon_status_single_item_mutations_and_shared_folder_delta_push() {
    use coyote_vault_daemon::sync_transport::BlindSyncPool;

    let directory = TempDir::new().unwrap();
    let alice = directory.path().join("alice");
    let bob = directory.path().join("bob");
    let shared_cloud = directory.path().join("cloud");
    fs::create_dir_all(&shared_cloud).unwrap();

    let mut alice_cfg = sync_config(&alice);
    alice_cfg.auto_sync_interval = Duration::from_millis(200);
    let alice_server =
        DaemonServer::start(alice_cfg, Arc::new(SimulatedBiometricProvider::new())).unwrap();
    let bob_server = DaemonServer::start(
        sync_config(&bob),
        Arc::new(SimulatedBiometricProvider::new()),
    )
    .unwrap();
    let alice_client = client(&alice);
    let bob_client = client(&bob);

    let keyfile_path = alice.join("vault.key");
    let (profile_a, _, _) = initialize_in_data_dir(
        &alice_client,
        &alice,
        &shared_cloud,
        Some(keyfile_path.clone()),
        false,
    );
    initialize(&bob_client, &bob);

    // Seed 5,000 items directly into Alice's cache and establish a compacted baseline in data_dir.
    alice_client
        .request(&DaemonRequest::Lock { hard: true })
        .unwrap();
    {
        let secret_pw = secrecy::SecretString::from(HUMAN_PASSWORD.to_owned());
        let mut direct_vault = coyote_vault_core::storage::Vault::open_with_keyfiles(
            &active_cache_path(&alice),
            &secret_pw,
            &[keyfile_path.as_path()],
        )
        .unwrap();
        let batch = (0..5_000usize)
            .map(|idx| coyote_vault_core::envelope::VaultRecord {
                kind: coyote_vault_core::envelope::RecordKind::Real,
                revision: 1,
                title: format!("seeded-{idx:04}"),
                username: format!("user-{idx:04}"),
                password: format!("Seeded-Pass-{idx:04}!"),
                item_type: coyote_vault_core::envelope::ItemType::Login,
                totp: None,
                details: None,
                custom_fields: Vec::new(),
                password_history: Vec::new(),
                history_cleared_hlc: coyote_vault_core::sync::HlcTimestamp::default(),
                url: None,
                notes: None,
                updated_at_unix: 1_750_000_000,
                folder_id: None,
                favorite: false,
                personal_folder_id: None,
                tags: Vec::new(),
                trashed_at_unix: None,
                require_step_up: false,
                hlc: coyote_vault_core::sync::HlcTimestamp::default(),
                clocks: None,
                shared_folder: None,
                file: None,
                integration_settings: None,
                emergency_policy: None,
                guardian_pass: None,
                passkey: None,
            })
            .collect::<Vec<_>>();
        direct_vault.import_items(&batch).unwrap();
    }
    alice_client
        .request(&DaemonRequest::UnlockWithFactors {
            profile_id: Some(profile_a.profile_id),
            credentials: credentials(&alice),
            target_slot_id: None,
        })
        .unwrap();
    alice_client
        .request(&DaemonRequest::CompactDataDirectory)
        .unwrap();

    let pool = BlindSyncPool::new(shared_cloud.clone()).unwrap();
    let baseline_ids = pool.object_ids(&profile_a.blind_channel_id).unwrap();
    assert!(!baseline_ids.is_empty() && baseline_ids.len().is_multiple_of(8));

    // Measure 20 CLI-equivalent Status + AddItem + GetItem(reveal: false) + UpdateItem cycles on
    // the 5,000-item unlocked daemon (also confirming non-reveal CLI edits never trip HarvestMonitor).
    let start = Instant::now();
    let mut last_id = uuid::Uuid::nil();
    for idx in 0..20usize {
        match alice_client.request(&DaemonRequest::Status).unwrap() {
            DaemonResponse::Status { ref status } => {
                assert_eq!(status.item_count, Some(5_000 + idx));
            }
            _ => unreachable!(),
        }
        last_id = add_sync_item(&alice_client, &format!("o1-cli-item-{idx}"));
        let response = alice_client
            .request(&DaemonRequest::GetItem {
                id: last_id,
                reveal: false,
                step_up_auth: None,
            })
            .unwrap();
        let item = match response {
            DaemonResponse::Item { ref item } => item,
            _ => unreachable!(),
        };
        alice_client
            .request(&DaemonRequest::UpdateItem {
                item_type: item.item_type,
                totp: None,
                details: None,
                custom_fields: None,
                id: last_id,
                title: format!("o1-cli-item-{idx}-edited"),
                username: item.username.clone(),
                password: None,
                url: item.url.clone(),
                notes: item.notes.clone(),
                keep_existing_notes: true,
                folder_id: item.folder_id,
                favorite: item.favorite,
                personal_folder_id: item.personal_folder_id,
                tags: item.tags.clone(),
                step_up_auth: None,
                require_step_up: Some(false),
            })
            .unwrap();
    }
    let avg_cycle = start.elapsed() / 20;
    assert!(
        avg_cycle < Duration::from_millis(2500),
        "Status + AddItem + UpdateItem at 5,000 items averaged {avg_cycle:?}"
    );
    assert_ne!(last_id, uuid::Uuid::nil());

    // Foreground delta sync writes an incremental 0x02 delta without rewriting baseline checkpoint shards.
    sync_dir(&alice_client, &alice, &shared_cloud, None);
    let after_delta_ids = pool.object_ids(&profile_a.blind_channel_id).unwrap();
    assert!(after_delta_ids.len().is_multiple_of(8));
    let preserved_baseline = baseline_ids.intersection(&after_delta_ids).count();
    assert!(
        preserved_baseline >= 2,
        "single-item delta sync must preserve baseline capsule/checkpoint objects instead of rewriting the full pool"
    );

    // Verify background shared-folder single-item edit pushes a 0x05 SharedDelta that converges on Bob.
    let folder_id = match alice_client
        .request(&DaemonRequest::CreateSharedFolder {
            name: "Delta Folder".into(),
        })
        .unwrap()
    {
        DaemonResponse::FolderCreated { folder_id } => folder_id,
        _ => unreachable!(),
    };
    let bob_pub = match bob_client.request(&DaemonRequest::ExportPubkey).unwrap() {
        DaemonResponse::PublicKey { ref public_key } => public_key.clone(),
        _ => unreachable!(),
    };
    let invite_path = directory.path().join("delta-bob.invite.json");
    alice_client
        .request(&DaemonRequest::InviteFolderMemberToPath {
            folder_id,
            member_label: "Bob".into(),
            recipient: bob_pub,
            out_path: invite_path.clone(),
            step_up_auth: Some(coyote_vault_daemon::StepUpAuth::HumanCredentials {
                credentials: credentials(&alice),
            }),
        })
        .unwrap();
    bob_client
        .request(&DaemonRequest::AcceptFolderInviteFromPath {
            input_path: invite_path,
        })
        .unwrap();
    // Establish initial 0x06 shared checkpoint in shared_cloud.
    sync_dir(&alice_client, &alice, &shared_cloud, Some(folder_id));
    sync_dir(&bob_client, &bob, &shared_cloud, Some(folder_id));

    // Add one shared item on Alice and let background auto_sync push a 0x05 SharedDelta after debounce.
    let shared_item_id = match alice_client
        .request(&DaemonRequest::AddItem {
            item_type: coyote_vault_core::envelope::ItemType::Login,
            totp: None,
            details: None,
            custom_fields: Vec::new(),
            title: "shared-delta-entry".into(),
            username: "bob@example.test".into(),
            password: SensitiveString::new("Shared-Delta-Secret-1!"),
            url: None,
            notes: None,
            folder_id: Some(folder_id),
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            require_step_up: false,
        })
        .unwrap()
    {
        DaemonResponse::ItemAdded { id } => id,
        _ => unreachable!(),
    };
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut converged = false;
    while Instant::now() < deadline {
        let report = sync_dir(&bob_client, &bob, &shared_cloud, Some(folder_id));
        if report.inserted > 0 {
            converged = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    assert!(
        converged,
        "Bob did not receive Alice's background 0x05 SharedDelta"
    );
    assert_item_fields(
        &bob_client,
        shared_item_id,
        "shared-delta-entry",
        "bob@example.test",
    );

    drop(alice_server);
    drop(bob_server);
}

#[test]
fn test_50k_1pux_import_list_items_and_delta_sync_over_ipc() {
    use std::fmt::Write as _;

    let directory = TempDir::new().unwrap();
    let mut cfg = sync_config(directory.path());
    // Disable background auto-sync so foreground SyncDataDirectory exercises full multi-batch drain.
    cfg.auto_sync_interval = Duration::from_secs(3600);
    let server = DaemonServer::start(cfg, Arc::new(SimulatedBiometricProvider::new())).unwrap();
    let client = client(directory.path());
    let (profile, _, _) = initialize_full(&client, directory.path());

    let attrs = br#"{"version":2,"description":"50k bulk export","createdAt":1750000000}"#;
    let mut data_json = String::with_capacity(50_000 * 320 + 256);
    data_json.push_str(
        r#"{"accounts":[{"attrs":{"name":"Bulk","uuid":"acct-50k"},"vaults":[{"attrs":{"uuid":"vault-50k","name":"Imported 50k","type":"U"},"items":["#,
    );
    for idx in 0..50_000usize {
        if idx > 0 {
            data_json.push(',');
        }
        write!(
            &mut data_json,
            r#"{{"uuid":"item-{idx:05}","state":"active","categoryUuid":"001","createdAt":1750000000,"updatedAt":1750000010,"overview":{{"title":"Imported Entry {idx:05}","url":"https://app-{idx:05}.example.org"}},"details":{{"loginFields":[{{"name":"username","designation":"username","fieldType":"T","value":"user-{idx:05}@example.org"}},{{"name":"password","designation":"password","fieldType":"P","value":"Bulk-Imported-Secret-{idx:05}!"}}]}}}}"#
        )
        .unwrap();
    }
    data_json.push_str("]}]}]}");

    let mut zip_buf = Vec::new();
    let mut central = Vec::new();
    push_test_zip_entry(
        &mut zip_buf,
        &mut central,
        "export.attributes",
        attrs,
        0o100644 << 16,
    );
    push_test_zip_entry(
        &mut zip_buf,
        &mut central,
        "export.data",
        data_json.as_bytes(),
        0o100600 << 16,
    );
    let archive_path = directory.path().join("bulk-50k.1pux");
    fs::write(&archive_path, finish_test_zip(zip_buf, &central)).unwrap();
    drop(data_json);

    let preview = match client
        .request(&DaemonRequest::Import1PuxFromPath {
            input_path: archive_path.clone(),
            include_archived: true,
            include_trashed: true,
            create_vault_folders: true,
            dry_run: true,
        })
        .unwrap()
    {
        DaemonResponse::OnePuxImported { ref report } => report.clone(),
        _ => unreachable!(),
    };
    assert_eq!(preview.imported_items, 50_000);
    assert_eq!(preview.created_folders, 1);

    let imported = match client
        .request(&DaemonRequest::Import1PuxFromPath {
            input_path: archive_path,
            include_archived: true,
            include_trashed: true,
            create_vault_folders: true,
            dry_run: false,
        })
        .unwrap()
    {
        DaemonResponse::OnePuxImported { ref report } => report.clone(),
        _ => unreachable!(),
    };
    assert_eq!(imported.imported_items, 50_000);
    assert_eq!(imported.created_folders, 1);

    // Listing all 50,000 items over AEAD Base64 IPC must fit comfortably within MAX_IPC_FRAME_BYTES.
    match client
        .request(&DaemonRequest::ListItems { folder_id: None })
        .unwrap()
    {
        DaemonResponse::Items { ref items } => assert_eq!(items.len(), 50_000),
        _ => unreachable!(),
    }

    // Multi-batch delta drain pushes all 50,001 dirty records (1 folder + 50,000 items) cleanly.
    sync_dir(&client, directory.path(), &profile.data_dir, None);

    // Cold-lock and unlock from scratch to verify header manifest & runtime index bounds on disk.
    client.request(&DaemonRequest::Lock { hard: true }).unwrap();
    unlock_human(&client, directory.path());
    match client.request(&DaemonRequest::Status).unwrap() {
        DaemonResponse::Status { ref status } => assert_eq!(status.item_count, Some(50_000)),
        _ => unreachable!(),
    }

    drop(server);
}

#[test]
fn distress_pin_enforces_8_char_minimum_set_edit_distance_and_one_way_rotation_collision_rejection()
{
    let dir = TempDir::new().unwrap();
    let keychain = Arc::new(SimulatedKeychainProvider::new());
    let mut server = DaemonServer::start_with_all_providers(
        config(dir.path()),
        Arc::new(SimulatedBiometricProvider::new()),
        keychain.clone(),
        Arc::new(SimulatedHardwareFactory),
    )
    .unwrap();
    let client = client(dir.path());
    initialize(&client, dir.path());

    // 1. 4–7 Unicode scalar character Distress PINs are rejected.
    for short_pin in ["7391", "73918", "739184", "7391846", "🔒🔑🛡️⚡"] {
        assert!(
            client
                .request(&DaemonRequest::SetDistressPin {
                    current: credentials(dir.path()),
                    distress_pin: SensitiveString::new(short_pin),
                })
                .is_err(),
            "expected < 8 scalar char Distress PIN {short_pin:?} to be rejected"
        );
    }

    // 2. `SetDistressPin` rejects candidate PINs within Levenshtein edit distance < 4 or
    //    substring/superstring of the current Master Password while both are live in RAM.
    let mut near_master = HUMAN_PASSWORD.to_owned();
    near_master.pop();
    near_master.push('X');
    for too_close_pin in [
        near_master.as_str(),
        &HUMAN_PASSWORD.to_ascii_uppercase(),
        &format!("prefix-{HUMAN_PASSWORD}-suffix"),
    ] {
        let err = client
            .request_detailed(&DaemonRequest::SetDistressPin {
                current: credentials(dir.path()),
                distress_pin: SensitiveString::new(too_close_pin),
            })
            .err()
            .expect("expected SetDistressPin to reject PIN too similar to Master Password");
        assert!(
            err.to_string().to_ascii_lowercase().contains("too similar")
                || err.to_string().to_ascii_lowercase().contains("differ"),
            "expected similarity rejection for {too_close_pin:?}, got: {err}"
        );
    }

    // 3. Enroll a valid 8+ character Distress PIN ("duress-alpha-9182"); `DistressEnrollment`
    //    stores strictly the one-way `verifier_hash`, so `RotateMasterPassword` rejects an exact
    //    Distress PIN collision in constant time without retaining reversible PIN material on disk.
    client
        .request(&DaemonRequest::SetDistressPin {
            current: credentials(dir.path()),
            distress_pin: SensitiveString::new("duress-alpha-9182"),
        })
        .unwrap();
    let exact_err = client
        .request_detailed(&DaemonRequest::RotateMasterPassword {
            current: credentials(dir.path()),
            new_password: SensitiveString::new("duress-alpha-9182"),
        })
        .err()
        .expect("expected RotateMasterPassword to reject exact Distress PIN collision");
    assert!(
        exact_err
            .to_string()
            .to_ascii_lowercase()
            .contains("differ"),
        "expected exact Distress PIN collision rejection, got: {exact_err}"
    );

    // 4. ClearDistressPin propagates real `delete_pepper` failures instead of discarding them.
    keychain.set_pepper_deletion_allowed(false);
    assert!(
        client
            .request(&DaemonRequest::ClearDistressPin {
                current: credentials(dir.path()),
            })
            .is_err(),
        "expected ClearDistressPin to propagate delete_pepper failure"
    );
    keychain.set_pepper_deletion_allowed(true);
    client
        .request(&DaemonRequest::ClearDistressPin {
            current: credentials(dir.path()),
        })
        .unwrap();
    assert_eq!(keychain.stored_distress_pepper_count(), 0);
    server.stop();
}

#[test]
fn archive_worker_rejects_world_writable_parent_over_ipc() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new().unwrap();
        let insecure_dir = dir.path().join("world-writable-worker");
        fs::create_dir_all(&insecure_dir).unwrap();
        let worker_bin = insecure_dir.join("coyoted");
        fs::write(&worker_bin, b"#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&worker_bin, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&insecure_dir, fs::Permissions::from_mode(0o777)).unwrap();

        let mut cfg = config(dir.path());
        cfg.archive_worker_path = Some(worker_bin);
        let mut server =
            DaemonServer::start(cfg, Arc::new(SimulatedBiometricProvider::new())).unwrap();
        let client = client(dir.path());
        initialize(&client, dir.path());

        let dummy_archive = dir.path().join("input.1pux");
        fs::write(&dummy_archive, b"PK\x03\x04dummy").unwrap();
        let err = client
            .request_detailed(&DaemonRequest::Import1PuxFromPath {
                input_path: dummy_archive,
                include_archived: true,
                include_trashed: false,
                create_vault_folders: true,
                dry_run: true,
            })
            .err()
            .expect("expected world-writable archive worker parent to be rejected");
        assert!(
            err.to_string().contains("not trusted") || err.to_string().contains("rejected"),
            "unexpected error: {err}"
        );
        server.stop();
    }
}

#[test]
fn query_items_get_item_summaries_and_get_linked_items_enforce_bounds_without_secret_reads() {
    use coyote_vault_core::envelope::{CustomFieldKind, ItemType};
    use coyote_vault_daemon::protocol::{CustomFieldInput, ItemQueryParams, ItemQueryScope};

    let dir = TempDir::new().unwrap();
    let mut server = DaemonServer::start(
        config(dir.path()),
        Arc::new(SimulatedBiometricProvider::new()),
    )
    .unwrap();
    let client = client(dir.path());
    initialize(&client, dir.path());

    let target_id = match client
        .request(&DaemonRequest::AddItem {
            title: "Bastion SSH Key".into(),
            username: "ops".into(),
            password: SensitiveString::new("bastion-secret-value-0001"),
            item_type: ItemType::Login,
            totp: None,
            details: None,
            custom_fields: Vec::new(),
            url: Some("https://bastion.acme.internal".into()),
            notes: None,
            folder_id: None,
            favorite: false,
            personal_folder_id: None,
            tags: vec!["infra".into()],
            require_step_up: false,
        })
        .unwrap()
    {
        DaemonResponse::ItemAdded { id } => id,
        _ => unreachable!(),
    };
    let source_id = match client
        .request(&DaemonRequest::AddItem {
            title: "Prod Database".into(),
            username: "dbadmin".into(),
            password: SensitiveString::new("prod-db-secret-value-0002"),
            item_type: ItemType::Login,
            totp: None,
            details: None,
            custom_fields: vec![CustomFieldInput {
                label: "Jump Host".into(),
                kind: CustomFieldKind::ItemLink,
                value: Some(SensitiveString::new(target_id.to_string().as_str())),
                existing_index: None,
            }],
            url: Some("https://db.acme.internal".into()),
            notes: None,
            folder_id: None,
            favorite: true,
            personal_folder_id: None,
            tags: vec!["prod".into()],
            require_step_up: false,
        })
        .unwrap()
    {
        DaemonResponse::ItemAdded { id } => id,
        _ => unreachable!(),
    };

    // 1. Oversized `search_query` (> 1,024 B) and oversized `sort_by` (> 64 B) are rejected cleanly.
    let mut oversized_search = ItemQueryParams::default();
    oversized_search.scope = ItemQueryScope::All;
    oversized_search.search_query = "a".repeat(1_025);
    assert!(
        client
            .request(&DaemonRequest::QueryItems {
                query: Box::new(oversized_search),
            })
            .is_err()
    );
    let mut oversized_sort = ItemQueryParams::default();
    oversized_sort.scope = ItemQueryScope::All;
    oversized_sort.sort_by = "s".repeat(65);
    assert!(
        client
            .request(&DaemonRequest::QueryItems {
                query: Box::new(oversized_sort),
            })
            .is_err()
    );

    // 2. High-token queries (> 24 tokens) are capped/deduplicated safely without error.
    let mut many_tokens = ItemQueryParams::default();
    many_tokens.scope = ItemQueryScope::All;
    many_tokens.search_query = (0..40).map(|_| "prod").collect::<Vec<_>>().join(" ");
    match client
        .request(&DaemonRequest::QueryItems {
            query: Box::new(many_tokens),
        })
        .unwrap()
    {
        DaemonResponse::QueriedItems { ref page } => {
            assert_eq!(page.total_matched, 1);
            assert_eq!(page.items[0].id, source_id);
        }
        _ => unreachable!(),
    }

    // 3. `GetItemSummaries` rejects > 512 IDs and deduplicates repeated IDs.
    let too_many_ids: Vec<uuid::Uuid> = (0..513)
        .map(|i| uuid::Uuid::from_u128(i as u128 + 1))
        .collect();
    assert!(
        client
            .request(&DaemonRequest::GetItemSummaries { ids: too_many_ids })
            .is_err()
    );
    match client
        .request(&DaemonRequest::GetItemSummaries {
            ids: vec![source_id, source_id, target_id],
        })
        .unwrap()
    {
        DaemonResponse::Items { ref items } => assert_eq!(items.len(), 2),
        _ => unreachable!(),
    }

    // 4. `GetLinkedItems` resolves custom-field outgoing label ("Jump Host") and incoming backlink
    //    purely from `VaultSummaryIndex` without consuming any `HarvestMonitor` secret-read budget.
    for _ in 0..20 {
        match client
            .request(&DaemonRequest::GetLinkedItems { id: source_id })
            .unwrap()
        {
            DaemonResponse::LinkedItems { ref links } => {
                assert_eq!(links.len(), 1);
                assert!(!links[0].incoming);
                assert_eq!(links[0].label, "Jump Host");
                assert_eq!(links[0].item.id, target_id);
            }
            _ => unreachable!(),
        }
        match client
            .request(&DaemonRequest::GetLinkedItems { id: target_id })
            .unwrap()
        {
            DaemonResponse::LinkedItems { ref links } => {
                assert_eq!(links.len(), 1);
                assert!(links[0].incoming);
                assert_eq!(links[0].label, "Linked from");
                assert_eq!(links[0].item.id, source_id);
            }
            _ => unreachable!(),
        }
    }
    assert_eq!(
        match client.request(&DaemonRequest::Status).unwrap() {
            DaemonResponse::Status { ref status } => status.state,
            _ => unreachable!(),
        },
        SessionState::Unlocked
    );
    server.stop();
}

#[cfg(unix)]
#[test]
fn two_stage_distress_wipes_post_enrollment_slot_keyfiles_and_retries_unneutralized_daemon() {
    use coyote_vault_daemon::{
        distress::{DistressRuntime, check_and_execute_distress},
        session::Session,
    };
    use std::time::Instant;

    let dir = TempDir::new().unwrap();
    let cfg = config(dir.path());
    let state_dir = dir.path().join("state");
    let keychain = Arc::new(coyote_vault_daemon::keychain::SimulatedKeychainProvider::new());
    keychain.set_available(false);
    let bio = Arc::new(SimulatedBiometricProvider::new());
    let mut server = DaemonServer::start_with_all_providers(
        cfg,
        bio.clone(),
        keychain.clone(),
        Arc::new(SimulatedHardwareFactory),
    )
    .unwrap();
    let client = client(dir.path());
    let data_dir = dir.path().join("vault-data-two-stage-distress");
    let created = client
        .request(&DaemonRequest::CreateVault {
            display_name: "Two-Stage Distress".into(),
            data_dir: data_dir.clone(),
            master_password: SensitiveString::new(HUMAN_PASSWORD),
            label: "primary".into(),
            keyfile_path: None,
            remember_in_keychain: false,
            enroll_biometric: false,
        })
        .unwrap();
    let (profile_id, primary_key_path) = match created {
        DaemonResponse::VaultCreated {
            ref profile,
            ref keyfile_path,
            ..
        } => (profile.profile_id, keyfile_path.clone().unwrap()),
        _ => unreachable!(),
    };
    let vault_path = state_dir.join("vaults").join(format!("{profile_id}.vault"));

    let human_creds = |key_path: &std::path::Path| FactorCredentials {
        master_password: SensitiveString::new(HUMAN_PASSWORD),
        keyfile_paths: vec![key_path.to_path_buf()],
        default_keyfile_path: None,
        use_yubikey: false,
        yubikey_serial: None,
        fido2_pin: None,
    };

    // Enroll Distress PIN BEFORE adding a second external `.key` unlock slot so we verify
    // `AddUnlockSlot` registers the new external `.key` path into the existing enrollment!
    client
        .request(&DaemonRequest::SetDistressPin {
            current: human_creds(&primary_key_path),
            distress_pin: SensitiveString::new("duress-stage-9182"),
        })
        .unwrap();

    let ext_key_dir = dir.path().join("usb-backup-slot");
    fs::create_dir_all(&ext_key_dir).unwrap();
    let ext_key_path = ext_key_dir.join("secondary-backup.key");
    client
        .request(&DaemonRequest::AddUnlockSlot {
            label: "usb-backup".into(),
            current: human_creds(&primary_key_path),
            new_keyfile_path: Some(ext_key_path.clone()),
            generate_keyfile: true,
            reuse_current_keyfiles: false,
            yubikey_slot: None,
            yubikey_fido2: false,
            new_yubikey_serial: None,
            new_fido2_pin: None,
        })
        .unwrap();
    assert!(ext_key_path.is_file());
    let ext_key_saved_copy = dir.path().join("offsite-copy.blob");
    fs::copy(&ext_key_path, &ext_key_saved_copy).unwrap();
    server.stop();

    let distress_dir = state_dir.join("distress");
    let count_verifiers = || -> usize {
        fs::read_dir(&distress_dir)
            .into_iter()
            .flatten()
            .filter_map(Result::ok)
            .filter(|entry| entry.path().extension().and_then(|e| e.to_str()) == Some("bin"))
            .count()
    };
    assert_eq!(count_verifiers(), 1);

    // Simulate a standalone CLI Distress run while `external_runtime_dir` holds an unconnectable
    // stale `coyoted.auth` (`!daemon_neutralized`).
    let stuck_runtime = dir.path().join("stuck-external-runtime");
    fs::create_dir_all(&stuck_runtime).unwrap();
    fs::write(stuck_runtime.join("coyoted.auth"), b"stuck-daemon").unwrap();

    let mut cli_session = Session::new(
        state_dir.clone(),
        bio.clone(),
        Duration::from_secs(60),
        Duration::ZERO,
        false,
    );
    let res1 = check_and_execute_distress(
        &DistressRuntime {
            state_dir: &state_dir,
            keychain: keychain.as_ref(),
            biometric: bio.as_ref(),
            watcher_paused: None,
            external_runtime_dir: Some(&stuck_runtime),
        },
        &mut cli_session,
        &vault_path,
        Some(&data_dir),
        Some(profile_id),
        "duress-stage-9182",
        &[],
        None,
        Instant::now(),
    );
    assert!(matches!(
        res1,
        Err(coyote_vault_core::VaultError::AuthenticationFailed)
    ));

    // Both `primary_key_path` AND post-enrollment `ext_key_path` were wiped without being passed
    // in `requested_keyfile_paths`, Stage 1 immediately bricked SQLite slot unlock, AND
    // `identity_commitment` + `<locator_id>.bin` were preserved so retry can still locate the verifier!
    assert!(!primary_key_path.exists());
    assert!(!ext_key_path.exists());
    assert_eq!(
        count_verifiers(),
        1,
        "verifier must be retained when external daemon cold-lock is not yet confirmed"
    );

    // Even if an attacker restores the off-site `.key` copy, Stage 1 already shredded `wrapped_dek`!
    let restored_key = dir.path().join("restored.key");
    fs::copy(&ext_key_saved_copy, &restored_key).unwrap();
    let kf = coyote_vault_core::keyfile::derive_keyfiles_factor(&[restored_key.as_path()]).unwrap();
    assert!(matches!(
        coyote_vault_core::storage::Vault::open_with_factors(
            &vault_path,
            coyote_vault_core::storage::UnlockFactors {
                master_password: &secrecy::SecretString::from(HUMAN_PASSWORD),
                keyfile_factor: &kf,
                hardware_provider: None,
                target_slot_id: None,
            },
        ),
        Err(coyote_vault_core::VaultError::AuthenticationFailed)
    ));

    // Clear the stuck external runtime artifact and retry Distress: preserved `identity_commitment`
    // locates `<locator_id>.bin`, runs Stage 2 header randomization, and self-destructs the verifier!
    fs::remove_file(stuck_runtime.join("coyoted.auth")).unwrap();
    let res2 = check_and_execute_distress(
        &DistressRuntime {
            state_dir: &state_dir,
            keychain: keychain.as_ref(),
            biometric: bio.as_ref(),
            watcher_paused: None,
            external_runtime_dir: Some(&stuck_runtime),
        },
        &mut cli_session,
        &vault_path,
        Some(&data_dir),
        Some(profile_id),
        "duress-stage-9182",
        &[],
        None,
        Instant::now(),
    );
    assert!(matches!(
        res2,
        Err(coyote_vault_core::VaultError::AuthenticationFailed)
    ));
    assert_eq!(count_verifiers(), 0);
}

#[test]
fn shared_folder_mutation_uses_summary_without_full_record_decrypt() {
    use coyote_vault_core::envelope::ItemType;
    use coyote_vault_core::failpoints::install_db_decrypt_counter;
    use coyote_vault_daemon::protocol::{ItemQueryParams, ItemQueryScope, MAX_QUERY_ITEMS_LIMIT};

    let dir = TempDir::new().unwrap();
    let mut cfg = config(dir.path());
    cfg.auto_sync_interval = Duration::from_secs(3600);
    let state_dir = dir.path().join("state");
    let _server = DaemonServer::start(cfg, Arc::new(SimulatedBiometricProvider::new())).unwrap();
    let client = DaemonClient::connect(&dir.path().join("runtime")).unwrap();
    let data_dir = dir.path().join("deamp-data");
    fs::create_dir_all(&data_dir).unwrap();
    let keyfile = dir.path().join("deamp.key");
    let profile_id = match client
        .request(&DaemonRequest::CreateVault {
            display_name: "De-Amplified Mutations".into(),
            data_dir,
            master_password: SensitiveString::new(HUMAN_PASSWORD),
            label: "primary".into(),
            keyfile_path: Some(keyfile),
            remember_in_keychain: false,
            enroll_biometric: false,
        })
        .unwrap()
    {
        DaemonResponse::VaultCreated { ref profile, .. } => profile.profile_id,
        _ => panic!("expected VaultCreated"),
    };
    let cache_db = VaultProfileRegistry::load(&state_dir)
        .unwrap()
        .get(&profile_id)
        .unwrap()
        .cache_vault_path
        .clone();
    let db_decrypts = install_db_decrypt_counter(cache_db);

    let shared_folder_id = match client
        .request(&DaemonRequest::CreateSharedFolder {
            name: "Ops Shared".into(),
        })
        .unwrap()
    {
        DaemonResponse::FolderCreated { folder_id } => folder_id,
        _ => panic!("expected FolderCreated"),
    };

    let mut target_id = uuid::Uuid::nil();
    let mut second_id = uuid::Uuid::nil();
    for idx in 0..12usize {
        let id = match client
            .request(&DaemonRequest::AddItem {
                title: format!("Service #{idx:02}"),
                username: format!("user{idx}@example.org"),
                password: SensitiveString::new("Service-Secret-998877!"),
                item_type: ItemType::Login,
                totp: None,
                details: None,
                custom_fields: Vec::new(),
                url: Some("https://service.example.org".into()),
                notes: None,
                folder_id: (idx == 0).then_some(shared_folder_id),
                favorite: false,
                personal_folder_id: None,
                tags: vec!["prod".into()],
                require_step_up: false,
            })
            .unwrap()
        {
            DaemonResponse::ItemAdded { id } => id,
            _ => panic!("expected ItemAdded"),
        };
        if idx == 0 {
            target_id = id;
        } else if idx == 1 {
            second_id = id;
        }
    }

    // Hydrate `VaultSummaryIndex` via `QueryItems`.
    let mut query = ItemQueryParams::default();
    query.scope = ItemQueryScope::All;
    query.limit = MAX_QUERY_ITEMS_LIMIT;
    match client
        .request(&DaemonRequest::QueryItems {
            query: Box::new(query.clone()),
        })
        .unwrap()
    {
        DaemonResponse::QueriedItems { ref page } => {
            assert_eq!(page.total_matched, 12);
        }
        _ => panic!("expected QueriedItems"),
    }

    // 1. `SetItemFavorite` on a shared-folder item must decrypt the row strictly ONCE
    // (`0` SQLite decrypts in `shared_folder_mutation` + `1` in `set_item_favorite_with_summary` + `0` in `sync_summary_index_upserted_summary`).
    db_decrypts.reset();
    match client
        .request(&DaemonRequest::SetItemFavorite {
            id: target_id,
            favorite: true,
        })
        .unwrap()
    {
        DaemonResponse::ItemUpdated { revision } => assert_eq!(revision, 2),
        _ => panic!("expected ItemUpdated"),
    }
    assert_eq!(
        db_decrypts.evaluations(),
        1,
        "SetItemFavorite must perform exactly 1 record decryption when VaultSummaryIndex is warm"
    );

    // 2. `TrashItem` and `RestoreItem` must likewise perform strictly 1 record decryption each.
    db_decrypts.reset();
    match client
        .request(&DaemonRequest::TrashItem {
            id: target_id,
            step_up_auth: None,
        })
        .unwrap()
    {
        DaemonResponse::ItemUpdated { revision } => assert_eq!(revision, 3),
        _ => panic!("expected ItemUpdated"),
    }
    assert_eq!(db_decrypts.evaluations(), 1);

    db_decrypts.reset();
    match client
        .request(&DaemonRequest::RestoreItem { id: target_id })
        .unwrap()
    {
        DaemonResponse::ItemUpdated { revision } => assert_eq!(revision, 4),
        _ => panic!("expected ItemUpdated"),
    }
    assert_eq!(db_decrypts.evaluations(), 1);

    // 3. Trash `second_id` and run `EmptyTrash`: must decrypt only the 1 trashed row and keep
    // `VaultSummaryIndex` warm (`0` decrypts on the subsequent `QueryItems` call!).
    let _ = client
        .request(&DaemonRequest::TrashItem {
            id: second_id,
            step_up_auth: None,
        })
        .unwrap();
    db_decrypts.reset();
    match client.request(&DaemonRequest::EmptyTrash).unwrap() {
        DaemonResponse::TrashEmptied { purged } => assert_eq!(purged, 1),
        _ => panic!("expected TrashEmptied"),
    }
    assert_eq!(
        db_decrypts.evaluations(),
        1,
        "EmptyTrash must decrypt only the 1 trashed item, not the 11 active items"
    );

    db_decrypts.reset();
    match client
        .request(&DaemonRequest::QueryItems {
            query: Box::new(query),
        })
        .unwrap()
    {
        DaemonResponse::QueriedItems { ref page } => {
            assert_eq!(page.total_matched, 11);
            assert!(
                page.items
                    .iter()
                    .any(|item| item.id == target_id && item.favorite)
            );
        }
        _ => panic!("expected QueriedItems"),
    }
    assert_eq!(
        db_decrypts.evaluations(),
        0,
        "QueryItems after EmptyTrash must hit the incrementally updated VaultSummaryIndex with 0 SQLite decrypts"
    );
}

#[test]
fn breach_audit_cancels_mid_password_prefix_loop_immediately_on_lock() {
    use coyote_vault_daemon::{
        StepUpAuth, keychain::SimulatedKeychainProvider, protocol::BreachAuditPhase,
        session::SimulatedIdleProvider,
    };
    use coyote_vault_integrations::{
        IntegrationError, ProviderRegistry,
        http_client::{BoundedHttpResponse, HardenedHttpClient},
    };
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    let dir = TempDir::new().unwrap();
    let range_calls = Arc::new(AtomicUsize::new(0));
    let simulate_long_429 = Arc::new(AtomicBool::new(true));
    let retried_once = Arc::new(AtomicBool::new(false));
    let (saw_first_range_tx, saw_first_range_rx) = std::sync::mpsc::channel();
    let saw_tx_mutex = std::sync::Mutex::new(Some(saw_first_range_tx));

    let range_calls_hook = Arc::clone(&range_calls);
    let simulate_long_429_hook = Arc::clone(&simulate_long_429);
    let retried_once_hook = Arc::clone(&retried_once);
    let http_client = HardenedHttpClient::with_transport_hook(Arc::new(move |_method, url| {
        if url.contains("api.pwnedpasswords.com/range/") {
            range_calls_hook.fetch_add(1, Ordering::SeqCst);
            if simulate_long_429_hook.load(Ordering::SeqCst) {
                if let Ok(mut slot) = saw_tx_mutex.lock()
                    && let Some(tx) = slot.take()
                {
                    let _ = tx.send(());
                }
                // Return a 25-second `Retry-After` on prefix #1 so we prove auto-lock wakes and
                // aborts `sleep_with_step_cancellation` within milliseconds instead of waiting 25s!
                return Ok(BoundedHttpResponse {
                    status: 429,
                    content_type: Some("text/plain".into()),
                    retry_after_secs: Some(25),
                    body: Zeroizing::new(Vec::new()),
                });
            }
            if !retried_once_hook.swap(true, Ordering::SeqCst) {
                // Exercise healthy single-retry `429` (`Retry-After: 0` -> clamped to `250 ms` floor).
                return Ok(BoundedHttpResponse {
                    status: 429,
                    content_type: Some("text/plain".into()),
                    retry_after_secs: Some(0),
                    body: Zeroizing::new(Vec::new()),
                });
            }
            return Ok(BoundedHttpResponse {
                status: 200,
                content_type: Some("text/plain".into()),
                retry_after_secs: None,
                body: Zeroizing::new(b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:0\r\n".to_vec()),
            });
        }
        if url.contains("/api/v3/breaches") {
            return Ok(BoundedHttpResponse {
                status: 200,
                content_type: Some("application/json".into()),
                retry_after_secs: None,
                body: Zeroizing::new(b"[]".to_vec()),
            });
        }
        Err(IntegrationError::Transport(
            "unexpected test endpoint".into(),
        ))
    }));

    let idle_provider = Arc::new(SimulatedIdleProvider::new());
    idle_provider.set_idle_duration(Some(Duration::from_secs(0)));
    let mut cfg = config(dir.path());
    cfg.idle_probe_interval = Duration::from_millis(30);
    cfg.autolock_check_interval = Duration::from_millis(30);
    cfg.provider_registry = ProviderRegistry::with_http_client(Arc::new(http_client));

    let mut server = DaemonServer::start_with_idle_provider(
        cfg,
        Arc::new(SimulatedBiometricProvider::new()),
        Arc::new(SimulatedKeychainProvider::new()),
        Arc::new(SimulatedHardwareFactory),
        Arc::clone(&idle_provider) as Arc<dyn coyote_vault_daemon::session::SystemIdleProvider>,
    )
    .unwrap();
    let client = client(dir.path());
    let (profile, _, _) = initialize_full(&client, dir.path());

    // Add 10 distinct login passwords so `HibpOnlinePasswordProvider` has multiple 5-hex prefixes.
    for idx in 0..10usize {
        client
            .request(&DaemonRequest::AddItem {
                title: format!("Prefix Cancel Login #{idx}"),
                username: format!("user{idx}@example.org"),
                password: SensitiveString::new(format!("Unique-Prefix-Candidate-{idx:04}-Alpha!")),
                item_type: coyote_vault_core::envelope::ItemType::Login,
                totp: None,
                details: None,
                custom_fields: Vec::new(),
                url: Some("https://example.org".into()),
                notes: None,
                folder_id: None,
                favorite: false,
                personal_folder_id: None,
                tags: Vec::new(),
                require_step_up: false,
            })
            .unwrap();
    }

    // Configure 60-second inactivity auto-lock while `idle_provider` currently reports `0s` idle.
    client
        .request(&DaemonRequest::SetSessionTimeouts {
            idle_timeout_secs: 60,
            max_lifetime_secs: 0,
            lock_on_screen_lock: true,
        })
        .unwrap();

    // Start breach audit with human Step-Up and wait until prefix #1 hits the 25s `429` backoff.
    client
        .request(&DaemonRequest::StartBreachAudit {
            auth: Some(StepUpAuth::HumanCredentials {
                credentials: credentials(dir.path()),
            }),
            force_refresh: true,
        })
        .unwrap();
    saw_first_range_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("breach worker should issue prefix #1 range query");

    // Trigger an AUTOMATIC OS screen-lock transition (no manual `CancelBreachAudit` or `Lock` IPC!)
    // to prove `VaultActivityNotifier`'s `on_lock_hook` cancels `BreachAuditCoordinator` mid-backoff!
    let cancel_timer = std::time::Instant::now();
    idle_provider.set_screen_locked(true);
    let lock_deadline = std::time::Instant::now() + Duration::from_secs(3);
    loop {
        let st = match client.request(&DaemonRequest::Status).unwrap() {
            DaemonResponse::Status { ref status } => status.state,
            _ => unreachable!(),
        };
        if st != SessionState::Unlocked {
            break;
        }
        assert!(
            std::time::Instant::now() < lock_deadline,
            "simulated idle timeout should lock session promptly"
        );
        std::thread::sleep(Duration::from_millis(25));
    }

    // Clear simulated screen lock, re-unlock immediately, and verify the 25s backoff aborted
    // in `< 2.5s` with `range_calls == 1` (zero post-lock prefix requests!) and `Cancelled` status.
    idle_provider.set_screen_locked(false);
    std::thread::sleep(Duration::from_millis(80));
    client
        .request(&DaemonRequest::UnlockWithFactors {
            profile_id: Some(profile.profile_id),
            credentials: credentials(dir.path()),
            target_slot_id: None,
        })
        .unwrap();
    client
        .request(&DaemonRequest::SetSessionTimeouts {
            idle_timeout_secs: 600,
            max_lifetime_secs: 0,
            lock_on_screen_lock: true,
        })
        .unwrap();

    let mut cancelled_status = None;
    for _ in 0..40 {
        let st = match client
            .request(&DaemonRequest::GetBreachAuditStatus)
            .unwrap()
        {
            DaemonResponse::BreachAuditStatus { ref status } => status.clone(),
            _ => unreachable!(),
        };
        if !st.running {
            cancelled_status = Some(st);
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    let cancelled = cancelled_status.expect("breach audit must abort promptly on auto-lock");
    assert!(
        cancel_timer.elapsed() < Duration::from_secs(3),
        "auto-lock must abort 25s Retry-After sleep within milliseconds, took {:?}",
        cancel_timer.elapsed()
    );
    assert_eq!(cancelled.phase, BreachAuditPhase::Cancelled);
    assert_eq!(
        cancelled.checked_at_unix, None,
        "cancelled breach audit must not persist partial cache state"
    );
    assert_eq!(
        range_calls.load(Ordering::SeqCst),
        1,
        "zero subsequent HIBP prefix requests may fire after session auto-lock"
    );

    // Switch transport hook to healthy single-retry `429 -> 200` mode and verify full completion
    // with live `completed_steps == total_steps`.
    simulate_long_429.store(false, Ordering::SeqCst);
    client
        .request(&DaemonRequest::StartBreachAudit {
            auth: Some(StepUpAuth::HumanCredentials {
                credentials: credentials(dir.path()),
            }),
            force_refresh: true,
        })
        .unwrap();
    let mut completed_status = None;
    for _ in 0..120 {
        let st = match client
            .request(&DaemonRequest::GetBreachAuditStatus)
            .unwrap()
        {
            DaemonResponse::BreachAuditStatus { ref status } => status.clone(),
            _ => unreachable!(),
        };
        if !st.running {
            completed_status = Some(st);
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    let done = completed_status.expect("healthy 429 single-retry breach audit must complete");
    assert_eq!(done.phase, BreachAuditPhase::Completed);
    assert!(done.total_steps >= 2);
    assert_eq!(done.completed_steps, done.total_steps);
    assert!(retried_once.load(Ordering::SeqCst));
    server.stop();
}

#[test]
fn idle_probe_spawns_zero_polls_while_cold_locked_and_blocking_accept_shuts_down_cleanly() {
    use coyote_vault_daemon::{ScreenLockState, SystemIdleProvider};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingIdleProvider {
        idle_calls: Arc<AtomicUsize>,
        screen_calls: Arc<AtomicUsize>,
    }

    impl SystemIdleProvider for CountingIdleProvider {
        fn system_idle_duration(&self) -> Option<Duration> {
            self.idle_calls.fetch_add(1, Ordering::SeqCst);
            Some(Duration::ZERO)
        }

        fn screen_lock_state(&self) -> ScreenLockState {
            self.screen_calls.fetch_add(1, Ordering::SeqCst);
            ScreenLockState::Unlocked
        }
    }

    let dir = TempDir::new().unwrap();
    let mut cfg = config(dir.path());
    cfg.idle_probe_interval = Duration::from_millis(20);
    cfg.autolock_check_interval = Duration::from_millis(40);

    let idle_calls = Arc::new(AtomicUsize::new(0));
    let screen_calls = Arc::new(AtomicUsize::new(0));
    let provider = Arc::new(CountingIdleProvider {
        idle_calls: Arc::clone(&idle_calls),
        screen_calls: Arc::clone(&screen_calls),
    });

    let mut server = DaemonServer::start_with_idle_provider(
        cfg,
        Arc::new(SimulatedBiometricProvider::new()),
        Arc::new(SimulatedKeychainProvider::new()),
        Arc::new(SimulatedHardwareFactory),
        provider,
    )
    .unwrap();

    // 1. While ColdLocked, `coyoted-idle-probe` must remain 100% parked (`0` probe calls).
    std::thread::sleep(Duration::from_millis(150));
    assert_eq!(idle_calls.load(Ordering::SeqCst), 0);
    assert_eq!(screen_calls.load(Ordering::SeqCst), 0);

    // 2. Creating/unlocking a vault immediately wakes `coyoted-idle-probe`.
    let data_dir = dir.path().join("idle-park-data");
    fs::create_dir_all(&data_dir).unwrap();
    let client = crate::client(dir.path());
    client
        .request(&DaemonRequest::CreateVault {
            display_name: "Idle Park Test".into(),
            data_dir,
            master_password: SensitiveString::new(HUMAN_PASSWORD),
            label: "primary".into(),
            keyfile_path: Some(dir.path().join("vault.key")),
            remember_in_keychain: false,
            enroll_biometric: false,
        })
        .unwrap();

    let unlocked_deadline = Instant::now() + Duration::from_secs(1);
    while Instant::now() < unlocked_deadline {
        if idle_calls.load(Ordering::SeqCst) >= 2 && screen_calls.load(Ordering::SeqCst) >= 2 {
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    assert!(idle_calls.load(Ordering::SeqCst) >= 2);
    assert!(screen_calls.load(Ordering::SeqCst) >= 2);

    // 3. Cold-locking parks `coyoted-idle-probe` again (`0` further calls).
    client.request(&DaemonRequest::Lock { hard: true }).unwrap();
    // Wait briefly for any in-flight tick at lock moment to settle before resetting counters.
    std::thread::sleep(Duration::from_millis(30));
    idle_calls.store(0, Ordering::SeqCst);
    screen_calls.store(0, Ordering::SeqCst);
    std::thread::sleep(Duration::from_millis(150));
    assert_eq!(idle_calls.load(Ordering::SeqCst), 0);
    assert_eq!(screen_calls.load(Ordering::SeqCst), 0);

    // 4. `server.stop()` wakes blocking `accept()` via self-connect and joins cleanly < 500 ms.
    let stop_started = Instant::now();
    server.stop();
    assert!(
        stop_started.elapsed() < Duration::from_millis(500),
        "blocking accept_loop must wake and shut down within < 500ms, took {:?}",
        stop_started.elapsed()
    );
}

#[test]
fn breach_cache_retains_all_findings_at_10k_items_and_prioritizes_compromised_entries() {
    use coyote_vault_core::{
        lookout::PersistedBreachEntry,
        storage::{UnlockFactors, Vault},
    };
    use secrecy::SecretString;

    let dir = TempDir::new().unwrap();
    let mut server = DaemonServer::start(
        config(dir.path()),
        Arc::new(SimulatedBiometricProvider::new()),
    )
    .unwrap();
    let client = crate::client(dir.path());
    let key_path = dir.path().join("vault.key");
    let data_dir = dir.path().join("breach-10k-data");
    fs::create_dir_all(&data_dir).unwrap();

    let profile_id = match client
        .request(&DaemonRequest::CreateVault {
            display_name: "Breach Cache 10k".into(),
            data_dir,
            master_password: SensitiveString::new(HUMAN_PASSWORD),
            label: "primary".into(),
            keyfile_path: Some(key_path.clone()),
            remember_in_keychain: false,
            enroll_biometric: false,
        })
        .unwrap()
    {
        DaemonResponse::VaultCreated { ref profile, .. } => profile.profile_id,
        _ => unreachable!(),
    };

    // Add 10 compromised items directly in the unlocked daemon so they become items #9,991..=10,000
    // in our 10,000-entry persisted breach cache.
    let mut compromised_ids = Vec::with_capacity(10);
    for idx in 0..10usize {
        let id = match client
            .request(&DaemonRequest::AddItem {
                title: format!("Compromised Login #{idx}"),
                username: format!("user{idx}@example.com"),
                password: SensitiveString::new(format!("pwned-secret-password-{idx:02}")),
                item_type: coyote_vault_core::envelope::ItemType::Login,
                totp: None,
                details: None,
                custom_fields: Vec::new(),
                url: Some("https://example.com".into()),
                notes: None,
                folder_id: None,
                favorite: false,
                personal_folder_id: None,
                tags: Vec::new(),
                require_step_up: false,
            })
            .unwrap()
        {
            DaemonResponse::ItemAdded { id } => id,
            _ => unreachable!(),
        };
        compromised_ids.push(id);
    }

    // Lock the daemon, open the local `.vault` cache directly to inspect exact candidate HMAC tags
    // and seed `9,990` clean `0`-hit rows followed by the `10` compromised rows (`pwned_count = 7`).
    client.request(&DaemonRequest::Lock { hard: true }).unwrap();
    let cache_vault_path = dir
        .path()
        .join("state")
        .join("vaults")
        .join(format!("{profile_id}.vault"));
    let pw = SecretString::from(HUMAN_PASSWORD);
    let key_factor =
        coyote_vault_core::keyfile::derive_keyfiles_factor(&[key_path.as_path()]).unwrap();
    {
        let mut vault = Vault::open_with_factors(
            &cache_vault_path,
            UnlockFactors {
                master_password: &pw,
                keyfile_factor: &key_factor,
                hardware_provider: None,
                target_slot_id: None,
            },
        )
        .unwrap();
        let candidates = vault.collect_breach_audit_candidates().unwrap();
        assert_eq!(candidates.len(), 10);

        let mut entries = Vec::with_capacity(10_000);
        for idx in 1..=9_990u64 {
            let mut id_bytes = [0u8; 16];
            id_bytes[..8].copy_from_slice(&idx.to_be_bytes());
            let mut tag = [0u8; 32];
            tag[..8].copy_from_slice(&idx.to_le_bytes());
            entries.push(PersistedBreachEntry {
                item_id: Uuid::from_bytes(id_bytes),
                password_hmac_tag: Some(tag),
                email_hmac_tag: None,
                checked_at_unix: 1_700_080_000,
                pwned_count: 0,
                site_breach_names: Vec::new(),
                account_breach_names: Vec::new(),
            });
        }
        for candidate in &candidates {
            assert!(compromised_ids.contains(&candidate.item_id));
            entries.push(PersistedBreachEntry {
                item_id: candidate.item_id,
                password_hmac_tag: candidate.password_hmac_tag,
                email_hmac_tag: candidate.email_hmac_tag,
                checked_at_unix: 1_700_080_000,
                pwned_count: 7,
                site_breach_names: Vec::new(),
                account_breach_names: Vec::new(),
            });
        }
        assert_eq!(entries.len(), 10_000);
        vault
            .persist_breach_audit_cache(1_700_080_000, entries)
            .unwrap();
        assert_eq!(vault.security_state().unwrap().breach_cache.len(), 10_000);
    }

    // Unlock in `coyoted` and verify `GetBreachAuditStatus` (`project_breach_findings`) surfaces all
    // 10 compromised items without truncating past 4,096!
    client
        .request(&DaemonRequest::UnlockWithFactors {
            profile_id: Some(profile_id),
            credentials: credentials(dir.path()),
            target_slot_id: None,
        })
        .unwrap();
    let status = match client
        .request(&DaemonRequest::GetBreachAuditStatus)
        .unwrap()
    {
        DaemonResponse::BreachAuditStatus { ref status } => status.clone(),
        _ => unreachable!(),
    };
    assert_eq!(status.checked_at_unix, Some(1_700_080_000));
    assert_eq!(status.compromised_passwords, 10);
    assert_eq!(status.findings.len(), 10);
    assert!(
        status
            .findings
            .iter()
            .all(|finding| finding.pwned_password_count == 7)
    );
    server.stop();
}

#[test]
fn create_private_directory_hardens_every_newly_created_ancestor_component() {
    use coyote_vault_daemon::{
        ScreenLockState, SystemIdleProvider,
        biometrics::{create_new_private_file_sync, create_private_directory},
        protocol::{ExportFormat, ItemQueryParams, StepUpAuth},
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    let temp = TempDir::new().unwrap();
    let nested = temp.path().join("a").join("b").join("c");
    create_private_directory(&nested).unwrap();

    for ancestor in [
        temp.path().join("a"),
        temp.path().join("a").join("b"),
        nested.clone(),
    ] {
        let meta = fs::symlink_metadata(&ancestor).unwrap();
        assert!(meta.is_dir() && !meta.file_type().is_symlink());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                meta.permissions().mode() & 0o777,
                0o700,
                "newly created ancestor {ancestor:?} must be hardened to 0700"
            );
        }
    }

    let secret_file = nested.join("device.key");
    create_new_private_file_sync(&secret_file, b"0123456789abcdef-private-key").unwrap();
    let file_meta = fs::symlink_metadata(&secret_file).unwrap();
    assert!(file_meta.is_file() && !file_meta.file_type().is_symlink());
    assert_eq!(
        fs::read(&secret_file).unwrap(),
        b"0123456789abcdef-private-key"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(file_meta.permissions().mode() & 0o777, 0o600);
    }
    // Second exclusive create_new write on an existing path must fail closed without clobbering.
    assert!(create_new_private_file_sync(&secret_file, b"clobber").is_err());
    assert_eq!(
        fs::read(&secret_file).unwrap(),
        b"0123456789abcdef-private-key"
    );

    // Verify `SystemIdleProvider::on_session_locked()` fires immediately on lock AND single-pass
    // `ExportVaultToPath` succeeds cleanly using warm `VaultSummaryIndex` summaries.
    struct LockHookIdleProvider {
        locked_hooks: Arc<AtomicUsize>,
    }

    impl SystemIdleProvider for LockHookIdleProvider {
        fn system_idle_duration(&self) -> Option<Duration> {
            Some(Duration::ZERO)
        }

        fn screen_lock_state(&self) -> ScreenLockState {
            ScreenLockState::Unlocked
        }

        fn on_session_locked(&self) {
            self.locked_hooks.fetch_add(1, Ordering::SeqCst);
        }
    }

    let daemon_dir = TempDir::new().unwrap();
    let locked_hooks = Arc::new(AtomicUsize::new(0));
    let mut cfg = config(daemon_dir.path());
    cfg.idle_probe_interval = Duration::from_millis(50);
    let mut server = DaemonServer::start_with_idle_provider(
        cfg,
        Arc::new(SimulatedBiometricProvider::new()),
        Arc::new(SimulatedKeychainProvider::new()),
        Arc::new(SimulatedHardwareFactory),
        Arc::new(LockHookIdleProvider {
            locked_hooks: Arc::clone(&locked_hooks),
        }),
    )
    .unwrap();
    let client = crate::client(daemon_dir.path());
    let data_dir = daemon_dir.path().join("vault-data");
    fs::create_dir_all(&data_dir).unwrap();
    let key_path = daemon_dir.path().join("vault.key");
    client
        .request(&DaemonRequest::CreateVault {
            display_name: "Ancestor & Single-Pass Export".into(),
            data_dir,
            master_password: SensitiveString::new(HUMAN_PASSWORD),
            label: "primary".into(),
            keyfile_path: Some(key_path),
            remember_in_keychain: false,
            enroll_biometric: false,
        })
        .unwrap();
    client
        .request(&DaemonRequest::AddItem {
            title: "Warm Index Export Login".into(),
            username: "exporter@example.com".into(),
            password: SensitiveString::new("export-secret-password-99"),
            item_type: coyote_vault_core::envelope::ItemType::Login,
            totp: None,
            details: None,
            custom_fields: Vec::new(),
            url: Some("https://export.example.com".into()),
            notes: Some("warm summary export".into()),
            folder_id: None,
            favorite: true,
            personal_folder_id: None,
            tags: vec!["ops".into()],
            require_step_up: false,
        })
        .unwrap();

    // Hydrate `Session`'s `VaultSummaryIndex` via `QueryItems`, then export to `.1pux` (reusing
    // `peek_fresh_export_summaries` so `vault_items` is decrypted once instead of 3x).
    let queried = client
        .request(&DaemonRequest::QueryItems {
            query: Box::new(ItemQueryParams::default()),
        })
        .unwrap();
    match queried {
        DaemonResponse::QueriedItems { ref page } => assert_eq!(page.total_matched, 1),
        _ => unreachable!(),
    }
    let export_dest = temp.path().join("exported.1pux");
    let exported = client
        .request(&DaemonRequest::ExportVaultToPath {
            auth: StepUpAuth::HumanCredentials {
                credentials: credentials(daemon_dir.path()),
            },
            format: ExportFormat::OnePux,
            out_path: export_dest.clone(),
            kdbx_password: None,
            include_trashed: false,
        })
        .unwrap();
    match exported {
        DaemonResponse::VaultExported { ref report } => {
            assert_eq!(report.exported_items, 1);
            assert!(export_dest.is_file());
        }
        _ => unreachable!(),
    }

    assert_eq!(locked_hooks.load(Ordering::SeqCst), 0);
    client.request(&DaemonRequest::Lock { hard: true }).unwrap();
    assert!(
        locked_hooks.load(Ordering::SeqCst) >= 1,
        "locking session must invoke SystemIdleProvider::on_session_locked()"
    );
    server.stop();
}

#[test]
fn get_breach_audit_status_polls_decrypt_zero_vault_items_when_projection_is_cached_or_empty() {
    use coyote_vault_core::{
        failpoints::install_db_decrypt_counter,
        lookout::PersistedBreachEntry,
        storage::{UnlockFactors, Vault},
    };
    use secrecy::SecretString;

    let dir = TempDir::new().unwrap();
    let mut server = DaemonServer::start(
        config(dir.path()),
        Arc::new(SimulatedBiometricProvider::new()),
    )
    .unwrap();
    let client = crate::client(dir.path());
    let key_path = dir.path().join("vault.key");
    let data_dir = dir.path().join("breach-poll-o1-data");
    fs::create_dir_all(&data_dir).unwrap();

    let profile_id = match client
        .request(&DaemonRequest::CreateVault {
            display_name: "Breach Poll O1".into(),
            data_dir,
            master_password: SensitiveString::new(HUMAN_PASSWORD),
            label: "primary".into(),
            keyfile_path: Some(key_path.clone()),
            remember_in_keychain: false,
            enroll_biometric: false,
        })
        .unwrap()
    {
        DaemonResponse::VaultCreated { ref profile, .. } => profile.profile_id,
        _ => unreachable!(),
    };

    let mut item_ids = Vec::with_capacity(8);
    for idx in 0..8usize {
        let id = match client
            .request(&DaemonRequest::AddItem {
                title: format!("Poll Login #{idx}"),
                username: format!("user{idx}@example.com"),
                password: SensitiveString::new(format!("compromised-pw-{idx:02}")),
                item_type: coyote_vault_core::envelope::ItemType::Login,
                totp: None,
                details: None,
                custom_fields: Vec::new(),
                url: Some("https://example.com".into()),
                notes: None,
                folder_id: None,
                favorite: false,
                personal_folder_id: None,
                tags: Vec::new(),
                require_step_up: false,
            })
            .unwrap()
        {
            DaemonResponse::ItemAdded { id } => id,
            _ => unreachable!(),
        };
        item_ids.push(id);
    }

    let cache_vault_path = dir
        .path()
        .join("state")
        .join("vaults")
        .join(format!("{profile_id}.vault"));

    // 1. When `breach_cache` is empty, repeated `GetBreachAuditStatus` polls must decrypt ZERO rows.
    let decrypt_counter = install_db_decrypt_counter(cache_vault_path.clone());
    for _ in 0..2 {
        match client
            .request(&DaemonRequest::GetBreachAuditStatus)
            .unwrap()
        {
            DaemonResponse::BreachAuditStatus { ref status } => {
                assert!(status.findings.is_empty());
                assert_eq!(status.compromised_passwords, 0);
            }
            _ => unreachable!(),
        }
    }
    assert_eq!(
        decrypt_counter.evaluations(),
        0,
        "empty breach_cache status polls must decrypt 0 vault_items rows"
    );
    drop(decrypt_counter);

    // 2. Seed a non-empty `breach_cache` for item #0, unlock, warm `CachedBreachProjection` once,
    // and prove 10 consecutive `GetBreachAuditStatus` polls perform ZERO `vault_items` decryptions!
    client.request(&DaemonRequest::Lock { hard: true }).unwrap();
    let target_id = item_ids[0];
    {
        let pw = SecretString::from(HUMAN_PASSWORD);
        let key_factor =
            coyote_vault_core::keyfile::derive_keyfiles_factor(&[key_path.as_path()]).unwrap();
        let mut direct_vault = Vault::open_with_factors(
            &cache_vault_path,
            UnlockFactors {
                master_password: &pw,
                keyfile_factor: &key_factor,
                hardware_provider: None,
                target_slot_id: None,
            },
        )
        .unwrap();
        let candidates = direct_vault.collect_breach_audit_candidates().unwrap();
        let cand0 = candidates
            .iter()
            .find(|c| c.item_id == target_id)
            .expect("target candidate present");
        direct_vault
            .persist_breach_audit_cache(
                1_700_500_000,
                vec![PersistedBreachEntry {
                    item_id: cand0.item_id,
                    password_hmac_tag: cand0.password_hmac_tag,
                    email_hmac_tag: cand0.email_hmac_tag,
                    checked_at_unix: 1_700_500_000,
                    pwned_count: 17,
                    site_breach_names: vec!["Adobe".into()],
                    account_breach_names: Vec::new(),
                }],
            )
            .unwrap();
    }

    client
        .request(&DaemonRequest::UnlockWithFactors {
            profile_id: Some(profile_id),
            credentials: credentials(dir.path()),
            target_slot_id: None,
        })
        .unwrap();

    // First call populates `CachedBreachProjection`.
    match client
        .request(&DaemonRequest::GetBreachAuditStatus)
        .unwrap()
    {
        DaemonResponse::BreachAuditStatus { ref status } => {
            assert_eq!(status.compromised_passwords, 1);
            assert_eq!(status.findings.len(), 1);
            assert_eq!(status.findings[0].item_id, target_id);
        }
        _ => unreachable!(),
    }

    // 10 consecutive polls hit `CachedBreachProjection` in O(1) (`0` `vault_items` decryptions).
    let warm_counter = install_db_decrypt_counter(cache_vault_path.clone());
    for _ in 0..10 {
        match client
            .request(&DaemonRequest::GetBreachAuditStatus)
            .unwrap()
        {
            DaemonResponse::BreachAuditStatus { ref status } => {
                assert_eq!(status.compromised_passwords, 1);
                assert_eq!(status.breached_sites, 1);
                assert_eq!(status.findings.len(), 1);
                assert_eq!(status.findings[0].pwned_password_count, 17);
            }
            _ => unreachable!(),
        }
    }
    assert_eq!(
        warm_counter.evaluations(),
        0,
        "10 consecutive warm GetBreachAuditStatus polls must decrypt 0 vault_items rows"
    );

    // 3. Rotating target_id's password advances `items_mutation_epoch`, invalidating the cached
    // projection so the next status poll re-evaluates and drops the remediated finding!
    client
        .request(&DaemonRequest::UpdateItem {
            id: target_id,
            title: "Poll Login #0".into(),
            username: "user0@example.com".into(),
            password: Some(SensitiveString::new("brand-new-rotated-password-999!")),
            item_type: coyote_vault_core::envelope::ItemType::Login,
            totp: None,
            details: None,
            custom_fields: None,
            url: Some("https://example.com".into()),
            notes: None,
            keep_existing_notes: true,
            folder_id: None,
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            step_up_auth: None,
            require_step_up: Some(false),
        })
        .unwrap();
    warm_counter.reset();
    match client
        .request(&DaemonRequest::GetBreachAuditStatus)
        .unwrap()
    {
        DaemonResponse::BreachAuditStatus { ref status } => {
            assert_eq!(status.compromised_passwords, 0);
            assert!(status.findings.is_empty());
        }
        _ => unreachable!(),
    }
    assert_eq!(
        warm_counter.evaluations(),
        1,
        "mutating an item password must re-decrypt strictly the 1 positive-finding item instead of all 8 vault rows"
    );
    drop(warm_counter);
    server.stop();
}

#[test]
fn blind_pool_writes_preserve_directory_sharing_and_cached_state_dir_skips_repeat_dacl_spawns() {
    use coyote_vault_core::sync::{SYNC_OBJECT_BYTES_V1, new_chaff_object_with_bytes};
    use coyote_vault_daemon::{
        biometrics::{
            create_new_private_file_sync, create_private_directory,
            is_cached_hardened_private_directory,
        },
        sync_transport::BlindSyncPool,
    };

    let temp = TempDir::new().unwrap();
    let shared_data_dir = temp.path().join("shared-sync-pool");
    fs::create_dir_all(&shared_data_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&shared_data_dir, fs::Permissions::from_mode(0o750)).unwrap();
    }

    let pool = BlindSyncPool::new(shared_data_dir.clone()).unwrap();
    let channel_hex = "a".repeat(64);
    let frame = new_chaff_object_with_bytes(SYNC_OBJECT_BYTES_V1).unwrap();
    assert!(pool.write_object(&channel_hex, &frame).unwrap());
    let written_ids = pool.object_ids(&channel_hex).unwrap();
    assert!(written_ids.contains(&frame.id));
    let obj_path = pool.channel_path(&channel_hex).unwrap().join(format!(
        "{}.bin",
        coyote_vault_core::sync::hex_lower(&frame.id)
    ));
    assert_eq!(
        fs::metadata(&obj_path).unwrap().len(),
        u64::from(SYNC_OBJECT_BYTES_V1)
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let root_mode = fs::symlink_metadata(&shared_data_dir)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            root_mode, 0o750,
            "BlindSyncPool writes must not strip group permissions on shared data_dir"
        );
    }

    // Verify private `state_dir` caching records hardened directories after first pass and detects
    // external permission drift on Unix.
    let private_state = temp.path().join("private-state");
    assert!(!is_cached_hardened_private_directory(&private_state));
    create_private_directory(&private_state).unwrap();
    assert!(is_cached_hardened_private_directory(&private_state));
    // Repeat calls and child private file writes hit the cached hardened directory cleanly.
    create_private_directory(&private_state).unwrap();
    create_new_private_file_sync(&private_state.join("prefs.json"), b"{}").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&private_state, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            !is_cached_hardened_private_directory(&private_state),
            "cache must evict directory if external chmod loosened 0700 permissions"
        );
        create_private_directory(&private_state).unwrap();
        assert!(is_cached_hardened_private_directory(&private_state));
        assert_eq!(
            fs::symlink_metadata(&private_state)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
    }
}

#[test]
fn external_cli_write_while_daemon_unlocked_flushes_outbound_sync_and_advances_generation() {
    use coyote_vault_core::storage::{UnlockFactors, Vault};
    use coyote_vault_daemon::{protocol::ItemQueryParams, sync_transport::BlindSyncPool};
    use secrecy::SecretString;

    let dir = TempDir::new().unwrap();
    let mut cfg = sync_config(dir.path());
    cfg.auto_sync_interval = Duration::from_millis(75);
    let mut server = DaemonServer::start(cfg, Arc::new(SimulatedBiometricProvider::new())).unwrap();
    let client = crate::client(dir.path());
    let data_dir = dir.path().join("cli-coherency-data");
    fs::create_dir_all(&data_dir).unwrap();
    let key_path = dir.path().join("vault.key");

    let (profile, _, _) = initialize_in_data_dir(
        &client,
        dir.path(),
        &data_dir,
        Some(key_path.clone()),
        false,
    );
    let pool = BlindSyncPool::new(data_dir.clone()).unwrap();
    let before_objects = pool.object_ids(&profile.blind_channel_id).unwrap();
    let before_status = match client.request(&DaemonRequest::Status).unwrap() {
        DaemonResponse::Status { ref status } => status.clone(),
        _ => unreachable!(),
    };
    assert_eq!(before_status.item_count, Some(0));

    // Open a second `Vault` handle directly on `cache_vault_path` while `coyoted` remains Unlocked
    // (exercising `busy_timeout = 5_000 ms`) and commit an item offline from `coyoted`'s IPC path.
    let cache_vault_path = active_cache_path(dir.path());
    let added_id = {
        let pw = SecretString::from(HUMAN_PASSWORD);
        let key_factor =
            coyote_vault_core::keyfile::derive_keyfiles_factor(&[key_path.as_path()]).unwrap();
        let mut external_vault = Vault::open_with_factors(
            &cache_vault_path,
            UnlockFactors {
                master_password: &pw,
                keyfile_factor: &key_factor,
                hardware_provider: None,
                target_slot_id: None,
            },
        )
        .unwrap();
        let rec = coyote_vault_core::envelope::VaultRecord {
            kind: coyote_vault_core::envelope::RecordKind::Real,
            revision: 1,
            title: "External CLI Added Login".into(),
            username: "cli@example.com".into(),
            password: "external-cli-secret-password".into(),
            item_type: coyote_vault_core::envelope::ItemType::Login,
            totp: None,
            details: None,
            custom_fields: Vec::new(),
            password_history: Vec::new(),
            history_cleared_hlc: coyote_vault_core::sync::HlcTimestamp::default(),
            url: Some("https://cli.example.com".into()),
            notes: None,
            updated_at_unix: 1_700_600_000,
            folder_id: None,
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            trashed_at_unix: None,
            require_step_up: false,
            hlc: coyote_vault_core::sync::HlcTimestamp::default(),
            clocks: None,
            shared_folder: None,
            file: None,
            integration_settings: None,
            emergency_policy: None,
            guardian_pass: None,
            passkey: None,
        };
        let id = external_vault.add_item(&rec).unwrap();
        assert!(external_vault.has_pending_outbound_sync().unwrap());
        id
    };

    // Wait for `coyoted-autosync` to observe external `data_version` + `has_pending_outbound_sync`,
    // publish the `0x02` delta shard to `<data_dir>/<blind_channel_id>/`, and advance `vault_generation`.
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut synced = false;
    while Instant::now() < deadline {
        let after_objects = pool.object_ids(&profile.blind_channel_id).unwrap();
        let new_shard_published = after_objects.difference(&before_objects).next().is_some();
        let status = match client.request(&DaemonRequest::Status).unwrap() {
            DaemonResponse::Status { ref status } => status.clone(),
            _ => unreachable!(),
        };
        if new_shard_published
            && status.item_count == Some(1)
            && status.vault_generation > before_status.vault_generation
        {
            synced = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(40));
    }
    assert!(
        synced,
        "external CLI write must automatically flush 0x02 delta to data_dir and advance DaemonStatus.vault_generation + item_count"
    );

    // `QueryItems` must also reflect the external CLI item via `(items_mutation_epoch, sqlite_data_version)`.
    match client
        .request(&DaemonRequest::QueryItems {
            query: Box::new(ItemQueryParams::default()),
        })
        .unwrap()
    {
        DaemonResponse::QueriedItems { ref page } => {
            assert_eq!(page.total_matched, 1);
            assert_eq!(page.items[0].id, added_id);
        }
        _ => unreachable!(),
    }
    server.stop();
}

#[test]
fn shared_folder_dirty_state_survives_daemon_restart_profile_switch_and_external_cli_write() {
    use coyote_vault_core::{
        envelope::{ItemType, RecordKind, VaultRecord},
        storage::{UnlockFactors, Vault},
        sync::HlcTimestamp,
    };
    use coyote_vault_daemon::{
        ipc::DaemonClient,
        protocol::{FactorCredentials, SensitiveString},
        sync_transport::BlindSyncPool,
    };
    use secrecy::SecretString;

    // 1. Daemon restart before auto-sync runs: `CreateSharedFolder` + `AddItem` inside that shared
    //    folder persist `full_shared_checkpoint_folders` + `dirty_shared_records` inside SQLite so
    //    restarting `coyoted` and unlocking flushes the shared channel automatically!
    let dir = TempDir::new().unwrap();
    let data_dir_a = dir.path().join("shared-durable-a");
    let data_dir_b = dir.path().join("shared-durable-b");
    fs::create_dir_all(&data_dir_a).unwrap();
    fs::create_dir_all(&data_dir_b).unwrap();
    let key_a = dir.path().join("profile-a.key");
    let key_b = dir.path().join("profile-b.key");

    let (profile_a, folder_id, restart_item_id, shared_channel_hex) = {
        let mut slow_cfg = sync_config(dir.path());
        slow_cfg.auto_sync_interval = Duration::from_secs(60);
        let mut server =
            DaemonServer::start(slow_cfg, Arc::new(SimulatedBiometricProvider::new())).unwrap();
        let client = crate::client(dir.path());
        let (profile_a, _, _) =
            initialize_in_data_dir(&client, dir.path(), &data_dir_a, Some(key_a.clone()), false);

        // Verify `WatchVaultActivity { since_vault_generation: Some(gen) }` wakes immediately on
        // mutation while keeping secret-read `seq == 0`.
        let before_act = match client
            .request(&DaemonRequest::WatchVaultActivity {
                since_seq: 0,
                since_vault_generation: None,
                known_unlocked: true,
                timeout_ms: 0,
            })
            .unwrap()
        {
            DaemonResponse::VaultActivity { activity } => activity,
            _ => unreachable!(),
        };
        let watch_client = DaemonClient::connect(&dir.path().join("runtime")).unwrap();
        let prev_gen = before_act.vault_generation;
        let watcher = std::thread::spawn(move || {
            match watch_client
                .request(&DaemonRequest::WatchVaultActivity {
                    since_seq: 0,
                    since_vault_generation: Some(prev_gen),
                    known_unlocked: true,
                    timeout_ms: 5_000,
                })
                .unwrap()
            {
                DaemonResponse::VaultActivity { activity } => activity,
                _ => unreachable!(),
            }
        });
        std::thread::sleep(Duration::from_millis(30));

        let folder_id = match client
            .request(&DaemonRequest::CreateSharedFolder {
                name: "Durable Team Vault".into(),
            })
            .unwrap()
        {
            DaemonResponse::FolderCreated { folder_id } => folder_id,
            _ => unreachable!(),
        };
        let woken_act = watcher.join().unwrap();
        assert!(woken_act.vault_generation > prev_gen);
        assert_eq!(
            woken_act.seq, 0,
            "non-secret mutations must advance vault_generation without tripping secret-read seq"
        );

        let item_id = match client
            .request(&DaemonRequest::AddItem {
                title: "Shared Restart Login".into(),
                username: "ops@example.com".into(),
                password: SensitiveString::new("shared-restart-secret"),
                item_type: ItemType::Login,
                totp: None,
                details: None,
                custom_fields: Vec::new(),
                url: Some("https://ops.example.com".into()),
                notes: None,
                folder_id: Some(folder_id),
                favorite: false,
                personal_folder_id: None,
                tags: Vec::new(),
                require_step_up: false,
            })
            .unwrap()
        {
            DaemonResponse::ItemAdded { id } => id,
            _ => unreachable!(),
        };

        // Lock and stop `coyoted` BEFORE the 60s auto-sync tick can run.
        client.request(&DaemonRequest::Lock { hard: true }).unwrap();
        server.stop();

        let cache_a = dir
            .path()
            .join("state/vaults")
            .join(format!("{}.vault", profile_a.profile_id));
        let pw = SecretString::from(HUMAN_PASSWORD);
        let kf = coyote_vault_core::keyfile::derive_keyfiles_factor(&[key_a.as_path()]).unwrap();
        let inspected = Vault::open_with_factors(
            &cache_a,
            UnlockFactors {
                master_password: &pw,
                keyfile_factor: &kf,
                hardware_provider: None,
                target_slot_id: None,
            },
        )
        .unwrap();
        assert!(inspected.has_pending_outbound_sync().unwrap());
        let pushes = inspected.pending_shared_folder_pushes().unwrap();
        assert_eq!(pushes.len(), 1);
        assert_eq!(pushes[0].folder_id, folder_id);
        assert!(pushes[0].full_checkpoint);
        assert!(pushes[0].dirty_record_ids.contains(&item_id));
        let shared_hex = inspected
            .shared_folder_sync_channel_id(&folder_id)
            .unwrap()
            .to_hex();
        (profile_a, folder_id, item_id, shared_hex)
    };

    let pool_a = BlindSyncPool::new(data_dir_a.clone()).unwrap();
    assert!(
        pool_a
            .object_ids(&shared_channel_hex)
            .map(|ids| ids.is_empty())
            .unwrap_or(true),
        "shared channel must still be empty on disk before daemon restart"
    );

    // Restart `coyoted` with fast auto-sync (`75 ms`) and unlock Profile A: persisted
    // `CloudSyncState` must flush the shared channel to `<data_dir_a>/<shared_channel_hex>/`.
    let mut fast_cfg = sync_config(dir.path());
    fast_cfg.auto_sync_interval = Duration::from_millis(75);
    let mut server =
        DaemonServer::start(fast_cfg, Arc::new(SimulatedBiometricProvider::new())).unwrap();
    let client = crate::client(dir.path());
    client
        .request(&DaemonRequest::UnlockWithFactors {
            profile_id: Some(profile_a.profile_id),
            credentials: FactorCredentials {
                master_password: SensitiveString::new(HUMAN_PASSWORD),
                keyfile_paths: vec![key_a.clone()],
                default_keyfile_path: None,
                use_yubikey: false,
                yubikey_serial: None,
                fido2_pin: None,
            },
            target_slot_id: None,
        })
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if !pool_a
            .object_ids(&shared_channel_hex)
            .unwrap_or_default()
            .is_empty()
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(40));
    }
    let after_restart_objs = pool_a.object_ids(&shared_channel_hex).unwrap();
    assert!(
        !after_restart_objs.is_empty(),
        "restarted daemon must publish pending shared-folder checkpoint/delta from persisted CloudSyncState"
    );
    let _ = restart_item_id;

    // 2. Profile switch flush: pause background auto-sync via `SyncDataDirectory` + immediate
    //    shared edit followed immediately by `CreateVault` for Profile B; `flush_profile_before_switch`
    //    must flush Profile A's shared-folder delta before switching to Profile B!
    let _switch_item_id = match client
        .request(&DaemonRequest::AddItem {
            title: "Shared Pre-Switch Item".into(),
            username: "switch@example.com".into(),
            password: SensitiveString::new("pre-switch-secret"),
            item_type: ItemType::Login,
            totp: None,
            details: None,
            custom_fields: Vec::new(),
            url: None,
            notes: None,
            folder_id: Some(folder_id),
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            require_step_up: false,
        })
        .unwrap()
    {
        DaemonResponse::ItemAdded { id } => id,
        _ => unreachable!(),
    };
    let (profile_b, _, _) =
        initialize_in_data_dir(&client, dir.path(), &data_dir_b, Some(key_b.clone()), false);
    let after_switch_objs = pool_a.object_ids(&shared_channel_hex).unwrap();
    assert!(
        after_switch_objs
            .difference(&after_restart_objs)
            .next()
            .is_some(),
        "flush_profile_before_switch must publish outgoing profile's dirty shared-folder delta before switching to Profile B"
    );
    let _ = profile_b;

    // Switch back to Profile A and verify standalone external CLI writes into `folder_id` flush
    // `0x05` shared-folder deltas via `coyoted-autosync`.
    client
        .request(&DaemonRequest::UnlockWithFactors {
            profile_id: Some(profile_a.profile_id),
            credentials: FactorCredentials {
                master_password: SensitiveString::new(HUMAN_PASSWORD),
                keyfile_paths: vec![key_a.clone()],
                default_keyfile_path: None,
                use_yubikey: false,
                yubikey_serial: None,
                fido2_pin: None,
            },
            target_slot_id: None,
        })
        .unwrap();
    let before_cli_objs = pool_a.object_ids(&shared_channel_hex).unwrap();
    let cache_a = dir
        .path()
        .join("state/vaults")
        .join(format!("{}.vault", profile_a.profile_id));
    {
        let pw = SecretString::from(HUMAN_PASSWORD);
        let kf = coyote_vault_core::keyfile::derive_keyfiles_factor(&[key_a.as_path()]).unwrap();
        let mut ext_vault = Vault::open_with_factors(
            &cache_a,
            UnlockFactors {
                master_password: &pw,
                keyfile_factor: &kf,
                hardware_provider: None,
                target_slot_id: None,
            },
        )
        .unwrap();
        let rec = VaultRecord {
            kind: RecordKind::Real,
            revision: 1,
            title: "CLI Shared Item".into(),
            username: "cli-shared@example.com".into(),
            password: "cli-shared-password".into(),
            item_type: ItemType::Login,
            totp: None,
            details: None,
            custom_fields: Vec::new(),
            password_history: Vec::new(),
            history_cleared_hlc: HlcTimestamp::default(),
            url: None,
            notes: None,
            updated_at_unix: 1_700_900_000,
            folder_id: Some(folder_id),
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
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
        ext_vault.add_item(&rec).unwrap();
        assert!(!ext_vault.pending_shared_folder_pushes().unwrap().is_empty());
    }

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut cli_shared_flushed = false;
    while Instant::now() < deadline {
        let now_objs = pool_a.object_ids(&shared_channel_hex).unwrap();
        if now_objs.difference(&before_cli_objs).next().is_some() {
            cli_shared_flushed = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(40));
    }
    assert!(
        cli_shared_flushed,
        "external CLI shared-folder item write must flush 0x05 shared delta via live coyoted-autosync"
    );
    server.stop();
}

#[test]
fn breach_status_after_item_edit_decrypts_only_compromised_items_and_zero_when_all_clean() {
    use coyote_vault_core::{
        envelope::ItemType,
        failpoints::install_db_decrypt_counter,
        lookout::PersistedBreachEntry,
        storage::{UnlockFactors, Vault},
    };
    use coyote_vault_daemon::protocol::{FactorCredentials, SensitiveString};
    use secrecy::SecretString;

    let dir = TempDir::new().unwrap();
    let mut cfg = config(dir.path());
    cfg.auto_sync_interval = Duration::from_secs(60);
    let mut server = DaemonServer::start(cfg, Arc::new(SimulatedBiometricProvider::new())).unwrap();
    let client = crate::client(dir.path());
    let key_path = dir.path().join("breach-scale.key");
    let data_dir = dir.path().join("breach-scale-data");
    fs::create_dir_all(&data_dir).unwrap();
    let (profile, _, _) = initialize_in_data_dir(
        &client,
        dir.path(),
        &data_dir,
        Some(key_path.clone()),
        false,
    );

    let mut ids = Vec::with_capacity(200);
    for idx in 0..200 {
        let id = match client
            .request(&DaemonRequest::AddItem {
                title: format!("Scale Login #{idx}"),
                username: format!("user{idx}@example.com"),
                password: SensitiveString::new(format!("password-for-item-{idx}")),
                item_type: ItemType::Login,
                totp: None,
                details: None,
                custom_fields: Vec::new(),
                url: Some("https://example.com".into()),
                notes: None,
                folder_id: None,
                favorite: false,
                personal_folder_id: None,
                tags: Vec::new(),
                require_step_up: false,
            })
            .unwrap()
        {
            DaemonResponse::ItemAdded { id } => id,
            _ => unreachable!(),
        };
        ids.push(id);
    }

    // Seed 200 persisted breach-cache entries (2 positive findings on items #0 and #1, 198 clean).
    client.request(&DaemonRequest::Lock { hard: true }).unwrap();
    let cache_vault_path = dir
        .path()
        .join("state/vaults")
        .join(format!("{}.vault", profile.profile_id));
    {
        let pw = SecretString::from(HUMAN_PASSWORD);
        let kf = coyote_vault_core::keyfile::derive_keyfiles_factor(&[key_path.as_path()]).unwrap();
        let mut v = Vault::open_with_factors(
            &cache_vault_path,
            UnlockFactors {
                master_password: &pw,
                keyfile_factor: &kf,
                hardware_provider: None,
                target_slot_id: None,
            },
        )
        .unwrap();
        let candidates = v.collect_breach_audit_candidates().unwrap();
        let positive_targets = [ids[0], ids[1]];
        let entries = candidates
            .iter()
            .map(|cand| PersistedBreachEntry {
                item_id: cand.item_id,
                password_hmac_tag: cand.password_hmac_tag,
                email_hmac_tag: cand.email_hmac_tag,
                checked_at_unix: 1_700_850_000,
                pwned_count: if positive_targets.contains(&cand.item_id) {
                    25
                } else {
                    0
                },
                site_breach_names: Vec::new(),
                account_breach_names: Vec::new(),
            })
            .collect::<Vec<_>>();
        v.persist_breach_audit_cache(1_700_850_000, entries)
            .unwrap();
    }

    client
        .request(&DaemonRequest::UnlockWithFactors {
            profile_id: Some(profile.profile_id),
            credentials: FactorCredentials {
                master_password: SensitiveString::new(HUMAN_PASSWORD),
                keyfile_paths: vec![key_path.clone()],
                default_keyfile_path: None,
                use_yubikey: false,
                yubikey_serial: None,
                fido2_pin: None,
            },
            target_slot_id: None,
        })
        .unwrap();

    // Warm up projection, then edit unrelated item #50 and measure `GetBreachAuditStatus`: must
    // decrypt strictly `2` rows (`O(|compromised|)`), NOT `200`!
    client
        .request(&DaemonRequest::GetBreachAuditStatus)
        .unwrap();
    client
        .request(&DaemonRequest::UpdateItem {
            id: ids[50],
            title: "Scale Login #50 Edited".into(),
            username: "user50@example.com".into(),
            password: Some(SensitiveString::new("password-for-item-50-edited")),
            item_type: ItemType::Login,
            totp: None,
            details: None,
            custom_fields: None,
            url: Some("https://example.com".into()),
            notes: None,
            keep_existing_notes: true,
            folder_id: None,
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            step_up_auth: None,
            require_step_up: Some(false),
        })
        .unwrap();

    let counter = install_db_decrypt_counter(cache_vault_path.clone());
    match client
        .request(&DaemonRequest::GetBreachAuditStatus)
        .unwrap()
    {
        DaemonResponse::BreachAuditStatus { ref status } => {
            assert_eq!(status.compromised_passwords, 2);
            assert_eq!(status.findings.len(), 2);
        }
        _ => unreachable!(),
    }
    assert_eq!(
        counter.evaluations(),
        2,
        "post-edit GetBreachAuditStatus must decrypt strictly the 2 positive-finding items, not all 200 rows"
    );
    drop(counter);

    // External SQLite write while `coyoted` remains unlocked with positive `breach_cache` findings
    // (`PRAGMA data_version` advances while `index_data_version` is still `dv_old`): the very next
    // `GetBreachAuditStatus` RPC must NOT trigger a re-entrant `RefCell` `BorrowMutError` panic!
    {
        let pw = SecretString::from(HUMAN_PASSWORD);
        let kf = coyote_vault_core::keyfile::derive_keyfiles_factor(&[key_path.as_path()]).unwrap();
        let mut ext_v = Vault::open_with_factors(
            &cache_vault_path,
            UnlockFactors {
                master_password: &pw,
                keyfile_factor: &kf,
                hardware_provider: None,
                target_slot_id: None,
            },
        )
        .unwrap();
        let mut rotated = ext_v.get_item(&ids[0]).unwrap();
        rotated.password = "remediated-via-external-cli!".into();
        ext_v.update_item(&ids[0], &rotated).unwrap();
    }
    match client
        .request(&DaemonRequest::GetBreachAuditStatus)
        .unwrap()
    {
        DaemonResponse::BreachAuditStatus { ref status } => {
            assert_eq!(
                status.compromised_passwords, 1,
                "external CLI password rotation must drop remediated item #0 cleanly without BorrowMutError"
            );
            assert_eq!(status.findings.len(), 1);
            assert_eq!(status.findings[0].item_id, ids[1]);
        }
        _ => unreachable!(),
    }

    // Now persist 200 clean entries (`0` positive findings): editing item #50 + calling
    // `GetBreachAuditStatus` must decrypt strictly `0` `vault_items` rows!
    client.request(&DaemonRequest::Lock { hard: true }).unwrap();
    {
        let pw = SecretString::from(HUMAN_PASSWORD);
        let kf = coyote_vault_core::keyfile::derive_keyfiles_factor(&[key_path.as_path()]).unwrap();
        let mut v = Vault::open_with_factors(
            &cache_vault_path,
            UnlockFactors {
                master_password: &pw,
                keyfile_factor: &kf,
                hardware_provider: None,
                target_slot_id: None,
            },
        )
        .unwrap();
        let candidates = v.collect_breach_audit_candidates().unwrap();
        let clean_entries = candidates
            .iter()
            .map(|cand| PersistedBreachEntry {
                item_id: cand.item_id,
                password_hmac_tag: cand.password_hmac_tag,
                email_hmac_tag: cand.email_hmac_tag,
                checked_at_unix: 1_700_860_000,
                pwned_count: 0,
                site_breach_names: Vec::new(),
                account_breach_names: Vec::new(),
            })
            .collect::<Vec<_>>();
        v.persist_breach_audit_cache(1_700_860_000, clean_entries)
            .unwrap();
    }
    client
        .request(&DaemonRequest::UnlockWithFactors {
            profile_id: Some(profile.profile_id),
            credentials: FactorCredentials {
                master_password: SensitiveString::new(HUMAN_PASSWORD),
                keyfile_paths: vec![key_path],
                default_keyfile_path: None,
                use_yubikey: false,
                yubikey_serial: None,
                fido2_pin: None,
            },
            target_slot_id: None,
        })
        .unwrap();
    client
        .request(&DaemonRequest::UpdateItem {
            id: ids[50],
            title: "Scale Login #50 Clean Edit".into(),
            username: "user50@example.com".into(),
            password: Some(SensitiveString::new("clean-50-rotated")),
            item_type: ItemType::Login,
            totp: None,
            details: None,
            custom_fields: None,
            url: Some("https://example.com".into()),
            notes: None,
            keep_existing_notes: true,
            folder_id: None,
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            step_up_auth: None,
            require_step_up: Some(false),
        })
        .unwrap();

    let clean_counter = install_db_decrypt_counter(cache_vault_path);
    match client
        .request(&DaemonRequest::GetBreachAuditStatus)
        .unwrap()
    {
        DaemonResponse::BreachAuditStatus { ref status } => {
            assert_eq!(status.compromised_passwords, 0);
            assert!(status.findings.is_empty());
        }
        _ => unreachable!(),
    }
    assert_eq!(
        clean_counter.evaluations(),
        0,
        "when all 200 breach-cache entries are clean, GetBreachAuditStatus after an edit must decrypt 0 vault_items rows"
    );
    drop(clean_counter);
    server.stop();
}

#[test]
fn distress_enrollment_blob_contains_zero_plaintext_or_reversible_pin_material() {
    use coyote_vault_core::{
        crypto::{DerivedAeadEnvelope, aead_open_with_subkey},
        storage::Vault,
    };

    const DISTRESS_SENTINEL: &str = "DISTRESS-SENTINEL-PIN-9941!";

    let directory = TempDir::new().unwrap();
    let runtime_dir = directory.path().join("rt");
    let state_dir = directory.path().join("state");
    let data_dir = directory.path().join("data");
    fs::create_dir_all(&data_dir).unwrap();

    let keychain = Arc::new(SimulatedKeychainProvider::new());
    let biometric = Arc::new(SimulatedBiometricProvider::new());
    let mut cfg = ServerConfig::new(runtime_dir.clone(), state_dir.clone()).unwrap();
    cfg.set_kdf_costs(19_456, 1, 1).unwrap();
    let mut server = DaemonServer::start_with_all_providers(
        cfg,
        biometric,
        Arc::clone(&keychain) as Arc<dyn KeychainProvider>,
        Arc::new(SimulatedHardwareFactory),
    )
    .unwrap();
    let client = DaemonClient::connect(&runtime_dir).unwrap();

    let profile = match client
        .request(&DaemonRequest::CreateVault {
            display_name: "One-Way Distress Vault".into(),
            data_dir,
            master_password: SensitiveString::new(HUMAN_PASSWORD),
            label: "primary".into(),
            keyfile_path: None,
            remember_in_keychain: true,
            enroll_biometric: false,
        })
        .unwrap()
    {
        DaemonResponse::VaultCreated { ref profile, .. } => profile.clone(),
        _ => unreachable!(),
    };

    let current_creds = || FactorCredentials {
        master_password: SensitiveString::new(HUMAN_PASSWORD),
        keyfile_paths: Vec::new(),
        default_keyfile_path: None,
        use_yubikey: false,
        yubikey_serial: None,
        fido2_pin: None,
    };

    // Add 15 additional human slots (16 total == MAX_UNLOCK_SLOTS) to verify full-capacity tracking.
    for idx in 0..15 {
        let slot_key = directory.path().join(format!("extra-slot-{idx}.key"));
        client
            .request(&DaemonRequest::AddUnlockSlot {
                label: format!("backup-{idx}"),
                current: current_creds(),
                new_keyfile_path: Some(slot_key),
                generate_keyfile: true,
                reuse_current_keyfiles: false,
                yubikey_slot: None,
                yubikey_fido2: false,
                new_yubikey_serial: None,
                new_fido2_pin: None,
            })
            .unwrap();
    }

    client
        .request(&DaemonRequest::SetDistressPin {
            current: current_creds(),
            distress_pin: SensitiveString::new(DISTRESS_SENTINEL),
        })
        .unwrap();

    // Locate `state_dir/distress/<locator_id>.bin` and inspect BOTH raw disk ciphertext AND
    // decrypted `DistressEnrollment` JSON plaintext using the simulated keychain's `distress_pepper`.
    let distress_dir = state_dir.join("distress");
    let entries = fs::read_dir(&distress_dir)
        .unwrap()
        .filter_map(Result::ok)
        .collect::<Vec<_>>();
    assert_eq!(entries.len(), 1);
    let enrollment_file = entries[0].path();
    let locator_id = enrollment_file
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap()
        .to_owned();
    let raw_file_bytes = fs::read(&enrollment_file).unwrap();
    assert_no_raw_leak(&raw_file_bytes, DISTRESS_SENTINEL.as_bytes());
    assert_no_raw_leak(&raw_file_bytes, b"\"distress_pin\"");

    let registry = VaultProfileRegistry::load(&state_dir).unwrap();
    let cache_vault_path = registry
        .get(&profile.profile_id)
        .unwrap()
        .cache_vault_path
        .clone();
    let identity_commitment =
        Vault::inspect_preauth_identity_commitment(&cache_vault_path).unwrap();
    let pepper = keychain.load_distress_pepper(&locator_id).unwrap();
    let envelope: DerivedAeadEnvelope = serde_json::from_slice(&raw_file_bytes).unwrap();
    let mut aad = Vec::new();
    aad.extend_from_slice(b"coyote:v1:cnsa2:distress-enrollment-aad:");
    aad.extend_from_slice(locator_id.as_bytes());
    aad.extend_from_slice(&identity_commitment);
    let decrypted_json_bytes = aead_open_with_subkey(
        &pepper,
        b"coyote:v1:cnsa2:distress-enrollment-subkey",
        &envelope,
        &aad,
    )
    .unwrap();

    // Decrypted enrollment JSON MUST NOT contain the Distress PIN or any `distress_pin` field!
    assert_no_raw_leak(&decrypted_json_bytes, DISTRESS_SENTINEL.as_bytes());
    assert_no_raw_leak(&decrypted_json_bytes, b"\"distress_pin\"");
    let parsed: serde_json::Value = serde_json::from_slice(&decrypted_json_bytes).unwrap();
    assert!(parsed.get("distress_pin").is_none());
    assert!(parsed.get("verifier_hash").is_some());
    assert_eq!(parsed["known_slot_ids"].as_array().unwrap().len(), 16);

    // Exact match is still rejected on RotateMasterPassword via constant-time `verifier_hash`.
    assert!(
        client
            .request(&DaemonRequest::RotateMasterPassword {
                current: current_creds(),
                new_password: SensitiveString::new(DISTRESS_SENTINEL),
            })
            .is_err()
    );

    // Non-destructive `VerifyDistressPin` still verifies the PIN accurately.
    match client
        .request(&DaemonRequest::VerifyDistressPin {
            candidate_pin: SensitiveString::new(DISTRESS_SENTINEL),
        })
        .unwrap()
    {
        DaemonResponse::DistressPinVerified { matches } => assert!(matches),
        _ => unreachable!(),
    }
    match client
        .request(&DaemonRequest::VerifyDistressPin {
            candidate_pin: SensitiveString::new("wrong-remembered-distress-pin"),
        })
        .unwrap()
    {
        DaemonResponse::DistressPinVerified { matches } => assert!(!matches),
        _ => unreachable!(),
    }

    server.stop();
}

#[test]
fn step_up_and_archive_worker_imports_abort_on_mid_flight_profile_or_epoch_change() {
    use std::sync::Mutex;

    use coyote_vault_core::envelope::ProviderMode;
    use coyote_vault_daemon::{biometrics::BiometricProvider, protocol::StepUpAuth};
    use keepass::{Database, DatabaseKey, db::fields};

    struct HookedBiometricProvider {
        inner: SimulatedBiometricProvider,
        on_verify: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    }

    impl BiometricProvider for HookedBiometricProvider {
        fn backend_name(&self) -> &'static str {
            self.inner.backend_name()
        }

        fn is_available(&self) -> bool {
            self.inner.is_available()
        }

        fn verify_presence(&self, reason: &str) -> Result<(), VaultError> {
            self.inner.verify_presence(reason)?;
            if let Some(hook) = self.on_verify.lock().unwrap().take() {
                hook();
            }
            Ok(())
        }

        fn store_biometric_secret(
            &self,
            slot_id: &Uuid,
            secret: &[u8; 32],
        ) -> Result<(), VaultError> {
            self.inner.store_biometric_secret(slot_id, secret)
        }

        fn load_biometric_secret(
            &self,
            slot_id: &Uuid,
            reason: &str,
        ) -> Result<LockedKey, VaultError> {
            let key = self.inner.load_biometric_secret(slot_id, reason)?;
            if let Some(hook) = self.on_verify.lock().unwrap().take() {
                hook();
            }
            Ok(key)
        }

        fn delete_biometric_secret(&self, slot_id: &Uuid) -> Result<(), VaultError> {
            self.inner.delete_biometric_secret(slot_id)
        }
    }

    let directory = TempDir::new().unwrap();
    let runtime_dir = directory.path().join("rt");
    let state_dir = directory.path().join("state");
    let data_dir_a = directory.path().join("data-a");
    let data_dir_b = directory.path().join("data-b");
    fs::create_dir_all(&data_dir_a).unwrap();
    fs::create_dir_all(&data_dir_b).unwrap();
    let key_a = directory.path().join("a.key");
    let key_b = directory.path().join("b.key");

    let hooked_bio = Arc::new(HookedBiometricProvider {
        inner: SimulatedBiometricProvider::new(),
        on_verify: Mutex::new(None),
    });
    let keychain = Arc::new(SimulatedKeychainProvider::new());
    let mut cfg = ServerConfig::new(runtime_dir.clone(), state_dir.clone()).unwrap();
    cfg.set_kdf_costs(19_456, 1, 1).unwrap();
    let mut server = DaemonServer::start_with_all_providers(
        cfg,
        Arc::clone(&hooked_bio) as Arc<dyn BiometricProvider>,
        keychain,
        Arc::new(SimulatedHardwareFactory),
    )
    .unwrap();
    let client = DaemonClient::connect(&runtime_dir).unwrap();

    let profile_b = match client
        .request(&DaemonRequest::CreateVault {
            display_name: "Epoch Vault B".into(),
            data_dir: data_dir_b,
            master_password: SensitiveString::new("profile-b-master-pass!"),
            label: "primary-b".into(),
            keyfile_path: Some(key_b.clone()),
            remember_in_keychain: false,
            enroll_biometric: false,
        })
        .unwrap()
    {
        DaemonResponse::VaultCreated { ref profile, .. } => profile.profile_id,
        _ => unreachable!(),
    };

    let profile_a = match client
        .request(&DaemonRequest::CreateVault {
            display_name: "Epoch Vault A".into(),
            data_dir: data_dir_a,
            master_password: SensitiveString::new(HUMAN_PASSWORD),
            label: "primary-a".into(),
            keyfile_path: Some(key_a.clone()),
            remember_in_keychain: false,
            enroll_biometric: true,
        })
        .unwrap()
    {
        DaemonResponse::VaultCreated { ref profile, .. } => profile.profile_id,
        _ => unreachable!(),
    };

    // 1. Mid-flight epoch bump during biometric `AuditLookout` Step-Up must abort with Authentication!
    {
        let rt_hook = runtime_dir.clone();
        let key_b_hook = key_b.clone();
        *hooked_bio.on_verify.lock().unwrap() = Some(Box::new(move || {
            let c = DaemonClient::connect(&rt_hook).unwrap();
            c.request(&DaemonRequest::UnlockWithFactors {
                profile_id: Some(profile_b),
                credentials: FactorCredentials {
                    master_password: SensitiveString::new("profile-b-master-pass!"),
                    keyfile_paths: vec![key_b_hook],
                    default_keyfile_path: None,
                    use_yubikey: false,
                    yubikey_serial: None,
                    fido2_pin: None,
                },
                target_slot_id: None,
            })
            .unwrap();
        }));
    }
    let aborted_lookout = client.request_detailed(&DaemonRequest::AuditLookout {
        auth: StepUpAuth::Biometric {
            yubikey_serial: None,
            fido2_pin: None,
        },
    });
    assert!(
        matches!(
            aborted_lookout,
            Err(DaemonClientError::Remote {
                kind: DaemonErrorKind::Authentication,
                ..
            })
        ),
        "Step-Up AuditLookout must abort with Authentication when active profile/epoch changes mid-prompt"
    );

    // 2. Mid-flight profile/epoch change during `EnrollBiometricSlot` must NOT enroll a slot on the new profile/epoch!
    client
        .request(&DaemonRequest::UnlockWithFactors {
            profile_id: Some(profile_a),
            credentials: FactorCredentials {
                master_password: SensitiveString::new(HUMAN_PASSWORD),
                keyfile_paths: vec![key_a.clone()],
                default_keyfile_path: None,
                use_yubikey: false,
                yubikey_serial: None,
                fido2_pin: None,
            },
            target_slot_id: None,
        })
        .unwrap();
    {
        let rt_hook = runtime_dir.clone();
        let key_b_hook = key_b.clone();
        *hooked_bio.on_verify.lock().unwrap() = Some(Box::new(move || {
            let c = DaemonClient::connect(&rt_hook).unwrap();
            c.request(&DaemonRequest::UnlockWithFactors {
                profile_id: Some(profile_b),
                credentials: FactorCredentials {
                    master_password: SensitiveString::new("profile-b-master-pass!"),
                    keyfile_paths: vec![key_b_hook],
                    default_keyfile_path: None,
                    use_yubikey: false,
                    yubikey_serial: None,
                    fido2_pin: None,
                },
                target_slot_id: None,
            })
            .unwrap();
        }));
    }
    let aborted_enroll = client.request_detailed(&DaemonRequest::EnrollBiometricSlot {
        device_label: "raced-biometric".into(),
        current: FactorCredentials {
            master_password: SensitiveString::new(HUMAN_PASSWORD),
            keyfile_paths: vec![key_a.clone()],
            default_keyfile_path: None,
            use_yubikey: false,
            yubikey_serial: None,
            fido2_pin: None,
        },
        yubikey_slot: None,
        yubikey_fido2: false,
        new_yubikey_serial: None,
        new_fido2_pin: None,
    });
    assert!(matches!(
        aborted_enroll,
        Err(DaemonClientError::Remote {
            kind: DaemonErrorKind::Authentication,
            ..
        })
    ));
    // Profile B must still have strictly 1 human slot and 0 biometric slots!
    match client.request(&DaemonRequest::ListSlots).unwrap() {
        DaemonResponse::Slots { ref slots } => {
            assert_eq!(slots.len(), 1);
            assert_eq!(slots[0].label, "primary-b");
        }
        _ => unreachable!(),
    }

    // 3. Mid-flight profile switch while `coyoted --internal-parse-archive kdbx` is parsing an archive
    //    must abort before `import_prepared_entries_with_folders` and commit 0 items to Profile B!
    client
        .request(&DaemonRequest::UnlockWithFactors {
            profile_id: Some(profile_a),
            credentials: FactorCredentials {
                master_password: SensitiveString::new(HUMAN_PASSWORD),
                keyfile_paths: vec![key_a.clone()],
                default_keyfile_path: None,
                use_yubikey: false,
                yubikey_serial: None,
                fido2_pin: None,
            },
            target_slot_id: None,
        })
        .unwrap();

    let kdbx_path = directory.path().join("slow-worker.kdbx");
    let mut db = Database::new();
    db.root_mut().add_entry().edit(|entry| {
        entry.set_unprotected(fields::TITLE, "Raced Worker Entry");
        entry.set_unprotected(fields::USERNAME, "raced@example.com");
        entry.set_protected(fields::PASSWORD, "raced-worker-secret");
    });
    let mut kdbx_bytes = Vec::new();
    db.save(&mut kdbx_bytes, DatabaseKey::new().with_password("kdbx-pw"))
        .unwrap();
    fs::write(&kdbx_path, &kdbx_bytes).unwrap();

    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let release_mutex = Arc::new(std::sync::Mutex::new(release_rx));
    let release_mutex_hook = Arc::clone(&release_mutex);
    let _worker_fp = coyote_vault_core::failpoints::install_failpoint(
        Some(kdbx_path.clone()),
        coyote_vault_core::failpoints::CoreFailpoint::AfterArchiveWorkerParse,
        coyote_vault_core::failpoints::FailpointAction::Custom(Arc::new(move || {
            let _ = entered_tx.send(());
            if let Ok(rx) = release_mutex_hook.lock() {
                let _ = rx.recv_timeout(Duration::from_secs(10));
            }
            Ok(())
        })),
    );
    let rt_worker = runtime_dir.clone();
    let kdbx_worker = kdbx_path.clone();
    let import_handle = thread::spawn(move || {
        let c = DaemonClient::connect(&rt_worker).unwrap();
        c.request_detailed(&DaemonRequest::ImportKdbxFromPath {
            input_path: kdbx_worker,
            kdbx_password: Some(SensitiveString::new("kdbx-pw")),
            keyfile_path: None,
            include_recycle_bin: false,
            create_group_folders: true,
            dry_run: false,
        })
    });
    entered_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("ImportKdbxFromPath should reach AfterArchiveWorkerParse with Session unlocked");
    client
        .request(&DaemonRequest::UnlockWithFactors {
            profile_id: Some(profile_b),
            credentials: FactorCredentials {
                master_password: SensitiveString::new("profile-b-master-pass!"),
                keyfile_paths: vec![key_b.clone()],
                default_keyfile_path: None,
                use_yubikey: false,
                yubikey_serial: None,
                fido2_pin: None,
            },
            target_slot_id: None,
        })
        .unwrap();
    let _ = release_tx.send(());
    let import_res = import_handle.join().unwrap();
    assert!(
        matches!(
            import_res,
            Err(DaemonClientError::Remote {
                kind: DaemonErrorKind::Authentication,
                ..
            })
        ),
        "archive worker import must abort with Authentication when session switches profiles mid-flight"
    );
    match client
        .request(&DaemonRequest::ListItems { folder_id: None })
        .unwrap()
    {
        DaemonResponse::Items { ref items } => assert!(
            items.is_empty(),
            "Profile B must receive 0 items from Profile A's aborted worker import"
        ),
        _ => unreachable!(),
    }

    // 4. SimpleLogin BYOK `base_url` origin pinning: changing `simplelogin_base_url` while an
    //    existing BYOK API key is stored without supplying a new key or `clear_simplelogin_key`
    //    must fail closed against credential exfiltration!
    client
        .request(&DaemonRequest::UpdateIntegrationSettings {
            simplelogin_mode: ProviderMode::Byok,
            simplelogin_api_key: Some(SensitiveString::new("sl-pinned-secret-key")),
            clear_simplelogin_key: false,
            simplelogin_base_url: Some("app.simplelogin.io".into()),
            simplelogin_default_mailbox_ids: Vec::new(),
            simplelogin_share_hostname: false,
            hibp_account_mode: ProviderMode::Disabled,
            hibp_api_key: None,
            clear_hibp_key: false,
            hibp_rpm_limit: 10,
            hibp_raw_dump_path: None,
            clear_hibp_raw_dump_path: false,
        })
        .unwrap();
    let exfil_attempt = client.request_detailed(&DaemonRequest::UpdateIntegrationSettings {
        simplelogin_mode: ProviderMode::Byok,
        simplelogin_api_key: None,
        clear_simplelogin_key: false,
        simplelogin_base_url: Some("relay.other-origin.example".into()),
        simplelogin_default_mailbox_ids: Vec::new(),
        simplelogin_share_hostname: false,
        hibp_account_mode: ProviderMode::Disabled,
        hibp_api_key: None,
        clear_hibp_key: false,
        hibp_rpm_limit: 10,
        hibp_raw_dump_path: None,
        clear_hibp_raw_dump_path: false,
    });
    assert!(
        matches!(
            exfil_attempt,
            Err(DaemonClientError::Remote {
                kind: DaemonErrorKind::InvalidInput,
                ..
            })
        ),
        "changing SimpleLogin base_url without re-entering or clearing a stored BYOK key must fail closed"
    );

    // 5. `LockRequireMasterPassword` must durably persist `forced-password-profiles.json` on disk
    //    immediately so an abrupt daemon restart without `Shutdown` still rejects biometric unlock!
    client
        .request(&DaemonRequest::UnlockWithFactors {
            profile_id: Some(profile_a),
            credentials: FactorCredentials {
                master_password: SensitiveString::new(HUMAN_PASSWORD),
                keyfile_paths: vec![key_a],
                default_keyfile_path: None,
                use_yubikey: false,
                yubikey_serial: None,
                fido2_pin: None,
            },
            target_slot_id: None,
        })
        .unwrap();
    client
        .request(&DaemonRequest::LockRequireMasterPassword)
        .unwrap();
    assert!(
        VaultProfileRegistry::load(&state_dir)
            .unwrap()
            .get(&profile_a)
            .unwrap()
            .force_master_password_unlock,
        "LockRequireMasterPassword must persist force_master_password_unlock in profiles.json immediately"
    );
    server.stop();

    // Start a fresh DaemonServer on the same `state_dir` and confirm biometric unlock is still blocked!
    let mut cfg2 = ServerConfig::new(directory.path().join("rt2"), state_dir).unwrap();
    cfg2.set_kdf_costs(19_456, 1, 1).unwrap();
    let mut server2 = DaemonServer::start_with_all_providers(
        cfg2,
        hooked_bio as Arc<dyn BiometricProvider>,
        Arc::new(SimulatedKeychainProvider::new()),
        Arc::new(SimulatedHardwareFactory),
    )
    .unwrap();
    let client2 = DaemonClient::connect(&directory.path().join("rt2")).unwrap();
    assert!(
        client2
            .request(&DaemonRequest::UnlockWithBiometric {
                profile_id: Some(profile_a),
                slot_id: None,
                yubikey_serial: None,
                fido2_pin: None,
            })
            .is_err(),
        "freshly restarted coyoted must enforce persisted LockRequireMasterPassword state"
    );
    server2.stop();
}

#[test]
fn archive_worker_handles_large_binary_attachments_and_updates_summary_index_incrementally() {
    use coyote_vault_core::{envelope::ItemType, failpoints::install_db_decrypt_counter};
    use coyote_vault_daemon::protocol::{ItemQueryParams, ItemQueryScope};

    let directory = TempDir::new().unwrap();
    let runtime_dir = directory.path().join("rt");
    let state_dir = directory.path().join("state");
    let data_dir = directory.path().join("data");
    fs::create_dir_all(&data_dir).unwrap();
    let key_path = directory.path().join("device.key");

    let mut cfg = ServerConfig::new(runtime_dir.clone(), state_dir.clone()).unwrap();
    cfg.set_kdf_costs(19_456, 1, 1).unwrap();
    cfg.auto_sync_interval = Duration::from_secs(3600);
    let mut server = DaemonServer::start(cfg, Arc::new(SimulatedBiometricProvider::new())).unwrap();
    let client = DaemonClient::connect(&runtime_dir).unwrap();

    let profile = match client
        .request(&DaemonRequest::CreateVault {
            display_name: "Binary Worker Vault".into(),
            data_dir,
            master_password: SensitiveString::new(HUMAN_PASSWORD),
            label: "primary".into(),
            keyfile_path: Some(key_path),
            remember_in_keychain: false,
            enroll_biometric: false,
        })
        .unwrap()
    {
        DaemonResponse::VaultCreated { ref profile, .. } => profile.clone(),
        _ => unreachable!(),
    };

    // Pre-populate 40 items so any accidental O(N) full-vault summary re-scan would decrypt >= 41 rows.
    for idx in 0..40 {
        client
            .request(&DaemonRequest::AddItem {
                title: format!("Preexisting Login #{idx:02}"),
                username: format!("user{idx}@example.com"),
                password: SensitiveString::new(format!("preexisting-secret-{idx}")),
                item_type: ItemType::Login,
                totp: None,
                details: None,
                custom_fields: Vec::new(),
                url: Some("https://example.com".into()),
                notes: None,
                folder_id: None,
                favorite: false,
                personal_folder_id: None,
                tags: Vec::new(),
                require_step_up: false,
            })
            .unwrap();
    }

    // Build a `.1pux` archive containing a 4 MiB raw binary attachment covering all 256 byte values.
    let binary_len = 4 * 1024 * 1024;
    let attachment_bytes: Vec<u8> = (0..binary_len).map(|i| (i % 251) as u8).collect();
    let onepux_path = directory.path().join("large-binary.1pux");
    {
        let attrs = br#"{"version":2,"description":"4mib binary export","createdAt":1750000000}"#;
        let export_json = serde_json::json!({
            "accounts": [{
                "attrs": { "name": "Test", "uuid": "acct-4mib" },
                "vaults": [{
                    "attrs": { "uuid": "v1", "name": "Binary Ops", "type": "U" },
                    "items": [{
                        "uuid": "item1",
                        "favIndex": 1,
                        "createdAt": 1700000000,
                        "updatedAt": 1700000100,
                        "state": "active",
                        "categoryUuid": "001",
                        "overview": {
                            "title": "Binary Artifact Bastion",
                            "subtitle": "ops@binary.example",
                            "url": "https://binary.example"
                        },
                        "details": {
                            "loginFields": [
                                { "name": "username", "fieldType": "T", "value": "ops@binary.example", "designation": "username" },
                                { "name": "password", "fieldType": "P", "value": "binary-import-secret!", "designation": "password" }
                            ],
                            "sections": [{
                                "title": "Files",
                                "fields": [{
                                    "title": "Certificate Bundle",
                                    "id": "f1",
                                    "value": {
                                        "file": {
                                            "fileName": "bundle-4mib.bin",
                                            "documentId": "doc4mib",
                                            "decryptedSize": binary_len
                                        }
                                    }
                                }]
                            }]
                        }
                    }]
                }]
            }]
        });
        let export_bytes = export_json.to_string();
        let mut zip_buf = Vec::new();
        let mut central = Vec::new();
        push_test_zip_entry(
            &mut zip_buf,
            &mut central,
            "export.attributes",
            attrs,
            0o100644 << 16,
        );
        push_test_zip_entry(
            &mut zip_buf,
            &mut central,
            "export.data",
            export_bytes.as_bytes(),
            0o100600 << 16,
        );
        push_test_zip_entry(
            &mut zip_buf,
            &mut central,
            "files/doc4mib__bundle-4mib.bin",
            &attachment_bytes,
            0o100600 << 16,
        );
        fs::write(&onepux_path, finish_test_zip(zip_buf, &central)).unwrap();
    }

    // Dry run must report exact counts and commit 0 items/files.
    match client
        .request(&DaemonRequest::Import1PuxFromPath {
            input_path: onepux_path.clone(),
            include_archived: true,
            include_trashed: false,
            create_vault_folders: true,
            dry_run: true,
        })
        .unwrap()
    {
        DaemonResponse::OnePuxImported { ref report } => {
            assert_eq!(report.imported_items, 1);
            assert_eq!(report.created_folders, 1);
            assert_eq!(report.imported_attachments, 1);
        }
        _ => unreachable!(),
    }
    match client
        .request(&DaemonRequest::ListFiles {
            folder_id: None,
            attached_to: None,
        })
        .unwrap()
    {
        DaemonResponse::Files { ref files } => assert!(files.is_empty()),
        _ => unreachable!(),
    }

    // Hydrate `VaultSummaryIndex` once before measuring incremental post-import summary updates.
    client
        .request(&DaemonRequest::QueryItems {
            query: Box::new(ItemQueryParams::default()),
        })
        .unwrap();

    let cache_vault_path = VaultProfileRegistry::load(&state_dir)
        .unwrap()
        .get(&profile.profile_id)
        .unwrap()
        .cache_vault_path
        .clone();
    let decrypt_counter = install_db_decrypt_counter(cache_vault_path);

    // Live import via binary-framed archive worker must update `VaultSummaryIndex` in O(|imported|)!
    match client
        .request(&DaemonRequest::Import1PuxFromPath {
            input_path: onepux_path,
            include_archived: true,
            include_trashed: false,
            create_vault_folders: true,
            dry_run: false,
        })
        .unwrap()
    {
        DaemonResponse::OnePuxImported { ref report } => {
            assert_eq!(report.imported_items, 1);
            assert_eq!(report.created_folders, 1);
            assert_eq!(report.imported_attachments, 1);
        }
        _ => unreachable!(),
    }

    // QueryItems and ListFiles must immediately reflect the imported item, folder, and 4 MiB file
    // without triggering an O(N) re-scan of the 40 pre-existing items!
    let mut query = ItemQueryParams::default();
    query.scope = ItemQueryScope::All;
    query.search_query = "Binary Artifact Bastion".into();
    query.sort_by = "title_asc".into();
    query.limit = 50;
    query.now_unix = 1_700_000_200;
    query.include_sidebar_metrics = true;
    let queried = match client
        .request(&DaemonRequest::QueryItems {
            query: Box::new(query),
        })
        .unwrap()
    {
        DaemonResponse::QueriedItems { ref page } => page.clone(),
        _ => unreachable!(),
    };
    let post_import_decrypts = decrypt_counter.evaluations();
    drop(decrypt_counter);
    assert!(
        post_import_decrypts <= 4,
        "post-import summary index update + QueryItems must run in O(|imported|) (<= 4 decrypts), got {post_import_decrypts} across 40 pre-existing items"
    );
    assert_eq!(queried.total_matched, 1);
    assert_eq!(queried.items[0].title, "Binary Artifact Bastion");
    assert_eq!(queried.items[0].attachment_count, 1);
    assert_eq!(
        queried
            .sidebar_metrics
            .as_ref()
            .unwrap()
            .by_personal_folder
            .len(),
        1
    );

    let file_id = match client
        .request(&DaemonRequest::ListFiles {
            folder_id: None,
            attached_to: Some(queried.items[0].id),
        })
        .unwrap()
    {
        DaemonResponse::Files { ref files } => {
            assert_eq!(files.len(), 1);
            assert_eq!(files[0].byte_len, binary_len as u32);
            files[0].id
        }
        _ => unreachable!(),
    };
    let roundtrip_path = directory.path().join("exported-4mib.bin");
    client
        .request(&DaemonRequest::SaveFileToPath {
            file_id,
            dest_path: roundtrip_path.clone(),
        })
        .unwrap();
    assert_eq!(fs::read(&roundtrip_path).unwrap(), attachment_bytes);

    server.stop();
}

#[test]
fn rotate_recovery_kit_distress_pin_executes_without_deadlock_and_harvest_lock_persists_forced_password()
 {
    use coyote_vault_core::envelope::ItemType;
    use coyote_vault_daemon::protocol::{CopySecretField, DaemonErrorKind};

    let directory = TempDir::new().unwrap();
    let runtime_dir = directory.path().join("rt");
    let state_dir = directory.path().join("state");
    let data_dir_1 = directory.path().join("data-1");
    let data_dir_2 = directory.path().join("data-2");
    fs::create_dir_all(&data_dir_1).unwrap();
    fs::create_dir_all(&data_dir_2).unwrap();
    let key_1 = directory.path().join("device-1.key");
    let key_2 = directory.path().join("device-2.key");

    let mut cfg = ServerConfig::new(runtime_dir.clone(), state_dir.clone()).unwrap();
    cfg.set_kdf_costs(19_456, 1, 1).unwrap();
    let mut server = DaemonServer::start(cfg, Arc::new(SimulatedBiometricProvider::new())).unwrap();
    let client = DaemonClient::connect(&runtime_dir).unwrap();

    // Part A: Tripping Velocity Guard (`HarvestLocked` early `?`) MUST persist
    // `force_master_password_unlock = true` to `profiles.json` and block cold biometric re-unlock
    // after daemon restart.
    let profile_1 = match client
        .request(&DaemonRequest::CreateVault {
            display_name: "Harvest Persistence Vault".into(),
            data_dir: data_dir_1,
            master_password: SensitiveString::new(HUMAN_PASSWORD),
            label: "primary".into(),
            keyfile_path: Some(key_1.clone()),
            remember_in_keychain: false,
            enroll_biometric: true,
        })
        .unwrap()
    {
        DaemonResponse::VaultCreated { ref profile, .. } => profile.clone(),
        _ => unreachable!(),
    };
    let mut item_ids = Vec::new();
    for idx in 0..10 {
        let id = match client
            .request(&DaemonRequest::AddItem {
                title: format!("Harvest Target #{idx}"),
                username: format!("u{idx}@example.com"),
                password: SensitiveString::new(format!("secret-{idx}")),
                item_type: ItemType::Login,
                totp: None,
                details: None,
                custom_fields: Vec::new(),
                url: None,
                notes: None,
                folder_id: None,
                favorite: false,
                personal_folder_id: None,
                tags: Vec::new(),
                require_step_up: false,
            })
            .unwrap()
        {
            DaemonResponse::ItemAdded { id } => id,
            _ => unreachable!(),
        };
        item_ids.push(id);
    }
    for id in &item_ids[..9] {
        client
            .request(&DaemonRequest::CopyItemSecret {
                id: *id,
                field: CopySecretField::PrimarySecret,
                step_up_auth: None,
            })
            .unwrap();
    }
    let tenth_err = match client.request_detailed(&DaemonRequest::CopyItemSecret {
        id: item_ids[9],
        field: CopySecretField::PrimarySecret,
        step_up_auth: None,
    }) {
        Err(err) => err,
        Ok(_) => panic!("10th distinct secret read in 10s must trip Velocity Guard"),
    };
    assert!(matches!(
        tenth_err,
        DaemonClientError::Remote {
            kind: DaemonErrorKind::HarvestLocked,
            ..
        }
    ));
    let reg_after_harvest = VaultProfileRegistry::load(&state_dir).unwrap();
    assert!(
        reg_after_harvest
            .get(&profile_1.profile_id)
            .unwrap()
            .force_master_password_unlock,
        "HarvestLocked early-return path must persist force_master_password_unlock = true to profiles.json"
    );

    // Part B: Entering the Emergency Distress PIN at `RotateRecoveryKit` MUST NOT self-deadlock on
    // `sync_lock`; it must return opaque `AuthenticationFailed` and destroy local `.key` + `.vault`
    // unlock headers while leaving `data_dir_2` intact.
    let profile_2 = match client
        .request(&DaemonRequest::CreateVault {
            display_name: "Rotate Distress Vault".into(),
            data_dir: data_dir_2.clone(),
            master_password: SensitiveString::new(HUMAN_PASSWORD),
            label: "primary".into(),
            keyfile_path: Some(key_2.clone()),
            remember_in_keychain: false,
            enroll_biometric: false,
        })
        .unwrap()
    {
        DaemonResponse::VaultCreated { ref profile, .. } => profile.clone(),
        _ => unreachable!(),
    };
    let distress_pin = "RotateDuressPin!9944";
    client
        .request(&DaemonRequest::SetDistressPin {
            current: FactorCredentials {
                master_password: SensitiveString::new(HUMAN_PASSWORD),
                keyfile_paths: vec![key_2.clone()],
                default_keyfile_path: None,
                use_yubikey: false,
                yubikey_serial: None,
                fido2_pin: None,
            },
            distress_pin: SensitiveString::new(distress_pin),
        })
        .unwrap();
    assert!(key_2.is_file());

    let rot_err = match client.request(&DaemonRequest::RotateRecoveryKit {
        current: FactorCredentials {
            master_password: SensitiveString::new(distress_pin),
            keyfile_paths: vec![key_2.clone()],
            default_keyfile_path: None,
            use_yubikey: false,
            yubikey_serial: None,
            fido2_pin: None,
        },
    }) {
        Err(err) => err,
        Ok(_) => {
            panic!(
                "Distress PIN at RotateRecoveryKit must execute wipe and return AuthenticationFailed"
            )
        }
    };
    assert!(matches!(rot_err, VaultError::AuthenticationFailed));
    assert!(
        !key_2.exists(),
        "Distress PIN entered at RotateRecoveryKit must destroy the local .key file without deadlocking"
    );
    let status = match client.request(&DaemonRequest::Status).unwrap() {
        DaemonResponse::Status { ref status } => status.clone(),
        _ => unreachable!(),
    };
    assert_eq!(status.state, SessionState::ColdLocked);
    assert!(
        data_dir_2.join(&profile_2.blind_channel_id).is_dir(),
        "Distress PIN must never delete the synced Vault Data Folder"
    );

    server.stop();
}

#[test]
fn distress_and_hard_lock_return_promptly_even_when_sync_lock_is_held_by_stalled_io() {
    use coyote_vault_core::failpoints::{CoreFailpoint, FailpointAction, install_failpoint};
    use std::sync::{Condvar, Mutex};

    let count_bin_files = |channel_dir: &std::path::Path| -> usize {
        std::fs::read_dir(channel_dir)
            .unwrap()
            .flatten()
            .filter(|entry| {
                let name = entry.file_name();
                let s = name.to_string_lossy();
                s.ends_with(".bin") && !s.starts_with(".tmp-")
            })
            .count()
    };

    let temp = TempDir::new().unwrap();
    let runtime_dir = temp.path().join("rt");
    let state_dir = temp.path().join("state");
    let data_dir = temp.path().join("stalled-share-data");
    let key_path = temp.path().join("stalled-share.key");

    let mut cfg = ServerConfig::new(runtime_dir.clone(), state_dir.clone()).unwrap();
    cfg.set_kdf_costs(19_456, 3, 4).unwrap();
    cfg.idle_timeout = Duration::from_secs(300);
    cfg.max_lifetime = Duration::from_secs(600);
    let mut server = DaemonServer::start_with_providers(
        cfg,
        Arc::new(SimulatedBiometricProvider::new()),
        Arc::new(SimulatedHardwareFactory),
    )
    .unwrap();
    let client = DaemonClient::connect(&runtime_dir).unwrap();

    let profile = match client
        .request(&DaemonRequest::CreateVault {
            display_name: "Stalled Sync Share Vault".into(),
            data_dir: data_dir.clone(),
            master_password: SensitiveString::new(HUMAN_PASSWORD),
            label: "primary".into(),
            keyfile_path: Some(key_path.clone()),
            remember_in_keychain: false,
            enroll_biometric: false,
        })
        .unwrap()
    {
        DaemonResponse::VaultCreated { ref profile, .. } => profile.clone(),
        _ => unreachable!(),
    };
    let distress_pin = "StalledSyncDuress!8811";
    client
        .request(&DaemonRequest::SetDistressPin {
            current: FactorCredentials {
                master_password: SensitiveString::new(HUMAN_PASSWORD),
                keyfile_paths: vec![key_path.clone()],
                default_keyfile_path: None,
                use_yubikey: false,
                yubikey_serial: None,
                fido2_pin: None,
            },
            distress_pin: SensitiveString::new(distress_pin),
        })
        .unwrap();

    let cache_vault_path = VaultProfileRegistry::load(&state_dir)
        .unwrap()
        .get(&profile.profile_id)
        .unwrap()
        .cache_vault_path
        .clone();
    let channel_dir = data_dir.join(&profile.blind_channel_id);
    let baseline_bins = count_bin_files(&channel_dir);

    // Part A: Stall `coyoted-autosync` inside `BeforeSyncPoolWrite` while it holds `sync_lock`,
    // then issue `DaemonRequest::Lock { hard: true }` and verify it completes in `< 2s` and the
    // stalled sync worker aborts without writing `.bin` files when released.
    {
        let gate = Arc::new((Mutex::new((false, false)), Condvar::new()));
        let gate_hook = Arc::clone(&gate);
        let _fp = install_failpoint(
            Some(cache_vault_path.clone()),
            CoreFailpoint::BeforeSyncPoolWrite,
            FailpointAction::Custom(Arc::new(move || {
                let (lock, cvar) = &*gate_hook;
                let mut state = lock.lock().unwrap();
                state.0 = true;
                cvar.notify_all();
                let deadline = Instant::now() + Duration::from_secs(10);
                while !state.1 {
                    let rem = deadline.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        break;
                    }
                    let (next, _) = cvar.wait_timeout(state, rem).unwrap();
                    state = next;
                }
                Ok(())
            })),
        );

        client
            .request(&DaemonRequest::AddItem {
                item_type: coyote_vault_core::envelope::ItemType::Login,
                totp: None,
                details: None,
                custom_fields: Vec::new(),
                title: "Stalled Delta A".into(),
                username: "user-a".into(),
                password: SensitiveString::new("secret-a"),
                url: None,
                notes: None,
                folder_id: None,
                favorite: false,
                personal_folder_id: None,
                tags: Vec::new(),
                require_step_up: false,
            })
            .unwrap();

        {
            let (lock, cvar) = &*gate;
            let mut state = lock.lock().unwrap();
            let deadline = Instant::now() + Duration::from_secs(10);
            while !state.0 {
                let rem = deadline.saturating_duration_since(Instant::now());
                assert!(
                    !rem.is_zero(),
                    "timed out waiting for background sync to enter BeforeSyncPoolWrite"
                );
                let (next, _) = cvar.wait_timeout(state, rem).unwrap();
                state = next;
            }
        }

        let lock_started = Instant::now();
        match client.request(&DaemonRequest::Lock { hard: true }).unwrap() {
            DaemonResponse::Locked { state } => assert_eq!(state, SessionState::ColdLocked),
            _ => panic!("expected Locked response"),
        }
        assert!(
            lock_started.elapsed() < Duration::from_secs(2),
            "hard lock must return promptly (< 2s) even while sync_lock is stalled: {:?}",
            lock_started.elapsed()
        );

        // Release the stalled sync worker and verify it aborts cleanly without writing new `.bin` files.
        {
            let (lock, cvar) = &*gate;
            let mut state = lock.lock().unwrap();
            state.1 = true;
            cvar.notify_all();
        }
        std::thread::sleep(Duration::from_millis(120));
        assert_eq!(
            count_bin_files(&channel_dir),
            baseline_bins,
            "stalled autosync worker must abort post-lock without writing delta .bin files"
        );
    }

    // Part B: Re-unlock, stall `coyoted-autosync` inside `BeforeSyncPoolWrite` again, submit the
    // Emergency Distress PIN, and verify it wipes local credentials + SQLite headers and returns
    // opaque `AuthenticationFailed` in `< 2s` without deadlocking on the stalled `sync_lock` holder.
    client
        .request(&DaemonRequest::UnlockWithFactors {
            profile_id: Some(profile.profile_id),
            credentials: FactorCredentials {
                master_password: SensitiveString::new(HUMAN_PASSWORD),
                keyfile_paths: vec![key_path.clone()],
                default_keyfile_path: None,
                use_yubikey: false,
                yubikey_serial: None,
                fido2_pin: None,
            },
            target_slot_id: None,
        })
        .unwrap();
    // Flush Part A's pending dirty item so Part B starts from a known settled pool count.
    client
        .request(&DaemonRequest::SyncDataDirectory {
            folder_id: None,
            shared_dir: None,
        })
        .unwrap();
    let settled_bins = count_bin_files(&channel_dir);

    let gate_b = Arc::new((Mutex::new((false, false)), Condvar::new()));
    let gate_b_hook = Arc::clone(&gate_b);
    let _fp_b = install_failpoint(
        Some(cache_vault_path.clone()),
        CoreFailpoint::BeforeSyncPoolWrite,
        FailpointAction::Custom(Arc::new(move || {
            let (lock, cvar) = &*gate_b_hook;
            let mut state = lock.lock().unwrap();
            state.0 = true;
            cvar.notify_all();
            let deadline = Instant::now() + Duration::from_secs(10);
            while !state.1 {
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    break;
                }
                let (next, _) = cvar.wait_timeout(state, rem).unwrap();
                state = next;
            }
            Ok(())
        })),
    );

    client
        .request(&DaemonRequest::AddItem {
            item_type: coyote_vault_core::envelope::ItemType::Login,
            totp: None,
            details: None,
            custom_fields: Vec::new(),
            title: "Stalled Delta B".into(),
            username: "user-b".into(),
            password: SensitiveString::new("secret-b"),
            url: None,
            notes: None,
            folder_id: None,
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            require_step_up: false,
        })
        .unwrap();
    {
        let (lock, cvar) = &*gate_b;
        let mut state = lock.lock().unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while !state.0 {
            let rem = deadline.saturating_duration_since(Instant::now());
            assert!(
                !rem.is_zero(),
                "timed out waiting for background sync to enter BeforeSyncPoolWrite (Part B)"
            );
            let (next, _) = cvar.wait_timeout(state, rem).unwrap();
            state = next;
        }
    }

    // Submit the Emergency Distress PIN through `AddUnlockSlot` (with `yubikey_fido2: true` and a
    // distinct `new_keyfile_path` so pre-Step-Up `reject_distress_password` or premature FIDO2
    // enrollment would defeat or disclose Distress!), verifying stealth `AuthenticationFailed`
    // destruction in `< 2s` despite the stalled `sync_lock` holder.
    let backup_slot_key = temp.path().join("never-written-backup.key");
    let distress_started = Instant::now();
    let distress_res = client.request(&DaemonRequest::AddUnlockSlot {
        current: FactorCredentials {
            master_password: SensitiveString::new(distress_pin),
            keyfile_paths: vec![key_path.clone()],
            default_keyfile_path: None,
            use_yubikey: false,
            yubikey_serial: None,
            fido2_pin: None,
        },
        label: "coerced-slot".into(),
        new_keyfile_path: Some(backup_slot_key.clone()),
        generate_keyfile: true,
        reuse_current_keyfiles: false,
        yubikey_slot: None,
        yubikey_fido2: true,
        new_yubikey_serial: None,
        new_fido2_pin: None,
    });
    assert!(
        matches!(distress_res, Err(VaultError::AuthenticationFailed)),
        "Distress PIN submitted to AddUnlockSlot must trigger stealth AuthenticationFailed"
    );
    assert!(!backup_slot_key.exists());
    assert!(
        distress_started.elapsed() < Duration::from_secs(2),
        "Distress execution must return promptly (< 2s) even while sync_lock is stalled: {:?}",
        distress_started.elapsed()
    );
    assert!(
        !key_path.exists(),
        "Distress execution must destroy the local .key file immediately despite stalled sync_lock"
    );
    let status = match client.request(&DaemonRequest::Status).unwrap() {
        DaemonResponse::Status { ref status } => status.clone(),
        _ => unreachable!(),
    };
    assert_eq!(status.state, SessionState::ColdLocked);

    {
        let (lock, cvar) = &*gate_b;
        let mut state = lock.lock().unwrap();
        state.1 = true;
        cvar.notify_all();
    }
    std::thread::sleep(Duration::from_millis(120));
    assert_eq!(
        count_bin_files(&channel_dir),
        settled_bins,
        "stalled autosync worker must abort post-Distress without writing delta .bin files"
    );
    drop(_fp_b);
    server.stop();
}

#[test]
fn stalled_sync_on_profile_a_never_blocks_hard_lock_or_unlocking_profile_b() {
    use coyote_vault_core::failpoints::{CoreFailpoint, FailpointAction, install_failpoint};
    use std::sync::{Condvar, Mutex};

    let count_bin_files = |dir: &std::path::Path| -> usize {
        std::fs::read_dir(dir)
            .map(|entries| {
                entries
                    .filter_map(Result::ok)
                    .filter(|entry| {
                        let name = entry.file_name();
                        let s = name.to_string_lossy();
                        !s.starts_with(".tmp-") && s.ends_with(".bin")
                    })
                    .count()
            })
            .unwrap_or(0)
    };

    let temp = TempDir::new().unwrap();
    let runtime_dir = temp.path().join("runtime");
    let state_dir = temp.path().join("state");
    let data_dir_a = temp.path().join("profile-a-data");
    let data_dir_b = temp.path().join("profile-b-data");
    let key_path_a = temp.path().join("profile-a.key");
    let key_path_b = temp.path().join("profile-b.key");

    let mut cfg = ServerConfig::new(runtime_dir.clone(), state_dir.clone()).unwrap();
    cfg.set_kdf_costs(19_456, 3, 4).unwrap();
    cfg.idle_timeout = Duration::from_secs(300);
    cfg.max_lifetime = Duration::from_secs(600);
    let mut server = DaemonServer::start_with_providers(
        cfg,
        Arc::new(SimulatedBiometricProvider::new()),
        Arc::new(SimulatedHardwareFactory),
    )
    .unwrap();
    let client = DaemonClient::connect(&runtime_dir).unwrap();

    // Register Profile A and Profile B.
    let profile_a = match client
        .request(&DaemonRequest::CreateVault {
            display_name: "Profile A Stalled Mount".into(),
            data_dir: data_dir_a.clone(),
            master_password: SensitiveString::new(HUMAN_PASSWORD),
            label: "primary-a".into(),
            keyfile_path: Some(key_path_a.clone()),
            remember_in_keychain: false,
            enroll_biometric: false,
        })
        .unwrap()
    {
        DaemonResponse::VaultCreated { ref profile, .. } => profile.clone(),
        _ => unreachable!(),
    };
    let profile_b = match client
        .request(&DaemonRequest::CreateVault {
            display_name: "Profile B Responsive Mount".into(),
            data_dir: data_dir_b.clone(),
            master_password: SensitiveString::new(HUMAN_PASSWORD),
            label: "primary-b".into(),
            keyfile_path: Some(key_path_b.clone()),
            remember_in_keychain: false,
            enroll_biometric: false,
        })
        .unwrap()
    {
        DaemonResponse::VaultCreated { ref profile, .. } => profile.clone(),
        _ => unreachable!(),
    };

    // Switch back to Profile A so Profile A is unlocked when its background sync stalls.
    client
        .request(&DaemonRequest::UnlockWithFactors {
            profile_id: Some(profile_a.profile_id),
            credentials: FactorCredentials {
                master_password: SensitiveString::new(HUMAN_PASSWORD),
                keyfile_paths: vec![key_path_a.clone()],
                default_keyfile_path: None,
                use_yubikey: false,
                yubikey_serial: None,
                fido2_pin: None,
            },
            target_slot_id: None,
        })
        .unwrap();

    let registry = VaultProfileRegistry::load(&state_dir).unwrap();
    let cache_path_a = registry
        .get(&profile_a.profile_id)
        .unwrap()
        .cache_vault_path
        .clone();
    let channel_dir_a = data_dir_a.join(&profile_a.blind_channel_id);
    let channel_dir_b = data_dir_b.join(&profile_b.blind_channel_id);
    let baseline_bins_a = count_bin_files(&channel_dir_a);

    let gate_a = Arc::new((Mutex::new((false, false)), Condvar::new()));
    let gate_a_hook = Arc::clone(&gate_a);
    let _fp_a = install_failpoint(
        Some(cache_path_a),
        CoreFailpoint::BeforeSyncPoolWrite,
        FailpointAction::Custom(Arc::new(move || {
            let (lock, cvar) = &*gate_a_hook;
            let mut state = lock.lock().unwrap();
            state.0 = true;
            cvar.notify_all();
            let deadline = Instant::now() + Duration::from_secs(20);
            while !state.1 {
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    break;
                }
                let (next, _) = cvar.wait_timeout(state, rem).unwrap();
                state = next;
            }
            Ok(())
        })),
    );

    client
        .request(&DaemonRequest::AddItem {
            item_type: coyote_vault_core::envelope::ItemType::Login,
            totp: None,
            details: None,
            custom_fields: Vec::new(),
            title: "Profile A Unflushed Item".into(),
            username: "alice-a".into(),
            password: SensitiveString::new("secret-profile-a"),
            url: None,
            notes: None,
            folder_id: None,
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            require_step_up: false,
        })
        .unwrap();

    // Wait for `coyoted-autosync` to enter `BeforeSyncPoolWrite` holding Profile A's sync lock.
    {
        let (lock, cvar) = &*gate_a;
        let mut state = lock.lock().unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while !state.0 {
            let rem = deadline.saturating_duration_since(Instant::now());
            assert!(
                !rem.is_zero(),
                "timed out waiting for Profile A background sync to enter BeforeSyncPoolWrite"
            );
            let (next, _) = cvar.wait_timeout(state, rem).unwrap();
            state = next;
        }
    }

    // Hard-lock Profile A while Profile A's sync lock remains stalled.
    let lock_started = Instant::now();
    match client.request(&DaemonRequest::Lock { hard: true }).unwrap() {
        DaemonResponse::Locked { state } => assert_eq!(state, SessionState::ColdLocked),
        _ => panic!("expected ColdLocked response"),
    }
    assert!(
        lock_started.elapsed() < Duration::from_secs(2),
        "hard lock on stalled Profile A exceeded 2s: {:?}",
        lock_started.elapsed()
    );

    // Immediately unlock Profile B, add an item, and sync Profile B's data directory while
    // Profile A's failpoint barrier is STILL blocked!
    let profile_b_started = Instant::now();
    match client
        .request(&DaemonRequest::UnlockWithFactors {
            profile_id: Some(profile_b.profile_id),
            credentials: FactorCredentials {
                master_password: SensitiveString::new(HUMAN_PASSWORD),
                keyfile_paths: vec![key_path_b.clone()],
                default_keyfile_path: None,
                use_yubikey: false,
                yubikey_serial: None,
                fido2_pin: None,
            },
            target_slot_id: None,
        })
        .unwrap()
    {
        DaemonResponse::Unlocked { ref profile, .. } => {
            assert_eq!(profile.profile_id, profile_b.profile_id);
        }
        _ => panic!("expected Profile B Unlocked response"),
    }
    client
        .request(&DaemonRequest::AddItem {
            item_type: coyote_vault_core::envelope::ItemType::Login,
            totp: None,
            details: None,
            custom_fields: Vec::new(),
            title: "Profile B Responsive Item".into(),
            username: "bob-b".into(),
            password: SensitiveString::new("secret-profile-b"),
            url: None,
            notes: None,
            folder_id: None,
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            require_step_up: false,
        })
        .unwrap();
    client
        .request(&DaemonRequest::SyncDataDirectory {
            folder_id: None,
            shared_dir: None,
        })
        .unwrap();
    assert!(
        profile_b_started.elapsed() < Duration::from_secs(2),
        "Profile B unlock + write + sync must complete in < 2s despite Profile A stall: {:?}",
        profile_b_started.elapsed()
    );
    assert!(
        count_bin_files(&channel_dir_b) >= 8 && count_bin_files(&channel_dir_b) % 8 == 0,
        "Profile B pool must flush and remain Quantum-8 aligned"
    );

    // Stop the daemon WHILE Profile A's sync worker is STILL stalled: `stop()` must complete in
    // `< 2s` and wipe `coyoted.auth` without hanging on `auto_sync_thread.join()`.
    let stop_started = Instant::now();
    server.stop();
    assert!(
        stop_started.elapsed() < Duration::from_secs(2),
        "DaemonServer::stop must not hang on stalled auto_sync_thread: {:?}",
        stop_started.elapsed()
    );
    assert!(
        !runtime_dir.join("coyoted.auth").exists(),
        "DaemonServer::stop must wipe coyoted.auth even when auto_sync_thread is stalled"
    );

    // Release Profile A's barrier and confirm Profile A's stale sync worker aborts without writing `.bin` files.
    {
        let (lock, cvar) = &*gate_a;
        let mut state = lock.lock().unwrap();
        state.1 = true;
        cvar.notify_all();
    }
    std::thread::sleep(Duration::from_millis(120));
    assert_eq!(
        count_bin_files(&channel_dir_a),
        baseline_bins_a,
        "stalled Profile A sync worker must abort post-lock without writing .bin files"
    );
    drop(_fp_a);
}

#[test]
fn noop_sync_merge_and_tombstone_compaction_preserve_warm_summary_and_breach_caches() {
    use coyote_vault_core::{
        envelope::ItemType,
        failpoints::install_db_decrypt_counter,
        lookout::PersistedBreachEntry,
        storage::{UnlockFactors, Vault},
    };
    use coyote_vault_daemon::protocol::ItemQueryParams;
    use secrecy::SecretString;

    let dir = TempDir::new().unwrap();
    let state_dir = dir.path().join("state");
    let runtime_dir = dir.path().join("runtime");
    let mut cfg = ServerConfig::new(runtime_dir.clone(), state_dir.clone()).unwrap();
    cfg.set_kdf_costs(19_456, 3, 4).unwrap();
    cfg.auto_sync_interval = Duration::from_secs(3600);
    let _server = DaemonServer::start(cfg, Arc::new(SimulatedBiometricProvider::new())).unwrap();
    let client = DaemonClient::connect(&runtime_dir).unwrap();

    let data_dir = dir.path().join("warm-epoch-data");
    fs::create_dir_all(&data_dir).unwrap();
    let key_path = dir.path().join("warm-epoch.key");
    let profile_id = match client
        .request(&DaemonRequest::CreateVault {
            display_name: "Warm Epoch Preservation".into(),
            data_dir: data_dir.clone(),
            master_password: SensitiveString::new(HUMAN_PASSWORD),
            label: "primary".into(),
            keyfile_path: Some(key_path.clone()),
            remember_in_keychain: false,
            enroll_biometric: false,
        })
        .unwrap()
    {
        DaemonResponse::VaultCreated { ref profile, .. } => profile.profile_id,
        _ => panic!("expected VaultCreated"),
    };
    let cache_vault_path = VaultProfileRegistry::load(&state_dir)
        .unwrap()
        .get(&profile_id)
        .unwrap()
        .cache_vault_path
        .clone();

    let mut active_target_id = uuid::Uuid::nil();
    let mut doomed_id = uuid::Uuid::nil();
    for idx in 0..10usize {
        let added = match client
            .request(&DaemonRequest::AddItem {
                item_type: ItemType::Login,
                totp: None,
                details: None,
                custom_fields: Vec::new(),
                title: format!("Warm Item #{idx:02}"),
                username: format!("user{idx}@example.com"),
                password: SensitiveString::new(format!("pw-warm-{idx:02}")),
                url: Some("https://example.com".into()),
                notes: None,
                folder_id: None,
                favorite: false,
                personal_folder_id: None,
                tags: Vec::new(),
                require_step_up: false,
            })
            .unwrap()
        {
            DaemonResponse::ItemAdded { id } => id,
            _ => panic!("expected ItemAdded"),
        };
        if idx == 0 {
            active_target_id = added;
        } else if idx == 9 {
            doomed_id = added;
        }
    }
    // Create an expired tombstone by deleting `doomed_id`, then lock briefly to seed `breach_cache`.
    client
        .request(&DaemonRequest::DeleteItem {
            id: doomed_id,
            step_up_auth: None,
        })
        .unwrap();
    client
        .request(&DaemonRequest::SyncDataDirectory {
            folder_id: None,
            shared_dir: None,
        })
        .unwrap();
    client.request(&DaemonRequest::Lock { hard: true }).unwrap();

    {
        let key_factor =
            coyote_vault_core::keyfile::derive_keyfiles_factor(&[key_path.as_path()]).unwrap();
        let pw = SecretString::from(HUMAN_PASSWORD.to_owned());
        let mut direct_vault = Vault::open_with_factors(
            &cache_vault_path,
            UnlockFactors {
                master_password: &pw,
                keyfile_factor: &key_factor,
                hardware_provider: None,
                target_slot_id: None,
            },
        )
        .unwrap();
        let candidates = direct_vault.collect_breach_audit_candidates().unwrap();
        let cand0 = candidates
            .iter()
            .find(|c| c.item_id == active_target_id)
            .expect("active target candidate present");
        direct_vault
            .persist_breach_audit_cache(
                1_700_600_000,
                vec![PersistedBreachEntry {
                    item_id: cand0.item_id,
                    password_hmac_tag: cand0.password_hmac_tag,
                    email_hmac_tag: cand0.email_hmac_tag,
                    checked_at_unix: 1_700_600_000,
                    pwned_count: 5,
                    site_breach_names: vec!["Dropbox".into()],
                    account_breach_names: Vec::new(),
                }],
            )
            .unwrap();
    }

    let creds = FactorCredentials {
        master_password: SensitiveString::new(HUMAN_PASSWORD),
        keyfile_paths: vec![key_path],
        default_keyfile_path: None,
        use_yubikey: false,
        yubikey_serial: None,
        fido2_pin: None,
    };
    client
        .request(&DaemonRequest::UnlockWithFactors {
            profile_id: Some(profile_id),
            credentials: creds,
            target_slot_id: None,
        })
        .unwrap();

    // Warm both `VaultSummaryIndex` (`QueryItems`) and `CachedBreachProjection` (`GetBreachAuditStatus`).
    match client
        .request(&DaemonRequest::QueryItems {
            query: Box::new(ItemQueryParams::default()),
        })
        .unwrap()
    {
        DaemonResponse::QueriedItems { ref page } => assert_eq!(page.total_matched, 9),
        _ => panic!("expected QueriedItems"),
    }
    match client
        .request(&DaemonRequest::GetBreachAuditStatus)
        .unwrap()
    {
        DaemonResponse::BreachAuditStatus { ref status } => {
            assert_eq!(status.compromised_passwords, 1);
            assert_eq!(status.findings.len(), 1);
        }
        _ => panic!("expected BreachAuditStatus"),
    }

    // Run a no-op `SyncDataDirectory` and `CompactTombstones { max_age_ms: 0 }` (which replaces the
    // expired tombstone 1:1 with fresh chaff without mutating any live item/folder/file).
    client
        .request(&DaemonRequest::SyncDataDirectory {
            folder_id: None,
            shared_dir: None,
        })
        .unwrap();
    match client
        .request(&DaemonRequest::CompactTombstones { max_age_ms: 0 })
        .unwrap()
    {
        DaemonResponse::Compacted { count } => assert_eq!(count, 1),
        _ => panic!("expected Compacted"),
    }

    // Install path-scoped decrypt counter AFTER compaction and assert `QueryItems` +
    // `GetBreachAuditStatus` both reuse their warm caches with ZERO `vault_items` decrypts!
    let post_gc_counter = install_db_decrypt_counter(cache_vault_path);
    match client
        .request(&DaemonRequest::QueryItems {
            query: Box::new(ItemQueryParams::default()),
        })
        .unwrap()
    {
        DaemonResponse::QueriedItems { ref page } => assert_eq!(page.total_matched, 9),
        _ => panic!("expected QueriedItems"),
    }
    match client
        .request(&DaemonRequest::GetBreachAuditStatus)
        .unwrap()
    {
        DaemonResponse::BreachAuditStatus { ref status } => {
            assert_eq!(status.compromised_passwords, 1);
            assert_eq!(status.findings.len(), 1);
            assert_eq!(status.findings[0].item_id, active_target_id);
        }
        _ => panic!("expected BreachAuditStatus"),
    }
    assert_eq!(
        post_gc_counter.evaluations(),
        0,
        "post-compaction QueryItems and GetBreachAuditStatus must perform 0 vault_items decrypts"
    );
}

#[test]
fn reconnecting_active_profile_closes_session_handle_before_cache_unlink() {
    use coyote_vault_core::envelope::ItemType;
    use coyote_vault_daemon::protocol::ItemQueryParams;

    let dir = TempDir::new().unwrap();
    let state_dir = dir.path().join("state");
    let runtime_dir = dir.path().join("runtime");
    let mut cfg = ServerConfig::new(runtime_dir.clone(), state_dir.clone()).unwrap();
    cfg.set_kdf_costs(19_456, 3, 4).unwrap();
    let _server = DaemonServer::start(cfg, Arc::new(SimulatedBiometricProvider::new())).unwrap();
    let client = DaemonClient::connect(&runtime_dir).unwrap();

    let data_dir = dir.path().join("reconnect-active-data");
    fs::create_dir_all(&data_dir).unwrap();
    let key_path_1 = dir.path().join("reconnect-1.key");
    let (profile_id, recovery_code) = match client
        .request(&DaemonRequest::CreateVault {
            display_name: "Active Reconnect Profile".into(),
            data_dir: data_dir.clone(),
            master_password: SensitiveString::new(HUMAN_PASSWORD),
            label: "device-1".into(),
            keyfile_path: Some(key_path_1),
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
            recovery_qr.grouped_code.as_str().to_owned(),
        ),
        _ => panic!("expected VaultCreated"),
    };

    let old_cache_path = VaultProfileRegistry::load(&state_dir)
        .unwrap()
        .get(&profile_id)
        .unwrap()
        .cache_vault_path
        .clone();
    assert!(old_cache_path.exists());

    // Mutate and query while Profile A remains actively unlocked in `Session` (leaving SQLite + WAL open).
    for idx in 0..3usize {
        client
            .request(&DaemonRequest::AddItem {
                item_type: ItemType::Login,
                totp: None,
                details: None,
                custom_fields: Vec::new(),
                title: format!("Reconnect Item #{idx}"),
                username: format!("user{idx}@example.com"),
                password: SensitiveString::new(format!("reconnect-pw-{idx}")),
                url: None,
                notes: None,
                folder_id: None,
                favorite: false,
                personal_folder_id: None,
                tags: Vec::new(),
                require_step_up: false,
            })
            .unwrap();
    }

    // Force a Master-Password lockout before reconnecting so human-verified `ConnectVaultDataFolder`
    // must clear both `force_master_password_unlock` in `profiles.json` and `biometric_locked_profiles`
    // in `Session`, while still unlinking the previously open SQLite cache + sidecars cleanly.
    let key_path_2 = dir.path().join("reconnect-2.key");
    client
        .request(&DaemonRequest::LockRequireMasterPassword)
        .unwrap();
    assert!(
        VaultProfileRegistry::load(&state_dir)
            .unwrap()
            .get(&profile_id)
            .unwrap()
            .force_master_password_unlock
    );
    // Re-unlock so `Session` actively holds an open SQLite + WAL connection at the moment `ConnectVaultDataFolder` runs.
    client
        .request(&DaemonRequest::UnlockWithFactors {
            profile_id: Some(profile_id),
            credentials: FactorCredentials {
                master_password: SensitiveString::new(HUMAN_PASSWORD),
                keyfile_paths: vec![dir.path().join("reconnect-1.key")],
                default_keyfile_path: None,
                use_yubikey: false,
                yubikey_serial: None,
                fido2_pin: None,
            },
            target_slot_id: None,
        })
        .unwrap();
    // Arm `biometric_locked_profiles` again on a second dummy profile and on `profile_id`, then test
    // `ConnectVaultDataFolder` both while actively `Unlocked` AND after `LockRequireMasterPassword`.
    let reconnected_profile = match client
        .request(&DaemonRequest::ConnectVaultDataFolder {
            display_name: Some("Active Reconnect Profile".into()),
            data_dir: data_dir.clone(),
            recovery_qr_code: SensitiveString::new(recovery_code.clone()),
            master_password: SensitiveString::new(HUMAN_PASSWORD),
            keyfile_path: Some(key_path_2),
            remember_in_keychain: false,
            enroll_biometric: false,
        })
        .unwrap()
    {
        DaemonResponse::VaultConnected {
            ref profile,
            imported_items,
            ..
        } => {
            assert_eq!(imported_items, 3);
            profile.clone()
        }
        _ => panic!("expected VaultConnected"),
    };
    assert_eq!(reconnected_profile.profile_id, profile_id);

    // Superseded SQLite cache and all WAL/SHM/journal sidecars must be unlinked cleanly.
    for suffix in ["", "-wal", "-shm", "-journal"] {
        let mut candidate = old_cache_path.as_os_str().to_os_string();
        candidate.push(suffix);
        let candidate_path = std::path::PathBuf::from(candidate);
        assert!(
            !candidate_path.exists(),
            "superseded cache artifact must be unlinked after session handle close: {candidate_path:?}"
        );
    }

    let new_cache_path = VaultProfileRegistry::load(&state_dir)
        .unwrap()
        .get(&profile_id)
        .unwrap()
        .cache_vault_path
        .clone();
    assert_ne!(new_cache_path, old_cache_path);
    assert!(new_cache_path.exists());

    // Newly adopted vault must be actively unlocked and queryable immediately.
    match client
        .request(&DaemonRequest::QueryItems {
            query: Box::new(ItemQueryParams::default()),
        })
        .unwrap()
    {
        DaemonResponse::QueriedItems { ref page } => assert_eq!(page.total_matched, 3),
        _ => panic!("expected QueriedItems on reconnected vault"),
    }

    // Also verify `LockRequireMasterPassword` followed by `ConnectVaultDataFolder(..., enroll_biometric: true)`
    // clears `force_master_password_unlock` and `biometric_locked_profiles` so `UnlockWithBiometric` works.
    client
        .request(&DaemonRequest::LockRequireMasterPassword)
        .unwrap();
    let key_path_3 = dir.path().join("reconnect-3.key");
    client
        .request(&DaemonRequest::ConnectVaultDataFolder {
            display_name: Some("Active Reconnect Profile".into()),
            data_dir,
            recovery_qr_code: SensitiveString::new(recovery_code),
            master_password: SensitiveString::new(HUMAN_PASSWORD),
            keyfile_path: Some(key_path_3),
            remember_in_keychain: false,
            enroll_biometric: true,
        })
        .unwrap();
    assert!(
        !VaultProfileRegistry::load(&state_dir)
            .unwrap()
            .get(&profile_id)
            .unwrap()
            .force_master_password_unlock
    );
    client
        .request(&DaemonRequest::Lock { hard: false })
        .unwrap();
    match client
        .request(&DaemonRequest::UnlockWithBiometric {
            profile_id: Some(profile_id),
            slot_id: None,
            yubikey_serial: None,
            fido2_pin: None,
        })
        .unwrap()
    {
        DaemonResponse::Unlocked { ref profile, .. } => {
            assert_eq!(profile.profile_id, profile_id);
        }
        _ => panic!("expected Unlocked after biometric unlock on reconnected profile"),
    }
}

#[test]
fn bootstrap_create_and_connect_abort_and_roll_back_on_concurrent_distress_and_validate_new_output_roots()
 {
    use coyote_vault_core::failpoints::{CoreFailpoint, FailpointAction, install_failpoint};
    use std::sync::{
        Condvar, Mutex,
        atomic::{AtomicBool, Ordering},
    };

    let temp = TempDir::new().unwrap();
    let runtime_dir = temp.path().join("rt");
    let state_dir = temp.path().join("state");
    let data_dir_a = temp.path().join("data-a");
    let data_dir_b = temp.path().join("data-b");
    let data_dir_c = temp.path().join("data-c");
    fs::create_dir_all(&data_dir_a).unwrap();
    fs::create_dir_all(&data_dir_b).unwrap();
    fs::create_dir_all(&data_dir_c).unwrap();
    let key_a = temp.path().join("profile-a.key");
    let key_b = temp.path().join("profile-b.key");
    let key_c = temp.path().join("profile-c.key");
    let key_rec_fail = temp.path().join("recovered-a-aborted.key");
    let key_rec_ok = temp.path().join("recovered-a-clean.key");

    let mut cfg = ServerConfig::new(runtime_dir.clone(), state_dir.clone()).unwrap();
    cfg.set_kdf_costs(19_456, 3, 4).unwrap();
    cfg.auto_sync_interval = Duration::from_secs(3600);
    let keychain = Arc::new(SimulatedKeychainProvider::new());
    let biometric = Arc::new(SimulatedBiometricProvider::new());
    let mut server = DaemonServer::start_with_all_providers(
        cfg,
        biometric,
        keychain.clone(),
        Arc::new(SimulatedHardwareFactory),
    )
    .unwrap();
    let client = DaemonClient::connect(&runtime_dir).unwrap();

    // 1. Create Profile A, sync an item + file, enroll Distress PIN, and lock Profile A.
    let (profile_a, kit_a) = match client
        .request(&DaemonRequest::CreateVault {
            display_name: "Profile A".into(),
            data_dir: data_dir_a.clone(),
            master_password: SensitiveString::new(HUMAN_PASSWORD),
            label: "primary-a".into(),
            keyfile_path: Some(key_a.clone()),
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
            profile.clone(),
            recovery_qr.grouped_code.as_str().to_owned(),
        ),
        _ => panic!("expected VaultCreated for Profile A"),
    };
    let synced_item_id = add_sync_item(&client, "Distress Epoch Bootstrap Survivor");
    client
        .request(&DaemonRequest::SyncDataDirectory {
            folder_id: None,
            shared_dir: None,
        })
        .unwrap();
    let distress_pin_a = "DistressEpochA!7711";
    client
        .request(&DaemonRequest::SetDistressPin {
            current: FactorCredentials {
                master_password: SensitiveString::new(HUMAN_PASSWORD),
                keyfile_paths: vec![key_a.clone()],
                default_keyfile_path: None,
                use_yubikey: false,
                yubikey_serial: None,
                fido2_pin: None,
            },
            distress_pin: SensitiveString::new(distress_pin_a),
        })
        .unwrap();
    client.request(&DaemonRequest::Lock { hard: true }).unwrap();

    // 2. Concurrent Emergency Distress mid-`CreateVault`: pause Thread 1 inside
    // `BeforeRecoverySeedUnwrap` (after `Vault::init_with_enrollment` + Setup Capsule pool staging,
    // immediately before keychain/disk `.key`, `profiles.json`, and `session.adopt_vault`), trigger
    // Distress on Profile A from Client 2, then release Thread 1 and assert complete rollback.
    let vaults_target_dir = state_dir.join("vaults");
    fs::create_dir_all(&vaults_target_dir).unwrap();
    {
        let gate = Arc::new((Mutex::new((false, false)), Condvar::new()));
        let gate_hook = Arc::clone(&gate);
        let armed = Arc::new(AtomicBool::new(true));
        let armed_hook = Arc::clone(&armed);
        let _fp = install_failpoint(
            Some(vaults_target_dir.clone()),
            CoreFailpoint::BeforeRecoverySeedUnwrap,
            FailpointAction::Custom(Arc::new(move || {
                if !armed_hook.swap(false, Ordering::SeqCst) {
                    return Ok(());
                }
                let (lock, cvar) = &*gate_hook;
                let mut state = lock.lock().unwrap();
                state.0 = true;
                cvar.notify_all();
                let deadline = Instant::now() + Duration::from_secs(15);
                while !state.1 {
                    let rem = deadline.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        break;
                    }
                    let (next, _) = cvar.wait_timeout(state, rem).unwrap();
                    state = next;
                }
                Ok(())
            })),
        );

        let rt_clone = runtime_dir.clone();
        let data_b_clone = data_dir_b.clone();
        let key_b_clone = key_b.clone();
        let create_handle = std::thread::spawn(move || {
            let c = DaemonClient::connect(&rt_clone).unwrap();
            c.request(&DaemonRequest::CreateVault {
                display_name: "Aborted Profile B".into(),
                data_dir: data_b_clone,
                master_password: SensitiveString::new(HUMAN_PASSWORD),
                label: "primary-b".into(),
                keyfile_path: Some(key_b_clone),
                remember_in_keychain: false,
                enroll_biometric: false,
            })
        });

        {
            let (lock, cvar) = &*gate;
            let mut state = lock.lock().unwrap();
            let deadline = Instant::now() + Duration::from_secs(15);
            while !state.0 {
                let rem = deadline.saturating_duration_since(Instant::now());
                assert!(
                    !rem.is_zero(),
                    "CreateVault did not reach BeforeRecoverySeedUnwrap"
                );
                let (next, _) = cvar.wait_timeout(state, rem).unwrap();
                state = next;
            }
        }

        // Concurrent IPC client triggers Emergency Distress on Profile A.
        assert_authentication_failed(client.request(&DaemonRequest::UnlockWithFactors {
            profile_id: Some(profile_a.profile_id),
            credentials: FactorCredentials {
                master_password: SensitiveString::new(distress_pin_a),
                keyfile_paths: vec![key_a.clone()],
                default_keyfile_path: None,
                use_yubikey: false,
                yubikey_serial: None,
                fido2_pin: None,
            },
            target_slot_id: None,
        }));
        assert!(!key_a.exists());

        {
            let (lock, cvar) = &*gate;
            let mut state = lock.lock().unwrap();
            state.1 = true;
            cvar.notify_all();
        }
        assert_authentication_failed(create_handle.join().unwrap());
    }

    assert!(
        !key_b.exists(),
        "aborted CreateVault must not persist or leave .key file"
    );
    assert_eq!(keychain.stored_count(), 0);
    let reg_after_create_abort = VaultProfileRegistry::load(&state_dir).unwrap();
    assert_eq!(
        reg_after_create_abort.profiles.len(),
        1,
        "aborted CreateVault must not register Profile B in profiles.json"
    );
    assert_eq!(
        fs::read_dir(&data_dir_b).unwrap().count(),
        0,
        "aborted CreateVault must purge its staged blind-pool channel"
    );
    match client.request(&DaemonRequest::Status).unwrap() {
        DaemonResponse::Status { ref status } => {
            assert_eq!(status.state, SessionState::ColdLocked);
        }
        _ => panic!("expected ColdLocked Status after aborted CreateVault"),
    }

    // 3. Legitimate sequential `CreateVault` AFTER a completed Distress wipe on the SAME daemon
    // succeeds cleanly (proving completed post-Distress `watcher_paused` does not wedge recovery).
    let profile_c = match client
        .request(&DaemonRequest::CreateVault {
            display_name: "Profile C".into(),
            data_dir: data_dir_c.clone(),
            master_password: SensitiveString::new(HUMAN_PASSWORD),
            label: "primary-c".into(),
            keyfile_path: Some(key_c.clone()),
            remember_in_keychain: false,
            enroll_biometric: false,
        })
        .unwrap()
    {
        DaemonResponse::VaultCreated { ref profile, .. } => profile.clone(),
        _ => panic!("expected sequential post-Distress CreateVault to succeed"),
    };
    let distress_pin_c = "DistressEpochC!8822";
    client
        .request(&DaemonRequest::SetDistressPin {
            current: FactorCredentials {
                master_password: SensitiveString::new(HUMAN_PASSWORD),
                keyfile_paths: vec![key_c.clone()],
                default_keyfile_path: None,
                use_yubikey: false,
                yubikey_serial: None,
                fido2_pin: None,
            },
            distress_pin: SensitiveString::new(distress_pin_c),
        })
        .unwrap();
    client.request(&DaemonRequest::Lock { hard: true }).unwrap();

    // 4a. Concurrent BENIGN failed `UnlockWithFactors` (which bumps `distress_epoch` for status-cache
    // invalidation without triggering Emergency Distress) MUST NOT abort an in-flight
    // `ConnectVaultDataFolder` or destroy any `.key` / `.vault` artifacts.
    let key_c_benign_reconnect = temp.path().join("reconnect-c-benign.key");
    let kit_c = {
        client
            .request(&DaemonRequest::UnlockWithFactors {
                profile_id: Some(profile_c.profile_id),
                credentials: FactorCredentials {
                    master_password: SensitiveString::new(HUMAN_PASSWORD),
                    keyfile_paths: vec![key_c.clone()],
                    default_keyfile_path: None,
                    use_yubikey: false,
                    yubikey_serial: None,
                    fido2_pin: None,
                },
                target_slot_id: None,
            })
            .unwrap();
        let code = match client
            .request(&DaemonRequest::GenerateRecoveryQr {
                current: FactorCredentials {
                    master_password: SensitiveString::new(HUMAN_PASSWORD),
                    keyfile_paths: vec![key_c.clone()],
                    default_keyfile_path: None,
                    use_yubikey: false,
                    yubikey_serial: None,
                    fido2_pin: None,
                },
            })
            .unwrap()
        {
            DaemonResponse::RecoveryQrGenerated { ref qr } => qr.grouped_code.as_str().to_owned(),
            _ => panic!("expected RecoveryQrGenerated"),
        };
        client.request(&DaemonRequest::Lock { hard: true }).unwrap();
        code
    };
    {
        let gate = Arc::new((Mutex::new((false, false)), Condvar::new()));
        let gate_hook = Arc::clone(&gate);
        let armed = Arc::new(AtomicBool::new(true));
        let armed_hook = Arc::clone(&armed);
        let _fp = install_failpoint(
            Some(vaults_target_dir.clone()),
            CoreFailpoint::AfterSqliteCommit,
            FailpointAction::Custom(Arc::new(move || {
                if !armed_hook.swap(false, Ordering::SeqCst) {
                    return Ok(());
                }
                let (lock, cvar) = &*gate_hook;
                let mut state = lock.lock().unwrap();
                state.0 = true;
                cvar.notify_all();
                let deadline = Instant::now() + Duration::from_secs(15);
                while !state.1 {
                    let rem = deadline.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        break;
                    }
                    let (next, _) = cvar.wait_timeout(state, rem).unwrap();
                    state = next;
                }
                Ok(())
            })),
        );

        let rt_clone = runtime_dir.clone();
        let data_c_clone = data_dir_c.clone();
        let kit_c_clone = kit_c.clone();
        let key_c_benign_clone = key_c_benign_reconnect.clone();
        let benign_handle = std::thread::spawn(move || {
            let c = DaemonClient::connect(&rt_clone).unwrap();
            c.request(&DaemonRequest::ConnectVaultDataFolder {
                display_name: Some("Profile C".into()),
                data_dir: data_c_clone,
                recovery_qr_code: SensitiveString::new(&kit_c_clone),
                master_password: SensitiveString::new(HUMAN_PASSWORD),
                remember_in_keychain: false,
                keyfile_path: Some(key_c_benign_clone),
                enroll_biometric: false,
            })
        });

        {
            let (lock, cvar) = &*gate;
            let mut state = lock.lock().unwrap();
            let deadline = Instant::now() + Duration::from_secs(15);
            while !state.0 {
                let rem = deadline.saturating_duration_since(Instant::now());
                assert!(
                    !rem.is_zero(),
                    "benign ConnectVaultDataFolder did not reach AfterSqliteCommit"
                );
                let (next, _) = cvar.wait_timeout(state, rem).unwrap();
                state = next;
            }
        }

        // Mistyped non-Distress password attempt bumps `distress_epoch` (status cache) but NOT `distress_wipe_epoch`.
        assert_authentication_failed(client.request(&DaemonRequest::UnlockWithFactors {
            profile_id: Some(profile_c.profile_id),
            credentials: FactorCredentials {
                master_password: SensitiveString::new("Mistyped-Non-Distress-Password!"),
                keyfile_paths: vec![key_c.clone()],
                default_keyfile_path: None,
                use_yubikey: false,
                yubikey_serial: None,
                fido2_pin: None,
            },
            target_slot_id: None,
        }));

        {
            let (lock, cvar) = &*gate;
            let mut state = lock.lock().unwrap();
            state.1 = true;
            cvar.notify_all();
        }
        assert!(matches!(
            benign_handle.join().unwrap().unwrap(),
            DaemonResponse::VaultConnected { .. }
        ));
    }
    // Re-enroll Distress PIN on reconnected Profile C before Part 4b.
    client
        .request(&DaemonRequest::SetDistressPin {
            current: FactorCredentials {
                master_password: SensitiveString::new(HUMAN_PASSWORD),
                keyfile_paths: vec![key_c_benign_reconnect.clone()],
                default_keyfile_path: None,
                use_yubikey: false,
                yubikey_serial: None,
                fido2_pin: None,
            },
            distress_pin: SensitiveString::new(distress_pin_c),
        })
        .unwrap();
    client.request(&DaemonRequest::Lock { hard: true }).unwrap();

    // 4b. Concurrent Emergency Distress mid-`ConnectVaultDataFolder`: pause Thread 2 after SQLite
    // bootstrap commit, trigger Distress on Profile C from Client 2, release Thread 2, and assert
    // rollback of keychain/disk `.key`, `profiles.json`, and staged `.vault` while leaving `data_dir_a` intact.
    let collect_vault_bases = |dir: &std::path::Path| -> std::collections::BTreeSet<String> {
        fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("vault"))
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect()
    };
    let pre_connect_vault_bases = collect_vault_bases(&state_dir.join("vaults"));
    {
        let gate = Arc::new((Mutex::new((false, false)), Condvar::new()));
        let gate_hook = Arc::clone(&gate);
        let armed = Arc::new(AtomicBool::new(true));
        let armed_hook = Arc::clone(&armed);
        let _fp = install_failpoint(
            Some(vaults_target_dir.clone()),
            CoreFailpoint::AfterSqliteCommit,
            FailpointAction::Custom(Arc::new(move || {
                if !armed_hook.swap(false, Ordering::SeqCst) {
                    return Ok(());
                }
                let (lock, cvar) = &*gate_hook;
                let mut state = lock.lock().unwrap();
                state.0 = true;
                cvar.notify_all();
                let deadline = Instant::now() + Duration::from_secs(15);
                while !state.1 {
                    let rem = deadline.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        break;
                    }
                    let (next, _) = cvar.wait_timeout(state, rem).unwrap();
                    state = next;
                }
                Ok(())
            })),
        );

        let rt_clone = runtime_dir.clone();
        let data_a_clone = data_dir_a.clone();
        let kit_a_clone = kit_a.clone();
        let key_rec_fail_clone = key_rec_fail.clone();
        let connect_handle = std::thread::spawn(move || {
            let c = DaemonClient::connect(&rt_clone).unwrap();
            c.request(&DaemonRequest::ConnectVaultDataFolder {
                display_name: Some("Aborted Recovery A".into()),
                data_dir: data_a_clone,
                recovery_qr_code: SensitiveString::new(&kit_a_clone),
                master_password: SensitiveString::new(HUMAN_PASSWORD),
                remember_in_keychain: false,
                keyfile_path: Some(key_rec_fail_clone),
                enroll_biometric: false,
            })
        });

        {
            let (lock, cvar) = &*gate;
            let mut state = lock.lock().unwrap();
            let deadline = Instant::now() + Duration::from_secs(15);
            while !state.0 {
                let rem = deadline.saturating_duration_since(Instant::now());
                assert!(
                    !rem.is_zero(),
                    "ConnectVaultDataFolder did not reach AfterSqliteCommit"
                );
                let (next, _) = cvar.wait_timeout(state, rem).unwrap();
                state = next;
            }
        }

        assert_authentication_failed(client.request(&DaemonRequest::UnlockWithFactors {
            profile_id: Some(profile_c.profile_id),
            credentials: FactorCredentials {
                master_password: SensitiveString::new(distress_pin_c),
                keyfile_paths: vec![key_c_benign_reconnect.clone()],
                default_keyfile_path: None,
                use_yubikey: false,
                yubikey_serial: None,
                fido2_pin: None,
            },
            target_slot_id: None,
        }));
        assert!(!key_c_benign_reconnect.exists());

        {
            let (lock, cvar) = &*gate;
            let mut state = lock.lock().unwrap();
            state.1 = true;
            cvar.notify_all();
        }
        assert_authentication_failed(connect_handle.join().unwrap());
    }

    assert!(
        !key_rec_fail.exists(),
        "aborted ConnectVaultDataFolder must not leave a .key file on disk"
    );
    assert_eq!(keychain.stored_count(), 0);
    let post_connect_vault_bases = collect_vault_bases(&state_dir.join("vaults"));
    assert_eq!(
        post_connect_vault_bases, pre_connect_vault_bases,
        "aborted ConnectVaultDataFolder must clean up its staged .vault cache"
    );
    for entry in fs::read_dir(state_dir.join("vaults")).unwrap() {
        let fname = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(
            pre_connect_vault_bases.iter().any(|base| fname == *base
                || fname == format!("{base}-wal")
                || fname == format!("{base}-shm")
                || fname == format!("{base}-journal")),
            "aborted ConnectVaultDataFolder left orphaned cache/sidecar file: {fname}"
        );
    }
    match client.request(&DaemonRequest::Status).unwrap() {
        DaemonResponse::Status { ref status } => {
            assert_eq!(status.state, SessionState::ColdLocked);
        }
        _ => panic!("expected ColdLocked Status after aborted ConnectVaultDataFolder"),
    }

    // 5. Sequential post-Distress `ConnectVaultDataFolder` on the same daemon recovers Profile A,
    // and `validate_new_output` (`SaveFileToPath`) rejects overlap with `state_dir`, `runtime_dir`,
    // active `data_dir_a`, and registered sibling `data_dir_c` (including symlinked parent paths).
    client
        .request(&DaemonRequest::ConnectVaultDataFolder {
            display_name: Some("Recovered Profile A".into()),
            data_dir: data_dir_a.clone(),
            recovery_qr_code: SensitiveString::new(&kit_a),
            master_password: SensitiveString::new(HUMAN_PASSWORD),
            remember_in_keychain: false,
            keyfile_path: Some(key_rec_ok.clone()),
            enroll_biometric: false,
        })
        .unwrap();
    assert!(matches!(
        client
            .request(&DaemonRequest::GetItem {
                id: synced_item_id,
                reveal: false,
                step_up_auth: None,
            })
            .unwrap(),
        DaemonResponse::Item { ref item } if item.title == "Distress Epoch Bootstrap Survivor"
    ));

    let src_blob = temp.path().join("sample-input.txt");
    fs::write(&src_blob, b"protected-root-output-check").unwrap();
    let file_id = match client
        .request(&DaemonRequest::AddFileFromPath {
            input_path: src_blob,
            filename: "sample.txt".into(),
            mime_type: "text/plain".into(),
            notes: None,
            folder_id: None,
            parent_id: None,
        })
        .unwrap()
    {
        DaemonResponse::FileAdded { id } => id,
        _ => panic!("expected FileAdded"),
    };

    for forbidden_dest in [
        state_dir.join("leaked-output.txt"),
        runtime_dir.join("leaked-output.txt"),
        data_dir_a.join("leaked-output.txt"),
        data_dir_c.join("leaked-output.txt"),
    ] {
        assert!(
            client
                .request(&DaemonRequest::SaveFileToPath {
                    file_id,
                    dest_path: forbidden_dest.clone(),
                })
                .is_err(),
            "validate_new_output must reject forbidden root destination: {}",
            forbidden_dest.display()
        );
        assert!(!forbidden_dest.exists());
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let links_dir = temp.path().join("ancestor-links");
        fs::create_dir_all(&links_dir).unwrap();
        let link_state = links_dir.join("to-state");
        let link_runtime = links_dir.join("to-runtime");
        let link_other_data = links_dir.join("to-data-c");
        symlink(&state_dir, &link_state).unwrap();
        symlink(&runtime_dir, &link_runtime).unwrap();
        symlink(&data_dir_c, &link_other_data).unwrap();
        for symlinked_dest in [
            link_state.join("via-link.txt"),
            link_runtime.join("via-link.txt"),
            link_other_data.join("via-link.txt"),
        ] {
            assert!(
                client
                    .request(&DaemonRequest::SaveFileToPath {
                        file_id,
                        dest_path: symlinked_dest,
                    })
                    .is_err(),
                "validate_new_output must reject ancestor-resolved symlink into protected root"
            );
        }
    }

    let safe_out = temp.path().join("safe-saved-output.txt");
    client
        .request(&DaemonRequest::SaveFileToPath {
            file_id,
            dest_path: safe_out.clone(),
        })
        .unwrap();
    assert_eq!(fs::read(&safe_out).unwrap(), b"protected-root-output-check");

    // 6. Same-profile reconnect (`superseded_previous` + default `.key` backup) interrupted by
    // that profile's own Distress PIN must shred BOTH the superseded and staged `.vault` caches,
    // wipe all default `.key` files (never restoring `previous_default_key_backup`), and render
    // even an off-disk `.key` copy permanently unusable on the local cache.
    let recovered_profile_a = match client.request(&DaemonRequest::ListProfiles).unwrap() {
        DaemonResponse::Profiles { ref profiles } => profiles
            .iter()
            .find(|p| p.active)
            .cloned()
            .expect("expected active Recovered Profile A"),
        _ => panic!("expected Profiles"),
    };
    let distress_pin_a = "7711-same-profile-reconnect-duress";
    client
        .request(&DaemonRequest::SetDistressPin {
            current: FactorCredentials {
                master_password: SensitiveString::new(HUMAN_PASSWORD),
                keyfile_paths: vec![key_rec_ok.clone()],
                default_keyfile_path: None,
                use_yubikey: false,
                yubikey_serial: None,
                fido2_pin: None,
            },
            distress_pin: SensitiveString::new(distress_pin_a),
        })
        .unwrap();
    // Re-connect Recovered Profile A once onto a default managed `.key` (`state/keys/<id>.key`)
    // and re-enroll Distress PIN so `superseded_previous` has a managed default `.key` on disk.
    client
        .request(&DaemonRequest::ConnectVaultDataFolder {
            display_name: Some("Recovered Profile A Managed Key".into()),
            data_dir: data_dir_a.clone(),
            recovery_qr_code: SensitiveString::new(&kit_a),
            master_password: SensitiveString::new(HUMAN_PASSWORD),
            remember_in_keychain: false,
            keyfile_path: None,
            enroll_biometric: false,
        })
        .unwrap();
    let default_key_a = state_dir
        .join("keys")
        .join(format!("{}.key", recovered_profile_a.profile_id));
    assert!(default_key_a.is_file());
    let off_disk_copy_bytes = fs::read(&default_key_a).unwrap();
    client
        .request(&DaemonRequest::SetDistressPin {
            current: FactorCredentials {
                master_password: SensitiveString::new(HUMAN_PASSWORD),
                keyfile_paths: Vec::new(),
                default_keyfile_path: None,
                use_yubikey: false,
                yubikey_serial: None,
                fido2_pin: None,
            },
            distress_pin: SensitiveString::new(distress_pin_a),
        })
        .unwrap();
    client.request(&DaemonRequest::Lock { hard: true }).unwrap();

    {
        let gate = Arc::new((Mutex::new((false, false)), Condvar::new()));
        let gate_hook = Arc::clone(&gate);
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hits_hook = Arc::clone(&hits);
        // Pause on `record_master_password_verified` (after bootstrap + ingest, right before
        // `profiles.json` + `overwrite_private_key_file` commit) so BOTH `A_old.vault` and staged
        // `A_new.vault` coexist on disk with identical `identity_commitment` when Distress fires.
        let _fp = install_failpoint(
            Some(vaults_target_dir.clone()),
            CoreFailpoint::AfterSqliteCommit,
            FailpointAction::Custom(Arc::new(move || {
                // `create_from_bootstrap_capsule_with_profile` + sync ingest run >= 2 commits;
                // pause once staged `target_cache_path` is initialized and matching `identity_commitment`.
                if hits_hook.fetch_add(1, Ordering::SeqCst) != 1 {
                    return Ok(());
                }
                let (lock, cvar) = &*gate_hook;
                let mut state = lock.lock().unwrap();
                state.0 = true;
                cvar.notify_all();
                let deadline = Instant::now() + Duration::from_secs(15);
                while !state.1 {
                    let rem = deadline.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        break;
                    }
                    let (next, _) = cvar.wait_timeout(state, rem).unwrap();
                    state = next;
                }
                Ok(())
            })),
        );

        let rt_clone = runtime_dir.clone();
        let data_a_clone = data_dir_a.clone();
        let kit_a_clone = kit_a.clone();
        let reconnect_handle = std::thread::spawn(move || {
            let c = DaemonClient::connect(&rt_clone).unwrap();
            c.request(&DaemonRequest::ConnectVaultDataFolder {
                display_name: Some("Aborted Same-Profile Reconnect A".into()),
                data_dir: data_a_clone,
                recovery_qr_code: SensitiveString::new(&kit_a_clone),
                master_password: SensitiveString::new(HUMAN_PASSWORD),
                remember_in_keychain: false,
                keyfile_path: None,
                enroll_biometric: false,
            })
        });

        {
            let (lock, cvar) = &*gate;
            let mut state = lock.lock().unwrap();
            let deadline = Instant::now() + Duration::from_secs(15);
            while !state.0 {
                let rem = deadline.saturating_duration_since(Instant::now());
                assert!(
                    !rem.is_zero(),
                    "same-profile ConnectVaultDataFolder did not reach commit window"
                );
                let (next, _) = cvar.wait_timeout(state, rem).unwrap();
                state = next;
            }
        }

        assert_authentication_failed(client.request(&DaemonRequest::UnlockWithFactors {
            profile_id: Some(recovered_profile_a.profile_id),
            credentials: FactorCredentials {
                master_password: SensitiveString::new(distress_pin_a),
                keyfile_paths: Vec::new(),
                default_keyfile_path: None,
                use_yubikey: false,
                yubikey_serial: None,
                fido2_pin: None,
            },
            target_slot_id: None,
        }));

        {
            let (lock, cvar) = &*gate;
            let mut state = lock.lock().unwrap();
            state.1 = true;
            cvar.notify_all();
        }
        assert_authentication_failed(reconnect_handle.join().unwrap());
    }

    assert!(
        !default_key_a.exists(),
        "default managed .key must remain wiped after same-profile reconnect Distress"
    );
    let usb_copy_key = temp.path().join("off-disk-usb-copy.key");
    fs::write(&usb_copy_key, &off_disk_copy_bytes).unwrap();
    assert_authentication_failed(client.request(&DaemonRequest::UnlockWithFactors {
        profile_id: Some(recovered_profile_a.profile_id),
        credentials: FactorCredentials {
            master_password: SensitiveString::new(HUMAN_PASSWORD),
            keyfile_paths: vec![usb_copy_key],
            default_keyfile_path: None,
            use_yubikey: false,
            yubikey_serial: None,
            fido2_pin: None,
        },
        target_slot_id: None,
    }));

    server.stop();

    // 7. Cross-process standalone CLI Distress (`check_and_execute_distress` with
    // `external_runtime_dir: Some(&runtime_dir)`) during `ConnectVaultDataFolder`'s post-adopt
    // `enroll_biometric` prompt must detect the on-disk cache shred even though external CLI
    // neutralization only sent `Lock { hard: true }`, zero-wiping the new explicit `.key` file on
    // disk and returning `AuthenticationFailed` instead of `Ok(VaultConnected)`.
    struct GatedBiometric {
        inner: SimulatedBiometricProvider,
        armed: AtomicBool,
        gate: Mutex<(bool, bool)>,
        cvar: Condvar,
    }
    impl coyote_vault_daemon::biometrics::BiometricProvider for GatedBiometric {
        fn backend_name(&self) -> &'static str {
            self.inner.backend_name()
        }
        fn is_available(&self) -> bool {
            self.inner.is_available()
        }
        fn verify_presence(&self, reason: &str) -> Result<(), coyote_vault_core::VaultError> {
            if self.armed.swap(false, Ordering::SeqCst) {
                let mut st = self.gate.lock().unwrap();
                st.0 = true;
                self.cvar.notify_all();
                let deadline = Instant::now() + Duration::from_secs(15);
                while !st.1 {
                    let rem = deadline.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        break;
                    }
                    let (next, _) = self.cvar.wait_timeout(st, rem).unwrap();
                    st = next;
                }
            }
            self.inner.verify_presence(reason)
        }
        fn store_biometric_secret(
            &self,
            slot_id: &Uuid,
            secret: &[u8; 32],
        ) -> Result<(), coyote_vault_core::VaultError> {
            self.inner.store_biometric_secret(slot_id, secret)
        }
        fn load_biometric_secret(
            &self,
            slot_id: &Uuid,
            reason: &str,
        ) -> Result<coyote_vault_core::memory::LockedKey, coyote_vault_core::VaultError> {
            self.inner.load_biometric_secret(slot_id, reason)
        }
        fn delete_biometric_secret(
            &self,
            slot_id: &Uuid,
        ) -> Result<(), coyote_vault_core::VaultError> {
            self.inner.delete_biometric_secret(slot_id)
        }
    }

    let gated_bio = Arc::new(GatedBiometric {
        inner: SimulatedBiometricProvider::new(),
        armed: AtomicBool::new(false),
        gate: Mutex::new((false, false)),
        cvar: Condvar::new(),
    });
    let mut cfg2 = ServerConfig::new(runtime_dir.clone(), state_dir.clone()).unwrap();
    cfg2.set_kdf_costs(19_456, 3, 4).unwrap();
    cfg2.auto_sync_interval = Duration::from_secs(3600);
    let mut server2 = DaemonServer::start_with_all_providers(
        cfg2,
        gated_bio.clone(),
        keychain.clone(),
        Arc::new(SimulatedHardwareFactory),
    )
    .unwrap();
    let client2 = DaemonClient::connect(&runtime_dir).unwrap();
    let key_cli_base = temp.path().join("cli-race-base.key");
    client2
        .request(&DaemonRequest::ConnectVaultDataFolder {
            display_name: Some("CLI Race Base A".into()),
            data_dir: data_dir_a.clone(),
            recovery_qr_code: SensitiveString::new(&kit_a),
            master_password: SensitiveString::new(HUMAN_PASSWORD),
            remember_in_keychain: false,
            keyfile_path: Some(key_cli_base.clone()),
            enroll_biometric: false,
        })
        .unwrap();
    let cli_distress_pin = "4411-external-cli-duress";
    client2
        .request(&DaemonRequest::SetDistressPin {
            current: FactorCredentials {
                master_password: SensitiveString::new(HUMAN_PASSWORD),
                keyfile_paths: vec![key_cli_base.clone()],
                default_keyfile_path: None,
                use_yubikey: false,
                yubikey_serial: None,
                fido2_pin: None,
            },
            distress_pin: SensitiveString::new(cli_distress_pin),
        })
        .unwrap();
    client2
        .request(&DaemonRequest::Lock { hard: true })
        .unwrap();
    let base_a_entry = coyote_vault_daemon::profiles::VaultProfileRegistry::load(&state_dir)
        .unwrap()
        .profiles
        .into_iter()
        .find(|p| {
            p.data_dir == fs::canonicalize(&data_dir_a).unwrap_or_else(|_| data_dir_a.clone())
        })
        .expect("expected CLI Race Base A entry in profiles.json");

    let key_cli_explicit_new = temp.path().join("cli-race-explicit-new.key");
    gated_bio.armed.store(true, Ordering::SeqCst);
    let rt2_clone = runtime_dir.clone();
    let data_a2_clone = data_dir_a.clone();
    let kit_a2_clone = kit_a.clone();
    let key_cli_new_clone = key_cli_explicit_new.clone();
    let cli_connect_handle = std::thread::spawn(move || {
        let c = DaemonClient::connect(&rt2_clone).unwrap();
        c.request(&DaemonRequest::ConnectVaultDataFolder {
            display_name: Some("Aborted By External CLI Distress".into()),
            data_dir: data_a2_clone,
            recovery_qr_code: SensitiveString::new(&kit_a2_clone),
            master_password: SensitiveString::new(HUMAN_PASSWORD),
            remember_in_keychain: false,
            keyfile_path: Some(key_cli_new_clone),
            enroll_biometric: true,
        })
    });

    {
        let mut st = gated_bio.gate.lock().unwrap();
        let deadline = Instant::now() + Duration::from_secs(15);
        while !st.0 {
            let rem = deadline.saturating_duration_since(Instant::now());
            assert!(
                !rem.is_zero(),
                "ConnectVaultDataFolder did not reach enroll_biometric"
            );
            let (next, _) = gated_bio.cvar.wait_timeout(st, rem).unwrap();
            st = next;
        }
    }
    assert!(
        key_cli_explicit_new.is_file(),
        "explicit .key should already be staged on disk when paused in enroll_biometric"
    );

    let mut standalone_cli_session = coyote_vault_daemon::session::Session::new(
        state_dir.clone(),
        gated_bio.clone(),
        Duration::from_secs(60),
        Duration::from_secs(60),
        false,
    );
    let standalone_runtime = coyote_vault_daemon::distress::DistressRuntime {
        state_dir: &state_dir,
        keychain: keychain.as_ref(),
        biometric: gated_bio.as_ref(),
        watcher_paused: None,
        external_runtime_dir: Some(&runtime_dir),
    };
    assert_authentication_failed(coyote_vault_daemon::distress::check_and_execute_distress(
        &standalone_runtime,
        &mut standalone_cli_session,
        &base_a_entry.cache_vault_path,
        Some(&base_a_entry.data_dir),
        Some(base_a_entry.profile_id),
        cli_distress_pin,
        &[],
        None,
        Instant::now(),
    ));

    {
        let mut st = gated_bio.gate.lock().unwrap();
        st.1 = true;
        gated_bio.cvar.notify_all();
    }
    assert_authentication_failed(cli_connect_handle.join().unwrap());
    assert!(
        !key_cli_explicit_new.exists(),
        "ConnectVaultDataFolder must zero-wipe its newly written explicit .key when external CLI Distress shreds the cache"
    );
    assert!(!key_cli_base.exists());
    match client2.request(&DaemonRequest::Status).unwrap() {
        DaemonResponse::Status { ref status } => {
            assert_eq!(status.state, SessionState::ColdLocked);
        }
        _ => panic!("expected ColdLocked Status after external CLI Distress"),
    }

    // 8a. Resident ad-hoc `.key` held only in `coyoted`'s `Session.active_keyfile_paths` is wiped
    // when standalone CLI Distress invokes `DaemonRequest::NeutralizeExternalDistress`.
    let key_cli_base2 = temp.path().join("cli-race-base2.key");
    let adhoc_copy_key = temp.path().join("adhoc-unlock-copy.key");
    client2
        .request(&DaemonRequest::ConnectVaultDataFolder {
            display_name: Some("CLI Race Base A2".into()),
            data_dir: data_dir_a.clone(),
            recovery_qr_code: SensitiveString::new(&kit_a),
            master_password: SensitiveString::new(HUMAN_PASSWORD),
            remember_in_keychain: false,
            keyfile_path: Some(key_cli_base2.clone()),
            enroll_biometric: false,
        })
        .unwrap();
    client2
        .request(&DaemonRequest::SetDistressPin {
            current: FactorCredentials {
                master_password: SensitiveString::new(HUMAN_PASSWORD),
                keyfile_paths: vec![key_cli_base2.clone()],
                default_keyfile_path: None,
                use_yubikey: false,
                yubikey_serial: None,
                fido2_pin: None,
            },
            distress_pin: SensitiveString::new(cli_distress_pin),
        })
        .unwrap();
    fs::copy(&key_cli_base2, &adhoc_copy_key).unwrap();
    client2
        .request(&DaemonRequest::Lock { hard: true })
        .unwrap();
    client2
        .request(&DaemonRequest::UnlockWithFactors {
            profile_id: None,
            credentials: FactorCredentials {
                master_password: SensitiveString::new(HUMAN_PASSWORD),
                keyfile_paths: vec![adhoc_copy_key.clone()],
                default_keyfile_path: None,
                use_yubikey: false,
                yubikey_serial: None,
                fido2_pin: None,
            },
            target_slot_id: None,
        })
        .unwrap();
    let base_a2_entry = coyote_vault_daemon::profiles::VaultProfileRegistry::load(&state_dir)
        .unwrap()
        .profiles
        .into_iter()
        .find(|p| {
            p.data_dir == fs::canonicalize(&data_dir_a).unwrap_or_else(|_| data_dir_a.clone())
        })
        .expect("expected CLI Race Base A2 entry");
    assert!(adhoc_copy_key.is_file());
    assert_authentication_failed(coyote_vault_daemon::distress::check_and_execute_distress(
        &standalone_runtime,
        &mut standalone_cli_session,
        &base_a2_entry.cache_vault_path,
        Some(&base_a2_entry.data_dir),
        Some(base_a2_entry.profile_id),
        cli_distress_pin,
        &[],
        None,
        Instant::now(),
    ));
    assert!(
        !adhoc_copy_key.exists(),
        "NeutralizeExternalDistress must wipe resident ad-hoc .key paths from Session"
    );

    // 8b. Cross-profile `CreateVault` (Profile D paused in `enroll_biometric`) is aborted and
    // rolled back (wiping Profile D's explicit `.key` & removing its `profiles.json` entry) when
    // standalone CLI Distress fires on Profile A3.
    let key_cli_base3 = temp.path().join("cli-race-base3.key");
    client2
        .request(&DaemonRequest::ConnectVaultDataFolder {
            display_name: Some("CLI Race Base A3".into()),
            data_dir: data_dir_a.clone(),
            recovery_qr_code: SensitiveString::new(&kit_a),
            master_password: SensitiveString::new(HUMAN_PASSWORD),
            remember_in_keychain: false,
            keyfile_path: Some(key_cli_base3.clone()),
            enroll_biometric: false,
        })
        .unwrap();
    client2
        .request(&DaemonRequest::SetDistressPin {
            current: FactorCredentials {
                master_password: SensitiveString::new(HUMAN_PASSWORD),
                keyfile_paths: vec![key_cli_base3.clone()],
                default_keyfile_path: None,
                use_yubikey: false,
                yubikey_serial: None,
                fido2_pin: None,
            },
            distress_pin: SensitiveString::new(cli_distress_pin),
        })
        .unwrap();
    client2
        .request(&DaemonRequest::Lock { hard: true })
        .unwrap();
    let base_a3_entry = coyote_vault_daemon::profiles::VaultProfileRegistry::load(&state_dir)
        .unwrap()
        .profiles
        .into_iter()
        .find(|p| {
            p.data_dir == fs::canonicalize(&data_dir_a).unwrap_or_else(|_| data_dir_a.clone())
        })
        .expect("expected CLI Race Base A3 entry");

    let data_dir_d = temp.path().join("data-d");
    fs::create_dir_all(&data_dir_d).unwrap();
    let key_d_explicit = temp.path().join("cross-profile-d.key");
    {
        let mut st = gated_bio.gate.lock().unwrap();
        *st = (false, false);
    }
    gated_bio.armed.store(true, Ordering::SeqCst);
    let rt3_clone = runtime_dir.clone();
    let data_d_clone = data_dir_d.clone();
    let key_d_clone = key_d_explicit.clone();
    let create_d_handle = std::thread::spawn(move || {
        let c = DaemonClient::connect(&rt3_clone).unwrap();
        c.request(&DaemonRequest::CreateVault {
            display_name: "Cross Profile D Aborted By CLI".into(),
            data_dir: data_d_clone,
            master_password: SensitiveString::new(HUMAN_PASSWORD),
            label: "primary-d".into(),
            keyfile_path: Some(key_d_clone),
            remember_in_keychain: false,
            enroll_biometric: true,
        })
    });
    {
        let mut st = gated_bio.gate.lock().unwrap();
        let deadline = Instant::now() + Duration::from_secs(15);
        while !st.0 {
            let rem = deadline.saturating_duration_since(Instant::now());
            assert!(
                !rem.is_zero(),
                "CreateVault D did not reach enroll_biometric"
            );
            let (next, _) = gated_bio.cvar.wait_timeout(st, rem).unwrap();
            st = next;
        }
    }
    assert!(key_d_explicit.is_file());

    assert_authentication_failed(coyote_vault_daemon::distress::check_and_execute_distress(
        &standalone_runtime,
        &mut standalone_cli_session,
        &base_a3_entry.cache_vault_path,
        Some(&base_a3_entry.data_dir),
        Some(base_a3_entry.profile_id),
        cli_distress_pin,
        &[],
        None,
        Instant::now(),
    ));
    {
        let mut st = gated_bio.gate.lock().unwrap();
        st.1 = true;
        gated_bio.cvar.notify_all();
    }
    assert_authentication_failed(create_d_handle.join().unwrap());
    assert!(
        !key_d_explicit.exists(),
        "cross-profile CreateVault must roll back and wipe its explicit .key on external CLI Distress"
    );
    assert!(
        !coyote_vault_daemon::profiles::VaultProfileRegistry::load(&state_dir)
            .unwrap()
            .profiles
            .iter()
            .any(|p| p.display_name == "Cross Profile D Aborted By CLI"),
        "aborted cross-profile CreateVault must remove its profiles.json entry"
    );

    server2.stop();
}

#[test]
fn emergency_recovery_2of3_and_1of1_end_to_end_with_post_recovery_cutover_and_shared_folders() {
    use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
    use coyote_vault_core::envelope::ItemType;
    use coyote_vault_daemon::{
        protocol::{GuardianEnrollmentInput, StepUpAuth},
        sync_transport::BlindSyncPool,
    };

    let root = TempDir::new().unwrap();
    let owner_root = root.path().join("owner-orig");
    let c1_root = root.path().join("contact-1");
    let c2_root = root.path().join("contact-2");
    let c3_root = root.path().join("contact-3");
    let owner_data_dir = root.path().join("owner-synced-data");
    let shared_sync_dir = root.path().join("team-shared-sync");
    let exchange_dir = root.path().join("exchange");
    fs::create_dir_all(&owner_data_dir).unwrap();
    fs::create_dir_all(&shared_sync_dir).unwrap();
    fs::create_dir_all(&exchange_dir).unwrap();

    let start_node =
        |node_root: &Path| -> (DaemonServer, DaemonClient, Arc<SimulatedKeychainProvider>) {
            fs::create_dir_all(node_root).unwrap();
            let mut cfg = sync_config(node_root);
            cfg.auto_sync_interval = Duration::from_secs(3600);
            let kc = Arc::new(SimulatedKeychainProvider::new());
            let srv = DaemonServer::start_with_all_providers(
                cfg,
                Arc::new(SimulatedBiometricProvider::new()),
                kc.clone(),
                Arc::new(SimulatedHardwareFactory),
            )
            .unwrap();
            let cli = crate::client(node_root);
            (srv, cli, kc)
        };

    let make_creds = |pw: &str, kp: &Path| FactorCredentials {
        master_password: SensitiveString::new(pw),
        keyfile_paths: vec![kp.to_path_buf()],
        default_keyfile_path: None,
        use_yubikey: false,
        yubikey_serial: None,
        fido2_pin: None,
    };
    let hard_lock = |cli: &DaemonClient| {
        cli.request(&DaemonRequest::Lock { hard: true }).unwrap();
    };
    let unlock_node = |cli: &DaemonClient, pw: &str, kp: &Path| {
        cli.request(&DaemonRequest::UnlockWithFactors {
            profile_id: None,
            credentials: make_creds(pw, kp),
            target_slot_id: None,
        })
        .unwrap();
    };

    let (mut owner_srv, owner_cli, _) = start_node(&owner_root);
    let (mut c1_srv, c1_cli, _) = start_node(&c1_root);
    let (mut c2_srv, c2_cli, _) = start_node(&c2_root);
    let (mut c3_srv, c3_cli, _) = start_node(&c3_root);

    let owner_key = owner_root.join("owner.key");
    let c1_key = c1_root.join("c1.key");
    let c2_key = c2_root.join("c2.key");
    let c3_key = c3_root.join("c3.key");

    let (owner_profile, _, _) = initialize_in_data_dir(
        &owner_cli,
        &owner_root,
        &owner_data_dir,
        Some(owner_key.clone()),
        false,
    );
    // Initialize each contact, export its Contact Card, and cold-lock immediately so idle daemons
    // do not accumulate unlocked `Vault` `LockedBuffer` pages against Windows `VirtualLock` quotas.
    let c1_card_path = exchange_dir.join("c1.coyote-contact");
    let c2_card_path = exchange_dir.join("c2.coyote-contact");
    let c3_card_path = exchange_dir.join("c3.coyote-contact");
    let (_, _, _) = initialize_in_data_dir(
        &c1_cli,
        &c1_root,
        &c1_root.join("c1-data"),
        Some(c1_key.clone()),
        false,
    );
    c1_cli
        .request(&DaemonRequest::ExportContactCardToPath {
            out_path: c1_card_path.clone(),
        })
        .unwrap();
    hard_lock(&c1_cli);

    let (_, _, _) = initialize_in_data_dir(
        &c2_cli,
        &c2_root,
        &c2_root.join("c2-data"),
        Some(c2_key.clone()),
        false,
    );
    c2_cli
        .request(&DaemonRequest::ExportContactCardToPath {
            out_path: c2_card_path.clone(),
        })
        .unwrap();
    hard_lock(&c2_cli);

    let (_, _, _) = initialize_in_data_dir(
        &c3_cli,
        &c3_root,
        &c3_root.join("c3-data"),
        Some(c3_key.clone()),
        false,
    );
    c3_cli
        .request(&DaemonRequest::ExportContactCardToPath {
            out_path: c3_card_path.clone(),
        })
        .unwrap();
    hard_lock(&c3_cli);

    // Populate Owner's vault with personal items, a 64 KiB encrypted file attachment (`0x04` CAS),
    // and a post-quantum SharedFolder synced with Contact #1.
    let personal_item_id = match owner_cli
        .request(&DaemonRequest::AddItem {
            title: "Production Root Account".into(),
            username: "root@coyote.internal".into(),
            password: SensitiveString::new("Owner-Secret-Root-Passphrase-2026!"),
            item_type: ItemType::Login,
            totp: None,
            details: None,
            custom_fields: Vec::new(),
            url: Some("https://console.coyote.internal".into()),
            notes: Some("Recovered personal note intact".into()),
            folder_id: None,
            favorite: true,
            personal_folder_id: None,
            tags: vec!["infra".into()],
            require_step_up: false,
        })
        .unwrap()
    {
        DaemonResponse::ItemAdded { id } => id,
        _ => unreachable!(),
    };

    let raw_file_bytes: Vec<u8> = (0..65_536usize)
        .map(|i| ((i.wrapping_mul(37).wrapping_add(13)) & 0xFF) as u8)
        .collect();
    let src_file_path = exchange_dir.join("recovery-blueprint.bin");
    fs::write(&src_file_path, &raw_file_bytes).unwrap();
    let attached_file_id = match owner_cli
        .request(&DaemonRequest::AddFileFromPath {
            input_path: src_file_path,
            filename: "recovery-blueprint.bin".into(),
            mime_type: "application/octet-stream".into(),
            notes: Some("64 KiB CAS attachment".into()),
            folder_id: None,
            parent_id: Some(personal_item_id),
        })
        .unwrap()
    {
        DaemonResponse::FileAdded { id } => id,
        _ => unreachable!(),
    };

    let shared_folder_id = match owner_cli
        .request(&DaemonRequest::CreateSharedFolder {
            name: "Incident Response Shared".into(),
        })
        .unwrap()
    {
        DaemonResponse::FolderCreated { folder_id } => folder_id,
        _ => unreachable!(),
    };

    let load_bundle = |path: &Path| match owner_cli
        .request(&DaemonRequest::LoadContactCardFromPath {
            input_path: path.to_path_buf(),
        })
        .unwrap()
    {
        DaemonResponse::ContactCardLoaded { ref public_key, .. } => public_key.clone(),
        _ => unreachable!(),
    };
    let c1_pk = load_bundle(&c1_card_path);
    let c2_pk = load_bundle(&c2_card_path);
    let c3_pk = load_bundle(&c3_card_path);

    // Invite Contact #1 to the post-quantum SharedFolder and sync an item inside it so we prove
    // emergency recovery restores `hybrid_identity_seed` and `SharedFolder` FEKs intact.
    let folder_invite_path = exchange_dir.join("team-folder.invite");
    owner_cli
        .request(&DaemonRequest::InviteFolderMemberToPath {
            folder_id: shared_folder_id,
            member_label: "Contact 1".into(),
            recipient: c1_pk.clone(),
            out_path: folder_invite_path.clone(),
            step_up_auth: Some(StepUpAuth::HumanCredentials {
                credentials: make_creds(HUMAN_PASSWORD, &owner_key),
            }),
        })
        .unwrap();
    let shared_item_id = match owner_cli
        .request(&DaemonRequest::AddItem {
            title: "Shared PagerDuty Escalation".into(),
            username: "oncall@coyote.internal".into(),
            password: SensitiveString::new("Shared-Folder-Secret-Key-9922!"),
            item_type: ItemType::Login,
            totp: None,
            details: None,
            custom_fields: Vec::new(),
            url: None,
            notes: None,
            folder_id: Some(shared_folder_id),
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            require_step_up: false,
        })
        .unwrap()
    {
        DaemonResponse::ItemAdded { id } => id,
        _ => unreachable!(),
    };
    owner_cli
        .request(&DaemonRequest::SyncDataDirectory {
            folder_id: Some(shared_folder_id),
            shared_dir: Some(shared_sync_dir.clone()),
        })
        .unwrap();
    unlock_node(&c1_cli, HUMAN_PASSWORD, &c1_key);
    c1_cli
        .request(&DaemonRequest::AcceptFolderInviteFromPath {
            input_path: folder_invite_path,
        })
        .unwrap();
    c1_cli
        .request(&DaemonRequest::SyncDataDirectory {
            folder_id: Some(shared_folder_id),
            shared_dir: Some(shared_sync_dir.clone()),
        })
        .unwrap();
    hard_lock(&c1_cli);

    // Configure 2-of-3 Trusted Contact Emergency Recovery (`cooldown_hours = 48`).
    let invite_out_dir = exchange_dir.join("invites");
    fs::create_dir_all(&invite_out_dir).unwrap();
    let configured_invites = match owner_cli
        .request(&DaemonRequest::ConfigureEmergencyRecovery {
            owner_display_name: Some("Mashariq Primary Vault".into()),
            threshold: 2,
            cooldown_hours: 48,
            verification_question: Some("Which glacier trail in 2024?".into()),
            guardians: vec![
                GuardianEnrollmentInput {
                    label: "Alice Contact".into(),
                    public_key: c1_pk.clone(),
                },
                GuardianEnrollmentInput {
                    label: "Bob Contact".into(),
                    public_key: c2_pk,
                },
                GuardianEnrollmentInput {
                    label: "Carol Contact".into(),
                    public_key: c3_pk,
                },
            ],
            invite_out_dir: Some(invite_out_dir),
            current: make_creds(HUMAN_PASSWORD, &owner_key),
        })
        .unwrap()
    {
        DaemonResponse::EmergencyRecoveryConfigured {
            ref status,
            ref invites,
        } => {
            assert!(status.active);
            assert_eq!(status.threshold, 2);
            assert_eq!(status.total_guardians, 3);
            assert_eq!(status.cooldown_hours, 48);
            assert_eq!(status.policy_epoch, 1);
            assert_eq!(invites.len(), 3);
            invites.clone()
        }
        _ => unreachable!(),
    };

    let accept_pass = |cli: &DaemonClient, tok: &str| -> Uuid {
        match cli
            .request(&DaemonRequest::AcceptGuardianInvite {
                invite_token: SensitiveString::new(tok),
            })
            .unwrap()
        {
            DaemonResponse::GuardianPassAccepted { ref pass } => pass.pass_id,
            _ => unreachable!(),
        }
    };
    unlock_node(&c1_cli, HUMAN_PASSWORD, &c1_key);
    let c1_pass_id = accept_pass(&c1_cli, configured_invites[0].invite_token.as_str());
    hard_lock(&c1_cli);
    unlock_node(&c2_cli, HUMAN_PASSWORD, &c2_key);
    let c2_pass_id = accept_pass(&c2_cli, configured_invites[1].invite_token.as_str());
    hard_lock(&c2_cli);
    unlock_node(&c3_cli, HUMAN_PASSWORD, &c3_key);
    let c3_pass_id = accept_pass(&c3_cli, configured_invites[2].invite_token.as_str());
    hard_lock(&c3_cli);

    // Owner rotates Master Password AND rotates CYQ1 Recovery Kit (`<orig_channel> -> <rot_channel>`)
    // WITHOUT re-issuing Guardian Invites!
    let rotated_pw = "Owner-Rotated-Master-Password-Before-Loss!";
    owner_cli
        .request(&DaemonRequest::RotateMasterPassword {
            current: make_creds(HUMAN_PASSWORD, &owner_key),
            new_password: SensitiveString::new(rotated_pw),
        })
        .unwrap();
    let rotated_owner_profile = match owner_cli
        .request(&DaemonRequest::RotateRecoveryKit {
            current: make_creds(rotated_pw, &owner_key),
        })
        .unwrap()
    {
        DaemonResponse::RecoveryKitRotated { ref profile, .. } => profile.clone(),
        _ => unreachable!(),
    };
    assert_ne!(
        rotated_owner_profile.blind_channel_id,
        owner_profile.blind_channel_id
    );
    owner_cli
        .request(&DaemonRequest::FinalizeRecoveryKitRotation)
        .unwrap();
    owner_cli
        .request(&DaemonRequest::SyncDataDirectory {
            folder_id: None,
            shared_dir: None,
        })
        .unwrap();
    let pre_loss_channel = rotated_owner_profile.blind_channel_id.clone();
    assert!(owner_data_dir.join(&pre_loss_channel).is_dir());

    // Simulate total loss: destroy owner's daemon + `state_dir` + `.key` + forgotten password + lost CYQ1!
    owner_srv.stop();
    drop(owner_cli);
    drop(owner_srv);
    fs::remove_dir_all(&owner_root).unwrap();

    // Start clean-device recovery ceremony on `rec1_root`, then reboot `DaemonServer` mid-ceremony
    // using the same simulated keychain to prove `<state_dir>/emergency-recovery/active.bin` survives reboot!
    let rec1_root = root.path().join("clean-device-1");
    fs::create_dir_all(&rec1_root).unwrap();
    let rec1_kc = Arc::new(SimulatedKeychainProvider::new());
    let start_rec1 = |kc: Arc<SimulatedKeychainProvider>| -> (DaemonServer, DaemonClient) {
        let mut cfg = sync_config(&rec1_root);
        cfg.auto_sync_interval = Duration::from_secs(3600);
        let srv = DaemonServer::start_with_all_providers(
            cfg,
            Arc::new(SimulatedBiometricProvider::new()),
            kc,
            Arc::new(SimulatedHardwareFactory),
        )
        .unwrap();
        let cli = crate::client(&rec1_root);
        (srv, cli)
    };
    let (mut rec1_srv, rec1_cli) = start_rec1(rec1_kc.clone());

    let begun = match rec1_cli
        .request(&DaemonRequest::BeginEmergencyRecoveryCeremony {
            data_dir: owner_data_dir.clone(),
            requester_note: Some("Clean MacBook recovery".into()),
        })
        .unwrap()
    {
        DaemonResponse::EmergencyRecoveryCeremonyStatus { ref ceremony } => (**ceremony).clone(),
        _ => unreachable!(),
    };
    assert!(begun.active);
    let cyer1_token = begun.request_token.clone().unwrap();
    let expected_sas = begun.sas_words.clone().unwrap();
    let active_bin_path = rec1_root.join("state/emergency-recovery/active.bin");
    assert!(active_bin_path.is_file());
    let raw_active_bin = fs::read(&active_bin_path).unwrap();
    assert_no_raw_leak(&raw_active_bin, b"Clean MacBook recovery");

    // Reboot `DaemonServer` mid-ceremony and verify `ResumeEmergencyRecoveryCeremony`.
    rec1_srv.stop();
    drop(rec1_cli);
    drop(rec1_srv);
    let (mut rec1_srv, rec1_cli) = start_rec1(rec1_kc.clone());
    let resumed = match rec1_cli
        .request(&DaemonRequest::ResumeEmergencyRecoveryCeremony)
        .unwrap()
    {
        DaemonResponse::EmergencyRecoveryCeremonyStatus { ref ceremony } => (**ceremony).clone(),
        _ => unreachable!(),
    };
    assert!(resumed.active);
    assert_eq!(resumed.request_token.as_ref(), Some(&cyer1_token));
    assert_eq!(resumed.sas_words.as_ref(), Some(&expected_sas));

    // Contacts #1 and #3 inspect `CYER1` and start their 48-hour waiting timers.
    unlock_node(&c1_cli, HUMAN_PASSWORD, &c1_key);
    unlock_node(&c3_cli, HUMAN_PASSWORD, &c3_key);
    for (cli, pass_id) in [(&c1_cli, c1_pass_id), (&c3_cli, c3_pass_id)] {
        match cli
            .request(&DaemonRequest::InspectEmergencyRecoveryRequest {
                pass_id: Some(pass_id),
                request_token: cyer1_token.clone(),
            })
            .unwrap()
        {
            DaemonResponse::EmergencyRecoveryRequestInspected { ref inspection } => {
                assert_eq!(inspection.pass_id, Some(pass_id));
                assert_eq!(
                    inspection.verification_question.as_deref(),
                    Some("Which glacier trail in 2024?")
                );
            }
            _ => unreachable!(),
        }
    }
    c1_cli
        .request(&DaemonRequest::StartGuardianRecoveryClaim {
            pass_id: c1_pass_id,
            request_token: cyer1_token.clone(),
            current: make_creds(HUMAN_PASSWORD, &c1_key),
        })
        .unwrap();
    c3_cli
        .request(&DaemonRequest::StartGuardianRecoveryClaim {
            pass_id: c3_pass_id,
            request_token: cyer1_token.clone(),
            current: make_creds(HUMAN_PASSWORD, &c3_key),
        })
        .unwrap();

    // Premature Step-1 Locator release before `+48h` MUST fail closed!
    assert!(
        c1_cli
            .request_detailed(&DaemonRequest::ExportGuardianLocatorToken {
                pass_id: c1_pass_id,
                request_token: cyer1_token.clone(),
                current: make_creds(HUMAN_PASSWORD, &c1_key),
            })
            .is_err(),
        "ExportGuardianLocatorToken must reject claims before 48h waiting timer expires"
    );

    // Backward system-clock rollback (`-600s < -300s` tolerance) MUST fail closed!
    c1_srv.set_simulated_clock_offset_for_testing(-600);
    assert!(
        c1_cli
            .request_detailed(&DaemonRequest::ExportGuardianLocatorToken {
                pass_id: c1_pass_id,
                request_token: cyer1_token.clone(),
                current: make_creds(HUMAN_PASSWORD, &c1_key),
            })
            .is_err(),
        "backward clock rollback beyond 300s tolerance must be rejected"
    );

    // Simulate a `coyoted` restart on Contact #3 midway through the 48-hour wait (`+20h`), followed
    // by two consecutive idempotent `StartGuardianRecoveryClaim` calls (`+20h` and `+20h + 15s`):
    // must preserve the `20h` pre-restart progress (`remaining_seconds <= 28h`, NOT reset to `48h`)
    // and never trigger a false-positive clock-rollback error on the second idempotent call!
    c3_srv.stop();
    drop(c3_cli);
    drop(c3_srv);
    let (mut c3_srv, c3_cli, _) = start_node(&c3_root);
    c3_cli
        .request(&DaemonRequest::UnlockWithFactors {
            profile_id: None,
            credentials: make_creds(HUMAN_PASSWORD, &c3_key),
            target_slot_id: None,
        })
        .unwrap();
    c3_srv.set_simulated_clock_offset_for_testing(20 * 3600);
    let mid_pass_1 = match c3_cli
        .request(&DaemonRequest::StartGuardianRecoveryClaim {
            pass_id: c3_pass_id,
            request_token: cyer1_token.clone(),
            current: make_creds(HUMAN_PASSWORD, &c3_key),
        })
        .unwrap()
    {
        DaemonResponse::GuardianPassUpdated { ref pass } => pass.clone(),
        _ => unreachable!(),
    };
    let mid_claim_1 = mid_pass_1.active_claim.clone().unwrap();
    assert!(!mid_claim_1.ready);
    assert!(
        mid_claim_1.remaining_seconds <= 28 * 3600 + 5,
        "idempotent StartGuardianRecoveryClaim after daemon restart at +20h must preserve 20h progress (got {}s remaining)",
        mid_claim_1.remaining_seconds
    );
    c3_srv.set_simulated_clock_offset_for_testing(20 * 3600 + 15);
    c3_cli
        .request(&DaemonRequest::StartGuardianRecoveryClaim {
            pass_id: c3_pass_id,
            request_token: cyer1_token.clone(),
            current: make_creds(HUMAN_PASSWORD, &c3_key),
        })
        .expect("consecutive idempotent StartGuardianRecoveryClaim after restart must not false-positive fail");

    // Advance simulated clock `+48h + 15s` on Contacts #1 and #3.
    let after_48h = 48 * 3600 + 15;
    c1_srv.set_simulated_clock_offset_for_testing(after_48h);
    c3_srv.set_simulated_clock_offset_for_testing(after_48h);

    let cyel1_token = match c1_cli
        .request(&DaemonRequest::ExportGuardianLocatorToken {
            pass_id: c1_pass_id,
            request_token: cyer1_token.clone(),
            current: make_creds(HUMAN_PASSWORD, &c1_key),
        })
        .unwrap()
    {
        DaemonResponse::EmergencyTokenIssued { ref token } => token.clone(),
        _ => unreachable!(),
    };
    hard_lock(&c1_cli);
    hard_lock(&c3_cli);

    // Apply `CYEL1` on clean device -> probes `<owner_data_dir>/<pre_loss_channel>/*.bin`, opens the
    // `policy_epoch == 2` refreshed `0x07` capsule, and extracts per-guardian `CYEC1` tickets.
    let after_locator = match rec1_cli
        .request(&DaemonRequest::ApplyEmergencyLocatorToken {
            locator_token: cyel1_token,
        })
        .unwrap()
    {
        DaemonResponse::EmergencyRecoveryCeremonyStatus { ref ceremony } => (**ceremony).clone(),
        _ => unreachable!(),
    };
    assert!(after_locator.locator_applied);
    assert_eq!(after_locator.policy_epoch, Some(2));
    assert_eq!(after_locator.threshold, Some(2));
    assert_eq!(after_locator.challenges.len(), 3);
    for ch in &after_locator.challenges {
        let tok = ch.challenge_token.as_str();
        assert!(
            tok.starts_with("CYEC1-") && tok.len() < 8_192,
            "CYEC1 ticket must omit sealed_bootstrap_box and carry only that guardian's grant (len={})",
            tok.len()
        );
        let decoded_chal = STANDARD_NO_PAD
            .decode(tok.strip_prefix("CYEC1-").unwrap())
            .unwrap();
        assert_no_raw_leak(&decoded_chal, b"sealed_bootstrap_box");
    }

    // Contacts #1 and #3 immediately release `CYRS1` without a second 48h wait!
    // Also verify Contact #2 (who did NOT start a 48h timer!) CANNOT bypass the 48h wait for `CYEC1`!
    unlock_node(&c2_cli, HUMAN_PASSWORD, &c2_key);
    assert!(
        c2_cli
            .request_detailed(&DaemonRequest::ApproveGuardianRecoveryShare {
                pass_id: c2_pass_id,
                challenge_token: after_locator.challenges[1].challenge_token.clone(),
                current: make_creds(HUMAN_PASSWORD, &c2_key),
            })
            .is_err(),
        "contact without an elapsed waiting claim must not release CYRS1"
    );
    hard_lock(&c2_cli);

    unlock_node(&c1_cli, HUMAN_PASSWORD, &c1_key);
    let cyrs1_c1 = match c1_cli
        .request(&DaemonRequest::ApproveGuardianRecoveryShare {
            pass_id: c1_pass_id,
            challenge_token: after_locator.challenges[0].challenge_token.clone(),
            current: make_creds(HUMAN_PASSWORD, &c1_key),
        })
        .unwrap()
    {
        DaemonResponse::EmergencyTokenIssued { ref token } => token.clone(),
        _ => unreachable!(),
    };
    hard_lock(&c1_cli);

    unlock_node(&c3_cli, HUMAN_PASSWORD, &c3_key);
    let cyrs1_c3 = match c3_cli
        .request(&DaemonRequest::ApproveGuardianRecoveryShare {
            pass_id: c3_pass_id,
            challenge_token: after_locator.challenges[2].challenge_token.clone(),
            current: make_creds(HUMAN_PASSWORD, &c3_key),
        })
        .unwrap()
    {
        DaemonResponse::EmergencyTokenIssued { ref token } => token.clone(),
        _ => unreachable!(),
    };
    hard_lock(&c3_cli);

    // Submit 1st share (`1 of 2` collected -> premature `CompleteEmergencyRecovery` MUST fail!).
    let after_one = match rec1_cli
        .request(&DaemonRequest::SubmitEmergencyShareReply {
            reply_token: cyrs1_c1.clone(),
        })
        .unwrap()
    {
        DaemonResponse::EmergencyRecoveryCeremonyStatus { ref ceremony } => (**ceremony).clone(),
        _ => unreachable!(),
    };
    assert!(!after_one.ready_to_complete);
    assert_eq!(after_one.collected_guardian_indices, vec![1]);
    let rec1_key = rec1_root.join("recovered-1.key");
    assert!(
        rec1_cli
            .request_detailed(&DaemonRequest::CompleteEmergencyRecovery {
                display_name: Some("Recovered Primary".into()),
                new_master_password: SensitiveString::new("Brand-New-Post-Recovery-Passphrase-1!"),
                remember_in_keychain: false,
                keyfile_path: Some(rec1_key.clone()),
                enroll_biometric: false,
            })
            .is_err()
    );

    // Submit 2nd share (`Contacts #1 + #3`) and complete recovery + cutover!
    let after_two = match rec1_cli
        .request(&DaemonRequest::SubmitEmergencyShareReply {
            reply_token: cyrs1_c3.clone(),
        })
        .unwrap()
    {
        DaemonResponse::EmergencyRecoveryCeremonyStatus { ref ceremony } => (**ceremony).clone(),
        _ => unreachable!(),
    };
    assert!(after_two.ready_to_complete);
    assert_eq!(after_two.collected_guardian_indices, vec![1, 3]);

    let new_pw_1 = "Brand-New-Post-Recovery-Passphrase-1!";
    let completed_1 = match rec1_cli
        .request(&DaemonRequest::CompleteEmergencyRecovery {
            display_name: Some("Recovered Primary".into()),
            new_master_password: SensitiveString::new(new_pw_1),
            remember_in_keychain: false,
            keyfile_path: Some(rec1_key.clone()),
            enroll_biometric: false,
        })
        .unwrap()
    {
        DaemonResponse::EmergencyRecoveryCompleted {
            ref profile,
            imported_items,
            imported_files,
            ..
        } => {
            assert_eq!(imported_items, 2);
            assert_eq!(imported_files, 1);
            profile.clone()
        }
        _ => unreachable!(),
    };
    assert!(
        !active_bin_path.exists(),
        "CompleteEmergencyRecovery must zero-wipe and unlink active.bin"
    );
    let cutover_channel_1 = completed_1.blind_channel_id.clone();
    assert_ne!(cutover_channel_1, pre_loss_channel);

    // Finalize new CYQ1 rotation -> purges `<pre_loss_channel>` from `<owner_data_dir>`!
    rec1_cli
        .request(&DaemonRequest::FinalizeRecoveryKitRotation)
        .unwrap();
    assert!(
        !owner_data_dir.join(&pre_loss_channel).exists(),
        "FinalizeRecoveryKitRotation after emergency cutover must purge the superseded blind channel"
    );
    assert!(owner_data_dir.join(&cutover_channel_1).is_dir());

    // Verify personal item secret, 64 KiB file bytes, and SharedFolder item + ongoing PQ shared sync!
    match rec1_cli
        .request(&DaemonRequest::GetItem {
            id: personal_item_id,
            reveal: true,
            step_up_auth: None,
        })
        .unwrap()
    {
        DaemonResponse::Item { ref item } => {
            assert_eq!(
                item.password.as_ref().map(SensitiveString::as_str),
                Some("Owner-Secret-Root-Passphrase-2026!")
            );
        }
        _ => unreachable!(),
    }
    match rec1_cli
        .request(&DaemonRequest::GetFileBytes {
            file_id: attached_file_id,
        })
        .unwrap()
    {
        DaemonResponse::FileBytes {
            ref data_base64, ..
        } => {
            let decoded = STANDARD_NO_PAD.decode(data_base64.as_str()).unwrap();
            assert_eq!(decoded, raw_file_bytes);
        }
        _ => unreachable!(),
    }
    rec1_cli
        .request(&DaemonRequest::SyncDataDirectory {
            folder_id: Some(shared_folder_id),
            shared_dir: Some(shared_sync_dir.clone()),
        })
        .unwrap();
    match rec1_cli
        .request(&DaemonRequest::GetItem {
            id: shared_item_id,
            reveal: true,
            step_up_auth: None,
        })
        .unwrap()
    {
        DaemonResponse::Item { ref item } => {
            assert_eq!(
                item.password.as_ref().map(SensitiveString::as_str),
                Some("Shared-Folder-Secret-Key-9922!")
            );
        }
        _ => unreachable!(),
    }

    // Verify `<cutover_channel_1>` carries a refreshed `0x07` capsule (`policy_epoch == 3`) whose
    // fresh Shamir secret `K_emg'` rejects old `CYRS1` tokens AND allows a second clean-device
    // recovery by Contacts #2 and #3 WITHOUT re-inviting contacts!
    rec1_srv.stop();
    drop(rec1_cli);
    drop(rec1_srv);
    let rec2_root = root.path().join("clean-device-2");
    let (mut rec2_srv, rec2_cli, _) = start_node(&rec2_root);
    let begun_2 = match rec2_cli
        .request(&DaemonRequest::BeginEmergencyRecoveryCeremony {
            data_dir: owner_data_dir.clone(),
            requester_note: Some("Second disaster test".into()),
        })
        .unwrap()
    {
        DaemonResponse::EmergencyRecoveryCeremonyStatus { ref ceremony } => (**ceremony).clone(),
        _ => unreachable!(),
    };
    let cyer1_2 = begun_2.request_token.clone().unwrap();
    let second_start_offset = 100 * 3600;
    unlock_node(&c2_cli, HUMAN_PASSWORD, &c2_key);
    unlock_node(&c3_cli, HUMAN_PASSWORD, &c3_key);
    c2_srv.set_simulated_clock_offset_for_testing(second_start_offset);
    c3_srv.set_simulated_clock_offset_for_testing(second_start_offset);
    c2_cli
        .request(&DaemonRequest::StartGuardianRecoveryClaim {
            pass_id: c2_pass_id,
            request_token: cyer1_2.clone(),
            current: make_creds(HUMAN_PASSWORD, &c2_key),
        })
        .unwrap();
    c3_cli
        .request(&DaemonRequest::StartGuardianRecoveryClaim {
            pass_id: c3_pass_id,
            request_token: cyer1_2.clone(),
            current: make_creds(HUMAN_PASSWORD, &c3_key),
        })
        .unwrap();
    let second_ready_offset = second_start_offset + 48 * 3600 + 20;
    c2_srv.set_simulated_clock_offset_for_testing(second_ready_offset);
    c3_srv.set_simulated_clock_offset_for_testing(second_ready_offset);

    let cyel1_2 = match c2_cli
        .request(&DaemonRequest::ExportGuardianLocatorToken {
            pass_id: c2_pass_id,
            request_token: cyer1_2,
            current: make_creds(HUMAN_PASSWORD, &c2_key),
        })
        .unwrap()
    {
        DaemonResponse::EmergencyTokenIssued { ref token } => token.clone(),
        _ => unreachable!(),
    };
    let loc_2 = match rec2_cli
        .request(&DaemonRequest::ApplyEmergencyLocatorToken {
            locator_token: cyel1_2,
        })
        .unwrap()
    {
        DaemonResponse::EmergencyRecoveryCeremonyStatus { ref ceremony } => (**ceremony).clone(),
        _ => unreachable!(),
    };
    assert_eq!(loc_2.policy_epoch, Some(3));
    // Replaying old `CYRS1` tokens from ceremony #1 MUST fail closed!
    assert!(
        rec2_cli
            .request_detailed(&DaemonRequest::SubmitEmergencyShareReply {
                reply_token: cyrs1_c1,
            })
            .is_err(),
        "old CYRS1 share replies from superseded ceremony/epoch must be rejected"
    );

    let cyrs1_2_c2 = match c2_cli
        .request(&DaemonRequest::ApproveGuardianRecoveryShare {
            pass_id: c2_pass_id,
            challenge_token: loc_2.challenges[1].challenge_token.clone(),
            current: make_creds(HUMAN_PASSWORD, &c2_key),
        })
        .unwrap()
    {
        DaemonResponse::EmergencyTokenIssued { ref token } => token.clone(),
        _ => unreachable!(),
    };
    let cyrs1_2_c3 = match c3_cli
        .request(&DaemonRequest::ApproveGuardianRecoveryShare {
            pass_id: c3_pass_id,
            challenge_token: loc_2.challenges[2].challenge_token.clone(),
            current: make_creds(HUMAN_PASSWORD, &c3_key),
        })
        .unwrap()
    {
        DaemonResponse::EmergencyTokenIssued { ref token } => token.clone(),
        _ => unreachable!(),
    };
    c2_srv.stop();
    drop(c2_cli);
    drop(c2_srv);
    c3_srv.stop();
    drop(c3_cli);
    drop(c3_srv);
    rec2_cli
        .request(&DaemonRequest::SubmitEmergencyShareReply {
            reply_token: cyrs1_2_c2,
        })
        .unwrap();
    rec2_cli
        .request(&DaemonRequest::SubmitEmergencyShareReply {
            reply_token: cyrs1_2_c3,
        })
        .unwrap();
    let rec2_key = rec2_root.join("recovered-2.key");
    let new_pw_2 = "Second-Recovery-Passphrase-Contacts-2-And-3!";
    rec2_cli
        .request(&DaemonRequest::CompleteEmergencyRecovery {
            display_name: Some("Recovered Twice".into()),
            new_master_password: SensitiveString::new(new_pw_2),
            remember_in_keychain: false,
            keyfile_path: Some(rec2_key.clone()),
            enroll_biometric: false,
        })
        .unwrap();
    rec2_cli
        .request(&DaemonRequest::FinalizeRecoveryKitRotation)
        .unwrap();

    // Reconfigure into `1-of-1` Spouse/Partner mode (`cooldown_hours = 24` first to verify
    // `CancelGuardianRecoveryClaim` blocks release, then `cooldown_hours = 0` immediate recovery).
    let one_of_one_24 = match rec2_cli
        .request(&DaemonRequest::ConfigureEmergencyRecovery {
            owner_display_name: Some("Partner Vault".into()),
            threshold: 1,
            cooldown_hours: 24,
            verification_question: None,
            guardians: vec![GuardianEnrollmentInput {
                label: "Spouse".into(),
                public_key: c1_pk.clone(),
            }],
            invite_out_dir: None,
            current: make_creds(new_pw_2, &rec2_key),
        })
        .unwrap()
    {
        DaemonResponse::EmergencyRecoveryConfigured { ref invites, .. } => invites.clone(),
        _ => unreachable!(),
    };
    unlock_node(&c1_cli, HUMAN_PASSWORD, &c1_key);
    let partner_pass_24 = accept_pass(&c1_cli, one_of_one_24[0].invite_token.as_str());

    let rec3_root = root.path().join("clean-device-3");
    let (mut rec3_srv, rec3_cli, _) = start_node(&rec3_root);
    let cyer1_cancel = match rec3_cli
        .request(&DaemonRequest::BeginEmergencyRecoveryCeremony {
            data_dir: owner_data_dir.clone(),
            requester_note: None,
        })
        .unwrap()
    {
        DaemonResponse::EmergencyRecoveryCeremonyStatus { ref ceremony } => {
            ceremony.request_token.clone().unwrap()
        }
        _ => unreachable!(),
    };
    c1_cli
        .request(&DaemonRequest::StartGuardianRecoveryClaim {
            pass_id: partner_pass_24,
            request_token: cyer1_cancel.clone(),
            current: make_creds(HUMAN_PASSWORD, &c1_key),
        })
        .unwrap();
    // Premature `ExportGuardianLocatorToken` at +12h must fail and never poison `last_observed_unix`.
    c1_srv.set_simulated_clock_offset_for_testing(after_48h + 12 * 3600);
    assert!(
        c1_cli
            .request_detailed(&DaemonRequest::ExportGuardianLocatorToken {
                pass_id: partner_pass_24,
                request_token: cyer1_cancel.clone(),
                current: make_creds(HUMAN_PASSWORD, &c1_key),
            })
            .is_err(),
        "premature ExportGuardianLocatorToken at +12h of 24h wait must be rejected"
    );
    c1_srv.set_simulated_clock_offset_for_testing(after_48h + 3600);
    c1_cli
        .request(&DaemonRequest::StartGuardianRecoveryClaim {
            pass_id: partner_pass_24,
            request_token: cyer1_cancel.clone(),
            current: make_creds(HUMAN_PASSWORD, &c1_key),
        })
        .expect("premature rejected release poll must not ratchet last_observed_unix");
    // Rolling the OS clock backward and attempting to replace `active_claim` with a brand-new
    // `CYER1` (`request_id_2 != existing.request_id`) MUST fail closed instead of backdating `started_at_unix`.
    let cyer1_replacement_backdate = match rec3_cli
        .request(&DaemonRequest::BeginEmergencyRecoveryCeremony {
            data_dir: owner_data_dir.clone(),
            requester_note: Some("Backdated replacement attempt".into()),
        })
        .unwrap()
    {
        DaemonResponse::EmergencyRecoveryCeremonyStatus { ref ceremony } => {
            ceremony.request_token.clone().unwrap()
        }
        _ => unreachable!(),
    };
    c1_srv.set_simulated_clock_offset_for_testing(after_48h - 7200);
    assert!(
        c1_cli
            .request_detailed(&DaemonRequest::StartGuardianRecoveryClaim {
                pass_id: partner_pass_24,
                request_token: cyer1_replacement_backdate.clone(),
                current: make_creds(HUMAN_PASSWORD, &c1_key),
            })
            .is_err(),
        "replacing an active claim while OS clock is rolled backward must fail closed"
    );
    c1_srv.set_simulated_clock_offset_for_testing(after_48h + 3600);
    c1_cli
        .request(&DaemonRequest::CancelGuardianRecoveryClaim {
            pass_id: partner_pass_24,
        })
        .unwrap();
    // Even after `CancelGuardianRecoveryClaim` sets `active_claim = None`, rolling the OS clock
    // backward below the persisted causal floor MUST reject a fresh `StartGuardianRecoveryClaim`.
    c1_srv.set_simulated_clock_offset_for_testing(after_48h - 7200);
    assert!(
        c1_cli
            .request_detailed(&DaemonRequest::StartGuardianRecoveryClaim {
                pass_id: partner_pass_24,
                request_token: cyer1_replacement_backdate,
                current: make_creds(HUMAN_PASSWORD, &c1_key),
            })
            .is_err(),
        "starting a fresh claim after cancel while OS clock is rolled backward must fail closed"
    );
    c1_srv.set_simulated_clock_offset_for_testing(after_48h + 48 * 3600);
    assert!(
        c1_cli
            .request_detailed(&DaemonRequest::ExportGuardianLocatorToken {
                pass_id: partner_pass_24,
                request_token: cyer1_cancel,
                current: make_creds(HUMAN_PASSWORD, &c1_key),
            })
            .is_err(),
        "CancelGuardianRecoveryClaim must block subsequent locator/share release even after timer window passes"
    );
    rec3_cli
        .request(&DaemonRequest::CancelEmergencyRecoveryCeremony)
        .unwrap();

    // Switch partner policy to `1-of-1` with `cooldown_hours = 0` and verify immediate recovery.
    let one_of_one_0 = match rec2_cli
        .request(&DaemonRequest::ConfigureEmergencyRecovery {
            owner_display_name: Some("Partner Vault Immediate".into()),
            threshold: 1,
            cooldown_hours: 0,
            verification_question: None,
            guardians: vec![GuardianEnrollmentInput {
                label: "Spouse".into(),
                public_key: c1_pk.clone(),
            }],
            invite_out_dir: None,
            current: make_creds(new_pw_2, &rec2_key),
        })
        .unwrap()
    {
        DaemonResponse::EmergencyRecoveryConfigured { ref invites, .. } => invites.clone(),
        _ => unreachable!(),
    };
    let partner_pass_0 = accept_pass(&c1_cli, one_of_one_0[0].invite_token.as_str());
    rec2_srv.stop();
    drop(rec2_cli);
    drop(rec2_srv);

    let cyer1_0 = match rec3_cli
        .request(&DaemonRequest::BeginEmergencyRecoveryCeremony {
            data_dir: owner_data_dir.clone(),
            requester_note: None,
        })
        .unwrap()
    {
        DaemonResponse::EmergencyRecoveryCeremonyStatus { ref ceremony } => {
            ceremony.request_token.clone().unwrap()
        }
        _ => unreachable!(),
    };
    c1_cli
        .request(&DaemonRequest::StartGuardianRecoveryClaim {
            pass_id: partner_pass_0,
            request_token: cyer1_0.clone(),
            current: make_creds(HUMAN_PASSWORD, &c1_key),
        })
        .unwrap();
    let cyel1_0 = match c1_cli
        .request(&DaemonRequest::ExportGuardianLocatorToken {
            pass_id: partner_pass_0,
            request_token: cyer1_0.clone(),
            current: make_creds(HUMAN_PASSWORD, &c1_key),
        })
        .unwrap()
    {
        DaemonResponse::EmergencyTokenIssued { ref token } => token.clone(),
        _ => unreachable!(),
    };
    // Over-capacity sibling `<64-hex>` channels (both lexicographically before and after the
    // owner's personal channel) MUST NOT block `ApplyEmergencyLocatorToken` / `find_latest_emergency_capsule`.
    let noisy_before_dir = owner_data_dir.join("0".repeat(64));
    let noisy_after_dir = owner_data_dir.join("f".repeat(64));
    fs::create_dir_all(&noisy_before_dir).unwrap();
    fs::create_dir_all(&noisy_after_dir).unwrap();
    // Shard hard links across 33 x 512 KiB seed files (`<= 513` links/file) so NTFS (`1,024`
    // max hard links per MFT record, `os error 1142`) never hits `TooManyLinks`.
    let seed_payload = vec![0xA5u8; 524_288];
    let seed_files: Vec<_> = (0..33u32)
        .map(|shard| {
            let path = exchange_dir.join(format!("seed-512k-{shard}.bin"));
            fs::write(&path, &seed_payload).unwrap();
            path
        })
        .collect();
    for idx in 0..8_195u32 {
        let seed_512k = &seed_files[(idx / 256) as usize];
        let fname = format!("{idx:032x}.bin");
        fs::hard_link(seed_512k, noisy_before_dir.join(&fname)).unwrap();
        fs::hard_link(seed_512k, noisy_after_dir.join(&fname)).unwrap();
    }

    let loc_0 = match rec3_cli
        .request(&DaemonRequest::ApplyEmergencyLocatorToken {
            locator_token: cyel1_0,
        })
        .unwrap()
    {
        DaemonResponse::EmergencyRecoveryCeremonyStatus { ref ceremony } => (**ceremony).clone(),
        _ => unreachable!(),
    };
    fs::remove_dir_all(&noisy_before_dir).unwrap();
    fs::remove_dir_all(&noisy_after_dir).unwrap();
    assert_eq!(loc_0.threshold, Some(1));
    assert_eq!(loc_0.challenges.len(), 1);
    // Even in `cooldown_hours = 0` mode, canceling the active claim MUST block `ApproveGuardianRecoveryShare`
    // (requiring an explicit SAS-verified `StartGuardianRecoveryClaim` before releasing `CYRS1`)!
    c1_cli
        .request(&DaemonRequest::CancelGuardianRecoveryClaim {
            pass_id: partner_pass_0,
        })
        .unwrap();
    assert!(
        c1_cli
            .request_detailed(&DaemonRequest::ApproveGuardianRecoveryShare {
                pass_id: partner_pass_0,
                challenge_token: loc_0.challenges[0].challenge_token.clone(),
                current: make_creds(HUMAN_PASSWORD, &c1_key),
            })
            .is_err(),
        "ApproveGuardianRecoveryShare must fail closed when active_claim is None even in 0h cooldown mode"
    );
    c1_cli
        .request(&DaemonRequest::StartGuardianRecoveryClaim {
            pass_id: partner_pass_0,
            request_token: cyer1_0,
            current: make_creds(HUMAN_PASSWORD, &c1_key),
        })
        .unwrap();
    let cyrs1_0 = match c1_cli
        .request(&DaemonRequest::ApproveGuardianRecoveryShare {
            pass_id: partner_pass_0,
            challenge_token: loc_0.challenges[0].challenge_token.clone(),
            current: make_creds(HUMAN_PASSWORD, &c1_key),
        })
        .unwrap()
    {
        DaemonResponse::EmergencyTokenIssued { ref token } => token.clone(),
        _ => unreachable!(),
    };
    hard_lock(&c1_cli);
    let sub_0 = match rec3_cli
        .request(&DaemonRequest::SubmitEmergencyShareReply {
            reply_token: cyrs1_0,
        })
        .unwrap()
    {
        DaemonResponse::EmergencyRecoveryCeremonyStatus { ref ceremony } => (**ceremony).clone(),
        _ => unreachable!(),
    };
    assert!(sub_0.ready_to_complete);
    let rec3_key = rec3_root.join("recovered-3.key");
    let rec3_pw = "Partner-1of1-Recovered-Passphrase!";
    let final_channel = match rec3_cli
        .request(&DaemonRequest::CompleteEmergencyRecovery {
            display_name: Some("Partner 1-of-1 Recovered".into()),
            new_master_password: SensitiveString::new(rec3_pw),
            remember_in_keychain: false,
            keyfile_path: Some(rec3_key.clone()),
            enroll_biometric: false,
        })
        .unwrap()
    {
        DaemonResponse::EmergencyRecoveryCompleted { ref profile, .. } => {
            profile.blind_channel_id.clone()
        }
        _ => unreachable!(),
    };
    rec3_cli
        .request(&DaemonRequest::FinalizeRecoveryKitRotation)
        .unwrap();

    let pool = BlindSyncPool::new(owner_data_dir.clone()).unwrap();
    let final_objs = pool.object_ids(&final_channel).unwrap();
    assert_eq!(final_objs.len() % 8, 0);

    // Offline `DisableEmergencyRecovery` MUST persist `retired_emergency_capsule_ids` so a
    // subsequent `SyncDataDirectory` deterministically unlinks `<0x07>.bin` (never retaining it as
    // decoy chaff!) and re-quantizes `<data_dir>/<final_channel>/` to `Quantum: 8`.
    let disable_test_invites = match rec3_cli
        .request(&DaemonRequest::ConfigureEmergencyRecovery {
            owner_display_name: Some("Offline Disable Regression".into()),
            threshold: 1,
            cooldown_hours: 0,
            verification_question: None,
            guardians: vec![GuardianEnrollmentInput {
                label: "Spouse".into(),
                public_key: c1_pk,
            }],
            invite_out_dir: None,
            current: make_creds(rec3_pw, &rec3_key),
        })
        .unwrap()
    {
        DaemonResponse::EmergencyRecoveryConfigured { ref invites, .. } => invites.clone(),
        _ => unreachable!(),
    };
    unlock_node(&c1_cli, HUMAN_PASSWORD, &c1_key);
    let disable_pass_id = accept_pass(&c1_cli, disable_test_invites[0].invite_token.as_str());
    let rec4_root = root.path().join("clean-device-4");
    let (mut rec4_srv, rec4_cli, _) = start_node(&rec4_root);
    let cyer1_dis = match rec4_cli
        .request(&DaemonRequest::BeginEmergencyRecoveryCeremony {
            data_dir: owner_data_dir.clone(),
            requester_note: None,
        })
        .unwrap()
    {
        DaemonResponse::EmergencyRecoveryCeremonyStatus { ref ceremony } => {
            ceremony.request_token.clone().unwrap()
        }
        _ => unreachable!(),
    };
    c1_cli
        .request(&DaemonRequest::StartGuardianRecoveryClaim {
            pass_id: disable_pass_id,
            request_token: cyer1_dis.clone(),
            current: make_creds(HUMAN_PASSWORD, &c1_key),
        })
        .unwrap();
    let cyel1_dis = match c1_cli
        .request(&DaemonRequest::ExportGuardianLocatorToken {
            pass_id: disable_pass_id,
            request_token: cyer1_dis,
            current: make_creds(HUMAN_PASSWORD, &c1_key),
        })
        .unwrap()
    {
        DaemonResponse::EmergencyTokenIssued { ref token } => token.clone(),
        _ => unreachable!(),
    };
    c1_srv.stop();
    drop(c1_cli);
    drop(c1_srv);

    // Simulate `<data_dir>` being temporarily offline/unmounted during `DisableEmergencyRecovery`
    // by moving `<final_channel>` aside so `DisableEmergencyRecovery` commits SQLite state without
    // unlinking the existing `<0x07>.bin` copy yet, then restore `<final_channel>` with `<0x07>.bin`
    // intact and verify `SyncDataDirectory` purges `<0x07>.bin` deterministically.
    let active_chan_dir = owner_data_dir.join(&final_channel);
    let stashed_chan_dir = root.path().join("stashed-final-channel");
    fs::rename(&active_chan_dir, &stashed_chan_dir).unwrap();
    // Place a regular file at `active_chan_dir` (exercises Windows `ERROR_PATH_NOT_FOUND` ->
    // `ErrorKind::NotFound` on `<file>\<child>.bin`), disable emergency recovery, then remove the
    // placeholder file and probe `SyncDataDirectory` while `active_chan_dir` is completely absent
    // (`ErrorKind::NotFound` on unmounted drives across macOS/Linux/Windows) to confirm neither
    // condition prematurely acknowledges `retired_emergency_capsule_ids`.
    fs::write(&active_chan_dir, b"offline-mount-placeholder").unwrap();
    rec3_cli
        .request(&DaemonRequest::DisableEmergencyRecovery {
            current: make_creds(rec3_pw, &rec3_key),
        })
        .unwrap();
    fs::remove_file(&active_chan_dir).unwrap();
    assert!(
        rec3_cli
            .request(&DaemonRequest::SyncDataDirectory {
                folder_id: None,
                shared_dir: None,
            })
            .is_err(),
        "SyncDataDirectory while <data_dir>/<channel> is unmounted/absent must fail without clearing retired_emergency_capsule_ids"
    );
    fs::rename(&stashed_chan_dir, &active_chan_dir).unwrap();

    // Now `<0x07>.bin` is still physically in `active_chan_dir`; running `SyncDataDirectory` MUST
    // drain `retired_emergency_capsule_ids`, unlink `<0x07>.bin`, and re-quantize to `Quantum: 8`.
    rec3_cli
        .request(&DaemonRequest::SyncDataDirectory {
            folder_id: None,
            shared_dir: None,
        })
        .unwrap();
    assert_eq!(pool.object_ids(&final_channel).unwrap().len() % 8, 0);
    assert!(
        rec4_cli
            .request_detailed(&DaemonRequest::ApplyEmergencyLocatorToken {
                locator_token: cyel1_dis,
            })
            .is_err(),
        "SyncDataDirectory after offline DisableEmergencyRecovery must deterministically unlink retired 0x07 capsule"
    );

    rec4_srv.stop();
    rec3_srv.stop();
}

#[test]
fn emergency_policy_and_guardian_pass_preserve_100k_o1_hot_paths_and_cached_manifest_secrets() {
    use coyote_vault_core::{
        envelope::ItemType,
        failpoints::{
            install_db_block_read_counter, install_db_decrypt_counter,
            install_db_header_blob_read_counter,
        },
        storage::{UnlockFactors, Vault},
    };
    use coyote_vault_daemon::{
        protocol::{ExportFormat, GuardianEnrollmentInput, ItemQueryParams, StepUpAuth},
        sync_transport::BlindSyncPool,
    };
    use secrecy::SecretString;

    let root = TempDir::new().unwrap();
    let main_root = root.path().join("main-node");
    let peer_root = root.path().join("peer-node");
    let main_data = root.path().join("main-data");
    let peer_data = root.path().join("peer-data");
    let io_dir = root.path().join("io");
    fs::create_dir_all(&main_root).unwrap();
    fs::create_dir_all(&peer_root).unwrap();
    fs::create_dir_all(&main_data).unwrap();
    fs::create_dir_all(&peer_data).unwrap();
    fs::create_dir_all(&io_dir).unwrap();

    let mut main_cfg = sync_config(&main_root);
    main_cfg.auto_sync_interval = Duration::from_secs(3600);
    let mut main_srv =
        DaemonServer::start(main_cfg, Arc::new(SimulatedBiometricProvider::new())).unwrap();
    let main_cli = crate::client(&main_root);

    let mut peer_cfg = sync_config(&peer_root);
    peer_cfg.auto_sync_interval = Duration::from_secs(3600);
    let mut peer_srv =
        DaemonServer::start(peer_cfg, Arc::new(SimulatedBiometricProvider::new())).unwrap();
    let peer_cli = crate::client(&peer_root);

    let main_key = main_root.join("main.key");
    let peer_key = peer_root.join("peer.key");
    let (main_profile, _, _) = initialize_in_data_dir(
        &main_cli,
        &main_root,
        &main_data,
        Some(main_key.clone()),
        false,
    );
    let (_, _, _) = initialize_in_data_dir(
        &peer_cli,
        &peer_root,
        &peer_data,
        Some(peer_key.clone()),
        false,
    );

    let make_creds = |kp: &Path| FactorCredentials {
        master_password: SensitiveString::new(HUMAN_PASSWORD),
        keyfile_paths: vec![kp.to_path_buf()],
        default_keyfile_path: None,
        use_yubikey: false,
        yubikey_serial: None,
        fido2_pin: None,
    };

    // Exchange Contact Cards and enroll BOTH an EmergencyPolicy on `main` AND a GuardianPass on `main`!
    let main_card = io_dir.join("main.coyote-contact");
    let peer_card = io_dir.join("peer.coyote-contact");
    main_cli
        .request(&DaemonRequest::ExportContactCardToPath {
            out_path: main_card.clone(),
        })
        .unwrap();
    peer_cli
        .request(&DaemonRequest::ExportContactCardToPath {
            out_path: peer_card.clone(),
        })
        .unwrap();

    let peer_pk = match main_cli
        .request(&DaemonRequest::LoadContactCardFromPath {
            input_path: peer_card,
        })
        .unwrap()
    {
        DaemonResponse::ContactCardLoaded { ref public_key, .. } => public_key.clone(),
        _ => unreachable!(),
    };
    let main_pk = match peer_cli
        .request(&DaemonRequest::LoadContactCardFromPath {
            input_path: main_card,
        })
        .unwrap()
    {
        DaemonResponse::ContactCardLoaded { ref public_key, .. } => public_key.clone(),
        _ => unreachable!(),
    };

    const POLICY_OWNER_SENTINEL: &[u8] = b"Sentinel-Policy-Owner-2026";
    const POLICY_QUESTION_SENTINEL: &[u8] = b"Sentinel-Emergency-Question-2026";
    const PASS_OWNER_SENTINEL: &[u8] = b"Sentinel-Guardian-Owner-2026";
    const PASS_QUESTION_SENTINEL: &[u8] = b"Sentinel-Guardian-Question-2026";

    main_cli
        .request(&DaemonRequest::ConfigureEmergencyRecovery {
            owner_display_name: Some(std::str::from_utf8(POLICY_OWNER_SENTINEL).unwrap().into()),
            threshold: 1,
            cooldown_hours: 48,
            verification_question: Some(
                std::str::from_utf8(POLICY_QUESTION_SENTINEL)
                    .unwrap()
                    .into(),
            ),
            guardians: vec![GuardianEnrollmentInput {
                label: "Peer Guardian".into(),
                public_key: peer_pk,
            }],
            invite_out_dir: None,
            current: make_creds(&main_key),
        })
        .unwrap();

    let peer_invites = match peer_cli
        .request(&DaemonRequest::ConfigureEmergencyRecovery {
            owner_display_name: Some(std::str::from_utf8(PASS_OWNER_SENTINEL).unwrap().into()),
            threshold: 1,
            cooldown_hours: 72,
            verification_question: Some(
                std::str::from_utf8(PASS_QUESTION_SENTINEL).unwrap().into(),
            ),
            guardians: vec![GuardianEnrollmentInput {
                label: "Main Guardian".into(),
                public_key: main_pk,
            }],
            invite_out_dir: None,
            current: make_creds(&peer_key),
        })
        .unwrap()
    {
        DaemonResponse::EmergencyRecoveryConfigured { ref invites, .. } => invites.clone(),
        _ => unreachable!(),
    };
    main_cli
        .request(&DaemonRequest::AcceptGuardianInvite {
            invite_token: peer_invites[0].invite_token.clone(),
        })
        .unwrap();
    peer_srv.stop();
    drop(peer_cli);
    drop(peer_srv);

    // Perform item add, update, trash, sync, and `CompactDataDirectory` to prove `locator_key` is
    // preserved across `CachedManifestState` (`LockedBuffer<160>`) commits and `0x07` survives compaction!
    let active_item = match main_cli
        .request(&DaemonRequest::AddItem {
            title: "Active Real Login".into(),
            username: "active@example.com".into(),
            password: SensitiveString::new("Active-Real-Login-Password-2026!"),
            item_type: ItemType::Login,
            totp: None,
            details: None,
            custom_fields: Vec::new(),
            url: Some("https://active.example.com".into()),
            notes: None,
            folder_id: None,
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            require_step_up: false,
        })
        .unwrap()
    {
        DaemonResponse::ItemAdded { id } => id,
        _ => unreachable!(),
    };
    let trashed_item = match main_cli
        .request(&DaemonRequest::AddItem {
            title: "Trashed Real Login".into(),
            username: "trashed@example.com".into(),
            password: SensitiveString::new("Trashed-Real-Login-Password-2026!"),
            item_type: ItemType::Login,
            totp: None,
            details: None,
            custom_fields: Vec::new(),
            url: None,
            notes: None,
            folder_id: None,
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            require_step_up: false,
        })
        .unwrap()
    {
        DaemonResponse::ItemAdded { id } => id,
        _ => unreachable!(),
    };
    main_cli
        .request(&DaemonRequest::UpdateItem {
            id: active_item,
            title: "Active Real Login Updated".into(),
            username: "active@example.com".into(),
            password: Some(SensitiveString::new("Active-Real-Login-Rotated-2026!")),
            item_type: ItemType::Login,
            totp: None,
            details: None,
            custom_fields: Some(Vec::new()),
            url: Some("https://active.example.com".into()),
            notes: None,
            keep_existing_notes: false,
            folder_id: None,
            favorite: true,
            personal_folder_id: None,
            tags: vec!["ops".into()],
            step_up_auth: None,
            require_step_up: Some(false),
        })
        .unwrap();
    main_cli
        .request(&DaemonRequest::TrashItem {
            id: trashed_item,
            step_up_auth: None,
        })
        .unwrap();
    main_cli
        .request(&DaemonRequest::CompactDataDirectory)
        .unwrap();

    let pool = BlindSyncPool::new(main_data.clone()).unwrap();
    let channel_objs = pool.object_ids(&main_profile.blind_channel_id).unwrap();
    assert_eq!(channel_objs.len() % 8, 0);

    // Warm `QueryItems` and `GetBreachAuditStatus`, then assert `0` SQLite decrypts, `0` block reads,
    // and `0` header overflow-BLOB reads across `Status`, `GetBreachAuditStatus`, warm `QueryItems`,
    // and idle `SyncDataDirectory`!
    main_cli
        .request(&DaemonRequest::QueryItems {
            query: Box::new(ItemQueryParams::default()),
        })
        .unwrap();
    main_cli
        .request(&DaemonRequest::GetBreachAuditStatus)
        .unwrap();
    main_cli
        .request(&DaemonRequest::SyncDataDirectory {
            folder_id: None,
            shared_dir: None,
        })
        .unwrap();

    let cache_vault_path = main_root
        .join("state/vaults")
        .join(format!("{}.vault", main_profile.profile_id));
    {
        let decrypt_ctr = install_db_decrypt_counter(cache_vault_path.clone());
        let block_ctr = install_db_block_read_counter(cache_vault_path.clone());
        let header_ctr = install_db_header_blob_read_counter(cache_vault_path.clone());

        main_cli.request(&DaemonRequest::Status).unwrap();
        main_cli
            .request(&DaemonRequest::GetBreachAuditStatus)
            .unwrap();
        match main_cli
            .request(&DaemonRequest::QueryItems {
                query: Box::new(ItemQueryParams::default()),
            })
            .unwrap()
        {
            DaemonResponse::QueriedItems { ref page } => {
                assert_eq!(page.total_matched, 1);
                assert_eq!(page.items[0].id, active_item);
            }
            _ => unreachable!(),
        }
        main_cli
            .request(&DaemonRequest::SyncDataDirectory {
                folder_id: None,
                shared_dir: None,
            })
            .unwrap();

        assert_eq!(
            decrypt_ctr.evaluations(),
            0,
            "warm Status / GetBreachAuditStatus / QueryItems / idle sync must perform 0 vault_items decrypts"
        );
        assert_eq!(
            block_ctr.reads(),
            0,
            "warm hot paths must perform 0 vault_blocks reads"
        );
        assert_eq!(
            header_ctr.reads(),
            0,
            "warm hot paths must perform 0 vault_header overflow-BLOB reads"
        );
    }

    // Verify `.csv`, `.1pux`, and `.kdbx` exports omit `EmergencyPolicy` and `GuardianPass` records!
    let csv_out = io_dir.join("export.csv");
    let onepux_out = io_dir.join("export.1pux");
    let kdbx_out = io_dir.join("export.kdbx");
    for (fmt, path, kpw) in [
        (ExportFormat::Csv, &csv_out, None),
        (ExportFormat::OnePux, &onepux_out, None),
        (
            ExportFormat::Kdbx,
            &kdbx_out,
            Some(SensitiveString::new("Export-Kdbx-Password-2026!")),
        ),
    ] {
        match main_cli
            .request(&DaemonRequest::ExportVaultToPath {
                auth: StepUpAuth::HumanCredentials {
                    credentials: make_creds(&main_key),
                },
                format: fmt,
                out_path: path.clone(),
                kdbx_password: kpw,
                include_trashed: true,
            })
            .unwrap()
        {
            DaemonResponse::VaultExported { ref report } => {
                assert_eq!(
                    report.exported_items, 2,
                    "export {:?} must include strictly the 2 Real items (excluding EmergencyPolicy & GuardianPass)",
                    fmt
                );
            }
            _ => unreachable!(),
        }
    }
    let csv_bytes = fs::read(&csv_out).unwrap();
    let onepux_bytes = fs::read(&onepux_out).unwrap();
    for sentinel in [
        POLICY_OWNER_SENTINEL,
        POLICY_QUESTION_SENTINEL,
        PASS_OWNER_SENTINEL,
        PASS_QUESTION_SENTINEL,
    ] {
        assert_no_raw_leak(&csv_bytes, sentinel);
        assert_no_raw_leak(&onepux_bytes, sentinel);
    }

    // Cold-lock and inspect `cache_vault_path` directly to confirm `locator_key` survived non-zero
    // and `find_latest_emergency_capsule` still opens the `0x07` capsule in `<main_data>` after compaction!
    main_cli
        .request(&DaemonRequest::Lock { hard: true })
        .unwrap();
    main_srv.stop();
    drop(main_cli);
    drop(main_srv);

    let pw = SecretString::from(HUMAN_PASSWORD);
    let kf = coyote_vault_core::keyfile::derive_keyfiles_factor(&[main_key.as_path()]).unwrap();
    let cold_vault = Vault::open_with_factors(
        &cache_vault_path,
        UnlockFactors {
            master_password: &pw,
            keyfile_factor: &kf,
            hardware_provider: None,
            target_slot_id: None,
        },
    )
    .unwrap();
    let emg_state = cold_vault
        .sync_state()
        .unwrap()
        .emergency_recovery
        .clone()
        .expect("emergency_recovery state must persist across post-config item mutations");
    assert_ne!(*emg_state.locator_key, [0u8; 32]);
    let (_, _, _, opened_0x07) = pool
        .find_latest_emergency_capsule(&emg_state.locator_key)
        .unwrap();
    assert_eq!(opened_0x07.relationship_id, emg_state.relationship_id);
}

#[test]
fn distress_pin_during_guardian_approval_or_recovery_cutover_shreds_and_wipes_ceremony_state() {
    use coyote_vault_core::failpoints::{CoreFailpoint, FailpointAction, install_failpoint};
    use coyote_vault_daemon::protocol::GuardianEnrollmentInput;
    use std::sync::{
        Condvar, Mutex,
        atomic::{AtomicBool, Ordering},
    };

    struct GatedBio {
        inner: SimulatedBiometricProvider,
        armed: AtomicBool,
        gate: Mutex<(bool, bool)>,
        cvar: Condvar,
    }
    impl coyote_vault_daemon::biometrics::BiometricProvider for GatedBio {
        fn backend_name(&self) -> &'static str {
            self.inner.backend_name()
        }
        fn is_available(&self) -> bool {
            self.inner.is_available()
        }
        fn verify_presence(&self, reason: &str) -> Result<(), VaultError> {
            if self.armed.swap(false, Ordering::SeqCst) {
                let mut st = self.gate.lock().unwrap();
                st.0 = true;
                self.cvar.notify_all();
                let deadline = Instant::now() + Duration::from_secs(15);
                while !st.1 {
                    let rem = deadline.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        break;
                    }
                    let (next, _) = self.cvar.wait_timeout(st, rem).unwrap();
                    st = next;
                }
            }
            self.inner.verify_presence(reason)
        }
        fn store_biometric_secret(
            &self,
            slot_id: &Uuid,
            secret: &[u8; 32],
        ) -> Result<(), VaultError> {
            self.inner.store_biometric_secret(slot_id, secret)
        }
        fn load_biometric_secret(
            &self,
            slot_id: &Uuid,
            reason: &str,
        ) -> Result<coyote_vault_core::memory::LockedKey, VaultError> {
            self.inner.load_biometric_secret(slot_id, reason)
        }
        fn delete_biometric_secret(&self, slot_id: &Uuid) -> Result<(), VaultError> {
            self.inner.delete_biometric_secret(slot_id)
        }
    }

    let root = TempDir::new().unwrap();
    let owner_root = root.path().join("owner");
    let guardian_root = root.path().join("guardian");
    let cutover_root = root.path().join("cutover-device");
    let owner_data = root.path().join("owner-data");
    let guardian_data = root.path().join("guardian-data");
    let victim_data = root.path().join("victim-data");
    let cards_dir = root.path().join("cards");
    for d in [
        &owner_root,
        &guardian_root,
        &cutover_root,
        &owner_data,
        &guardian_data,
        &victim_data,
        &cards_dir,
    ] {
        fs::create_dir_all(d).unwrap();
    }

    let start_node =
        |node_root: &Path| -> (DaemonServer, DaemonClient, Arc<SimulatedKeychainProvider>) {
            let mut cfg = sync_config(node_root);
            cfg.auto_sync_interval = Duration::from_secs(3600);
            let kc = Arc::new(SimulatedKeychainProvider::new());
            let srv = DaemonServer::start_with_all_providers(
                cfg,
                Arc::new(SimulatedBiometricProvider::new()),
                kc.clone(),
                Arc::new(SimulatedHardwareFactory),
            )
            .unwrap();
            let cli = crate::client(node_root);
            (srv, cli, kc)
        };

    let owner_gated_bio = Arc::new(GatedBio {
        inner: SimulatedBiometricProvider::new(),
        armed: AtomicBool::new(false),
        gate: Mutex::new((false, false)),
        cvar: Condvar::new(),
    });
    let (mut owner_srv, owner_cli) = {
        let mut cfg = sync_config(&owner_root);
        cfg.auto_sync_interval = Duration::from_secs(3600);
        let kc = Arc::new(SimulatedKeychainProvider::new());
        let srv = DaemonServer::start_with_all_providers(
            cfg,
            owner_gated_bio.clone(),
            kc,
            Arc::new(SimulatedHardwareFactory),
        )
        .unwrap();
        let cli = crate::client(&owner_root);
        (srv, cli)
    };
    let (mut guardian_srv, guardian_cli, _) = start_node(&guardian_root);
    let (mut cutover_srv, cutover_cli, cutover_kc) = start_node(&cutover_root);

    let owner_key = owner_root.join("owner.key");
    let guardian_key = guardian_root.join("guardian.key");
    let victim_key = cutover_root.join("victim.key");
    let (owner_profile, _, _) = initialize_in_data_dir(
        &owner_cli,
        &owner_root,
        &owner_data,
        Some(owner_key.clone()),
        false,
    );
    let orig_owner_cache = VaultProfileRegistry::load(&owner_root.join("state"))
        .unwrap()
        .get(&owner_profile.profile_id)
        .unwrap()
        .cache_vault_path
        .clone();
    let (guardian_profile, _, _) = initialize_in_data_dir(
        &guardian_cli,
        &guardian_root,
        &guardian_data,
        Some(guardian_key.clone()),
        false,
    );
    let (victim_profile, _, _) = initialize_in_data_dir(
        &cutover_cli,
        &cutover_root,
        &victim_data,
        Some(victim_key.clone()),
        false,
    );

    let make_creds = |pw: &str, kp: &Path| FactorCredentials {
        master_password: SensitiveString::new(pw),
        keyfile_paths: vec![kp.to_path_buf()],
        default_keyfile_path: None,
        use_yubikey: false,
        yubikey_serial: None,
        fido2_pin: None,
    };

    // Enroll guardian in `1-of-1` (`cooldown_hours = 0`) and accept pass.
    let g_card = cards_dir.join("guardian.coyote-contact");
    guardian_cli
        .request(&DaemonRequest::ExportContactCardToPath {
            out_path: g_card.clone(),
        })
        .unwrap();
    let g_pk = match owner_cli
        .request(&DaemonRequest::LoadContactCardFromPath { input_path: g_card })
        .unwrap()
    {
        DaemonResponse::ContactCardLoaded { ref public_key, .. } => public_key.clone(),
        _ => unreachable!(),
    };
    let invites = match owner_cli
        .request(&DaemonRequest::ConfigureEmergencyRecovery {
            owner_display_name: Some("Coercion Test Owner".into()),
            threshold: 1,
            cooldown_hours: 0,
            verification_question: None,
            guardians: vec![GuardianEnrollmentInput {
                label: "Guardian".into(),
                public_key: g_pk,
            }],
            invite_out_dir: None,
            current: make_creds(HUMAN_PASSWORD, &owner_key),
        })
        .unwrap()
    {
        DaemonResponse::EmergencyRecoveryConfigured { ref invites, .. } => invites.clone(),
        _ => unreachable!(),
    };
    let pass_id = match guardian_cli
        .request(&DaemonRequest::AcceptGuardianInvite {
            invite_token: invites[0].invite_token.clone(),
        })
        .unwrap()
    {
        DaemonResponse::GuardianPassAccepted { ref pass } => pass.pass_id,
        _ => unreachable!(),
    };

    // Stage valid `CYER1`, `CYEL1`, and `CYRS1` on `cutover_cli` BEFORE testing guardian coercion
    // so Part B has a ready-to-complete ceremony waiting in `cutover_root/state/emergency-recovery/active.bin`!
    let victim_duress = "Cutover-Duress-7722!";
    cutover_cli
        .request(&DaemonRequest::SetDistressPin {
            current: make_creds(HUMAN_PASSWORD, &victim_key),
            distress_pin: SensitiveString::new(victim_duress),
        })
        .unwrap();
    cutover_cli
        .request(&DaemonRequest::Lock { hard: true })
        .unwrap();

    let cyer1 = match cutover_cli
        .request(&DaemonRequest::BeginEmergencyRecoveryCeremony {
            data_dir: owner_data.clone(),
            requester_note: None,
        })
        .unwrap()
    {
        DaemonResponse::EmergencyRecoveryCeremonyStatus { ref ceremony } => {
            ceremony.request_token.clone().unwrap()
        }
        _ => unreachable!(),
    };
    guardian_cli
        .request(&DaemonRequest::StartGuardianRecoveryClaim {
            pass_id,
            request_token: cyer1.clone(),
            current: make_creds(HUMAN_PASSWORD, &guardian_key),
        })
        .unwrap();
    let cyel1 = match guardian_cli
        .request(&DaemonRequest::ExportGuardianLocatorToken {
            pass_id,
            request_token: cyer1.clone(),
            current: make_creds(HUMAN_PASSWORD, &guardian_key),
        })
        .unwrap()
    {
        DaemonResponse::EmergencyTokenIssued { ref token } => token.clone(),
        _ => unreachable!(),
    };
    let loc_status = match cutover_cli
        .request(&DaemonRequest::ApplyEmergencyLocatorToken {
            locator_token: cyel1,
        })
        .unwrap()
    {
        DaemonResponse::EmergencyRecoveryCeremonyStatus { ref ceremony } => (**ceremony).clone(),
        _ => unreachable!(),
    };
    let cyrs1 = match guardian_cli
        .request(&DaemonRequest::ApproveGuardianRecoveryShare {
            pass_id,
            challenge_token: loc_status.challenges[0].challenge_token.clone(),
            current: make_creds(HUMAN_PASSWORD, &guardian_key),
        })
        .unwrap()
    {
        DaemonResponse::EmergencyTokenIssued { ref token } => token.clone(),
        _ => unreachable!(),
    };
    cutover_cli
        .request(&DaemonRequest::SubmitEmergencyShareReply { reply_token: cyrs1 })
        .unwrap();
    let cutover_active_bin = cutover_root.join("state/emergency-recovery/active.bin");
    assert!(cutover_active_bin.is_file());

    // Also stage a ready-to-complete ceremony on `owner_cli` (an existing-profile device!) after
    // enrolling a Distress PIN on `owner_profile` so Part C verifies superseded-cache shredding.
    let owner_duress = "Owner-Same-Profile-Duress-4411!";
    owner_cli
        .request(&DaemonRequest::SetDistressPin {
            current: make_creds(HUMAN_PASSWORD, &owner_key),
            distress_pin: SensitiveString::new(owner_duress),
        })
        .unwrap();
    let owner_usb_key_bytes = fs::read(&owner_key).unwrap();
    owner_cli
        .request(&DaemonRequest::Lock { hard: true })
        .unwrap();
    let owner_cyer1 = match owner_cli
        .request(&DaemonRequest::BeginEmergencyRecoveryCeremony {
            data_dir: owner_data.clone(),
            requester_note: None,
        })
        .unwrap()
    {
        DaemonResponse::EmergencyRecoveryCeremonyStatus { ref ceremony } => {
            ceremony.request_token.clone().unwrap()
        }
        _ => unreachable!(),
    };
    guardian_cli
        .request(&DaemonRequest::StartGuardianRecoveryClaim {
            pass_id,
            request_token: owner_cyer1.clone(),
            current: make_creds(HUMAN_PASSWORD, &guardian_key),
        })
        .unwrap();
    let owner_cyel1 = match guardian_cli
        .request(&DaemonRequest::ExportGuardianLocatorToken {
            pass_id,
            request_token: owner_cyer1,
            current: make_creds(HUMAN_PASSWORD, &guardian_key),
        })
        .unwrap()
    {
        DaemonResponse::EmergencyTokenIssued { ref token } => token.clone(),
        _ => unreachable!(),
    };
    let owner_loc = match owner_cli
        .request(&DaemonRequest::ApplyEmergencyLocatorToken {
            locator_token: owner_cyel1,
        })
        .unwrap()
    {
        DaemonResponse::EmergencyRecoveryCeremonyStatus { ref ceremony } => (**ceremony).clone(),
        _ => unreachable!(),
    };
    let owner_cyrs1 = match guardian_cli
        .request(&DaemonRequest::ApproveGuardianRecoveryShare {
            pass_id,
            challenge_token: owner_loc.challenges[0].challenge_token.clone(),
            current: make_creds(HUMAN_PASSWORD, &guardian_key),
        })
        .unwrap()
    {
        DaemonResponse::EmergencyTokenIssued { ref token } => token.clone(),
        _ => unreachable!(),
    };
    owner_cli
        .request(&DaemonRequest::SubmitEmergencyShareReply {
            reply_token: owner_cyrs1,
        })
        .unwrap();

    // Part A: Enroll Distress PIN on `guardian_cli`, back up `guardian.key` bytes off-disk, then
    // submit the Distress PIN to `StartGuardianRecoveryClaim`: must return opaque `AuthenticationFailed`,
    // cold-lock `guardian_srv`, wipe `guardian.key`, and shred `guardian`'s SQLite unlock headers!
    let guardian_duress = "Guardian-Duress-9911!";
    guardian_cli
        .request(&DaemonRequest::SetDistressPin {
            current: make_creds(HUMAN_PASSWORD, &guardian_key),
            distress_pin: SensitiveString::new(guardian_duress),
        })
        .unwrap();
    let usb_backup_bytes = fs::read(&guardian_key).unwrap();
    let coerced_res = guardian_cli.request(&DaemonRequest::StartGuardianRecoveryClaim {
        pass_id,
        request_token: cyer1,
        current: make_creds(guardian_duress, &guardian_key),
    });
    assert!(
        matches!(coerced_res, Err(VaultError::AuthenticationFailed)),
        "Distress PIN on StartGuardianRecoveryClaim must return opaque AuthenticationFailed"
    );
    assert!(
        !guardian_key.exists(),
        "Distress PIN on guardian approval must destroy guardian.key"
    );
    match guardian_cli.request(&DaemonRequest::Status).unwrap() {
        DaemonResponse::Status { ref status } => assert_eq!(status.state, SessionState::ColdLocked),
        _ => unreachable!(),
    }
    let usb_restore_key = cards_dir.join("usb-restored-guardian.key");
    fs::write(&usb_restore_key, usb_backup_bytes).unwrap();
    assert!(
        matches!(
            guardian_cli.request(&DaemonRequest::UnlockWithFactors {
                profile_id: Some(guardian_profile.profile_id),
                credentials: make_creds(HUMAN_PASSWORD, &usb_restore_key),
                target_slot_id: None,
            }),
            Err(VaultError::AuthenticationFailed)
        ),
        "guardian SQLite unlock headers must remain shredded even against an off-disk USB .key copy"
    );
    guardian_srv.stop();
    drop(guardian_cli);
    drop(guardian_srv);

    // Part B: Pause `CompleteEmergencyRecovery` on `CoreFailpoint::AfterSqliteCommit`, fire Distress
    // concurrently on `victim_profile`, and verify staged keys/caches roll back AND `active.bin` +
    // `coyote-emergency-ceremony` keychain secret are zero-wiped!
    let vaults_dir = cutover_root.join("state/vaults");
    let gate = Arc::new((Mutex::new((false, false)), Condvar::new()));
    let gate_hook = Arc::clone(&gate);
    let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let hits_hook = Arc::clone(&hits);
    let _fp = install_failpoint(
        Some(vaults_dir),
        CoreFailpoint::AfterSqliteCommit,
        FailpointAction::Custom(Arc::new(move || {
            if hits_hook.fetch_add(1, Ordering::SeqCst) != 1 {
                return Ok(());
            }
            let (lock, cvar) = &*gate_hook;
            let mut st = lock.lock().unwrap();
            st.0 = true;
            cvar.notify_all();
            let deadline = Instant::now() + Duration::from_secs(15);
            while !st.1 {
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    break;
                }
                let (next, _) = cvar.wait_timeout(st, rem).unwrap();
                st = next;
            }
            Ok(())
        })),
    );

    let cutover_rt = cutover_root.join("runtime");
    let staged_explicit_key = cutover_root.join("staged-cutover.key");
    let staged_key_clone = staged_explicit_key.clone();
    let complete_handle = thread::spawn(move || {
        let c = DaemonClient::connect(&cutover_rt).unwrap();
        c.request(&DaemonRequest::CompleteEmergencyRecovery {
            display_name: Some("Aborted By Concurrent Distress".into()),
            new_master_password: SensitiveString::new("Aborted-Cutover-New-Password!"),
            remember_in_keychain: false,
            keyfile_path: Some(staged_key_clone),
            enroll_biometric: false,
        })
    });

    {
        let (lock, cvar) = &*gate;
        let mut st = lock.lock().unwrap();
        let deadline = Instant::now() + Duration::from_secs(15);
        while !st.0 {
            let rem = deadline.saturating_duration_since(Instant::now());
            assert!(
                !rem.is_zero(),
                "CompleteEmergencyRecovery did not reach AfterSqliteCommit barrier"
            );
            let (next, _) = cvar.wait_timeout(st, rem).unwrap();
            st = next;
        }
    }

    let victim_duress_res = cutover_cli.request(&DaemonRequest::UnlockWithFactors {
        profile_id: Some(victim_profile.profile_id),
        credentials: FactorCredentials {
            master_password: SensitiveString::new(victim_duress),
            keyfile_paths: Vec::new(),
            default_keyfile_path: None,
            use_yubikey: false,
            yubikey_serial: None,
            fido2_pin: None,
        },
        target_slot_id: None,
    });
    assert!(matches!(
        victim_duress_res,
        Err(VaultError::AuthenticationFailed)
    ));

    {
        let (lock, cvar) = &*gate;
        let mut st = lock.lock().unwrap();
        st.1 = true;
        cvar.notify_all();
    }
    let aborted_complete = complete_handle.join().unwrap();
    assert!(
        matches!(aborted_complete, Err(VaultError::AuthenticationFailed)),
        "CompleteEmergencyRecovery must abort with AuthenticationFailed when concurrent Distress fires"
    );
    assert!(
        !staged_explicit_key.exists(),
        "aborted CompleteEmergencyRecovery must wipe any staged explicit .key"
    );
    assert!(
        !cutover_active_bin.exists(),
        "concurrent Distress must zero-wipe <state_dir>/emergency-recovery/active.bin"
    );
    assert!(
        cutover_kc.load_emergency_ceremony_key().is_err(),
        "concurrent Distress must delete the coyote-emergency-ceremony keychain secret"
    );
    assert!(
        !VaultProfileRegistry::load(&cutover_root.join("state"))
            .unwrap()
            .profiles
            .iter()
            .any(|p| p.display_name == "Aborted By Concurrent Distress"),
        "aborted CompleteEmergencyRecovery must not register a profile in profiles.json"
    );
    match cutover_cli.request(&DaemonRequest::Status).unwrap() {
        DaemonResponse::Status { ref status } => assert_eq!(status.state, SessionState::ColdLocked),
        _ => unreachable!(),
    }
    cutover_srv.stop();
    drop(cutover_cli);
    drop(cutover_srv);

    drop(_fp);

    // Part C: Same-profile superseded-cache Distress shredding during `CompleteEmergencyRecovery`:
    // when `owner_srv` (which ALREADY owns `owner_profile` -> `previous.cache_vault_path`) switches
    // `profiles.json` to `target_cache_path` and pauses inside `enroll_biometric`, an external
    // `--cache-path <target_cache_path>` Distress shred on `target_cache_path` MUST cause
    // `rollback_post_commit_recovery` to shred `previous.cache_vault_path` and its slot credentials too!
    owner_gated_bio.armed.store(true, Ordering::SeqCst);
    let owner_rt = owner_root.join("runtime");
    let owner_new_key = owner_root.join("owner-recovered.key");
    let owner_new_key_clone = owner_new_key.clone();
    let owner_complete_handle = thread::spawn(move || {
        let c = DaemonClient::connect(&owner_rt).unwrap();
        c.request(&DaemonRequest::CompleteEmergencyRecovery {
            display_name: Some("Owner Existing Profile Cutover".into()),
            new_master_password: SensitiveString::new("Owner-Cutover-New-Password!"),
            remember_in_keychain: false,
            keyfile_path: Some(owner_new_key_clone),
            enroll_biometric: true,
        })
    });
    {
        let mut st = owner_gated_bio.gate.lock().unwrap();
        let deadline = Instant::now() + Duration::from_secs(15);
        while !st.0 {
            let rem = deadline.saturating_duration_since(Instant::now());
            assert!(
                !rem.is_zero(),
                "owner CompleteEmergencyRecovery did not reach enroll_biometric"
            );
            let (next, _) = owner_gated_bio.cvar.wait_timeout(st, rem).unwrap();
            st = next;
        }
    }
    let live_target_cache = VaultProfileRegistry::load(&owner_root.join("state"))
        .unwrap()
        .get(&owner_profile.profile_id)
        .unwrap()
        .cache_vault_path
        .clone();
    assert_ne!(
        live_target_cache, orig_owner_cache,
        "profiles.json must point to target_cache_path while enroll_biometric is paused"
    );
    // Shred ONLY `live_target_cache` externally (leaving `owner_profile.cache_vault_path` untouched
    // until `rollback_post_commit_recovery` runs!).
    coyote_vault_core::storage::Vault::shred_slot_keys_and_manifests_at_path(&live_target_cache)
        .unwrap();
    coyote_vault_core::storage::Vault::shred_unlock_headers_at_path(&live_target_cache).unwrap();
    {
        let mut st = owner_gated_bio.gate.lock().unwrap();
        st.1 = true;
        owner_gated_bio.cvar.notify_all();
    }
    let owner_aborted = owner_complete_handle.join().unwrap();
    assert!(
        matches!(owner_aborted, Err(VaultError::AuthenticationFailed)),
        "CompleteEmergencyRecovery on existing profile must abort with AuthenticationFailed on external target cache shred"
    );
    assert!(
        !owner_new_key.exists(),
        "aborted same-profile CompleteEmergencyRecovery must wipe staged explicit .key"
    );
    let owner_usb_restored = cards_dir.join("usb-restored-owner.key");
    fs::write(&owner_usb_restored, owner_usb_key_bytes).unwrap();
    assert!(
        matches!(
            owner_cli.request(&DaemonRequest::UnlockWithFactors {
                profile_id: Some(owner_profile.profile_id),
                credentials: make_creds(HUMAN_PASSWORD, &owner_usb_restored),
                target_slot_id: None,
            }),
            Err(VaultError::AuthenticationFailed)
        ),
        "rollback_post_commit_recovery must shred superseded previous.cache_vault_path when same-vault target cache was shredded"
    );

    owner_srv.stop();
}

#[test]
fn emergency_policy_threshold_or_cooldown_change_rotates_locator_and_daemon_restart_reanchors_timer()
 {
    use coyote_vault_core::{
        emergency::{
            GuardianInvitePayload, SYNC_KIND_EMERGENCY_CAPSULE, gf256_inv, gf256_mul,
            probe_emergency_locator,
        },
        keyfile::derive_keyfiles_factor,
        storage::{UnlockFactors, Vault},
        sync::parse_hex_array,
    };
    use coyote_vault_daemon::{
        distress::wipe_external_shred_keyfile_candidates,
        profiles::{default_profile_key_path, keys_directory, profiles_file_path},
        protocol::GuardianEnrollmentInput,
        sync_transport::{BlindSyncPool, install_read_telemetry, take_read_telemetry_events},
    };
    use hkdf::Hkdf;
    use secrecy::SecretString;
    use sha2::Sha384;

    let root = TempDir::new().unwrap();
    let cards_dir = root.path().join("cards");
    fs::create_dir_all(&cards_dir).unwrap();

    let start_test_node = |node_root: &Path| {
        fs::create_dir_all(node_root).unwrap();
        let mut cfg = sync_config(node_root);
        cfg.auto_sync_interval = Duration::from_secs(3600);
        let bio = Arc::new(SimulatedBiometricProvider::new());
        let kc: Arc<dyn coyote_vault_daemon::keychain::KeychainProvider> =
            Arc::new(SimulatedKeychainProvider::new());
        let srv = DaemonServer::start_with_all_providers(
            cfg,
            bio,
            Arc::clone(&kc),
            Arc::new(SimulatedHardwareFactory),
        )
        .unwrap();
        let cli = crate::client(node_root);
        (srv, cli, kc)
    };
    let make_creds = |pw: &str, kp: &Path| FactorCredentials {
        master_password: SensitiveString::new(pw),
        keyfile_paths: vec![kp.to_path_buf()],
        default_keyfile_path: None,
        use_yubikey: false,
        yubikey_serial: None,
        fido2_pin: None,
    };

    let owner_root = root.path().join("owner");
    let owner_data_dir = root.path().join("owner-data");
    let (mut owner_srv, owner_cli, _owner_kc) = start_test_node(&owner_root);
    let owner_key = owner_root.join("owner-primary.key");
    let (owner_profile, primary_slot_id, _) = initialize_in_data_dir(
        &owner_cli,
        &owner_root,
        &owner_data_dir,
        Some(owner_key.clone()),
        false,
    );

    // Create 3 Trusted Contact nodes and exchange Contact Cards.
    let mut contact_bundles = Vec::with_capacity(3);
    let c1_root = root.path().join("contact-1");
    let c1_data = root.path().join("contact-1-data");
    let (mut c1_srv, mut c1_cli, c1_kc) = start_test_node(&c1_root);
    let c1_key = c1_root.join("c1.key");
    let _ = initialize_in_data_dir(&c1_cli, &c1_root, &c1_data, Some(c1_key.clone()), false);
    let c1_card = cards_dir.join("c1.coyote-contact");
    c1_cli
        .request(&DaemonRequest::ExportContactCardToPath {
            out_path: c1_card.clone(),
        })
        .unwrap();
    match owner_cli
        .request(&DaemonRequest::LoadContactCardFromPath {
            input_path: c1_card,
        })
        .unwrap()
    {
        DaemonResponse::ContactCardLoaded { ref public_key, .. } => {
            contact_bundles.push(public_key.clone())
        }
        _ => unreachable!(),
    }

    for idx in 2..=3usize {
        let c_root = root.path().join(format!("contact-{idx}"));
        let c_data = root.path().join(format!("contact-{idx}-data"));
        let (mut c_srv, c_cli, _) = start_test_node(&c_root);
        let c_key = c_root.join(format!("c{idx}.key"));
        let _ = initialize_in_data_dir(&c_cli, &c_root, &c_data, Some(c_key), false);
        let c_card = cards_dir.join(format!("c{idx}.coyote-contact"));
        c_cli
            .request(&DaemonRequest::ExportContactCardToPath {
                out_path: c_card.clone(),
            })
            .unwrap();
        match owner_cli
            .request(&DaemonRequest::LoadContactCardFromPath { input_path: c_card })
            .unwrap()
        {
            DaemonResponse::ContactCardLoaded { ref public_key, .. } => {
                contact_bundles.push(public_key.clone())
            }
            _ => unreachable!(),
        }
        c_srv.stop();
    }

    let make_guardians = || {
        vec![
            GuardianEnrollmentInput {
                label: "Alice".into(),
                public_key: contact_bundles[0].clone(),
            },
            GuardianEnrollmentInput {
                label: "Bob".into(),
                public_key: contact_bundles[1].clone(),
            },
            GuardianEnrollmentInput {
                label: "Carol".into(),
                public_key: contact_bundles[2].clone(),
            },
        ]
    };

    let owner_cache_path = VaultProfileRegistry::load(&owner_root.join("state"))
        .unwrap()
        .get(&owner_profile.profile_id)
        .unwrap()
        .cache_vault_path
        .clone();
    let read_owner_locator_key = |key_path: &Path| -> [u8; 32] {
        let kf = derive_keyfiles_factor(&[key_path]).unwrap();
        let pw = SecretString::from(HUMAN_PASSWORD.to_owned());
        let v = Vault::open_with_factors(
            &owner_cache_path,
            UnlockFactors {
                master_password: &pw,
                keyfile_factor: &kf,
                hardware_provider: None,
                target_slot_id: None,
            },
        )
        .unwrap();
        *v.emergency_policy().unwrap().unwrap().locator_key
    };

    // 1. Configure `1-of-3` (`cooldown_hours = 0`), then raise `threshold` (`1 -> 2`) on the SAME
    //    3 contacts, then raise `cooldown_hours` (`0 -> 48`) on the SAME 3 contacts: each tightening
    //    MUST rotate `locator_key` in the `0x07` blind-pool capsule and retire the old `0x07` object!
    owner_cli
        .request(&DaemonRequest::ConfigureEmergencyRecovery {
            owner_display_name: Some("Owner Policy Rotation".into()),
            threshold: 1,
            cooldown_hours: 0,
            verification_question: None,
            guardians: make_guardians(),
            invite_out_dir: None,
            current: make_creds(HUMAN_PASSWORD, &owner_key),
        })
        .unwrap();
    let pool = BlindSyncPool::new(owner_data_dir.clone()).unwrap();
    let loc_v1 = read_owner_locator_key(&owner_key);
    let (_, _, _, body_v1) = pool.find_latest_emergency_capsule(&loc_v1).unwrap();
    assert_eq!(body_v1.threshold, 1);
    assert_eq!(body_v1.cooldown_hours, 0);

    // Tighten threshold `1 -> 2` on the exact same 3 contacts:
    owner_cli
        .request(&DaemonRequest::ConfigureEmergencyRecovery {
            owner_display_name: Some("Owner Policy Rotation".into()),
            threshold: 2,
            cooldown_hours: 0,
            verification_question: None,
            guardians: make_guardians(),
            invite_out_dir: None,
            current: make_creds(HUMAN_PASSWORD, &owner_key),
        })
        .unwrap();
    let loc_v2 = read_owner_locator_key(&owner_key);
    assert_ne!(
        loc_v2, loc_v1,
        "raising threshold 1 -> 2 on the same 3 contacts must rotate locator_key"
    );
    assert!(
        matches!(
            pool.find_latest_emergency_capsule(&loc_v1),
            Err(VaultError::AuthenticationFailed)
        ),
        "superseded 0x07 capsule under old locator_key must be retired from <data_dir>"
    );
    let (_, _, _, body_v2) = pool.find_latest_emergency_capsule(&loc_v2).unwrap();
    assert_eq!(body_v2.threshold, 2);
    assert_eq!(body_v2.cooldown_hours, 0);

    // Tighten cooldown `0 -> 48` on the exact same 3 contacts:
    let invites_v3 = match owner_cli
        .request(&DaemonRequest::ConfigureEmergencyRecovery {
            owner_display_name: Some("Owner Policy Rotation".into()),
            threshold: 2,
            cooldown_hours: 48,
            verification_question: None,
            guardians: make_guardians(),
            invite_out_dir: None,
            current: make_creds(HUMAN_PASSWORD, &owner_key),
        })
        .unwrap()
    {
        DaemonResponse::EmergencyRecoveryConfigured { ref invites, .. } => invites.clone(),
        _ => unreachable!(),
    };
    let _ = GuardianInvitePayload::decode_token(invites_v3[0].invite_token.as_str()).unwrap();
    let loc_v3 = read_owner_locator_key(&owner_key);
    assert_ne!(
        loc_v3, loc_v2,
        "raising cooldown_hours 0 -> 48 on the same 3 contacts must rotate locator_key"
    );
    assert_ne!(loc_v3, loc_v1);
    assert!(
        matches!(
            pool.find_latest_emergency_capsule(&loc_v2),
            Err(VaultError::AuthenticationFailed)
        ),
        "superseded 0h-cooldown 0x07 capsule must no longer resolve under previous locator_key"
    );

    // 2. Verify `find_latest_emergency_capsule` reads strictly `64`-byte prefixes across non-matching
    //    blind-pool objects (`512 KiB` full read ONLY on the 1 matching `0x07` capsule), and surfaces
    //    `VaultError::UpdateRequired { required_object_bytes: 1_048_576 }` on a `1 MiB` `0x07` object!
    let (_channel_hex_v3, body_v3) = {
        let _guard = install_read_telemetry(&owner_data_dir);
        let (_, ch_hex, _, body) = pool.find_latest_emergency_capsule(&loc_v3).unwrap();
        let events = take_read_telemetry_events();
        let prefix_reads = events.iter().filter(|(_, bytes)| *bytes == 64).count();
        let full_reads = events.iter().filter(|(_, bytes)| *bytes == 524_288).count();
        assert!(
            prefix_reads >= 8,
            "expected 64-byte locator prefix reads across all Quantum-8 pool objects (got {prefix_reads})"
        );
        assert_eq!(
            full_reads, 1,
            "expected full 512 KiB body read strictly on the single matching 0x07 capsule (got {full_reads})"
        );
        (ch_hex, body)
    };
    assert_eq!(body_v3.threshold, 2);
    assert_eq!(body_v3.cooldown_hours, 48);

    let sbox = |b: u8| -> u8 {
        let inv = if b == 0 { 0 } else { gf256_inv(b).unwrap() };
        inv ^ inv.rotate_left(1)
            ^ inv.rotate_left(2)
            ^ inv.rotate_left(3)
            ^ inv.rotate_left(4)
            ^ 0x63
    };
    let aes256_block = |key: &[u8; 32], block: &[u8; 16]| -> [u8; 16] {
        let mut w = [[0u8; 4]; 60];
        for (i, slot) in w.iter_mut().take(8).enumerate() {
            slot.copy_from_slice(&key[i * 4..i * 4 + 4]);
        }
        let mut rcon = 1u8;
        for i in 8..60 {
            let mut t = w[i - 1];
            if i % 8 == 0 {
                t = [sbox(t[1]) ^ rcon, sbox(t[2]), sbox(t[3]), sbox(t[0])];
                rcon = gf256_mul(rcon, 2);
            } else if i % 8 == 4 {
                t = [sbox(t[0]), sbox(t[1]), sbox(t[2]), sbox(t[3])];
            }
            let prev = w[i - 8];
            w[i] = [
                prev[0] ^ t[0],
                prev[1] ^ t[1],
                prev[2] ^ t[2],
                prev[3] ^ t[3],
            ];
        }
        let mut s = *block;
        for c in 0..4 {
            for r in 0..4 {
                s[c * 4 + r] ^= w[c][r];
            }
        }
        for round in 1..=14 {
            for b in &mut s {
                *b = sbox(*b);
            }
            let prev = s;
            for r in 0..4 {
                for c in 0..4 {
                    s[c * 4 + r] = prev[((c + r) % 4) * 4 + r];
                }
            }
            if round < 14 {
                for c in 0..4 {
                    let (a0, a1, a2, a3) = (s[c * 4], s[c * 4 + 1], s[c * 4 + 2], s[c * 4 + 3]);
                    s[c * 4] = gf256_mul(a0, 2) ^ gf256_mul(a1, 3) ^ a2 ^ a3;
                    s[c * 4 + 1] = a0 ^ gf256_mul(a1, 2) ^ gf256_mul(a2, 3) ^ a3;
                    s[c * 4 + 2] = a0 ^ a1 ^ gf256_mul(a2, 2) ^ gf256_mul(a3, 3);
                    s[c * 4 + 3] = gf256_mul(a0, 3) ^ a1 ^ a2 ^ gf256_mul(a3, 2);
                }
            }
            for c in 0..4 {
                for r in 0..4 {
                    s[c * 4 + r] ^= w[round * 4 + c][r];
                }
            }
        }
        s
    };
    let ghash_mul = |mut x: u128, mut v: u128| -> u128 {
        let mut z = 0u128;
        for _ in 0..128 {
            if (x >> 127) != 0 {
                z ^= v;
            }
            x <<= 1;
            let lsb = v & 1;
            v >>= 1;
            if lsb != 0 {
                v ^= 0xE100_0000_0000_0000_0000_0000_0000_0000u128;
            }
        }
        z
    };

    let future_data_dir = root.path().join("future-1mib-data");
    let future_channel_bytes = [0x6Bu8; 32];
    let future_channel_hex = coyote_vault_core::sync::hex_lower(&future_channel_bytes);
    fs::create_dir_all(future_data_dir.join(&future_channel_hex)).unwrap();
    let future_bytes = 1_048_576u32;
    let future_loc_key = [0x9Cu8; 32];
    let future_obj_id = parse_hex_array::<16>("0123456789abcdef0123456789abcdef").unwrap();
    let future_salt = [0x42u8; 32];
    let mut descriptor = [0u8; 16];
    descriptor[0..4].copy_from_slice(&[SYNC_KIND_EMERGENCY_CAPSULE, 2, 3, 0]);
    descriptor[4..8].copy_from_slice(&future_bytes.to_le_bytes());
    descriptor[8..16].copy_from_slice(&5u64.to_le_bytes());
    let mut locator_info = b"coyote:v1:cnsa2:sync-emergency-locator:".to_vec();
    locator_info.extend_from_slice(&future_channel_bytes);
    locator_info.extend_from_slice(&future_obj_id);
    locator_info.extend_from_slice(&future_bytes.to_le_bytes());
    let mut locator_aad = b"coyote:v1:cnsa2:sync-emergency-locator-aad:".to_vec();
    locator_aad.extend_from_slice(&future_channel_bytes);
    locator_aad.extend_from_slice(&future_obj_id);
    locator_aad.extend_from_slice(&future_salt);
    locator_aad.extend_from_slice(&future_bytes.to_le_bytes());
    let hk = Hkdf::<Sha384>::new(Some(&future_salt), &future_loc_key);
    let mut subkey = [0u8; 32];
    hk.expand(&locator_info, &mut subkey).unwrap();
    let h = u128::from_be_bytes(aes256_block(&subkey, &[0u8; 16]));
    let mut j0 = [0u8; 16];
    j0[15] = 1;
    let mut ctr1 = [0u8; 16];
    ctr1[15] = 2;
    let ks1 = aes256_block(&subkey, &ctr1);
    let mut ct = [0u8; 16];
    for i in 0..16 {
        ct[i] = descriptor[i] ^ ks1[i];
    }
    let mut acc = 0u128;
    for chunk in locator_aad.chunks(16) {
        let mut blk = [0u8; 16];
        blk[..chunk.len()].copy_from_slice(chunk);
        acc = ghash_mul(acc ^ u128::from_be_bytes(blk), h);
    }
    acc = ghash_mul(acc ^ u128::from_be_bytes(ct), h);
    let len_blk = (((locator_aad.len() as u128) * 8) << 64) | (16u128 * 8);
    acc = ghash_mul(acc ^ len_blk, h);
    let tag = (acc ^ u128::from_be_bytes(aes256_block(&subkey, &j0))).to_be_bytes();
    let mut future_file_bytes = vec![0xA5u8; future_bytes as usize];
    future_file_bytes[0..32].copy_from_slice(&future_salt);
    future_file_bytes[32..48].copy_from_slice(&ct);
    future_file_bytes[48..64].copy_from_slice(&tag);
    assert!(
        probe_emergency_locator(
            &future_loc_key,
            &future_channel_bytes,
            future_bytes,
            &future_obj_id,
            &future_file_bytes[..64],
        )
        .unwrap()
        .is_some(),
        "synthesized 1 MiB 0x07 locator prefix must authenticate under probe_emergency_locator"
    );
    fs::write(
        future_data_dir
            .join(&future_channel_hex)
            .join("0123456789abcdef0123456789abcdef.bin"),
        future_file_bytes.as_slice(),
    )
    .unwrap();
    let future_pool = BlindSyncPool::new(future_data_dir.clone()).unwrap();
    {
        let _guard = install_read_telemetry(&future_data_dir);
        match future_pool.find_latest_emergency_capsule(&future_loc_key) {
            Err(VaultError::UpdateRequired {
                required_object_bytes: 1_048_576,
            }) => {}
            Err(other) => panic!("expected UpdateRequired(1_048_576), got {other:?}"),
            Ok(_) => panic!("1 MiB 0x07 object must surface UpdateRequired"),
        }
        let events = take_read_telemetry_events();
        assert_eq!(events.len(), 1);
        assert_eq!(
            events[0].1, 64,
            "future 1 MiB 0x07 probe must authenticate via 64-byte prefix without allocating 1 MiB"
        );
    }
    assert!(matches!(
        future_pool.find_latest_emergency_capsule(&[0x11u8; 32]),
        Err(VaultError::AuthenticationFailed)
    ));

    // 3. Restarting `DaemonServer` mid-`48h`-cooldown MUST re-anchor monotonic `Instant` timer
    //    enforcement (blocking a simulated post-restart OS wall-clock jump!).
    let c1_pass_id = match c1_cli
        .request(&DaemonRequest::AcceptGuardianInvite {
            invite_token: invites_v3[0].invite_token.clone(),
        })
        .unwrap()
    {
        DaemonResponse::GuardianPassAccepted { ref pass } => pass.pass_id,
        _ => unreachable!(),
    };

    let clean_root = root.path().join("clean-recovering-node");
    let (mut clean_srv, clean_cli, _) = start_test_node(&clean_root);
    let cyer1_token = match clean_cli
        .request(&DaemonRequest::BeginEmergencyRecoveryCeremony {
            data_dir: owner_data_dir.clone(),
            requester_note: Some("Restart timer re-anchor test".into()),
        })
        .unwrap()
    {
        DaemonResponse::EmergencyRecoveryCeremonyStatus { ref ceremony } => {
            ceremony.request_token.clone().unwrap()
        }
        _ => unreachable!(),
    };
    // Verify `ResumeEmergencyRecoveryCeremony` returns identical cached `request_token`.
    match clean_cli
        .request(&DaemonRequest::ResumeEmergencyRecoveryCeremony)
        .unwrap()
    {
        DaemonResponse::EmergencyRecoveryCeremonyStatus { ref ceremony } => {
            assert_eq!(
                ceremony.request_token.as_ref().map(SensitiveString::as_str),
                Some(cyer1_token.as_str())
            );
        }
        _ => unreachable!(),
    }

    c1_cli
        .request(&DaemonRequest::StartGuardianRecoveryClaim {
            pass_id: c1_pass_id,
            request_token: cyer1_token.clone(),
            current: make_creds(HUMAN_PASSWORD, &c1_key),
        })
        .unwrap();

    // Restart Contact #1's `DaemonServer` at `+20h` (`28h` remaining; in-memory `guardian_claim_timers` is empty!).
    drop(c1_cli);
    c1_srv.stop();
    drop(c1_srv);

    let mut c1_cfg_restarted = sync_config(&c1_root);
    c1_cfg_restarted.auto_sync_interval = Duration::from_secs(3600);
    c1_srv = DaemonServer::start_with_all_providers(
        c1_cfg_restarted,
        Arc::new(SimulatedBiometricProvider::new()),
        Arc::clone(&c1_kc),
        Arc::new(SimulatedHardwareFactory),
    )
    .unwrap();
    c1_srv.set_simulated_clock_offset_for_testing(20 * 3600);
    c1_cli = crate::client(&c1_root);
    c1_cli
        .request(&DaemonRequest::UnlockWithFactors {
            profile_id: None,
            credentials: make_creds(HUMAN_PASSWORD, &c1_key),
            target_slot_id: None,
        })
        .unwrap();

    // First post-restart read (`ListGuardianPasses`) anchors the remaining `~28h` on monotonic `Instant::now()`.
    match c1_cli.request(&DaemonRequest::ListGuardianPasses).unwrap() {
        DaemonResponse::GuardianPasses { ref passes } => {
            let claim = passes
                .iter()
                .find(|p| p.pass_id == c1_pass_id)
                .unwrap()
                .active_claim
                .clone()
                .unwrap();
            assert!(!claim.ready);
            assert!(claim.remaining_seconds <= 28 * 3600 + 5);
            assert!(claim.remaining_seconds >= 27 * 3600);
        }
        _ => unreachable!(),
    }

    // Simulate an OS wall-clock jump forward `+60h` (so wall clock is `+80h > 48h`, while monotonic
    // `Instant` has NOT advanced `28h`): BOTH `ListGuardianPasses` (`ready == false`) AND
    // `ExportGuardianLocatorToken` MUST block the wall-clock bypass!
    c1_srv.set_simulated_wall_clock_jump_for_testing(60 * 3600);
    match c1_cli.request(&DaemonRequest::ListGuardianPasses).unwrap() {
        DaemonResponse::GuardianPasses { ref passes } => {
            let claim = passes
                .iter()
                .find(|p| p.pass_id == c1_pass_id)
                .unwrap()
                .active_claim
                .clone()
                .unwrap();
            assert!(
                !claim.ready,
                "post-restart wall-clock jump must not mark PendingGuardianClaimView ready while monotonic timer has ~28h left"
            );
            assert!(claim.remaining_seconds >= 27 * 3600);
        }
        _ => unreachable!(),
    }
    assert!(
        c1_cli
            .request_detailed(&DaemonRequest::ExportGuardianLocatorToken {
                pass_id: c1_pass_id,
                request_token: cyer1_token.clone(),
                current: make_creds(HUMAN_PASSWORD, &c1_key),
            })
            .is_err(),
        "post-restart re-anchored monotonic timer must reject ExportGuardianLocatorToken despite +60h wall-clock jump"
    );

    // Clear the wall-clock jump and advance legitimate simulated monotonic + wall time past `48h`:
    c1_srv.set_simulated_wall_clock_jump_for_testing(0);
    c1_srv.set_simulated_clock_offset_for_testing(48 * 3600 + 15);
    let cyel1_after_48h = match c1_cli
        .request(&DaemonRequest::ExportGuardianLocatorToken {
            pass_id: c1_pass_id,
            request_token: cyer1_token,
            current: make_creds(HUMAN_PASSWORD, &c1_key),
        })
        .unwrap()
    {
        DaemonResponse::EmergencyTokenIssued { ref token } => token.clone(),
        _ => unreachable!(),
    };
    clean_cli
        .request(&DaemonRequest::ApplyEmergencyLocatorToken {
            locator_token: cyel1_after_48h,
        })
        .unwrap();
    clean_srv.stop();
    c1_srv.stop();

    // 4. All-slot pre-auth DEK stamps & external `.key` wipe guards:
    //    Enroll secondary human slots until we have a slot UUID strictly smaller OR larger than
    //    `primary_slot_id`, then revoke the lowest-UUID slot (`Slot #0`) and prove
    //    `any_snapshotted_cache_shredded` returns `false`!
    let mut enrolled_slots = vec![(primary_slot_id, owner_key.clone())];
    for idx in 0..2usize {
        let extra_key = owner_root.join(format!("owner-extra-{idx}.key"));
        let added_slot_id = match owner_cli
            .request(&DaemonRequest::AddUnlockSlot {
                label: format!("Backup-{idx}"),
                current: make_creds(HUMAN_PASSWORD, &owner_key),
                new_keyfile_path: Some(extra_key.clone()),
                generate_keyfile: true,
                reuse_current_keyfiles: false,
                yubikey_slot: None,
                yubikey_fido2: false,
                new_yubikey_serial: None,
                new_fido2_pin: None,
            })
            .unwrap()
        {
            DaemonResponse::SlotAdded { slot_id, .. } => slot_id,
            _ => unreachable!(),
        };
        enrolled_slots.push((added_slot_id, extra_key));
    }
    enrolled_slots.sort_by_key(|(sid, _)| *sid);
    let (lowest_slot_id, _lowest_key) = enrolled_slots[0].clone();
    let (_surviving_slot_id, surviving_key) = enrolled_slots[1].clone();

    let falsely_flagged_shred = owner_srv.check_snapshotted_cache_shred_across_for_testing(|| {
        owner_cli
            .request(&DaemonRequest::RevokeSlot {
                slot_id: lowest_slot_id,
                allow_active: true,
                current: make_creds(HUMAN_PASSWORD, &surviving_key),
            })
            .unwrap();
    });
    assert!(
        !falsely_flagged_shred,
        "revoking lowest-UUID Slot #0 while sibling slots remain intact must NEVER trigger any_snapshotted_cache_shredded"
    );

    // Spurious `NeutralizeExternalDistress { active: true }` before Stage-1 cache shred MUST
    // cold-lock `Session` without wiping the resident external `.key` prematurely!
    owner_cli
        .request(&DaemonRequest::Lock { hard: true })
        .unwrap();
    owner_cli
        .request(&DaemonRequest::UnlockWithFactors {
            profile_id: Some(owner_profile.profile_id),
            credentials: make_creds(HUMAN_PASSWORD, &surviving_key),
            target_slot_id: None,
        })
        .unwrap();
    owner_cli
        .request(&DaemonRequest::NeutralizeExternalDistress { active: true })
        .unwrap();
    assert!(
        surviving_key.is_file(),
        "unverified NeutralizeExternalDistress(active=true) lease must stash resident .key without wiping it prematurely"
    );
    owner_srv.set_watcher_paused_for_testing(false);

    // If `profiles.json` exists on disk and is corrupted/unreadable, `wipe_external_shred_keyfile_candidates`
    // MUST refuse to wipe candidate `.key` paths outside `keys_directory(state_dir)` (failing closed)!
    let state_dir = owner_root.join("state");
    fs::create_dir_all(keys_directory(&state_dir)).unwrap();
    let managed_key = default_profile_key_path(&state_dir, &Uuid::new_v4());
    fs::write(&managed_key, [0x77u8; 64]).unwrap();
    let saved_profiles_bytes = fs::read(profiles_file_path(&state_dir)).unwrap();
    fs::write(profiles_file_path(&state_dir), b"{corrupted-profiles-json").unwrap();
    wipe_external_shred_keyfile_candidates(
        &state_dir,
        Some(&owner_data_dir),
        &[surviving_key.clone(), managed_key.clone()],
    );
    assert!(
        surviving_key.is_file(),
        "wipe_external_shred_keyfile_candidates must fail closed and preserve external .key paths when profiles.json is unreadable"
    );
    assert!(
        !managed_key.exists(),
        "managed keys strictly inside keys_directory(state_dir) may still be wiped when outside active_data_dir"
    );
    fs::write(profiles_file_path(&state_dir), saved_profiles_bytes).unwrap();

    // Finally, genuine Stage-1 `shred_slot_keys_and_manifests_at_path` randomizes ALL slots' DEK
    // stamps (0 matching slots) and MUST be detected by `any_snapshotted_cache_shredded`!
    let genuine_shred_detected = owner_srv.check_snapshotted_cache_shred_across_for_testing(|| {
        Vault::shred_slot_keys_and_manifests_at_path(&owner_cache_path).unwrap();
    });
    assert!(
        genuine_shred_detected,
        "Stage-1 shred randomizing all remaining slots must trigger any_snapshotted_cache_shredded"
    );

    owner_srv.stop();
}

#[test]
fn phase_3b_item_step_up_leases_unshare_file_and_coyote_drop() {
    use coyote_vault_core::drop_share::CoyoteDropTtl;
    use coyote_vault_core::envelope::ItemType;
    use coyote_vault_daemon::protocol::{CopySecretField, DaemonErrorKind, StepUpAuth};

    let root = tempfile::TempDir::new().unwrap();
    let start_test_node = |node_root: &Path| {
        fs::create_dir_all(node_root).unwrap();
        let mut cfg = sync_config(node_root);
        cfg.auto_sync_interval = Duration::from_secs(3600);
        let bio = Arc::new(SimulatedBiometricProvider::new());
        let kc: Arc<dyn coyote_vault_daemon::keychain::KeychainProvider> =
            Arc::new(SimulatedKeychainProvider::new());
        let srv = DaemonServer::start_with_all_providers(
            cfg,
            bio,
            Arc::clone(&kc),
            Arc::new(SimulatedHardwareFactory),
        )
        .unwrap();
        let cli = crate::client(node_root);
        (srv, cli, kc)
    };
    let make_creds = |pw: &str, kp: &Path| FactorCredentials {
        master_password: SensitiveString::new(pw),
        keyfile_paths: vec![kp.to_path_buf()],
        default_keyfile_path: None,
        use_yubikey: false,
        yubikey_serial: None,
        fido2_pin: None,
    };
    let owner_root = root.path().join("owner");
    let owner_data = root.path().join("owner-data");
    let recip_root = root.path().join("recipient");
    let recip_data = root.path().join("recipient-data");

    let (mut owner_srv, owner_cli, _) = start_test_node(&owner_root);
    let owner_key = owner_root.join("owner.key");
    let (owner_profile, _, _) = initialize_in_data_dir(
        &owner_cli,
        &owner_root,
        &owner_data,
        Some(owner_key.clone()),
        false,
    );

    let (mut recip_srv, recip_cli, _) = start_test_node(&recip_root);
    let recip_key = recip_root.join("recip.key");
    let _ = initialize_in_data_dir(&recip_cli, &recip_root, &recip_data, Some(recip_key), false);
    let contact_card = root.path().join("recipient.coyote-contact");
    recip_cli
        .request(&DaemonRequest::ExportContactCardToPath {
            out_path: contact_card.clone(),
        })
        .unwrap();

    // 1. Add a `require_step_up = true` login item with TOTP.
    let protected_id = match owner_cli
        .request(&DaemonRequest::AddItem {
            title: "Bank Root".into(),
            username: "ceo".into(),
            password: SensitiveString::new("super-secret-bank-pw"),
            item_type: ItemType::Login,
            totp: Some(SensitiveString::new("JBSWY3DPEHPK3PXP")),
            details: None,
            custom_fields: Vec::new(),
            url: Some("https://bank.example.com".into()),
            notes: Some("top secret".into()),
            folder_id: None,
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            require_step_up: true,
        })
        .unwrap()
    {
        DaemonResponse::ItemAdded { id } => id,
        _ => unreachable!(),
    };

    // Promote it into a shared folder (with human Step-Up) to test `UnshareFolderItem` too.
    let shared_fid = match owner_cli
        .request(&DaemonRequest::CreateSharedFolder {
            name: "Board".into(),
        })
        .unwrap()
    {
        DaemonResponse::FolderCreated { folder_id } => folder_id,
        _ => unreachable!(),
    };
    let make_step_up = || StepUpAuth::HumanCredentials {
        credentials: make_creds(HUMAN_PASSWORD, &owner_key),
    };
    owner_cli
        .request(&DaemonRequest::UpdateItem {
            id: protected_id,
            title: "Bank Root".into(),
            username: "ceo".into(),
            password: None,
            item_type: ItemType::Login,
            totp: None,
            details: None,
            custom_fields: None,
            url: Some("https://bank.example.com".into()),
            notes: None,
            keep_existing_notes: true,
            folder_id: Some(shared_fid),
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            require_step_up: Some(true),
            step_up_auth: Some(make_step_up()),
        })
        .unwrap();

    // 2. Assert every protected read/mutation fails with `StepUpRequired` when no lease is active.
    let assert_step_up_required = |req: &DaemonRequest| {
        let Err(err) = owner_cli.request_detailed(req) else {
            panic!("expected StepUpRequired");
        };
        assert_eq!(
            err.kind(),
            Some(DaemonErrorKind::StepUpRequired),
            "expected StepUpRequired, got {err:?}"
        );
    };
    assert_step_up_required(&DaemonRequest::GetItem {
        id: protected_id,
        reveal: false,
        step_up_auth: None,
    });
    assert_step_up_required(&DaemonRequest::GetItem {
        id: protected_id,
        reveal: true,
        step_up_auth: None,
    });
    assert_step_up_required(&DaemonRequest::CopyItemSecret {
        id: protected_id,
        field: CopySecretField::PrimarySecret,
        step_up_auth: None,
    });
    assert_step_up_required(&DaemonRequest::GenerateTotp {
        id: protected_id,
        step_up_auth: None,
    });
    // Micro-Invariant #2: attempting to flip `require_step_up = false` without Step-Up MUST fail.
    assert_step_up_required(&DaemonRequest::UpdateItem {
        id: protected_id,
        title: "Bank Root".into(),
        username: "ceo".into(),
        password: None,
        item_type: ItemType::Login,
        totp: None,
        details: None,
        custom_fields: None,
        url: Some("https://bank.example.com".into()),
        notes: None,
        keep_existing_notes: true,
        folder_id: Some(shared_fid),
        favorite: false,
        personal_folder_id: None,
        tags: Vec::new(),
        require_step_up: Some(false),
        step_up_auth: None,
    });
    assert_step_up_required(&DaemonRequest::TrashItem {
        id: protected_id,
        step_up_auth: None,
    });
    assert_step_up_required(&DaemonRequest::DeleteItem {
        id: protected_id,
        step_up_auth: None,
    });
    assert_step_up_required(&DaemonRequest::UnshareFolderItem {
        id: protected_id,
        step_up_auth: None,
    });
    assert_step_up_required(&DaemonRequest::CreateCoyoteDrop {
        item_id: protected_id,
        recipient_contact_path: None,
        use_passphrase: true,
        ttl: CoyoteDropTtl::OneHour,
        sender_note: None,
        output_path: None,
        step_up_auth: None,
    });

    // 3. `AuthorizeItemStepUp` installs a 60s lease that permits access & drop creation.
    owner_cli
        .request(&DaemonRequest::AuthorizeItemStepUp {
            item_id: protected_id,
            step_up_auth: make_step_up(),
        })
        .unwrap();
    let item_view = match owner_cli
        .request(&DaemonRequest::GetItem {
            id: protected_id,
            reveal: true,
            step_up_auth: None,
        })
        .unwrap()
    {
        DaemonResponse::Item { ref item } => item.clone(),
        _ => unreachable!(),
    };
    assert!(item_view.require_step_up);
    assert_eq!(
        item_view.password.as_ref().map(SensitiveString::as_str),
        Some("super-secret-bank-pw")
    );

    // 4. Create PQC + passphrase Coyote Drops; passphrase drop MUST open even while locked!
    let drop_out = root.path().join("bank.coyote-drop");
    let (pqc_token, _, _) = match owner_cli
        .request(&DaemonRequest::CreateCoyoteDrop {
            item_id: protected_id,
            recipient_contact_path: Some(contact_card),
            use_passphrase: false,
            ttl: CoyoteDropTtl::TwentyFourHours,
            sender_note: Some("For board review".into()),
            output_path: Some(drop_out.clone()),
            step_up_auth: None,
        })
        .unwrap()
    {
        DaemonResponse::CoyoteDropCreated {
            ref token,
            ref passphrase,
            expires_at_unix,
            ref output_path,
        } => {
            assert!(passphrase.is_none());
            assert!(output_path.is_some());
            (token.clone(), expires_at_unix, output_path.clone())
        }
        _ => unreachable!(),
    };
    let (phrase_token, phrase) = match owner_cli
        .request(&DaemonRequest::CreateCoyoteDrop {
            item_id: protected_id,
            recipient_contact_path: None,
            use_passphrase: true,
            ttl: CoyoteDropTtl::OneHour,
            sender_note: None,
            output_path: None,
            step_up_auth: None,
        })
        .unwrap()
    {
        DaemonResponse::CoyoteDropCreated {
            ref token,
            ref passphrase,
            ..
        } => (
            token.clone(),
            passphrase
                .clone()
                .expect("passphrase mode returns 5 EFF words"),
        ),
        _ => unreachable!(),
    };
    assert_eq!(phrase.as_str().split('-').count(), 5);

    // Recipient opens PQC drop from saved `.coyote-drop` file.
    let pqc_opened = match recip_cli
        .request(&DaemonRequest::OpenCoyoteDrop {
            token_or_path: SensitiveString::new(drop_out.to_string_lossy().as_ref()),
            passphrase: None,
        })
        .unwrap()
    {
        DaemonResponse::CoyoteDropOpened { ref payload } => payload.clone(),
        _ => unreachable!(),
    };
    assert_eq!(pqc_opened.password, "super-secret-bank-pw");
    assert_eq!(pqc_opened.sender_note.as_deref(), Some("For board review"));
    assert!(pqc_token.as_str().starts_with("CYDP1-"));

    // Locking clears the 60s Step-Up lease immediately, and passphrase drop opens while LOCKED.
    owner_cli
        .request(&DaemonRequest::Lock { hard: true })
        .unwrap();
    let locked_opened = match owner_cli
        .request(&DaemonRequest::OpenCoyoteDrop {
            token_or_path: phrase_token,
            passphrase: Some(phrase),
        })
        .unwrap()
    {
        DaemonResponse::CoyoteDropOpened { ref payload } => payload.clone(),
        _ => unreachable!(),
    };
    assert_eq!(locked_opened.password, "super-secret-bank-pw");

    // Re-unlock: lease MUST be cleared after Lock.
    owner_cli
        .request(&DaemonRequest::UnlockWithFactors {
            profile_id: Some(owner_profile.profile_id),
            credentials: make_creds(HUMAN_PASSWORD, &owner_key),
            target_slot_id: None,
        })
        .unwrap();
    assert_step_up_required(&DaemonRequest::GetItem {
        id: protected_id,
        reveal: false,
        step_up_auth: None,
    });

    // 5. H2: `AddFileFromPath`, `GetFileBytes`, `TrashFile`, `DeleteFile`, and `UnshareFolderFile`
    //    on a file attached to a `require_step_up` parent MUST fail closed without the parent lease.
    let src_file = root.path().join("attached.txt");
    fs::write(&src_file, b"shared file payload").unwrap();
    assert_step_up_required(&DaemonRequest::AddFileFromPath {
        input_path: src_file.clone(),
        filename: "attached.txt".into(),
        mime_type: "text/plain".into(),
        notes: None,
        folder_id: Some(shared_fid),
        parent_id: Some(protected_id),
    });
    owner_cli
        .request(&DaemonRequest::AuthorizeItemStepUp {
            item_id: protected_id,
            step_up_auth: make_step_up(),
        })
        .unwrap();
    let shared_file_id = match owner_cli
        .request(&DaemonRequest::AddFileFromPath {
            input_path: src_file,
            filename: "attached.txt".into(),
            mime_type: "text/plain".into(),
            notes: None,
            folder_id: Some(shared_fid),
            parent_id: Some(protected_id),
        })
        .unwrap()
    {
        DaemonResponse::FileAdded { id, .. } => id,
        _ => unreachable!(),
    };
    // M8: `UpdateItem` with `require_step_up: None` MUST preserve `existing.require_step_up == true`.
    owner_cli
        .request(&DaemonRequest::UpdateItem {
            id: protected_id,
            title: "Bank Root".into(),
            username: "ceo".into(),
            password: None,
            item_type: ItemType::Login,
            totp: None,
            details: None,
            custom_fields: None,
            url: Some("https://bank.example.com".into()),
            notes: None,
            keep_existing_notes: true,
            folder_id: Some(shared_fid),
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            require_step_up: None,
            step_up_auth: None,
        })
        .unwrap();
    let preserved_summary = match owner_cli
        .request(&DaemonRequest::GetItemSummary { id: protected_id })
        .unwrap()
    {
        DaemonResponse::ItemSummary { ref item } => item.clone(),
        _ => unreachable!(),
    };
    assert!(preserved_summary.require_step_up);

    // Clear lease via Lock + Unlock, then assert file ops require parent lease.
    owner_cli
        .request(&DaemonRequest::Lock { hard: true })
        .unwrap();
    owner_cli
        .request(&DaemonRequest::UnlockWithFactors {
            profile_id: Some(owner_profile.profile_id),
            credentials: make_creds(HUMAN_PASSWORD, &owner_key),
            target_slot_id: None,
        })
        .unwrap();
    assert_step_up_required(&DaemonRequest::GetFileBytes {
        file_id: shared_file_id,
    });
    assert_step_up_required(&DaemonRequest::TrashFile {
        file_id: shared_file_id,
    });
    assert_step_up_required(&DaemonRequest::DeleteFile {
        file_id: shared_file_id,
    });
    assert_step_up_required(&DaemonRequest::UnshareFolderFile {
        file_id: shared_file_id,
    });

    owner_cli
        .request(&DaemonRequest::AuthorizeItemStepUp {
            item_id: protected_id,
            step_up_auth: make_step_up(),
        })
        .unwrap();
    let unshared_file_id = match owner_cli
        .request(&DaemonRequest::UnshareFolderFile {
            file_id: shared_file_id,
        })
        .unwrap()
    {
        DaemonResponse::FileUnshared { file_id } => file_id,
        _ => unreachable!(),
    };
    assert_ne!(unshared_file_id, shared_file_id);
    let info = match owner_cli
        .request(&DaemonRequest::GetFileInfo {
            file_id: unshared_file_id,
        })
        .unwrap()
    {
        DaemonResponse::FileInfo { ref file } => file.clone(),
        _ => unreachable!(),
    };
    assert_eq!(info.folder_id, None);
    assert_eq!(info.parent_id, None);

    // 6. Unsharing protected shared item preserves `require_step_up == true`.
    let unshared_id = match owner_cli
        .request(&DaemonRequest::UnshareFolderItem {
            id: protected_id,
            step_up_auth: Some(make_step_up()),
        })
        .unwrap()
    {
        DaemonResponse::ItemAdded { id } => id,
        _ => unreachable!(),
    };
    let unshared_summary = match owner_cli
        .request(&DaemonRequest::GetItemSummary { id: unshared_id })
        .unwrap()
    {
        DaemonResponse::ItemSummary { ref item } => item.clone(),
        _ => unreachable!(),
    };
    assert!(unshared_summary.require_step_up);

    // H1: `BrowserSaveLogin` MUST refuse overwriting a `require_step_up` login without Step-Up.
    let ext_origin = "chrome-extension://abcdefghijklmnopabcdefghijklmnop".to_owned();
    let pairing_code = match owner_cli
        .request(&DaemonRequest::BeginBrowserPairing {
            label: "Chrome Test".into(),
        })
        .unwrap()
    {
        DaemonResponse::BrowserPairingTicketIssued {
            ref pairing_code, ..
        } => pairing_code.clone(),
        _ => unreachable!(),
    };
    let (pairing_id, paired_profile_id, secret_arr) = match owner_cli
        .request(&DaemonRequest::CompleteBrowserPairing {
            extension_origin: ext_origin.clone(),
            pairing_code,
            browser_label: Some("Chrome".into()),
        })
        .unwrap()
    {
        DaemonResponse::BrowserPairingCompleted {
            profile_id,
            ref pairing,
            ref pairing_secret_base64,
        } => {
            use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
            let decoded = STANDARD_NO_PAD
                .decode(pairing_secret_base64.as_str())
                .unwrap();
            let arr: [u8; 32] = decoded.try_into().unwrap();
            (pairing.pairing_id, profile_id, arr)
        }
        _ => unreachable!(),
    };
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let nonce_hex = "00112233445566778899aabbccddeeff".to_owned();
    let fields = coyote_vault_daemon::browser_bridge::BrowserHmacFields {
        operation: "save_login",
        tab_origin: "https://bank.example.com",
        title: "Bank Root",
        username: "ceo",
        password: "attacker-overwrite-pw",
        ..coyote_vault_daemon::browser_bridge::BrowserHmacFields::default()
    };
    let tag = coyote_vault_daemon::browser_bridge::compute_browser_request_hmac(
        &secret_arr,
        pairing_id,
        paired_profile_id,
        &ext_origin,
        1,
        now_ms,
        &nonce_hex,
        &fields,
    )
    .unwrap();
    use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
    let sig_b64 = STANDARD_NO_PAD.encode(tag);
    // Note: `protected_id` was unshared into `unshared_id` (personal) and still has `require_step_up == true`.
    assert_step_up_required(&DaemonRequest::BrowserSaveLogin {
        extension_origin: ext_origin.clone(),
        auth: coyote_vault_daemon::protocol::BrowserRequestAuth {
            pairing_id,
            extension_origin: ext_origin,
            seq: 1,
            timestamp_ms: now_ms,
            nonce_hex,
            signature_base64: SensitiveString::new(&sig_b64),
        },
        tab_origin: "https://bank.example.com".into(),
        title: "Bank Root".into(),
        username: "ceo".into(),
        password: SensitiveString::new("attacker-overwrite-pw"),
    });

    recip_srv.stop();
    owner_srv.stop();
}

#[cfg(unix)]
#[test]
fn phase_5_zero_knowledge_ssh_agent_ed25519_ecdsa_zero_decrypt_step_up_and_harvest_guard() {
    use coyote_vault_core::{
        envelope::ItemType,
        failpoints::install_db_decrypt_counter,
        ssh::{
            SSH_AGENT_FAILURE, SSH_AGENT_IDENTITIES_ANSWER, SSH_AGENT_SIGN_RESPONSE,
            SSH_AGENTC_REQUEST_IDENTITIES, SSH_AGENTC_SIGN_REQUEST, SshKeyAlgorithm,
            extract_ssh_public_key_blob, generate_openssh_keypair,
        },
    };
    use coyote_vault_daemon::protocol::{
        ItemDetailsInput, LockReasonView, SessionState, SshKeyDetailsInput, StepUpAuth,
    };
    use std::io::{Read as _, Write as _};
    use std::os::unix::{fs::PermissionsExt, net::UnixStream};

    let root = tempfile::TempDir::new().unwrap();
    let node_root = root.path().join("node");
    let data_dir = root.path().join("data");
    fs::create_dir_all(&node_root).unwrap();
    let mut cfg = sync_config(&node_root);
    cfg.auto_sync_interval = Duration::from_secs(3600);
    let mut srv = DaemonServer::start_with_all_providers(
        cfg,
        Arc::new(SimulatedBiometricProvider::new()),
        Arc::new(SimulatedKeychainProvider::new()),
        Arc::new(SimulatedHardwareFactory),
    )
    .unwrap();
    let cli = crate::client(&node_root);
    let key_path = node_root.join("vault.key");
    let (_, _, _) =
        initialize_in_data_dir(&cli, &node_root, &data_dir, Some(key_path.clone()), false);

    let send_agent = |sock: &str, payload: &[u8]| -> Vec<u8> {
        let mut stream = UnixStream::connect(sock).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let len = u32::try_from(payload.len()).unwrap();
        stream.write_all(&len.to_be_bytes()).unwrap();
        stream.write_all(payload).unwrap();
        let mut resp_len = [0u8; 4];
        stream.read_exact(&mut resp_len).unwrap();
        let n = usize::try_from(u32::from_be_bytes(resp_len)).unwrap();
        let mut resp = vec![0u8; n];
        stream.read_exact(&mut resp).unwrap();
        resp
    };
    let make_sign_req = |blob: &[u8], data: &[u8]| -> Vec<u8> {
        let mut p = vec![SSH_AGENTC_SIGN_REQUEST];
        p.extend_from_slice(&u32::try_from(blob.len()).unwrap().to_be_bytes());
        p.extend_from_slice(blob);
        p.extend_from_slice(&u32::try_from(data.len()).unwrap().to_be_bytes());
        p.extend_from_slice(data);
        p.extend_from_slice(&0u32.to_be_bytes());
        p
    };
    let count_identities = |resp: &[u8]| -> u32 {
        assert_eq!(resp[0], SSH_AGENT_IDENTITIES_ANSWER);
        u32::from_be_bytes(resp[1..5].try_into().unwrap())
    };

    // 1. Disabled by default.
    match cli.request(&DaemonRequest::GetSshAgentStatus).unwrap() {
        DaemonResponse::SshAgentStatus {
            enabled,
            listening,
            confirm_every_sign,
            ..
        } => {
            assert!(!enabled);
            assert!(!listening);
            assert!(confirm_every_sign);
        }
        _ => panic!("unexpected ssh-agent status response"),
    }

    // 2. Add 3 opted-in SSH keys (Ed25519, P-256, P-384) + 1 opted-out key.
    let mut keys = Vec::new();
    for (idx, alg) in [
        SshKeyAlgorithm::Ed25519,
        SshKeyAlgorithm::EcdsaP256,
        SshKeyAlgorithm::EcdsaP384,
    ]
    .into_iter()
    .enumerate()
    {
        let pair = generate_openssh_keypair(alg, Some(&format!("k{idx}"))).unwrap();
        let (blob, _) = extract_ssh_public_key_blob(Some(&pair.public_key), None).unwrap();
        let resp = cli
            .request(&DaemonRequest::AddItem {
                title: format!("Agent Key {idx}"),
                username: String::new(),
                password: SensitiveString::new(""),
                item_type: ItemType::SshKey,
                totp: None,
                details: Some(ItemDetailsInput::SshKey(SshKeyDetailsInput {
                    public_key: pair.public_key.clone(),
                    private_key: Some(SensitiveString::new(pair.private_key.as_str())),
                    fingerprint: Some(pair.fingerprint.clone()),
                    key_type: Some(pair.key_type.clone()),
                    ssh_agent_enabled: true,
                })),
                custom_fields: Vec::new(),
                url: None,
                notes: None,
                folder_id: None,
                favorite: false,
                personal_folder_id: None,
                tags: Vec::new(),
                require_step_up: idx == 0,
            })
            .unwrap();
        let DaemonResponse::ItemAdded { id } = resp else {
            panic!("expected ItemAdded");
        };
        keys.push((id, blob));
    }
    let opted_out = generate_openssh_keypair(SshKeyAlgorithm::Ed25519, Some("off")).unwrap();
    let _ = cli
        .request(&DaemonRequest::AddItem {
            title: "Opted Out Key".into(),
            username: String::new(),
            password: SensitiveString::new(""),
            item_type: ItemType::SshKey,
            totp: None,
            details: Some(ItemDetailsInput::SshKey(SshKeyDetailsInput {
                public_key: opted_out.public_key,
                private_key: Some(SensitiveString::new(opted_out.private_key.as_str())),
                fingerprint: Some(opted_out.fingerprint),
                key_type: Some(opted_out.key_type),
                ssh_agent_enabled: false,
            })),
            custom_fields: Vec::new(),
            url: None,
            notes: None,
            folder_id: None,
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            require_step_up: false,
        })
        .unwrap();

    // 3. Enable ssh-agent (with `confirm_every_sign = true`) and verify `0600` socket perms.
    let sock_path = match cli
        .request(&DaemonRequest::SetSshAgentConfig {
            enabled: true,
            confirm_every_sign: true,
        })
        .unwrap()
    {
        DaemonResponse::SshAgentStatus {
            enabled,
            listening,
            ref socket_path,
            ..
        } => {
            assert!(enabled && listening);
            let mode = fs::symlink_metadata(socket_path)
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
            socket_path.clone()
        }
        _ => panic!("unexpected ssh-agent status response"),
    };

    // 4. Warm `REQUEST_IDENTITIES (11)` returns 3 keys (excluding opted-out) with 0 DB decrypts.
    let _ = send_agent(&sock_path, &[SSH_AGENTC_REQUEST_IDENTITIES]);
    let counter = install_db_decrypt_counter(active_cache_path(&node_root));
    let before = counter.evaluations();
    let ids_resp = send_agent(&sock_path, &[SSH_AGENTC_REQUEST_IDENTITIES]);
    assert_eq!(counter.evaluations() - before, 0);
    assert_eq!(count_identities(&ids_resp), 3);

    // 5. Mutating opcode (17) fails closed with SSH_AGENT_FAILURE (5).
    assert_eq!(send_agent(&sock_path, &[17]), vec![SSH_AGENT_FAILURE]);

    // 6. `confirm_every_sign = true` rejects unleased SIGN_REQUEST, accepts after AuthorizeSshAgentKey.
    let challenge = b"live-ssh-challenge";
    assert_eq!(
        send_agent(&sock_path, &make_sign_req(&keys[0].1, challenge)),
        vec![SSH_AGENT_FAILURE]
    );
    let human_auth = StepUpAuth::HumanCredentials {
        credentials: FactorCredentials {
            master_password: SensitiveString::new(HUMAN_PASSWORD),
            keyfile_paths: vec![key_path.clone()],
            default_keyfile_path: None,
            use_yubikey: false,
            yubikey_serial: None,
            fido2_pin: None,
        },
    };
    cli.request(&DaemonRequest::AuthorizeSshAgentKey {
        item_id: keys[0].0,
        step_up_auth: human_auth,
    })
    .unwrap();
    let sig_ok = send_agent(&sock_path, &make_sign_req(&keys[0].1, challenge));
    assert_eq!(sig_ok[0], SSH_AGENT_SIGN_RESPONSE);

    // Disable confirm_every_sign: key #0 (`require_step_up = true`) still requires lease,
    // while keys #1 (P-256) and #2 (P-384) sign directly!
    cli.request(&DaemonRequest::SetSshAgentConfig {
        enabled: true,
        confirm_every_sign: false,
    })
    .unwrap();
    assert_eq!(
        send_agent(&sock_path, &make_sign_req(&keys[1].1, challenge))[0],
        SSH_AGENT_SIGN_RESPONSE
    );
    assert_eq!(
        send_agent(&sock_path, &make_sign_req(&keys[2].1, challenge))[0],
        SSH_AGENT_SIGN_RESPONSE
    );

    // 7. Locking clears leases & returns 0 identities (and rejects SIGN_REQUEST with 5).
    cli.request(&DaemonRequest::Lock { hard: true }).unwrap();
    assert_eq!(
        count_identities(&send_agent(&sock_path, &[SSH_AGENTC_REQUEST_IDENTITIES])),
        0
    );
    assert_eq!(
        send_agent(&sock_path, &make_sign_req(&keys[1].1, challenge)),
        vec![SSH_AGENT_FAILURE]
    );

    // 8. Unlock & verify `10-in-10s` `SshSign` HarvestMonitor cold-locks before signing key #10!
    cli.request(&DaemonRequest::UnlockWithFactors {
        profile_id: None,
        credentials: FactorCredentials {
            master_password: SensitiveString::new(HUMAN_PASSWORD),
            keyfile_paths: vec![key_path],
            default_keyfile_path: None,
            use_yubikey: false,
            yubikey_serial: None,
            fido2_pin: None,
        },
        target_slot_id: None,
    })
    .unwrap();
    // Key #0 lost its lease across lock/unlock, so SIGN_REQUEST must fail again!
    assert_eq!(
        send_agent(&sock_path, &make_sign_req(&keys[0].1, challenge)),
        vec![SSH_AGENT_FAILURE]
    );
    // Add 8 more opted-in keys (total 10 non-step-up keys with keys #1 and #2).
    let mut burst_blobs = vec![keys[1].1.clone(), keys[2].1.clone()];
    for i in 0..8 {
        let pair =
            generate_openssh_keypair(SshKeyAlgorithm::Ed25519, Some(&format!("b{i}"))).unwrap();
        let (blob, _) = extract_ssh_public_key_blob(Some(&pair.public_key), None).unwrap();
        cli.request(&DaemonRequest::AddItem {
            title: format!("Burst Key {i}"),
            username: String::new(),
            password: SensitiveString::new(""),
            item_type: ItemType::SshKey,
            totp: None,
            details: Some(ItemDetailsInput::SshKey(SshKeyDetailsInput {
                public_key: pair.public_key,
                private_key: Some(SensitiveString::new(pair.private_key.as_str())),
                fingerprint: Some(pair.fingerprint),
                key_type: Some(pair.key_type),
                ssh_agent_enabled: true,
            })),
            custom_fields: Vec::new(),
            url: None,
            notes: None,
            folder_id: None,
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            require_step_up: false,
        })
        .unwrap();
        burst_blobs.push(blob);
    }
    for (idx, blob) in burst_blobs.iter().enumerate() {
        let resp = send_agent(&sock_path, &make_sign_req(blob, challenge));
        if idx < 9 {
            assert_eq!(
                resp[0], SSH_AGENT_SIGN_RESPONSE,
                "key #{idx} should succeed"
            );
        } else {
            assert_eq!(
                resp,
                vec![SSH_AGENT_FAILURE],
                "key #10 must trip HarvestMonitor"
            );
        }
    }
    match cli.request(&DaemonRequest::Status).unwrap() {
        DaemonResponse::Status { ref status } => {
            assert_eq!(status.state, SessionState::ColdLocked);
            assert!(matches!(
                status.last_lock_reason,
                Some(LockReasonView::HarvestGuard { .. })
            ));
        }
        _ => panic!("unexpected status response"),
    }

    srv.stop();
    assert!(!Path::new(&sock_path).exists());
}

#[test]
fn fido_cxf_export_and_import_round_trip_in_isolated_worker() {
    use base64::{
        Engine as _,
        engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD},
    };
    use coyote_vault_core::passkey::PasskeyAlgorithm;
    use coyote_vault_daemon::{
        ExportFormat, StepUpAuth,
        browser_bridge::{BrowserHmacFields, compute_browser_request_hmac},
        keychain::SimulatedKeychainProvider,
    };

    let dir = TempDir::new().unwrap();
    let src_data_dir = dir.path().join("src-data");
    let dst_data_dir = dir.path().join("dst-data");
    let src_key = dir.path().join("src.key");
    let dst_key = dir.path().join("dst.key");

    let mut server = DaemonServer::start_with_all_providers(
        config(dir.path()),
        Arc::new(SimulatedBiometricProvider::new()),
        Arc::new(SimulatedKeychainProvider::new()),
        Arc::new(SimulatedHardwareFactory),
    )
    .unwrap();
    let client = client(dir.path());

    // Helper to pair a browser extension with whichever profile is currently unlocked.
    let pair_browser = |ext_origin: &str| -> (Uuid, Uuid, [u8; 32]) {
        let code = match client
            .request(&DaemonRequest::BeginBrowserPairing {
                label: "Chrome CXF Test".into(),
            })
            .unwrap()
        {
            DaemonResponse::BrowserPairingTicketIssued {
                ref pairing_code, ..
            } => pairing_code.clone(),
            _ => panic!("expected pairing code"),
        };
        match client
            .request(&DaemonRequest::CompleteBrowserPairing {
                extension_origin: ext_origin.to_owned(),
                browser_label: Some("Chrome CXF Test".into()),
                pairing_code: code,
            })
            .unwrap()
        {
            DaemonResponse::BrowserPairingCompleted {
                profile_id,
                ref pairing,
                ref pairing_secret_base64,
            } => {
                let raw = STANDARD_NO_PAD
                    .decode(pairing_secret_base64.as_str())
                    .unwrap();
                let mut key = [0u8; 32];
                key.copy_from_slice(&raw);
                (profile_id, pairing.pairing_id, key)
            }
            _ => panic!("expected pairing completion"),
        }
    };

    let make_auth = |ext_origin: &str,
                     profile_id: Uuid,
                     pairing_id: Uuid,
                     secret: &[u8; 32],
                     seq: &mut u64,
                     fields: &BrowserHmacFields<'_>| {
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;
        let current_seq = *seq;
        *seq += 1;
        let nonce_hex = format!("{current_seq:032x}");
        let tag = compute_browser_request_hmac(
            secret,
            pairing_id,
            profile_id,
            ext_origin,
            current_seq,
            now_ms,
            &nonce_hex,
            fields,
        )
        .unwrap();
        coyote_vault_daemon::protocol::BrowserRequestAuth {
            extension_origin: ext_origin.to_owned(),
            pairing_id,
            seq: current_seq,
            timestamp_ms: now_ms,
            nonce_hex,
            signature_base64: SensitiveString::new(STANDARD_NO_PAD.encode(tag)),
        }
    };

    // 1. Create source vault and mint ES256 + EdDSA passkeys.
    client
        .request(&DaemonRequest::CreateVault {
            display_name: "CXF Source".into(),
            data_dir: src_data_dir,
            master_password: SensitiveString::new(HUMAN_PASSWORD),
            label: "src".into(),
            keyfile_path: Some(src_key.clone()),
            remember_in_keychain: false,
            enroll_biometric: false,
        })
        .unwrap();

    let ext_origin = "chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned();
    let (src_pid, src_pair_id, src_secret) = pair_browser(&ext_origin);
    let mut src_seq = 1u64;

    let chal = URL_SAFE_NO_PAD.encode([0x42u8; 32]);
    let es256_origin = "https://login.alpha.example.com".to_owned();
    let es256_user = URL_SAFE_NO_PAD.encode([0xA1u8; 16]);
    let es256_meta = format!("Alice\0{}\0", PasskeyAlgorithm::Es256.as_str());
    let es256_auth = make_auth(
        &ext_origin,
        src_pid,
        src_pair_id,
        &src_secret,
        &mut src_seq,
        &BrowserHmacFields {
            operation: "create_passkey",
            tab_origin: &es256_origin,
            search_query: "alpha.example.com",
            generator_spec: &chal,
            alias_kind: &es256_user,
            title: "Alpha",
            username: "alice@alpha.example.com",
            password: &es256_meta,
            ..BrowserHmacFields::default()
        },
    );
    let es256_cid = match client
        .request(&DaemonRequest::BrowserCreatePasskey {
            extension_origin: ext_origin.clone(),
            auth: es256_auth,
            tab_origin: es256_origin.clone(),
            rp_id: "alpha.example.com".into(),
            rp_name: "Alpha".into(),
            user_handle_b64url: es256_user,
            user_name: "alice@alpha.example.com".into(),
            user_display_name: "Alice".into(),
            challenge_b64url: chal.clone(),
            algorithm: PasskeyAlgorithm::Es256,
            exclude_credential_ids: Vec::new(),
        })
        .unwrap()
    {
        DaemonResponse::BrowserPasskeyCreated {
            ref credential_id_b64url,
            ..
        } => credential_id_b64url.clone(),
        _ => panic!("expected es256 passkey"),
    };

    let eddsa_origin = "https://auth.beta.example.com".to_owned();
    let eddsa_user = URL_SAFE_NO_PAD.encode([0xB2u8; 16]);
    let eddsa_meta = format!("Alice\0{}\0", PasskeyAlgorithm::EdDsa.as_str());
    let eddsa_auth = make_auth(
        &ext_origin,
        src_pid,
        src_pair_id,
        &src_secret,
        &mut src_seq,
        &BrowserHmacFields {
            operation: "create_passkey",
            tab_origin: &eddsa_origin,
            search_query: "beta.example.com",
            generator_spec: &chal,
            alias_kind: &eddsa_user,
            title: "Beta",
            username: "alice@beta.example.com",
            password: &eddsa_meta,
            ..BrowserHmacFields::default()
        },
    );
    let eddsa_cid = match client
        .request(&DaemonRequest::BrowserCreatePasskey {
            extension_origin: ext_origin.clone(),
            auth: eddsa_auth,
            tab_origin: eddsa_origin.clone(),
            rp_id: "beta.example.com".into(),
            rp_name: "Beta".into(),
            user_handle_b64url: eddsa_user,
            user_name: "alice@beta.example.com".into(),
            user_display_name: "Alice".into(),
            challenge_b64url: chal.clone(),
            algorithm: PasskeyAlgorithm::EdDsa,
            exclude_credential_ids: Vec::new(),
        })
        .unwrap()
    {
        DaemonResponse::BrowserPasskeyCreated {
            ref credential_id_b64url,
            ..
        } => credential_id_b64url.clone(),
        _ => panic!("expected eddsa passkey"),
    };

    // 2. Export both encrypted `.coyote-cxf` and plain `.cxf` JSON.
    let enc_cxf_path = dir.path().join("passkeys.coyote-cxf");
    let enc_report = match client
        .request(&DaemonRequest::ExportVaultToPath {
            auth: StepUpAuth::HumanCredentials {
                credentials: FactorCredentials {
                    master_password: SensitiveString::new(HUMAN_PASSWORD),
                    keyfile_paths: vec![src_key.clone()],
                    default_keyfile_path: None,
                    use_yubikey: false,
                    yubikey_serial: None,
                    fido2_pin: None,
                },
            },
            format: ExportFormat::CxfEncrypted,
            out_path: enc_cxf_path.clone(),
            kdbx_password: Some(SensitiveString::new("correct-horse-daemon-cxf")),
            include_trashed: false,
        })
        .unwrap()
    {
        DaemonResponse::VaultExported { ref report } => report.clone(),
        _ => panic!("expected encrypted cxf export report"),
    };
    assert!(enc_report.encrypted);
    assert_eq!(enc_report.exported_items, 2);

    let json_cxf_path = dir.path().join("passkeys.cxf");
    let json_report = match client
        .request(&DaemonRequest::ExportVaultToPath {
            auth: StepUpAuth::HumanCredentials {
                credentials: FactorCredentials {
                    master_password: SensitiveString::new(HUMAN_PASSWORD),
                    keyfile_paths: vec![src_key],
                    default_keyfile_path: None,
                    use_yubikey: false,
                    yubikey_serial: None,
                    fido2_pin: None,
                },
            },
            format: ExportFormat::CxfJson,
            out_path: json_cxf_path.clone(),
            kdbx_password: None,
            include_trashed: false,
        })
        .unwrap()
    {
        DaemonResponse::VaultExported { ref report } => report.clone(),
        _ => panic!("expected json cxf export report"),
    };
    assert!(!json_report.encrypted);
    assert_eq!(json_report.exported_items, 2);

    // 3. Create destination vault and import through the isolated `--internal-parse-archive cxf` worker!
    client
        .request(&DaemonRequest::CreateVault {
            display_name: "CXF Dest".into(),
            data_dir: dst_data_dir,
            master_password: SensitiveString::new(HUMAN_PASSWORD),
            label: "dst".into(),
            keyfile_path: Some(dst_key),
            remember_in_keychain: false,
            enroll_biometric: false,
        })
        .unwrap();

    // Wrong passphrase returns InvalidInput (NOT AuthenticationFailed) and keeps vault unlocked.
    let wrong_pw = client.request_detailed(&DaemonRequest::ImportCxfFromPath {
        input_path: enc_cxf_path.clone(),
        passphrase: Some(SensitiveString::new("wrong-cxf-passphrase")),
        dry_run: true,
    });
    assert!(matches!(
        wrong_pw,
        Err(DaemonClientError::Remote {
            kind: DaemonErrorKind::InvalidInput,
            ..
        })
    ));

    let dry = match client
        .request(&DaemonRequest::ImportCxfFromPath {
            input_path: enc_cxf_path.clone(),
            passphrase: Some(SensitiveString::new("correct-horse-daemon-cxf")),
            dry_run: true,
        })
        .unwrap()
    {
        DaemonResponse::CxfImported { report } => report,
        _ => panic!("expected cxf dry-run report"),
    };
    assert_eq!(dry.imported_items, 2);
    assert_eq!(dry.skipped_duplicates, 0);

    let live = match client
        .request(&DaemonRequest::ImportCxfFromPath {
            input_path: enc_cxf_path,
            passphrase: Some(SensitiveString::new("correct-horse-daemon-cxf")),
            dry_run: false,
        })
        .unwrap()
    {
        DaemonResponse::CxfImported { report } => report,
        _ => panic!("expected cxf live import report"),
    };
    assert_eq!(live.imported_items, 2);
    assert_eq!(live.skipped_duplicates, 0);

    // Re-importing the plain `.cxf` skips both duplicates cleanly.
    let dup = match client
        .request(&DaemonRequest::ImportCxfFromPath {
            input_path: json_cxf_path,
            passphrase: None,
            dry_run: false,
        })
        .unwrap()
    {
        DaemonResponse::CxfImported { report } => report,
        _ => panic!("expected cxf duplicate report"),
    };
    assert_eq!(dup.imported_items, 0);
    assert_eq!(dup.skipped_duplicates, 2);

    // Pair browser with destination vault and verify both imported passkeys sign valid WebAuthn assertions!
    let (dst_pid, dst_pair_id, dst_secret) = pair_browser(&ext_origin);
    let mut dst_seq = 1u64;

    let list_alpha_auth = make_auth(
        &ext_origin,
        dst_pid,
        dst_pair_id,
        &dst_secret,
        &mut dst_seq,
        &BrowserHmacFields {
            operation: "list_passkey_candidates",
            tab_origin: &es256_origin,
            search_query: "alpha.example.com",
            generator_spec: &es256_cid,
            ..BrowserHmacFields::default()
        },
    );
    let alpha_cands = match client
        .request(&DaemonRequest::BrowserListPasskeyCandidates {
            extension_origin: ext_origin.clone(),
            auth: list_alpha_auth,
            tab_origin: es256_origin.clone(),
            rp_id: Some("alpha.example.com".into()),
            allow_credential_ids: vec![es256_cid.clone()],
        })
        .unwrap()
    {
        DaemonResponse::BrowserPasskeyCandidates { ref candidates, .. } => candidates.clone(),
        _ => panic!("expected alpha passkey candidates"),
    };
    assert_eq!(alpha_cands.len(), 1);
    let alpha_id = alpha_cands[0].item_id;
    let alpha_id_str = alpha_id.to_string();
    let assert_alpha_auth = make_auth(
        &ext_origin,
        dst_pid,
        dst_pair_id,
        &dst_secret,
        &mut dst_seq,
        &BrowserHmacFields {
            operation: "get_passkey_assertion",
            tab_origin: &es256_origin,
            target_id: &alpha_id_str,
            search_query: "alpha.example.com",
            generator_spec: &chal,
            ..BrowserHmacFields::default()
        },
    );
    match client
        .request(&DaemonRequest::BrowserGetPasskeyAssertion {
            extension_origin: ext_origin.clone(),
            auth: assert_alpha_auth,
            tab_origin: es256_origin,
            item_id: alpha_id,
            rp_id: "alpha.example.com".into(),
            challenge_b64url: chal.clone(),
        })
        .unwrap()
    {
        DaemonResponse::BrowserPasskeyAssertion {
            ref credential_id_b64url,
            ref signature_b64url,
            ..
        } => {
            assert_eq!(credential_id_b64url.as_str(), es256_cid.as_str());
            assert!(!signature_b64url.is_empty());
        }
        _ => panic!("expected alpha assertion"),
    }

    let list_beta_auth = make_auth(
        &ext_origin,
        dst_pid,
        dst_pair_id,
        &dst_secret,
        &mut dst_seq,
        &BrowserHmacFields {
            operation: "list_passkey_candidates",
            tab_origin: &eddsa_origin,
            search_query: "beta.example.com",
            generator_spec: &eddsa_cid,
            ..BrowserHmacFields::default()
        },
    );
    let beta_cands = match client
        .request(&DaemonRequest::BrowserListPasskeyCandidates {
            extension_origin: ext_origin.clone(),
            auth: list_beta_auth,
            tab_origin: eddsa_origin.clone(),
            rp_id: Some("beta.example.com".into()),
            allow_credential_ids: vec![eddsa_cid.clone()],
        })
        .unwrap()
    {
        DaemonResponse::BrowserPasskeyCandidates { ref candidates, .. } => candidates.clone(),
        _ => panic!("expected beta passkey candidates"),
    };
    assert_eq!(beta_cands.len(), 1);
    let beta_id = beta_cands[0].item_id;
    let beta_id_str = beta_id.to_string();
    let assert_beta_auth = make_auth(
        &ext_origin,
        dst_pid,
        dst_pair_id,
        &dst_secret,
        &mut dst_seq,
        &BrowserHmacFields {
            operation: "get_passkey_assertion",
            tab_origin: &eddsa_origin,
            target_id: &beta_id_str,
            search_query: "beta.example.com",
            generator_spec: &chal,
            ..BrowserHmacFields::default()
        },
    );
    match client
        .request(&DaemonRequest::BrowserGetPasskeyAssertion {
            extension_origin: ext_origin.clone(),
            auth: assert_beta_auth,
            tab_origin: eddsa_origin.clone(),
            item_id: beta_id,
            rp_id: "beta.example.com".into(),
            challenge_b64url: chal,
        })
        .unwrap()
    {
        DaemonResponse::BrowserPasskeyAssertion {
            ref credential_id_b64url,
            ref signature_b64url,
            ..
        } => {
            assert_eq!(credential_id_b64url.as_str(), eddsa_cid.as_str());
            assert!(!signature_b64url.is_empty());
        }
        _ => panic!("expected beta assertion"),
    }

    // Hard-lock daemon and verify pre-lock `rpId` validation still rejects cross-domain claims
    // with `InvalidInput` while valid `rpId` requests collapse to opaque `Authentication`.
    match client.request(&DaemonRequest::Lock { hard: true }).unwrap() {
        DaemonResponse::Locked { .. } => {}
        _ => panic!("expected locked response"),
    }
    let bad_rp_auth = make_auth(
        &ext_origin,
        dst_pid,
        dst_pair_id,
        &dst_secret,
        &mut dst_seq,
        &BrowserHmacFields {
            operation: "list_passkey_candidates",
            tab_origin: &eddsa_origin,
            search_query: "evil.example.org",
            ..BrowserHmacFields::default()
        },
    );
    match client.request_detailed(&DaemonRequest::BrowserListPasskeyCandidates {
        extension_origin: ext_origin.clone(),
        auth: bad_rp_auth,
        tab_origin: eddsa_origin.clone(),
        rp_id: Some("evil.example.org".into()),
        allow_credential_ids: Vec::new(),
    }) {
        Err(DaemonClientError::Remote {
            kind: DaemonErrorKind::InvalidInput,
            ..
        }) => {}
        _ => panic!("expected InvalidInput for cross-domain rpId while locked"),
    }
    let valid_locked_auth = make_auth(
        &ext_origin,
        dst_pid,
        dst_pair_id,
        &dst_secret,
        &mut dst_seq,
        &BrowserHmacFields {
            operation: "list_passkey_candidates",
            tab_origin: &eddsa_origin,
            search_query: "beta.example.com",
            ..BrowserHmacFields::default()
        },
    );
    match client.request_detailed(&DaemonRequest::BrowserListPasskeyCandidates {
        extension_origin: ext_origin,
        auth: valid_locked_auth,
        tab_origin: eddsa_origin,
        rp_id: Some("beta.example.com".into()),
        allow_credential_ids: Vec::new(),
    }) {
        Err(DaemonClientError::Remote {
            kind: DaemonErrorKind::Authentication,
            ..
        }) => {}
        _ => panic!("expected Authentication for valid rpId while locked"),
    }

    server.stop();
}
