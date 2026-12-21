// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};

use coyote_vault_core::{
    VaultError,
    crypto::{DerivedAeadEnvelope, aead_open_with_subkey, aead_seal_with_subkey},
    envelope::{pad_payload, unpad_payload},
    keyfile::{MAX_KEYFILE_BYTES, derive_keyfiles_factor},
    memory::LockedKey,
    recovery_qr::open_recovery_qr,
    storage::{FORMAT_VERSION, UnlockFactors, Vault},
};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    biometrics::{BiometricProvider, unlock_with_biometric_slot_for_session},
    hardware::{HardwareProviderFactory, SystemHardwareProviderFactory},
    ipc::{resolve_path_preserving_leaf, validate_parent_directory, write_new_private_file},
    keychain::{KeychainProvider, SimulatedKeychainProvider, keychain_directory},
    protocol::{DaemonStatus, SensitiveString, SessionState},
};

pub const DEFAULT_IDLE_TIMEOUT_SECS: u64 = 300;
pub const DEFAULT_MAX_LIFETIME_SECS: u64 = 28_800;
pub const MAX_BIOMETRIC_RESUME_FAILURES: u8 = 3;
const MAX_MASTER_PASSWORD_BYTES: usize = 1024 * 1024;
const SOFTLOCK_SUBKEY: &[u8] = b"coyote:v1:cnsa2:daemon-softlock-subkey";
const SOFTLOCK_AAD: &[u8] = b"coyote:v1:cnsa2:daemon-softlock-aad:";

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct SoftMaterial {
    master_password: SensitiveString,
    keyfile_key: Option<[u8; 32]>,
    fido2_pin: Option<SensitiveString>,
}

struct SoftCapsule {
    seal_key: LockedKey,
    sealed_material: DerivedAeadEnvelope,
    yubikey_serial: Option<u32>,
    requires_yubikey: bool,
    slot_id: Uuid,
    active_keyfile_paths: Vec<PathBuf>,
}

const MAX_CLOCK_BACKWARD_SKEW: Duration = Duration::from_secs(60);

#[derive(Clone, Copy)]
struct SessionStamp {
    mono: Instant,
    wall: SystemTime,
}

impl SessionStamp {
    fn capture(mono: Instant) -> Self {
        Self {
            mono,
            wall: SystemTime::now(),
        }
    }
}

enum State {
    ColdLocked,
    SoftLocked {
        vault_path: PathBuf,
        slot_id: Uuid,
        requires_yubikey: bool,
        yubikey_serial: Option<u32>,
        seal_key: LockedKey,
        sealed_material: DerivedAeadEnvelope,
        active_keyfile_paths: Vec<PathBuf>,
        unlocked_at: SessionStamp,
        hard_max_lifetime: Duration,
        failed_biometric_attempts: u8,
    },
    Unlocked {
        vault: Box<Vault>,
        vault_path: PathBuf,
        active_keyfile_paths: Vec<PathBuf>,
        unlocked_at: SessionStamp,
        last_activity: SessionStamp,
        idle_timeout: Duration,
        hard_max_lifetime: Duration,
        soft_capsule: Option<SoftCapsule>,
    },
}

pub struct Session {
    state: State,
    biometric: Arc<dyn BiometricProvider>,
    state_dir: PathBuf,
    idle_timeout: Duration,
    hard_max_lifetime: Duration,
    allow_soft_biometric: bool,
    hardware_factory: Arc<dyn HardwareProviderFactory>,
    keychain: Arc<dyn KeychainProvider>,
}

impl Session {
    pub fn new(
        state_dir: PathBuf,
        biometric: Arc<dyn BiometricProvider>,
        idle_timeout: Duration,
        hard_max_lifetime: Duration,
        allow_soft_biometric: bool,
    ) -> Self {
        Self::with_hardware_factory(
            state_dir,
            biometric,
            idle_timeout,
            hard_max_lifetime,
            allow_soft_biometric,
            Arc::new(SystemHardwareProviderFactory),
        )
    }

    pub fn with_hardware_factory(
        state_dir: PathBuf,
        biometric: Arc<dyn BiometricProvider>,
        idle_timeout: Duration,
        hard_max_lifetime: Duration,
        allow_soft_biometric: bool,
        hardware_factory: Arc<dyn HardwareProviderFactory>,
    ) -> Self {
        Self::with_all_providers(
            state_dir,
            biometric,
            idle_timeout,
            hard_max_lifetime,
            allow_soft_biometric,
            hardware_factory,
            Arc::new(SimulatedKeychainProvider::new()),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn with_all_providers(
        state_dir: PathBuf,
        biometric: Arc<dyn BiometricProvider>,
        idle_timeout: Duration,
        hard_max_lifetime: Duration,
        allow_soft_biometric: bool,
        hardware_factory: Arc<dyn HardwareProviderFactory>,
        keychain: Arc<dyn KeychainProvider>,
    ) -> Self {
        Self {
            state: State::ColdLocked,
            biometric,
            state_dir,
            idle_timeout,
            hard_max_lifetime,
            allow_soft_biometric,
            hardware_factory,
            keychain,
        }
    }

    pub fn enforce_timeouts(&mut self, now: Instant) {
        self.enforce_timeouts_with_wall(now, SystemTime::now());
    }

    pub fn enforce_timeouts_with_wall(&mut self, now: Instant, now_wall: SystemTime) {
        let expired = match &self.state {
            State::ColdLocked => false,
            State::SoftLocked {
                unlocked_at,
                hard_max_lifetime,
                ..
            }
            | State::Unlocked {
                unlocked_at,
                hard_max_lifetime,
                ..
            } => stamp_expired(now, now_wall, *unlocked_at, *hard_max_lifetime),
        };
        if expired {
            self.state = State::ColdLocked;
            return;
        }
        let should_soft_lock = matches!(
            &self.state,
            State::Unlocked {
                last_activity,
                idle_timeout,
                soft_capsule: Some(_),
                ..
            } if stamp_expired(now, now_wall, *last_activity, *idle_timeout)
                && self.biometric.is_available()
        );
        let should_cold_lock = matches!(
            &self.state,
            State::Unlocked {
                last_activity,
                idle_timeout,
                soft_capsule: None,
                ..
            } if stamp_expired(now, now_wall, *last_activity, *idle_timeout)
        ) || matches!(
            &self.state,
            State::Unlocked {
                last_activity,
                idle_timeout,
                ..
            } if stamp_expired(now, now_wall, *last_activity, *idle_timeout)
                && !self.biometric.is_available()
        );
        if should_soft_lock {
            self.transition_to_soft_lock();
        } else if should_cold_lock {
            self.state = State::ColdLocked;
        }
    }

    pub fn status(&mut self, now: Instant) -> Result<DaemonStatus, VaultError> {
        self.enforce_timeouts(now);
        let mut status = DaemonStatus {
            state: self.state(),
            daemon_version: env!("CARGO_PKG_VERSION").to_owned(),
            protocol_revision: crate::protocol::DAEMON_PROTOCOL_REVISION,
            biometric_backend: self.biometric.backend_name().to_owned(),
            biometric_available: self.biometric.is_available(),
            keychain_backend: self.keychain.backend_name().to_owned(),
            keychain_available: self.keychain.is_available(),
            relay_helper_available: false,
            unlocked_slot_id: None,
            vault_path: None,
            item_count: None,
            public_key_fingerprint: None,
            vault_generation: 0,
            auto_sync_enabled: false,
            auto_sync_dir: None,
            last_synced_unix: None,
            sync_initialized: false,
            sync_capsule_rekey_pending: false,
        };
        match &self.state {
            State::ColdLocked => {}
            State::SoftLocked {
                slot_id,
                vault_path,
                ..
            } => {
                status.unlocked_slot_id = Some(*slot_id);
                status.vault_path = Some(vault_path.clone());
            }
            State::Unlocked {
                vault, vault_path, ..
            } => {
                status.unlocked_slot_id = Some(vault.unlocked_via_slot_id());
                status.vault_path = Some(vault_path.clone());
                status.item_count = Some(vault.list_summaries()?.len());
                status.public_key_fingerprint = Some(vault.public_key().short_fingerprint());
            }
        }
        Ok(status)
    }

    pub fn state(&self) -> SessionState {
        match self.state {
            State::ColdLocked => SessionState::ColdLocked,
            State::SoftLocked { .. } => SessionState::SoftLocked,
            State::Unlocked { .. } => SessionState::Unlocked,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn unlock_with_factors(
        &mut self,
        vault_path: PathBuf,
        master_password: SecretString,
        keyfile_paths: Vec<PathBuf>,
        default_keyfile_path: Option<PathBuf>,
        use_yubikey: bool,
        yubikey_serial: Option<u32>,
        fido2_pin: Option<SensitiveString>,
        target_slot_id: Option<Uuid>,
        now: Instant,
    ) -> Result<(Uuid, usize, bool), VaultError> {
        self.enforce_timeouts(now);
        validate_master_password(master_password.expose_secret())?;
        let vault_path = resolve_path_preserving_leaf(&vault_path)?;
        let explicit_paths = keyfile_paths
            .iter()
            .map(|path| resolve_path_preserving_leaf(path))
            .collect::<Result<Vec<_>, _>>()?;
        let mut explicit_error = None;
        let explicit = if explicit_paths.is_empty() {
            None
        } else {
            let refs = explicit_paths
                .iter()
                .map(PathBuf::as_path)
                .collect::<Vec<_>>();
            match derive_keyfiles_factor(&refs) {
                Ok(factor) => Some(factor),
                Err(error)
                    if self.keychain.is_available()
                        && explicit_paths.iter().any(|path| !path.is_file()) =>
                {
                    explicit_error = Some(error);
                    None
                }
                Err(error) => return Err(error),
            }
        };
        let fallback_path = if explicit.is_none() {
            default_keyfile_path
                .map(|path| resolve_path_preserving_leaf(&path))
                .transpose()?
                .filter(|path| {
                    std::fs::symlink_metadata(path).is_ok_and(|metadata| {
                        metadata.is_file()
                            && metadata.len() > 0
                            && metadata.len() <= MAX_KEYFILE_BYTES
                    })
                })
        } else {
            None
        };
        let fallback = fallback_path
            .as_ref()
            .and_then(|path| derive_keyfiles_factor(&[path]).ok());
        let pin = fido2_pin
            .as_ref()
            .map(|pin| Zeroizing::new(pin.as_str().to_owned()));
        let provider = self.hardware_factory.create(yubikey_serial, pin);
        if explicit.is_none() && self.keychain.is_available() {
            let candidates = Vault::inspect_preauth_slots(&vault_path)?;
            for slot in candidates.into_iter().filter(|slot| {
                slot.requires_keyfile
                    && target_slot_id.is_none_or(|target| target == slot.slot_id)
                    && self.keychain.has_slot_key(&slot.slot_id)
            }) {
                let Ok((factor, _material)) =
                    crate::keychain::load_slot_locked_key(self.keychain.as_ref(), &slot.slot_id)
                else {
                    continue;
                };
                let Ok(vault) = Vault::open_with_factors(
                    &vault_path,
                    UnlockFactors {
                        master_password: &master_password,
                        keyfile_factor: Some(&factor),
                        hardware_provider: if use_yubikey || yubikey_serial.is_some() {
                            Some(provider.as_ref())
                        } else {
                            None
                        },
                        target_slot_id: Some(slot.slot_id),
                    },
                ) else {
                    continue;
                };
                let (slot_id, item_count) = self.adopt_vault(
                    vault,
                    vault_path,
                    master_password,
                    Some(factor),
                    Vec::new(),
                    fido2_pin,
                    yubikey_serial,
                    now,
                )?;
                return Ok((slot_id, item_count, true));
            }
        }
        if let Some(error) = explicit_error {
            return Err(error);
        }
        let vault = Vault::open_with_default_keyfile_fallback(
            &vault_path,
            UnlockFactors {
                master_password: &master_password,
                keyfile_factor: explicit.as_ref(),
                hardware_provider: if use_yubikey || yubikey_serial.is_some() {
                    Some(provider.as_ref())
                } else {
                    None
                },
                target_slot_id,
            },
            fallback.as_ref(),
        )?;
        let requires_keyfile = vault.unlocked_slot_requires_keyfile();
        let (keyfile_factor, active_keyfile_paths) = if !requires_keyfile {
            (None, Vec::new())
        } else if let Some(explicit) = explicit {
            (Some(explicit), explicit_paths)
        } else if let (Some(fallback), Some(path)) = (fallback, fallback_path) {
            (Some(fallback), vec![path])
        } else {
            (None, Vec::new())
        };
        let (slot_id, item_count) = self.adopt_vault(
            vault,
            vault_path,
            master_password,
            keyfile_factor,
            active_keyfile_paths,
            fido2_pin,
            yubikey_serial,
            now,
        )?;
        Ok((slot_id, item_count, false))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn unlock_with_recovery_qr(
        &mut self,
        vault_path: PathBuf,
        master_password: SensitiveString,
        qr_code: SensitiveString,
        qr_passphrase: Option<SensitiveString>,
        restore_keyfile_path: Option<PathBuf>,
        enroll_in_keychain: bool,
        use_yubikey: bool,
        yubikey_serial: Option<u32>,
        fido2_pin: Option<SensitiveString>,
        target_slot_id: Option<Uuid>,
        runtime_dir: &Path,
        now: Instant,
    ) -> Result<(Uuid, usize, Option<PathBuf>, bool), VaultError> {
        self.enforce_timeouts(now);
        validate_master_password(master_password.as_str())?;
        if enroll_in_keychain && restore_keyfile_path.is_some() {
            return Err(VaultError::InvalidKeyfile(
                "choose either keychain enrollment or a disk keyfile".into(),
            ));
        }
        let vault_path = resolve_path_preserving_leaf(&vault_path)?;
        let restore_keyfile_path = restore_keyfile_path
            .as_ref()
            .map(|path| resolve_path_preserving_leaf(path))
            .transpose()?;
        if let Some(destination) = &restore_keyfile_path {
            validate_parent_directory(destination)?;
            if destination.symlink_metadata().is_ok()
                || destination == &vault_path
                || destination
                    .extension()
                    .and_then(|extension| extension.to_str())
                    .is_none_or(|extension| !extension.eq_ignore_ascii_case("key"))
            {
                return Err(VaultError::InvalidKeyfile(
                    "recovery destination must be a new .key file".into(),
                ));
            }
            let runtime = resolve_path_preserving_leaf(runtime_dir)?;
            let biometrics = resolve_path_preserving_leaf(
                &crate::biometrics::biometric_directory(&self.state_dir),
            )?;
            let keychain = resolve_path_preserving_leaf(&keychain_directory(&self.state_dir))?;
            if destination.starts_with(&runtime)
                || destination.starts_with(&biometrics)
                || destination.starts_with(&keychain)
            {
                return Err(VaultError::Crypto(
                    "recovery destination overlaps protected daemon state",
                ));
            }
        }
        let effective_qr_secret = qr_passphrase
            .as_ref()
            .filter(|passphrase| !passphrase.as_str().is_empty())
            .unwrap_or(&master_password);
        let unmasked = open_recovery_qr(
            qr_code.as_str(),
            &SecretString::from(effective_qr_secret.as_str().to_owned()),
        )?;
        let pin = fido2_pin
            .as_ref()
            .map(|pin| Zeroizing::new(pin.as_str().to_owned()));
        let provider = self.hardware_factory.create(yubikey_serial, pin);
        let password = SecretString::from(master_password.as_str().to_owned());
        let vault = Vault::open_with_factors(
            &vault_path,
            UnlockFactors {
                master_password: &password,
                keyfile_factor: Some(&unmasked.factor),
                hardware_provider: if use_yubikey || yubikey_serial.is_some() {
                    Some(provider.as_ref())
                } else {
                    None
                },
                target_slot_id,
            },
        )?;
        let slot_id = vault.unlocked_via_slot_id();
        if enroll_in_keychain {
            let bytes = unmasked.restorable_keyfile_bytes.as_ref().ok_or_else(|| {
                VaultError::InvalidKeyfile(
                    "this QR encodes a custom binary keyfile factor and cannot be enrolled in the OS keychain".into(),
                )
            })?;
            self.keychain.store_slot_key(&slot_id, bytes.as_str())?;
        }
        if let Some(destination) = &restore_keyfile_path {
            let bytes = unmasked.restorable_keyfile_bytes.as_ref().ok_or_else(|| {
                VaultError::InvalidKeyfile(
                    "this QR encodes a custom binary keyfile factor; unlock without restore and create a new Backup Keyfile in Security".into(),
                )
            })?;
            write_new_private_file(destination, bytes.as_bytes())?;
        }
        let active_keyfile_paths = restore_keyfile_path.iter().cloned().collect();
        let (slot_id, item_count) = self.adopt_vault(
            vault,
            vault_path,
            password,
            Some(unmasked.factor),
            active_keyfile_paths,
            fido2_pin,
            yubikey_serial,
            now,
        )?;
        Ok((
            slot_id,
            item_count,
            restore_keyfile_path,
            enroll_in_keychain,
        ))
    }

    pub fn unlock_with_biometric(
        &mut self,
        vault_path: PathBuf,
        slot_id: Option<Uuid>,
        yubikey_serial: Option<u32>,
        fido2_pin: Option<SensitiveString>,
        now: Instant,
    ) -> Result<(Uuid, usize), VaultError> {
        self.enforce_timeouts(now);
        let pin = fido2_pin
            .as_ref()
            .map(|pin| Zeroizing::new(pin.as_str().to_owned()));
        let provider = self.hardware_factory.create(yubikey_serial, pin);
        let (vault, password, keyfile, _keyfile_path) = unlock_with_biometric_slot_for_session(
            &vault_path,
            &self.state_dir,
            self.biometric.as_ref(),
            slot_id,
            Some(provider.as_ref()),
        )?;
        self.adopt_vault(
            vault,
            vault_path,
            password,
            Some(keyfile),
            Vec::new(),
            fido2_pin,
            yubikey_serial,
            now,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn adopt_vault(
        &mut self,
        vault: Vault,
        vault_path: PathBuf,
        password: SecretString,
        keyfile_factor: Option<LockedKey>,
        active_keyfile_paths: Vec<PathBuf>,
        fido2_pin: Option<SensitiveString>,
        yubikey_serial: Option<u32>,
        now: Instant,
    ) -> Result<(Uuid, usize), VaultError> {
        self.enforce_timeouts(now);
        validate_master_password(password.expose_secret())?;
        let vault_path = resolve_path_preserving_leaf(&vault_path)?;
        let active_keyfile_paths = active_keyfile_paths
            .iter()
            .map(|path| resolve_path_preserving_leaf(path))
            .collect::<Result<Vec<_>, _>>()?;
        let slot_id = vault.unlocked_via_slot_id();
        let requires_yubikey = vault
            .list_slots()?
            .iter()
            .any(|slot| slot.slot_id == slot_id && slot.yubikey_config.is_some());
        let item_count = vault.list_summaries()?.len();
        let material = SoftMaterial {
            master_password: SensitiveString::new(password.expose_secret()),
            keyfile_key: keyfile_factor.as_ref().map(|factor| *factor.expose()),
            fido2_pin,
        };
        let soft_capsule = if self.allow_soft_biometric && self.biometric.is_available() {
            Some(seal_soft_material(
                &material,
                slot_id,
                yubikey_serial,
                requires_yubikey,
                active_keyfile_paths.clone(),
            )?)
        } else {
            None
        };
        let stamp = SessionStamp::capture(now);
        self.state = State::Unlocked {
            vault: Box::new(vault),
            vault_path,
            active_keyfile_paths,
            unlocked_at: stamp,
            last_activity: stamp,
            idle_timeout: self.idle_timeout,
            hard_max_lifetime: self.hard_max_lifetime,
            soft_capsule,
        };
        Ok((slot_id, item_count))
    }

    pub fn biometric_resume(
        &mut self,
        requested_path: &Path,
        requested_slot: Option<Uuid>,
        yubikey_serial_override: Option<u32>,
        fido2_pin_override: Option<SensitiveString>,
        now: Instant,
    ) -> Result<(Uuid, usize), VaultError> {
        self.enforce_timeouts(now);
        let requested_path = resolve_path_preserving_leaf(requested_path)?;
        if !matches!(
            &self.state,
            State::SoftLocked { vault_path, slot_id, .. }
                if resolve_path_preserving_leaf(vault_path).ok() == Some(requested_path.clone())
                    && requested_slot.is_none_or(|requested| requested == *slot_id)
        ) {
            return Err(VaultError::AuthenticationFailed);
        }
        let State::SoftLocked {
            vault_path,
            slot_id,
            requires_yubikey,
            yubikey_serial,
            seal_key,
            sealed_material,
            active_keyfile_paths,
            unlocked_at,
            hard_max_lifetime,
            mut failed_biometric_attempts,
        } = std::mem::replace(&mut self.state, State::ColdLocked)
        else {
            return Err(VaultError::AuthenticationFailed);
        };
        if let Err(error) = self.biometric.verify_presence("Resume Coyote Vault") {
            failed_biometric_attempts = failed_biometric_attempts.saturating_add(1);
            if failed_biometric_attempts < MAX_BIOMETRIC_RESUME_FAILURES {
                self.state = State::SoftLocked {
                    vault_path,
                    slot_id,
                    requires_yubikey,
                    yubikey_serial,
                    seal_key,
                    sealed_material,
                    active_keyfile_paths,
                    unlocked_at,
                    hard_max_lifetime,
                    failed_biometric_attempts,
                };
            }
            return Err(error);
        }
        let outcome = (|| {
            let padded = aead_open_with_subkey(
                seal_key.expose(),
                SOFTLOCK_SUBKEY,
                &sealed_material,
                &softlock_aad(slot_id),
            )?;
            let plaintext = unpad_payload(&padded)?;
            let mut material: SoftMaterial =
                serde_json::from_slice(plaintext).map_err(|_| VaultError::AuthenticationFailed)?;
            let password = SecretString::from(material.master_password.as_str().to_owned());
            let keyfile = material
                .keyfile_key
                .map(|key| {
                    let mut copied = Zeroizing::new(key);
                    LockedKey::from_mut_array(&mut copied)
                })
                .transpose()?;
            let effective_serial = yubikey_serial_override.or(yubikey_serial);
            if let Some(pin) = fido2_pin_override {
                material.fido2_pin = Some(pin);
            }
            let pin = material
                .fido2_pin
                .as_ref()
                .map(|pin| Zeroizing::new(pin.as_str().to_owned()));
            let provider = self.hardware_factory.create(effective_serial, pin);
            let vault = Vault::open_with_factors(
                &vault_path,
                UnlockFactors {
                    master_password: &password,
                    keyfile_factor: keyfile.as_ref(),
                    hardware_provider: if requires_yubikey {
                        Some(provider.as_ref())
                    } else {
                        None
                    },
                    target_slot_id: Some(slot_id),
                },
            )?;
            let new_capsule = seal_soft_material(
                &material,
                slot_id,
                effective_serial,
                requires_yubikey,
                active_keyfile_paths.clone(),
            )?;
            let item_count = vault.list_summaries()?.len();
            self.state = State::Unlocked {
                vault: Box::new(vault),
                vault_path,
                active_keyfile_paths,
                unlocked_at,
                last_activity: SessionStamp::capture(now),
                idle_timeout: self.idle_timeout,
                hard_max_lifetime,
                soft_capsule: Some(new_capsule),
            };
            Ok((slot_id, item_count))
        })();
        if outcome.is_err() {
            self.state = State::ColdLocked;
        }
        outcome
    }

    pub fn clear_soft_capsule(&mut self) {
        if let State::Unlocked { soft_capsule, .. } = &mut self.state {
            *soft_capsule = None;
        }
    }

    pub fn clear_active_keyfile_paths(&mut self) {
        if let State::Unlocked {
            active_keyfile_paths,
            soft_capsule,
            ..
        } = &mut self.state
        {
            active_keyfile_paths.clear();
            if let Some(capsule) = soft_capsule {
                capsule.active_keyfile_paths.clear();
            }
        }
    }

    pub fn lock(&mut self, hard: bool, now: Instant) -> SessionState {
        self.enforce_timeouts(now);
        if !hard && self.biometric.is_available() {
            if matches!(
                &self.state,
                State::Unlocked {
                    soft_capsule: Some(_),
                    ..
                }
            ) {
                self.transition_to_soft_lock();
            } else if !matches!(&self.state, State::SoftLocked { .. }) {
                self.state = State::ColdLocked;
            }
        } else {
            self.state = State::ColdLocked;
        }
        self.state()
    }

    pub fn with_vault<T>(
        &mut self,
        now: Instant,
        operation: impl FnOnce(&Vault) -> Result<T, VaultError>,
    ) -> Result<T, VaultError> {
        self.enforce_timeouts(now);
        let State::Unlocked { vault, .. } = &self.state else {
            return Err(VaultError::AuthenticationFailed);
        };
        let result = operation(vault)?;
        self.touch(now);
        Ok(result)
    }

    pub fn with_vault_mut<T>(
        &mut self,
        now: Instant,
        operation: impl FnOnce(&mut Vault) -> Result<T, VaultError>,
    ) -> Result<T, VaultError> {
        self.enforce_timeouts(now);
        let State::Unlocked { vault, .. } = &mut self.state else {
            return Err(VaultError::AuthenticationFailed);
        };
        let result = operation(vault)?;
        self.touch(now);
        Ok(result)
    }

    pub fn with_vault_background<T>(
        &mut self,
        now: Instant,
        operation: impl FnOnce(&Vault) -> Result<T, VaultError>,
    ) -> Result<T, VaultError> {
        self.enforce_timeouts(now);
        let State::Unlocked { vault, .. } = &self.state else {
            return Err(VaultError::AuthenticationFailed);
        };
        operation(vault)
    }

    pub fn with_vault_mut_background<T>(
        &mut self,
        now: Instant,
        operation: impl FnOnce(&mut Vault) -> Result<T, VaultError>,
    ) -> Result<T, VaultError> {
        self.enforce_timeouts(now);
        let State::Unlocked { vault, .. } = &mut self.state else {
            return Err(VaultError::AuthenticationFailed);
        };
        operation(vault)
    }

    pub fn protected_paths(&mut self, now: Instant) -> Result<(PathBuf, Vec<PathBuf>), VaultError> {
        self.enforce_timeouts(now);
        match &self.state {
            State::SoftLocked {
                vault_path,
                active_keyfile_paths,
                ..
            }
            | State::Unlocked {
                vault_path,
                active_keyfile_paths,
                ..
            } => Ok((vault_path.clone(), active_keyfile_paths.clone())),
            State::ColdLocked => Err(VaultError::AuthenticationFailed),
        }
    }

    pub fn current_vault_path(&mut self, now: Instant) -> Result<PathBuf, VaultError> {
        self.protected_paths(now).map(|(vault_path, _)| vault_path)
    }

    fn touch(&mut self, now: Instant) {
        if let State::Unlocked { last_activity, .. } = &mut self.state {
            *last_activity = SessionStamp::capture(now);
        }
    }

    fn transition_to_soft_lock(&mut self) {
        let State::Unlocked {
            vault,
            vault_path,
            active_keyfile_paths: _,
            unlocked_at,
            hard_max_lifetime,
            soft_capsule,
            ..
        } = std::mem::replace(&mut self.state, State::ColdLocked)
        else {
            return;
        };
        drop(vault);
        if let Some(capsule) = soft_capsule {
            self.state = capsule.into_soft_locked(vault_path, unlocked_at, hard_max_lifetime);
        }
    }
}

impl SoftCapsule {
    fn into_soft_locked(
        self,
        vault_path: PathBuf,
        unlocked_at: SessionStamp,
        hard_max_lifetime: Duration,
    ) -> State {
        State::SoftLocked {
            vault_path,
            slot_id: self.slot_id,
            requires_yubikey: self.requires_yubikey,
            yubikey_serial: self.yubikey_serial,
            seal_key: self.seal_key,
            sealed_material: self.sealed_material,
            active_keyfile_paths: self.active_keyfile_paths,
            unlocked_at,
            hard_max_lifetime,
            failed_biometric_attempts: 0,
        }
    }
}

fn seal_soft_material(
    material: &SoftMaterial,
    slot_id: Uuid,
    yubikey_serial: Option<u32>,
    requires_yubikey: bool,
    active_keyfile_paths: Vec<PathBuf>,
) -> Result<SoftCapsule, VaultError> {
    let serialized =
        Zeroizing::new(serde_json::to_vec(material).map_err(|_| VaultError::Serialization)?);
    let padded = pad_payload(&serialized)?;
    let seal_key = LockedKey::generate()?;
    let sealed_material = aead_seal_with_subkey(
        seal_key.expose(),
        SOFTLOCK_SUBKEY,
        &padded,
        &softlock_aad(slot_id),
    )?;
    Ok(SoftCapsule {
        seal_key,
        sealed_material,
        yubikey_serial,
        requires_yubikey,
        slot_id,
        active_keyfile_paths,
    })
}

fn validate_master_password(password: &str) -> Result<(), VaultError> {
    if password.is_empty() || password.len() > MAX_MASTER_PASSWORD_BYTES {
        return Err(VaultError::Crypto("invalid master password length"));
    }
    Ok(())
}

fn softlock_aad(slot_id: Uuid) -> Vec<u8> {
    let mut aad = Vec::with_capacity(SOFTLOCK_AAD.len() + 4 + 16);
    aad.extend_from_slice(SOFTLOCK_AAD);
    aad.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    aad.extend_from_slice(slot_id.as_bytes());
    aad
}

fn stamp_expired(
    now_mono: Instant,
    now_wall: SystemTime,
    earlier: SessionStamp,
    limit: Duration,
) -> bool {
    if now_mono
        .checked_duration_since(earlier.mono)
        .unwrap_or_default()
        >= limit
    {
        return true;
    }
    match now_wall.duration_since(earlier.wall) {
        Ok(wall_elapsed) => wall_elapsed >= limit,
        Err(skew) => skew.duration() > MAX_CLOCK_BACKWARD_SKEW,
    }
}

#[cfg(test)]
mod tests {
    use coyote_vault_core::crypto::aead_open_with_subkey;
    use uuid::Uuid;

    use super::{SOFTLOCK_SUBKEY, SensitiveString, SoftMaterial, seal_soft_material, softlock_aad};

    #[test]
    fn soft_material_plaintext_is_padded_to_512_byte_blocks() {
        let slot_id = Uuid::new_v4();
        let material = SoftMaterial {
            master_password: SensitiveString::new("test master password"),
            keyfile_key: Some([0x42; 32]),
            fido2_pin: Some(SensitiveString::new("test pin")),
        };
        let capsule = seal_soft_material(&material, slot_id, None, false, Vec::new()).unwrap();
        assert_eq!(capsule.sealed_material.ciphertext.len() % 512, 16);
        let padded = aead_open_with_subkey(
            capsule.seal_key.expose(),
            SOFTLOCK_SUBKEY,
            &capsule.sealed_material,
            &softlock_aad(slot_id),
        )
        .unwrap();
        assert_eq!(padded.len(), 512);
        assert_eq!(padded.len(), capsule.sealed_material.ciphertext.len() - 16);
    }
}
