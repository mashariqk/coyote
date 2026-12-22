// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Daemon unlock session state machine, idle/hard-lifetime enforcement, and page-locked soft-lock capsules.
//!
//! Tracks the active Vault Profile (`profile_id`, `display_name`, `data_dir`, private SQLite
//! `vault_path`) across `ColdLocked`, `SoftLocked`, and `Unlocked` states:
//! - When `allow_soft_biometric` is enabled (and biometric unlock is available & enrolled), idle
//!   timeout seals credentials inside a 512-byte-padded `AES-256-GCM` `SoftCapsule` protected by a
//!   64 KiB page-pinned `LockedKey`, dropping the open `Vault` and its `DEK`.
//! - When `allow_soft_biometric` is `false` (e.g., `"Always require Master Password on lock"` or
//!   biometric unlock is not enrolled), `soft_capsule` is cleared and idle timeout transitions
//!   directly to `ColdLocked`.
//! - Three failed biometric resumes (`MAX_BIOMETRIC_RESUME_FAILURES = 3`) or `hard_max_lifetime`
//!   expiry immediately drop `SoftCapsule` and force `ColdLocked`.

use std::{
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};

use coyote_vault_core::{
    VaultError,
    crypto::{DerivedAeadEnvelope, aead_open_with_subkey, aead_seal_with_subkey},
    envelope::{pad_payload, unpad_payload},
    keyfile::{MAX_KEYFILE_BYTES, derive_keyfiles_factor},
    memory::LockedKey,
    storage::{FORMAT_VERSION, UnlockFactors, Vault},
};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    biometrics::{BiometricProvider, unlock_with_biometric_slot_for_session},
    hardware::{HardwareProviderFactory, SystemHardwareProviderFactory},
    ipc::resolve_path_preserving_leaf,
    keychain::{KeychainProvider, SimulatedKeychainProvider},
    profiles::VaultProfileEntry,
    protocol::{DaemonStatus, SensitiveString, SessionState},
};

/// Default idle timeout before auto-locking an inactive unlocked session (`5` minutes).
pub const DEFAULT_IDLE_TIMEOUT_SECS: u64 = 300;
/// Default hard session ceiling forcing `ColdLocked` regardless of activity (`8` hours).
pub const DEFAULT_MAX_LIFETIME_SECS: u64 = 28_800;
/// Maximum consecutive failed biometric soft-resume attempts before forcing `ColdLocked`.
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
    /// Captures a fresh monotonic + wall-clock stamp after slow KDF or disk I/O completes, while
    /// preserving monotonic ordering if a caller passes a synthetic future `floor` in tests.
    fn capture_fresh(floor: Instant) -> Self {
        Self {
            mono: Instant::now().max(floor),
            wall: SystemTime::now(),
        }
    }
}

enum State {
    ColdLocked,
    SoftLocked {
        profile: VaultProfileEntry,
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
        profile: VaultProfileEntry,
        active_keyfile_paths: Vec<PathBuf>,
        unlocked_at: SessionStamp,
        last_activity: SessionStamp,
        idle_timeout: Duration,
        hard_max_lifetime: Duration,
        soft_capsule: Option<SoftCapsule>,
    },
}

/// Thread-guarded daemon session state machine.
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

    /// Evaluates both monotonic and wall-clock idle/hard timeouts (catching system sleep jumps).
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
        let idle_expired = matches!(
            &self.state,
            State::Unlocked {
                last_activity,
                idle_timeout,
                ..
            } if stamp_expired(now, now_wall, *last_activity, *idle_timeout)
        );
        if !idle_expired {
            return;
        }
        let can_soft_lock = self.allow_soft_biometric
            && self.biometric.is_available()
            && matches!(
                &self.state,
                State::Unlocked {
                    soft_capsule: Some(_),
                    ..
                }
            );
        if can_soft_lock {
            self.transition_to_soft_lock();
        } else {
            self.state = State::ColdLocked;
        }
    }

    /// Builds a baseline [`DaemonStatus`] snapshot after enforcing timeouts.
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
            active_profile_id: None,
            active_profile_name: None,
            data_dir: None,
            unlocked_slot_id: None,
            item_count: None,
            public_key_fingerprint: None,
            vault_generation: 0,
            last_synced_unix: None,
            last_sync_error: None,
            update_required_bytes: None,
            sync_capsule_rekey_pending: false,
            distress_pin_configured: false,
            distress_shreds_vault_headers: false,
        };
        match &self.state {
            State::ColdLocked => {}
            State::SoftLocked {
                slot_id, profile, ..
            } => {
                status.active_profile_id = Some(profile.profile_id);
                status.active_profile_name = Some(profile.display_name.clone());
                status.data_dir = Some(profile.data_dir.clone());
                status.unlocked_slot_id = Some(*slot_id);
            }
            State::Unlocked { vault, profile, .. } => {
                status.active_profile_id = Some(profile.profile_id);
                status.active_profile_name = Some(profile.display_name.clone());
                status.data_dir = Some(profile.data_dir.clone());
                status.unlocked_slot_id = Some(vault.unlocked_via_slot_id());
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

    /// Unlocks a profile's private SQLite cache using `Master Password + 512-bit .key` (+ YubiKey).
    #[allow(clippy::too_many_arguments)]
    pub fn unlock_with_factors(
        &mut self,
        profile: VaultProfileEntry,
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
        let vault_path = resolve_path_preserving_leaf(&profile.cache_vault_path)?;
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
                Err(_)
                    if self.keychain.is_available()
                        && explicit_paths.iter().any(|path| !path.is_file()) =>
                {
                    explicit_error = Some(VaultError::AuthenticationFailed);
                    None
                }
                Err(_) => return Err(VaultError::AuthenticationFailed),
            }
        };
        let fallback_path = if explicit.is_none() {
            default_keyfile_path
                .filter(|path| {
                    std::fs::symlink_metadata(path).is_ok_and(|metadata| {
                        metadata.is_file()
                            && metadata.len() > 0
                            && metadata.len() <= MAX_KEYFILE_BYTES
                    })
                })
                .and_then(|path| resolve_path_preserving_leaf(&path).ok())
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
                        keyfile_factor: &factor,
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
                    profile,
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
        let keyfile = explicit
            .or(fallback)
            .ok_or(VaultError::AuthenticationFailed)?;
        let vault = Vault::open_with_factors(
            &vault_path,
            UnlockFactors {
                master_password: &master_password,
                keyfile_factor: &keyfile,
                hardware_provider: if use_yubikey || yubikey_serial.is_some() {
                    Some(provider.as_ref())
                } else {
                    None
                },
                target_slot_id,
            },
        )?;
        let active_keyfile_paths = if !explicit_paths.is_empty() {
            explicit_paths
        } else {
            fallback_path.into_iter().collect()
        };
        let (slot_id, item_count) = self.adopt_vault(
            vault,
            profile,
            master_password,
            Some(keyfile),
            active_keyfile_paths,
            fido2_pin,
            yubikey_serial,
            now,
        )?;
        Ok((slot_id, item_count, false))
    }

    /// Cold-unlocks a profile's SQLite cache using an enrolled split-secret biometric slot.
    pub fn unlock_with_biometric(
        &mut self,
        profile: VaultProfileEntry,
        slot_id: Option<Uuid>,
        yubikey_serial: Option<u32>,
        fido2_pin: Option<SensitiveString>,
        now: Instant,
    ) -> Result<(Uuid, usize), VaultError> {
        self.enforce_timeouts(now);
        let vault_path = resolve_path_preserving_leaf(&profile.cache_vault_path)?;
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
            profile,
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
        mut profile: VaultProfileEntry,
        password: SecretString,
        keyfile_factor: Option<LockedKey>,
        active_keyfile_paths: Vec<PathBuf>,
        fido2_pin: Option<SensitiveString>,
        yubikey_serial: Option<u32>,
        now: Instant,
    ) -> Result<(Uuid, usize), VaultError> {
        self.enforce_timeouts(now);
        validate_master_password(password.expose_secret())?;
        profile.cache_vault_path = resolve_path_preserving_leaf(&profile.cache_vault_path)?;
        let active_keyfile_paths = active_keyfile_paths
            .iter()
            .map(|path| resolve_path_preserving_leaf(path))
            .collect::<Result<Vec<_>, _>>()?;
        let slot_id = vault.unlocked_via_slot_id();
        let slots = vault.list_slots()?;
        let requires_yubikey = slots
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
        let stamp = SessionStamp::capture_fresh(now);
        self.state = State::Unlocked {
            vault: Box::new(vault),
            profile,
            active_keyfile_paths,
            unlocked_at: stamp,
            last_activity: stamp,
            idle_timeout: self.idle_timeout,
            hard_max_lifetime: self.hard_max_lifetime,
            soft_capsule,
        };
        Ok((slot_id, item_count))
    }

    /// Resumes a `SoftLocked` session after verifying biometric presence.
    pub fn biometric_resume(
        &mut self,
        requested_profile_id: &Uuid,
        requested_slot: Option<Uuid>,
        yubikey_serial_override: Option<u32>,
        fido2_pin_override: Option<SensitiveString>,
        now: Instant,
    ) -> Result<(Uuid, usize), VaultError> {
        self.enforce_timeouts(now);
        if !matches!(
            &self.state,
            State::SoftLocked { profile, slot_id, .. }
                if &profile.profile_id == requested_profile_id
                    && requested_slot.is_none_or(|requested| requested == *slot_id)
        ) {
            return Err(VaultError::AuthenticationFailed);
        }
        let State::SoftLocked {
            profile,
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
        if let Err(error) = self.biometric.verify_presence("unlock your vault") {
            failed_biometric_attempts = failed_biometric_attempts.saturating_add(1);
            if failed_biometric_attempts < MAX_BIOMETRIC_RESUME_FAILURES {
                self.state = State::SoftLocked {
                    profile,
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
                &profile.cache_vault_path,
                UnlockFactors {
                    master_password: &password,
                    keyfile_factor: &keyfile.ok_or(VaultError::AuthenticationFailed)?,
                    hardware_provider: if requires_yubikey {
                        Some(provider.as_ref())
                    } else {
                        None
                    },
                    target_slot_id: Some(slot_id),
                },
            )?;
            let new_capsule = if self.allow_soft_biometric {
                Some(seal_soft_material(
                    &material,
                    slot_id,
                    effective_serial,
                    requires_yubikey,
                    active_keyfile_paths.clone(),
                )?)
            } else {
                None
            };
            let item_count = vault.list_summaries()?.len();
            self.state = State::Unlocked {
                vault: Box::new(vault),
                profile,
                active_keyfile_paths,
                unlocked_at,
                last_activity: SessionStamp::capture_fresh(now),
                idle_timeout: self.idle_timeout,
                hard_max_lifetime,
                soft_capsule: new_capsule,
            };
            Ok((slot_id, item_count))
        })();
        if outcome.is_err() {
            self.state = State::ColdLocked;
        }
        outcome
    }

    /// Updates idle/close soft-lock eligibility (`biometric_enrolled && !lock_requires_password`).
    pub fn set_soft_lock_policy(&mut self, allow_soft_lock: bool) {
        self.allow_soft_biometric = allow_soft_lock;
        if !allow_soft_lock {
            if matches!(self.state, State::SoftLocked { .. }) {
                self.state = State::ColdLocked;
            } else {
                self.clear_soft_capsule();
            }
        }
    }

    pub fn clear_soft_capsule(&mut self) {
        if let State::Unlocked { soft_capsule, .. } = &mut self.state {
            *soft_capsule = None;
        }
    }

    /// Refreshes the in-memory `VaultProfileEntry` (e.g., after `RotateRecoveryKit` updates `blind_channel_id`).
    pub fn update_active_profile_channel(&mut self, blind_channel_id: String) {
        match &mut self.state {
            State::Unlocked { profile, .. } | State::SoftLocked { profile, .. } => {
                profile.blind_channel_id = blind_channel_id;
            }
            State::ColdLocked => {}
        }
    }

    /// Returns the active or soft-locked `VaultProfileEntry`.
    pub fn active_profile(&mut self, now: Instant) -> Result<VaultProfileEntry, VaultError> {
        self.enforce_timeouts(now);
        match &self.state {
            State::Unlocked { profile, .. } | State::SoftLocked { profile, .. } => {
                Ok(profile.clone())
            }
            State::ColdLocked => Err(VaultError::AuthenticationFailed),
        }
    }

    pub fn lock(&mut self, hard: bool, now: Instant) -> SessionState {
        self.enforce_timeouts(now);
        if !hard && self.allow_soft_biometric && self.biometric.is_available() {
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
                profile,
                active_keyfile_paths,
                ..
            }
            | State::Unlocked {
                profile,
                active_keyfile_paths,
                ..
            } => Ok((
                profile.cache_vault_path.clone(),
                active_keyfile_paths.clone(),
            )),
            State::ColdLocked => Err(VaultError::AuthenticationFailed),
        }
    }

    pub fn current_vault_path(&mut self, now: Instant) -> Result<PathBuf, VaultError> {
        self.protected_paths(now).map(|(vault_path, _)| vault_path)
    }

    fn touch(&mut self, now: Instant) {
        if let State::Unlocked { last_activity, .. } = &mut self.state {
            *last_activity = SessionStamp::capture_fresh(now);
        }
    }

    fn transition_to_soft_lock(&mut self) {
        let State::Unlocked {
            vault,
            profile,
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
            self.state = capsule.into_soft_locked(profile, unlocked_at, hard_max_lifetime);
        }
    }
}

impl SoftCapsule {
    fn into_soft_locked(
        self,
        profile: VaultProfileEntry,
        unlocked_at: SessionStamp,
        hard_max_lifetime: Duration,
    ) -> State {
        State::SoftLocked {
            profile,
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
