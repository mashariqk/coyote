// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use vault_core::{
    VaultError,
    crypto::{DerivedAeadEnvelope, aead_open_with_subkey, aead_seal_with_subkey},
    memory::LockedKey,
    storage::{FORMAT_VERSION, UnlockFactors, Vault},
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    biometrics::{BiometricProvider, unlock_with_biometric_slot_for_session},
    hardware::{HardwareProviderFactory, SystemHardwareProviderFactory},
    protocol::{DaemonStatus, SensitiveString, SessionState},
};

pub const DEFAULT_IDLE_TIMEOUT_SECS: u64 = 300;
pub const DEFAULT_MAX_LIFETIME_SECS: u64 = 28_800;
pub const MAX_BIOMETRIC_RESUME_FAILURES: u8 = 3;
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
        unlocked_at: Instant,
        hard_max_lifetime: Duration,
        failed_biometric_attempts: u8,
    },
    Unlocked {
        vault: Box<Vault>,
        vault_path: PathBuf,
        unlocked_at: Instant,
        last_activity: Instant,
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
        Self {
            state: State::ColdLocked,
            biometric,
            state_dir,
            idle_timeout,
            hard_max_lifetime,
            allow_soft_biometric,
            hardware_factory,
        }
    }

    pub fn enforce_timeouts(&mut self, now: Instant) {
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
            } => elapsed(now, *unlocked_at) >= *hard_max_lifetime,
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
            } if elapsed(now, *last_activity) >= *idle_timeout && self.biometric.is_available()
        );
        let should_cold_lock = matches!(
            &self.state,
            State::Unlocked {
                last_activity,
                idle_timeout,
                soft_capsule: None,
                ..
            } if elapsed(now, *last_activity) >= *idle_timeout
        ) || matches!(
            &self.state,
            State::Unlocked {
                last_activity,
                idle_timeout,
                ..
            } if elapsed(now, *last_activity) >= *idle_timeout && !self.biometric.is_available()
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
            biometric_backend: self.biometric.backend_name().to_owned(),
            biometric_available: self.biometric.is_available(),
            unlocked_slot_id: None,
            vault_path: None,
            item_count: None,
            public_key_fingerprint: None,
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

    fn state(&self) -> SessionState {
        match &self.state {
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
        keyfile_factor: Option<LockedKey>,
        use_yubikey: bool,
        yubikey_serial: Option<u32>,
        fido2_pin: Option<SensitiveString>,
        target_slot_id: Option<Uuid>,
        now: Instant,
    ) -> Result<(Uuid, usize), VaultError> {
        self.enforce_timeouts(now);
        let password = master_password;
        let pin = fido2_pin
            .as_ref()
            .map(|pin| Zeroizing::new(pin.as_str().to_owned()));
        let provider = self.hardware_factory.create(yubikey_serial, pin);
        let vault = Vault::open_with_factors(
            &vault_path,
            UnlockFactors {
                master_password: &password,
                keyfile_factor: keyfile_factor.as_ref(),
                hardware_provider: if use_yubikey || yubikey_serial.is_some() {
                    Some(provider.as_ref())
                } else {
                    None
                },
                target_slot_id,
            },
        )?;
        self.adopt_vault(
            vault,
            vault_path,
            password,
            keyfile_factor,
            fido2_pin,
            yubikey_serial,
            now,
        )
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
        let (vault, password, keyfile) = unlock_with_biometric_slot_for_session(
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
        fido2_pin: Option<SensitiveString>,
        yubikey_serial: Option<u32>,
        now: Instant,
    ) -> Result<(Uuid, usize), VaultError> {
        self.enforce_timeouts(now);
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
            )?)
        } else {
            None
        };
        self.state = State::Unlocked {
            vault: Box::new(vault),
            vault_path,
            unlocked_at: now,
            last_activity: now,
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
        now: Instant,
    ) -> Result<(Uuid, usize), VaultError> {
        self.enforce_timeouts(now);
        if !matches!(
            &self.state,
            State::SoftLocked { vault_path, slot_id, .. }
                if vault_path == requested_path && requested_slot.is_none_or(|requested| requested == *slot_id)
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
            let material: SoftMaterial =
                serde_json::from_slice(&padded).map_err(|_| VaultError::AuthenticationFailed)?;
            let password = SecretString::from(material.master_password.as_str().to_owned());
            let keyfile = material
                .keyfile_key
                .map(|key| {
                    let mut copied = Zeroizing::new(key);
                    LockedKey::from_mut_array(&mut copied)
                })
                .transpose()?;
            let pin = material
                .fido2_pin
                .as_ref()
                .map(|pin| Zeroizing::new(pin.as_str().to_owned()));
            let provider = self.hardware_factory.create(yubikey_serial, pin);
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
            let new_capsule =
                seal_soft_material(&material, slot_id, yubikey_serial, requires_yubikey)?;
            let item_count = vault.list_summaries()?.len();
            self.state = State::Unlocked {
                vault: Box::new(vault),
                vault_path,
                unlocked_at,
                last_activity: now,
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

    pub fn lock(&mut self, hard: bool, now: Instant) -> SessionState {
        self.enforce_timeouts(now);
        if !hard
            && matches!(
                &self.state,
                State::Unlocked {
                    soft_capsule: Some(_),
                    ..
                }
            )
            && self.biometric.is_available()
        {
            self.transition_to_soft_lock();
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

    pub fn current_vault_path(&mut self, now: Instant) -> Result<PathBuf, VaultError> {
        self.enforce_timeouts(now);
        match &self.state {
            State::SoftLocked { vault_path, .. } | State::Unlocked { vault_path, .. } => {
                Ok(vault_path.clone())
            }
            State::ColdLocked => Err(VaultError::AuthenticationFailed),
        }
    }

    fn touch(&mut self, now: Instant) {
        if let State::Unlocked { last_activity, .. } = &mut self.state {
            *last_activity = now;
        }
    }

    fn transition_to_soft_lock(&mut self) {
        let State::Unlocked {
            vault,
            vault_path,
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
        unlocked_at: Instant,
        hard_max_lifetime: Duration,
    ) -> State {
        State::SoftLocked {
            vault_path,
            slot_id: self.slot_id,
            requires_yubikey: self.requires_yubikey,
            yubikey_serial: self.yubikey_serial,
            seal_key: self.seal_key,
            sealed_material: self.sealed_material,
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
) -> Result<SoftCapsule, VaultError> {
    let serialized =
        Zeroizing::new(serde_json::to_vec(material).map_err(|_| VaultError::Serialization)?);
    let seal_key = LockedKey::generate()?;
    let sealed_material = aead_seal_with_subkey(
        seal_key.expose(),
        SOFTLOCK_SUBKEY,
        &serialized,
        &softlock_aad(slot_id),
    )?;
    Ok(SoftCapsule {
        seal_key,
        sealed_material,
        yubikey_serial,
        requires_yubikey,
        slot_id,
    })
}

fn softlock_aad(slot_id: Uuid) -> Vec<u8> {
    let mut aad = Vec::with_capacity(SOFTLOCK_AAD.len() + 4 + 16);
    aad.extend_from_slice(SOFTLOCK_AAD);
    aad.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    aad.extend_from_slice(slot_id.as_bytes());
    aad
}

fn elapsed(now: Instant, earlier: Instant) -> Duration {
    now.checked_duration_since(earlier).unwrap_or_default()
}
