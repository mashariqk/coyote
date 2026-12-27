// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Split-secret persistent biometric unlock slots for macOS Touch ID, Windows Hello, and Linux.
//!
//! Biometric enrollment splits slot possession across two independent halves:
//! 1. An OS-gated 32-byte secret managed by [`BiometricProvider`] (Touch ID Keychain item on
//!    macOS, Windows Hello + DPAPI on Windows, Polkit + Secret Service on Linux), and
//! 2. A separate `0600` local `.bio` split-key file inside `state_dir/biometrics/` (plus optional
//!    YubiKey hardware touch).
//!
//! Compromising either half alone cannot unwrap the vault's `DEK`, and Emergency Distress PIN
//! execution destroys both halves simultaneously.

use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    sync::{
        Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use coyote_vault_core::{
    VaultError,
    crypto::KdfParams,
    hardware::{HardwareKeyProvider, YubiKeyConfig},
    keyfile::{derive_keyfiles_factor, generate_keyfile_bytes},
    memory::LockedKey,
    storage::{NewSlotEnrollment, UnlockFactors, Vault},
};
use secrecy::SecretString;
use uuid::Uuid;
use zeroize::Zeroizing;

const BIOMETRIC_DIRECTORY: &str = "biometrics";
const BIOMETRIC_SUFFIX: &str = "bio";
const MAX_BIOMETRIC_DEVICE_LABEL_CHARS: usize = 54;

pub trait BiometricProvider: Send + Sync {
    fn backend_name(&self) -> &'static str;
    fn is_available(&self) -> bool;
    fn verify_presence(&self, reason: &str) -> Result<(), VaultError>;
    fn store_biometric_secret(&self, slot_id: &Uuid, secret: &[u8; 32]) -> Result<(), VaultError>;
    fn load_biometric_secret(&self, slot_id: &Uuid, reason: &str) -> Result<LockedKey, VaultError>;
    fn delete_biometric_secret(&self, slot_id: &Uuid) -> Result<(), VaultError>;
}

pub struct SystemBiometricProvider {
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    state_dir: PathBuf,
    availability_cache: Mutex<Option<(std::time::Instant, bool)>>,
}

impl SystemBiometricProvider {
    pub fn new(state_dir: PathBuf) -> Self {
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        drop(state_dir);
        Self {
            #[cfg(any(target_os = "macos", target_os = "windows"))]
            state_dir,
            availability_cache: Mutex::new(None),
        }
    }
}

const BIOMETRIC_AVAILABILITY_TTL: std::time::Duration = std::time::Duration::from_secs(60);

impl BiometricProvider for SystemBiometricProvider {
    fn backend_name(&self) -> &'static str {
        platform::backend_name()
    }

    fn is_available(&self) -> bool {
        #[cfg(target_os = "macos")]
        if platform::ensure_helper(&self.state_dir).is_err() {
            return false;
        }
        let now = std::time::Instant::now();
        if let Ok(guard) = self.availability_cache.lock()
            && let Some((checked_at, cached)) = *guard
            && now.saturating_duration_since(checked_at) < BIOMETRIC_AVAILABILITY_TTL
        {
            return cached;
        }
        #[cfg(any(target_os = "macos", target_os = "windows"))]
        let available = platform::is_available(&self.state_dir);
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        let available = platform::is_available();
        if let Ok(mut guard) = self.availability_cache.lock() {
            *guard = Some((now, available));
        }
        available
    }

    fn verify_presence(&self, reason: &str) -> Result<(), VaultError> {
        #[cfg(any(target_os = "macos", target_os = "windows"))]
        return platform::verify_presence(&self.state_dir, reason);
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        platform::verify_presence(reason)
    }

    fn store_biometric_secret(&self, slot_id: &Uuid, secret: &[u8; 32]) -> Result<(), VaultError> {
        #[cfg(target_os = "windows")]
        return platform::store_biometric_secret_at(&self.state_dir, slot_id, secret);
        #[cfg(not(target_os = "windows"))]
        platform::store_biometric_secret(slot_id, secret)
    }

    fn load_biometric_secret(&self, slot_id: &Uuid, reason: &str) -> Result<LockedKey, VaultError> {
        self.verify_presence(reason)?;
        #[cfg(target_os = "windows")]
        return platform::load_biometric_secret_at(&self.state_dir, slot_id);
        #[cfg(not(target_os = "windows"))]
        platform::load_biometric_secret(slot_id)
    }

    fn delete_biometric_secret(&self, slot_id: &Uuid) -> Result<(), VaultError> {
        #[cfg(target_os = "windows")]
        return platform::delete_biometric_secret(&self.state_dir, slot_id);
        #[cfg(not(target_os = "windows"))]
        platform::delete_biometric_secret(slot_id)
    }
}

pub struct SimulatedBiometricProvider {
    secrets: Mutex<BTreeMap<Uuid, LockedKey>>,
    available: AtomicBool,
    allowed: AtomicBool,
    deletion_allowed: AtomicBool,
    presence_calls: AtomicUsize,
    successful_stores: AtomicUsize,
}

impl SimulatedBiometricProvider {
    pub fn new() -> Self {
        Self {
            secrets: Mutex::new(BTreeMap::new()),
            available: AtomicBool::new(true),
            allowed: AtomicBool::new(true),
            deletion_allowed: AtomicBool::new(true),
            presence_calls: AtomicUsize::new(0),
            successful_stores: AtomicUsize::new(0),
        }
    }

    pub fn set_available(&self, available: bool) {
        self.available.store(available, Ordering::SeqCst);
    }

    pub fn set_allowed(&self, allowed: bool) {
        self.allowed.store(allowed, Ordering::SeqCst);
    }

    pub fn set_deletion_allowed(&self, allowed: bool) {
        self.deletion_allowed.store(allowed, Ordering::SeqCst);
    }

    pub fn presence_calls(&self) -> usize {
        self.presence_calls.load(Ordering::SeqCst)
    }

    pub fn successful_stores(&self) -> usize {
        self.successful_stores.load(Ordering::SeqCst)
    }

    pub fn stored_secret_count(&self) -> usize {
        self.secrets.lock().map_or(0, |secrets| secrets.len())
    }

    pub fn stores_only_device_secrets(&self, human_password: &str) -> bool {
        let human = human_password.as_bytes();
        self.secrets.lock().is_ok_and(|secrets| {
            secrets
                .values()
                .all(|secret| secret.expose().as_slice() != human)
        })
    }
}

impl Default for SimulatedBiometricProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl BiometricProvider for SimulatedBiometricProvider {
    fn backend_name(&self) -> &'static str {
        "simulated-biometric"
    }

    fn is_available(&self) -> bool {
        self.available.load(Ordering::SeqCst)
    }

    fn verify_presence(&self, _reason: &str) -> Result<(), VaultError> {
        self.presence_calls.fetch_add(1, Ordering::SeqCst);
        if self.is_available() && self.allowed.load(Ordering::SeqCst) {
            Ok(())
        } else {
            Err(VaultError::AuthenticationFailed)
        }
    }

    fn store_biometric_secret(&self, slot_id: &Uuid, secret: &[u8; 32]) -> Result<(), VaultError> {
        self.verify_presence("Store Coyote biometric device secret")?;
        let mut copied = Zeroizing::new(*secret);
        let key = LockedKey::from_mut_array(&mut copied)?;
        let mut secrets = self
            .secrets
            .lock()
            .map_err(|_| VaultError::AuthenticationFailed)?;
        secrets.insert(*slot_id, key);
        self.successful_stores.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn load_biometric_secret(&self, slot_id: &Uuid, reason: &str) -> Result<LockedKey, VaultError> {
        self.verify_presence(reason)?;
        let secrets = self
            .secrets
            .lock()
            .map_err(|_| VaultError::AuthenticationFailed)?;
        let stored = secrets
            .get(slot_id)
            .ok_or(VaultError::AuthenticationFailed)?;
        let mut copied = Zeroizing::new(*stored.expose());
        LockedKey::from_mut_array(&mut copied)
    }

    fn delete_biometric_secret(&self, slot_id: &Uuid) -> Result<(), VaultError> {
        if !self.deletion_allowed.load(Ordering::SeqCst) {
            return Err(VaultError::AuthenticationFailed);
        }
        let mut secrets = self
            .secrets
            .lock()
            .map_err(|_| VaultError::AuthenticationFailed)?;
        secrets
            .remove(slot_id)
            .map(|_| ())
            .ok_or(VaultError::AuthenticationFailed)
    }
}

pub fn biometric_directory(state_dir: &Path) -> PathBuf {
    state_dir.join(BIOMETRIC_DIRECTORY)
}

pub fn enrolled_biometric_slot_ids(state_dir: &Path) -> Vec<Uuid> {
    let Ok(entries) = fs::read_dir(biometric_directory(state_dir)) else {
        return Vec::new();
    };
    let mut ids = entries
        .flatten()
        .filter_map(|entry| {
            let file_type = entry.file_type().ok()?;
            if !file_type.is_file() || file_type.is_symlink() {
                return None;
            }
            let path = entry.path();
            if path.extension().and_then(|value| value.to_str()) != Some(BIOMETRIC_SUFFIX) {
                return None;
            }
            path.file_stem()
                .and_then(|value| value.to_str())
                .and_then(|value| Uuid::parse_str(value).ok())
        })
        .collect::<Vec<_>>();
    ids.sort_unstable();
    ids.dedup();
    ids
}

pub fn validate_biometric_device_label(device_label: &str) -> Result<(), VaultError> {
    if device_label.is_empty()
        || device_label.chars().count() > MAX_BIOMETRIC_DEVICE_LABEL_CHARS
        || device_label
            .chars()
            .any(|ch| ch.is_control() || coyote_vault_core::envelope::is_bidi_control(ch))
    {
        return Err(VaultError::Crypto("invalid biometric device label"));
    }
    Ok(())
}

pub fn enroll_biometric_presence_prompt() -> &'static str {
    if cfg!(target_os = "macos") {
        "enable Touch ID unlock"
    } else {
        "enable biometric unlock"
    }
}

pub fn enroll_biometric_slot(
    vault: &mut Vault,
    current_factors: UnlockFactors<'_>,
    state_dir: &Path,
    biometric: &dyn BiometricProvider,
    device_label: &str,
    yubikey: Option<(&YubiKeyConfig, &dyn HardwareKeyProvider)>,
    kdf_params: KdfParams,
) -> Result<Uuid, VaultError> {
    validate_biometric_device_label(device_label)?;
    biometric.verify_presence(enroll_biometric_presence_prompt())?;
    enroll_biometric_slot_preverified(
        vault,
        current_factors,
        state_dir,
        biometric,
        device_label,
        yubikey,
        kdf_params,
    )
}

pub(crate) fn enroll_biometric_slot_preverified(
    vault: &mut Vault,
    current_factors: UnlockFactors<'_>,
    state_dir: &Path,
    biometric: &dyn BiometricProvider,
    device_label: &str,
    yubikey: Option<(&YubiKeyConfig, &dyn HardwareKeyProvider)>,
    kdf_params: KdfParams,
) -> Result<Uuid, VaultError> {
    validate_biometric_device_label(device_label)?;
    let directory = biometric_directory(state_dir);
    create_private_directory(&directory)?;
    let temporary_id = random_uuid()?;
    let temporary_path = directory.join(format!("{temporary_id}.{BIOMETRIC_SUFFIX}"));
    write_new_private_file(&temporary_path, generate_keyfile_bytes()?.as_bytes())?;
    let outcome = (|| {
        let keyfile_factor = derive_keyfiles_factor(&[&temporary_path])?;
        let bio_secret_os = LockedKey::generate()?;
        let master_password = SecretString::from(STANDARD_NO_PAD.encode(bio_secret_os.expose()));
        let current_copy = copy_factors(&current_factors);
        let slot_id = vault.add_slot(
            current_factors,
            NewSlotEnrollment {
                label: format!("biometric:{device_label}"),
                master_password: &master_password,
                keyfile_factor: &keyfile_factor,
                yubikey,
                kdf_params,
            },
        )?;
        let final_path = biometric_file(state_dir, &slot_id);
        if final_path.symlink_metadata().is_ok() {
            rollback_slot(vault, current_copy, &slot_id);
            return Err(VaultError::AuthenticationFailed);
        }
        if let Err(error) = fs::rename(&temporary_path, &final_path) {
            rollback_slot(vault, current_copy, &slot_id);
            return Err(VaultError::Io(error));
        }
        if let Err(error) = biometric.store_biometric_secret(&slot_id, bio_secret_os.expose()) {
            rollback_slot(vault, current_copy, &slot_id);
            let _ = zero_wipe_and_remove_file(&final_path);
            return Err(error);
        }
        Ok(slot_id)
    })();
    if outcome.is_err() {
        let _ = zero_wipe_and_remove_file(&temporary_path);
    }
    outcome
}

pub fn unlock_with_biometric_slot(
    vault_path: &Path,
    state_dir: &Path,
    biometric: &dyn BiometricProvider,
    requested_slot: Option<Uuid>,
    hardware_provider: Option<&dyn HardwareKeyProvider>,
) -> Result<Vault, VaultError> {
    unlock_with_biometric_slot_for_session(
        vault_path,
        state_dir,
        biometric,
        requested_slot,
        hardware_provider,
    )
    .map(|(vault, password, keyfile, keyfile_path)| {
        drop(password);
        drop(keyfile);
        drop(keyfile_path);
        vault
    })
}

pub(crate) fn unlock_with_biometric_slot_for_session(
    vault_path: &Path,
    state_dir: &Path,
    biometric: &dyn BiometricProvider,
    requested_slot: Option<Uuid>,
    hardware_provider: Option<&dyn HardwareKeyProvider>,
) -> Result<(Vault, SecretString, LockedKey, PathBuf), VaultError> {
    let directory = biometric_directory(state_dir);
    let entries = fs::read_dir(directory).map_err(|_| VaultError::AuthenticationFailed)?;
    let mut candidates = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|_| VaultError::AuthenticationFailed)?;
        if entry.file_type().map_err(VaultError::Io)?.is_symlink() {
            continue;
        }
        let path = entry.path();
        if path.extension().and_then(|value| value.to_str()) != Some(BIOMETRIC_SUFFIX) {
            continue;
        }
        let Some(slot_id) = path
            .file_stem()
            .and_then(|value| value.to_str())
            .and_then(|value| Uuid::parse_str(value).ok())
        else {
            continue;
        };
        if requested_slot.is_none_or(|requested| requested == slot_id) {
            candidates.push((slot_id, path));
        }
    }
    candidates.sort_by_key(|(slot_id, _)| *slot_id);
    let mut saw_missing_hardware = false;
    let mut last_hardware_error = None;
    for (slot_id, path) in candidates {
        let Some(requires_yubikey) = Vault::slot_requires_yubikey(vault_path, &slot_id)? else {
            continue;
        };
        if requires_yubikey && hardware_provider.is_none() {
            saw_missing_hardware = true;
            continue;
        }
        let attempt = (|| {
            let keyfile_factor = derive_keyfiles_factor(&[&path])?;
            let secret = biometric.load_biometric_secret(&slot_id, "unlock your vault")?;
            let password = SecretString::from(STANDARD_NO_PAD.encode(secret.expose()));
            Vault::open_with_factors(
                vault_path,
                UnlockFactors {
                    master_password: &password,
                    keyfile_factor: &keyfile_factor,
                    hardware_provider: if requires_yubikey {
                        hardware_provider
                    } else {
                        None
                    },
                    target_slot_id: Some(slot_id),
                },
            )
            .map(|vault| (vault, password, keyfile_factor, path.clone()))
        })();
        match attempt {
            Ok((vault, password, keyfile_factor, path)) => {
                return Ok((vault, password, keyfile_factor, path));
            }
            Err(VaultError::HardwareKey(message)) => {
                last_hardware_error = Some(message);
            }
            Err(VaultError::MemoryLock(message)) => return Err(VaultError::MemoryLock(message)),
            Err(VaultError::Rng) => return Err(VaultError::Rng),
            Err(_) => {}
        }
    }
    if saw_missing_hardware {
        return Err(VaultError::HardwareKey(
            "biometric slot requires a YubiKey hardware provider".into(),
        ));
    }
    if let Some(message) = last_hardware_error {
        return Err(VaultError::HardwareKey(message));
    }
    Err(VaultError::AuthenticationFailed)
}

pub fn revoke_biometric_slot(
    vault: &mut Vault,
    current_factors: UnlockFactors<'_>,
    state_dir: &Path,
    biometric: &dyn BiometricProvider,
    slot_id: &Uuid,
) -> Result<(), VaultError> {
    let bio_path = biometric_file(state_dir, slot_id);
    let had_local_file = bio_path.is_file();
    let slots = vault.list_slots()?;
    let target = slots
        .iter()
        .find(|slot| &slot.slot_id == slot_id)
        .ok_or(VaultError::SlotNotFound(*slot_id))?;
    if !target.label.starts_with("biometric:") && !had_local_file {
        return Err(VaultError::Crypto(
            "target slot is not a biometric unlock slot",
        ));
    }
    vault.revoke_slot(current_factors, slot_id)?;
    let file_result = match zero_wipe_and_remove_file(&bio_path) {
        Err(VaultError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        result => result,
    };
    let bio_result = biometric.delete_biometric_secret(slot_id);
    if had_local_file {
        file_result.and(bio_result)
    } else {
        file_result
    }
}

pub fn biometric_file(state_dir: &Path, slot_id: &Uuid) -> PathBuf {
    biometric_directory(state_dir).join(format!("{slot_id}.{BIOMETRIC_SUFFIX}"))
}

/// Prompts for biometric presence and reconstructs both halves of an enrolled biometric slot's
/// split secret: the OS-held 32-byte secret (released only after Touch ID / Windows Hello) and the
/// device-local `.bio` keyfile factor.
///
/// Used by step-up authentication so callers can **cryptographically** verify the slot with
/// `Vault::verify_slot` instead of trusting a bare presence prompt; a stale `.bio` file whose OS
/// secret is gone, or an orphaned file for a revoked slot, therefore fails closed.
pub(crate) fn load_biometric_slot_factors(
    state_dir: &Path,
    biometric: &dyn BiometricProvider,
    slot_id: &Uuid,
    reason: &str,
) -> Result<(SecretString, LockedKey), VaultError> {
    let path = biometric_file(state_dir, slot_id);
    let metadata = fs::symlink_metadata(&path).map_err(|_| VaultError::AuthenticationFailed)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(VaultError::AuthenticationFailed);
    }
    let keyfile_factor = match derive_keyfiles_factor(&[&path]) {
        Ok(factor) => factor,
        Err(VaultError::MemoryLock(message)) => return Err(VaultError::MemoryLock(message)),
        Err(VaultError::Rng) => return Err(VaultError::Rng),
        Err(_) => return Err(VaultError::AuthenticationFailed),
    };
    let secret = biometric.load_biometric_secret(slot_id, reason)?;
    let password = SecretString::from(STANDARD_NO_PAD.encode(secret.expose()));
    Ok((password, keyfile_factor))
}

fn rollback_slot(vault: &mut Vault, factors: UnlockFactors<'_>, slot_id: &Uuid) {
    let _ = vault.revoke_slot(factors, slot_id);
}

fn copy_factors<'a>(factors: &UnlockFactors<'a>) -> UnlockFactors<'a> {
    UnlockFactors {
        master_password: factors.master_password,
        keyfile_factor: factors.keyfile_factor,
        hardware_provider: factors.hardware_provider,
        target_slot_id: factors.target_slot_id,
    }
}

fn random_uuid() -> Result<Uuid, VaultError> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| VaultError::Rng)?;
    Ok(uuid::Builder::from_random_bytes(bytes).into_uuid())
}

/// Creates a `0700` private directory on disk while refusing symbolic links.
pub fn create_private_directory(path: &Path) -> Result<(), VaultError> {
    if let Ok(metadata) = fs::symlink_metadata(path)
        && (metadata.file_type().is_symlink() || !metadata.is_dir())
    {
        return Err(VaultError::Crypto("private path must be a real directory"));
    }
    fs::create_dir_all(path)?;
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(VaultError::Crypto("private path must be a real directory"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
        let verified = fs::symlink_metadata(path)?;
        if verified.file_type().is_symlink()
            || !verified.is_dir()
            || verified.permissions().mode() & 0o777 != 0o700
        {
            return Err(VaultError::Crypto("private directory permissions mismatch"));
        }
    }
    Ok(())
}

pub(crate) fn zero_wipe_and_remove_file(path: &Path) -> Result<(), VaultError> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.file_type().is_symlink() && metadata.is_file() && metadata.len() <= 65_536 {
        let length = usize::try_from(metadata.len()).map_err(|_| VaultError::Serialization)?;
        let zeros = Zeroizing::new(vec![0u8; length]);
        let mut file = OpenOptions::new().write(true).open(path)?;
        file.write_all(&zeros)?;
        file.sync_all()?;
    }
    fs::remove_file(path)?;
    Ok(())
}

fn write_new_private_file(path: &Path, bytes: &[u8]) -> Result<(), VaultError> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux", test))]
fn verify_stored_biometric_secret(
    loaded: Result<LockedKey, VaultError>,
    expected: &[u8; 32],
) -> Result<(), VaultError> {
    use subtle::ConstantTimeEq;
    let loaded = loaded?;
    if bool::from(loaded.expose().ct_eq(expected)) {
        Ok(())
    } else {
        Err(VaultError::AuthenticationFailed)
    }
}

fn decode_locked_key(encoded: &[u8]) -> Result<LockedKey, VaultError> {
    let text = Zeroizing::new(
        std::str::from_utf8(encoded)
            .map_err(|_| VaultError::AuthenticationFailed)?
            .trim_ascii()
            .to_owned(),
    );
    let decoded = Zeroizing::new(
        STANDARD_NO_PAD
            .decode(text.as_bytes())
            .map_err(|_| VaultError::AuthenticationFailed)?,
    );
    let mut bytes = Zeroizing::new(
        <[u8; 32]>::try_from(decoded.as_slice()).map_err(|_| VaultError::AuthenticationFailed)?,
    );
    LockedKey::from_mut_array(&mut bytes)
}

#[cfg(any(target_os = "linux", test))]
fn classify_fprintd_result(
    success: bool,
    stdout: &[u8],
    stderr: &[u8],
) -> Option<Result<(), VaultError>> {
    if success {
        return Some(Ok(()));
    }
    let mut combined = Vec::with_capacity(stdout.len() + stderr.len());
    combined.extend_from_slice(stdout);
    combined.extend_from_slice(stderr);
    let diagnostic = String::from_utf8_lossy(&combined).to_ascii_lowercase();
    if [
        "no devices available",
        "list_devices failed",
        "no fingers enrolled",
        "noenrolledfingers",
    ]
    .iter()
    .any(|needle| diagnostic.contains(needle))
    {
        None
    } else {
        Some(Err(VaultError::AuthenticationFailed))
    }
}

#[cfg(any(target_os = "linux", test))]
fn classify_pkcheck_status(code: Option<i32>) -> Result<(), VaultError> {
    if code == Some(0) {
        Ok(())
    } else {
        Err(VaultError::AuthenticationFailed)
    }
}

#[cfg(target_os = "macos")]
mod platform {
    use std::{io::Write, process::Command};

    use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
    use coyote_vault_core::VaultError;
    use uuid::Uuid;
    use zeroize::Zeroizing;

    use crate::subprocess::{
        INTERACTIVE_TIMEOUT, NON_INTERACTIVE_TIMEOUT, PROBE_TIMEOUT, run_command_with_timeout,
    };

    use super::{LockedKey, decode_locked_key};

    const SERVICE: &str = "coyote.vault.biometric.v1";

    pub(crate) const HELPER_MACHO: &[u8] =
        include_bytes!(concat!(env!("OUT_DIR"), "/touchid_helper.macho"));
    pub(crate) const HELPER_PLIST: &[u8] =
        include_bytes!(concat!(env!("OUT_DIR"), "/touchid_helper.plist"));
    pub(crate) const HELPER_ICNS: &[u8] =
        include_bytes!(concat!(env!("OUT_DIR"), "/touchid_helper.icns"));
    pub(crate) const HELPER_CODE_RESOURCES: &[u8] =
        include_bytes!(concat!(env!("OUT_DIR"), "/touchid_helper.coderesources"));
    use sha2::{Digest, Sha384};
    use std::{
        fs::{self, OpenOptions},
        path::{Path, PathBuf},
    };
    use subtle::ConstantTimeEq;

    pub(crate) fn app_path(state_dir: &Path) -> PathBuf {
        state_dir.join("macos-auth").join("Coyote Vault.app")
    }

    fn file_matches(path: &Path, expected: &[u8]) -> Result<bool, VaultError> {
        use std::os::unix::fs::PermissionsExt;
        let Ok(metadata) = fs::symlink_metadata(path) else {
            return Ok(false);
        };
        if metadata.file_type().is_symlink()
            || !metadata.is_file()
            || metadata.permissions().mode() & 0o022 != 0
            || metadata.len() != expected.len() as u64
        {
            return Ok(false);
        }
        let bytes = fs::read(path)?;
        let actual = Sha384::digest(&bytes);
        Ok(bool::from(actual.ct_eq(&Sha384::digest(expected))))
    }

    fn verified_helper(state_dir: &Path) -> Result<PathBuf, VaultError> {
        let contents = app_path(state_dir).join("Contents");
        let executable = contents.join("MacOS").join("Coyote Vault");
        let files = [
            (contents.join("Info.plist"), HELPER_PLIST),
            (contents.join("Resources").join("AppIcon.icns"), HELPER_ICNS),
            (
                contents.join("_CodeSignature").join("CodeResources"),
                HELPER_CODE_RESOURCES,
            ),
            (executable.clone(), HELPER_MACHO),
        ];
        for (path, expected) in files {
            if !file_matches(&path, expected)? {
                return Err(VaultError::AuthenticationFailed);
            }
        }
        Ok(executable)
    }

    fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> Result<(), VaultError> {
        use std::os::unix::fs::OpenOptionsExt;
        let parent = path.parent().ok_or(VaultError::AuthenticationFailed)?;
        super::create_private_directory(parent)?;
        let temporary = parent.join(format!(".coyote-auth-{}.tmp", Uuid::new_v4()));
        let result = (|| {
            let mut options = OpenOptions::new();
            options.write(true).create_new(true).mode(mode);
            let mut file = options.open(&temporary)?;
            file.write_all(bytes)?;
            file.sync_all()?;
            fs::rename(&temporary, path)?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(temporary);
        }
        result
    }

    fn write_if_changed(path: &Path, bytes: &[u8], mode: u32) -> Result<(), VaultError> {
        if !file_matches(path, bytes)? {
            write_atomic(path, bytes, mode)?;
        }
        Ok(())
    }

    pub(super) fn ensure_helper(state_dir: &Path) -> Result<PathBuf, VaultError> {
        let app = app_path(state_dir);
        let contents = app.join("Contents");
        let resources = contents.join("Resources");
        let executables = contents.join("MacOS");
        let signatures = contents.join("_CodeSignature");
        let auth_directory = app.parent().ok_or(VaultError::AuthenticationFailed)?;
        for directory in [
            auth_directory,
            &app,
            &contents,
            &resources,
            &executables,
            &signatures,
        ] {
            super::create_private_directory(directory)?;
        }
        write_if_changed(&contents.join("Info.plist"), HELPER_PLIST, 0o600)?;
        write_if_changed(&resources.join("AppIcon.icns"), HELPER_ICNS, 0o600)?;
        write_if_changed(
            &signatures.join("CodeResources"),
            HELPER_CODE_RESOURCES,
            0o600,
        )?;
        write_if_changed(&executables.join("Coyote Vault"), HELPER_MACHO, 0o755)?;
        verified_helper(state_dir)
    }

    pub fn backend_name() -> &'static str {
        "macos-touch-id"
    }

    pub fn is_available(state_dir: &Path) -> bool {
        let Ok(executable) = ensure_helper(state_dir) else {
            return false;
        };
        let mut cmd = Command::new(executable);
        cmd.arg("check");
        run_command_with_timeout(&mut cmd, None, PROBE_TIMEOUT).is_ok_and(|output| {
            output.status.success() && output.stdout.trim_ascii() == b"available"
        })
    }

    pub fn verify_presence(state_dir: &Path, reason: &str) -> Result<(), VaultError> {
        let cleaned = reason
            .chars()
            .filter(|character| !char::is_control(*character))
            .take(120)
            .collect::<String>();
        let cleaned = if cleaned.is_empty() {
            "unlock your vault"
        } else {
            &cleaned
        };
        let localized = cleaned.trim_end_matches('.');
        let executable = ensure_helper(state_dir)?;
        let mut cmd = Command::new(executable);
        cmd.arg("verify").env("COYOTE_BIO_REASON", localized);
        let output = run_command_with_timeout(&mut cmd, None, INTERACTIVE_TIMEOUT)
            .map_err(|_| VaultError::AuthenticationFailed)?;
        if output.status.success() && output.stdout.trim_ascii() == b"ok" {
            Ok(())
        } else {
            Err(VaultError::AuthenticationFailed)
        }
    }

    pub fn store_biometric_secret(slot_id: &Uuid, secret: &[u8; 32]) -> Result<(), VaultError> {
        let encoded = Zeroizing::new(STANDARD_NO_PAD.encode(secret));
        let command = Zeroizing::new(format!(
            "add-generic-password -U -s \"{SERVICE}\" -a \"{slot_id}\" -w \"{}\"\n",
            encoded.as_str()
        ));
        let mut cmd = Command::new("/usr/bin/security");
        cmd.arg("-i");
        let output =
            run_command_with_timeout(&mut cmd, Some(command.as_bytes()), NON_INTERACTIVE_TIMEOUT)
                .map_err(VaultError::Io)?;
        if !output.status.success() {
            return Err(VaultError::AuthenticationFailed);
        }
        super::verify_stored_biometric_secret(load_biometric_secret(slot_id), secret)
    }

    pub fn load_biometric_secret(slot_id: &Uuid) -> Result<LockedKey, VaultError> {
        let mut cmd = Command::new("/usr/bin/security");
        cmd.args(["find-generic-password", "-s", SERVICE, "-a"])
            .arg(slot_id.to_string())
            .arg("-w");
        let output = run_command_with_timeout(&mut cmd, None, NON_INTERACTIVE_TIMEOUT)
            .map_err(|_| VaultError::AuthenticationFailed)?;
        if !output.status.success() {
            return Err(VaultError::AuthenticationFailed);
        }
        decode_locked_key(output.stdout.as_slice())
    }

    pub fn delete_biometric_secret(slot_id: &Uuid) -> Result<(), VaultError> {
        let mut cmd = Command::new("/usr/bin/security");
        cmd.args(["delete-generic-password", "-s", SERVICE, "-a"])
            .arg(slot_id.to_string());
        let output = run_command_with_timeout(&mut cmd, None, NON_INTERACTIVE_TIMEOUT)
            .map_err(|_| VaultError::AuthenticationFailed)?;
        if output.status.success() {
            Ok(())
        } else {
            Err(VaultError::AuthenticationFailed)
        }
    }
}

#[cfg(target_os = "windows")]
mod platform {
    use std::{
        fs,
        path::{Path, PathBuf},
        process::Command,
        time::Duration,
    };

    use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
    use coyote_vault_core::VaultError;
    use uuid::Uuid;
    use zeroize::Zeroizing;

    use crate::subprocess::{
        INTERACTIVE_TIMEOUT, NON_INTERACTIVE_TIMEOUT, run_command_with_timeout,
    };

    use super::{LockedKey, decode_locked_key};

    const WINRT_PRELUDE: &str = r#"
Add-Type -AssemblyName System.Runtime.WindowsRuntime;
$asTaskGeneric = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
    $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1'
})[0];
function Await-WinRt($WinRtOp, [Type]$ResultType) {
    $asTask = $asTaskGeneric.MakeGenericMethod($ResultType);
    $netTask = $asTask.Invoke($null, @($WinRtOp));
    if (-not $netTask.Wait(60000)) { throw 'WinRT operation timed out'; }
    return $netTask.Result;
}
"#;

    pub fn backend_name() -> &'static str {
        "windows-hello"
    }

    pub(crate) fn system_powershell_path() -> Result<PathBuf, VaultError> {
        let root = std::env::var_os("SYSTEMROOT")
            .or_else(|| std::env::var_os("WINDIR"))
            .map(PathBuf::from)
            .ok_or(VaultError::AuthenticationFailed)?;
        let candidate = root
            .join("System32")
            .join("WindowsPowerShell")
            .join("v1.0")
            .join("powershell.exe");
        if candidate.is_file() {
            Ok(candidate)
        } else {
            Err(VaultError::AuthenticationFailed)
        }
    }

    fn powershell(
        script: &str,
        input: Option<&[u8]>,
        timeout: Duration,
    ) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        let mut cmd = Command::new(system_powershell_path()?);
        cmd.args(["-NoProfile", "-NonInteractive", "-Command", script]);
        let output = run_command_with_timeout(&mut cmd, input, timeout)
            .map_err(|_| VaultError::AuthenticationFailed)?;
        if output.status.success() {
            Ok(output.stdout)
        } else {
            Err(VaultError::AuthenticationFailed)
        }
    }

    fn powershell_secret(
        script: &str,
        input: &[u8],
        environment_name: &str,
        environment_value: &str,
        timeout: Duration,
    ) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        let mut cmd = Command::new(system_powershell_path()?);
        cmd.args(["-NoProfile", "-NonInteractive", "-Command", script])
            .env(environment_name, environment_value);
        let output = run_command_with_timeout(&mut cmd, Some(input), timeout)
            .map_err(|_| VaultError::AuthenticationFailed)?;
        if !output.status.success() {
            return Err(VaultError::AuthenticationFailed);
        }
        Ok(output.stdout)
    }

    pub fn is_available(_state_dir: &Path) -> bool {
        let script = format!(
            "{WINRT_PRELUDE}\n$op = [Windows.Security.Credentials.KeyCredentialManager,Windows.Security.Credentials,ContentType=WindowsRuntime]::IsSupportedAsync();\n$result = Await-WinRt $op ([bool]);\nif ($result) {{ [Console]::Out.Write('available') }} else {{ [Console]::Out.Write('unavailable') }}"
        );
        powershell(&script, None, NON_INTERACTIVE_TIMEOUT)
            .is_ok_and(|output| output.trim_ascii() == b"available")
    }

    pub fn verify_presence(_state_dir: &Path, reason: &str) -> Result<(), VaultError> {
        let mut challenge = Zeroizing::new([0u8; 32]);
        getrandom::fill(challenge.as_mut_slice()).map_err(|_| VaultError::Rng)?;
        let encoded = Zeroizing::new(STANDARD_NO_PAD.encode(challenge.as_slice()));
        let reason: String = reason
            .chars()
            .filter(|character| !char::is_control(*character))
            .take(120)
            .collect();
        let script = format!(
            r#"{WINRT_PRELUDE}
Add-Type -AssemblyName System.Security;
$manager = [Windows.Security.Credentials.KeyCredentialManager,Windows.Security.Credentials,ContentType=WindowsRuntime];
$creationOption = [Windows.Security.Credentials.KeyCredentialCreationOption,Windows.Security.Credentials,ContentType=WindowsRuntime]::OpenIfExists;
$retrievalType = [Windows.Security.Credentials.KeyCredentialRetrievalResult,Windows.Security.Credentials,ContentType=WindowsRuntime];
$opResultType = [Windows.Security.Credentials.KeyCredentialOperationResult,Windows.Security.Credentials,ContentType=WindowsRuntime];
$cryptoBuffer = [Windows.Security.Cryptography.CryptographicBuffer,Windows.Security.Cryptography,ContentType=WindowsRuntime];
$createOp = $manager::RequestCreateAsync('coyote.biometric.v1', $creationOption);
$credential = Await-WinRt $createOp $retrievalType;
if ($credential.Status -ne 'Success') {{ exit 1; }}
$challengeText = [Console]::In.ReadToEnd().Trim();
$buffer = $cryptoBuffer::DecodeFromBase64String($challengeText);
$signOp = $credential.Credential.RequestSignAsync($buffer);
$result = Await-WinRt $signOp $opResultType;
if ($result.Status -ne 'Success') {{ exit 1; }}
$signature = $cryptoBuffer::EncodeToBase64String($result.Result);
if ([string]::IsNullOrWhiteSpace($signature)) {{ exit 1; }}
[Console]::Out.Write($signature);
"#
        );
        let output = powershell_secret(
            &script,
            encoded.as_bytes(),
            "COYOTE_BIO_REASON",
            &reason,
            INTERACTIVE_TIMEOUT,
        )?;
        if output.is_empty() {
            Err(VaultError::AuthenticationFailed)
        } else {
            Ok(())
        }
    }

    fn blob_path(state_dir: &Path, slot_id: &Uuid) -> PathBuf {
        super::biometric_directory(state_dir).join(format!("{slot_id}.dpapi"))
    }

    pub fn store_biometric_secret_at(
        state_dir: &Path,
        slot_id: &Uuid,
        secret: &[u8; 32],
    ) -> Result<(), VaultError> {
        super::create_private_directory(&super::biometric_directory(state_dir))?;
        let entropy = format!("coyote:v1:cnsa2:winhello-dpapi:{slot_id}");
        let script = r#"
Add-Type -AssemblyName System.Security;
$inputText = [Console]::In.ReadToEnd().Trim();
$secretBytes = [Convert]::FromBase64String($inputText);
$entropyBytes = [Text.Encoding]::UTF8.GetBytes($env:COYOTE_DPAPI_ENTROPY);
$protectedBytes = [System.Security.Cryptography.ProtectedData]::Protect($secretBytes, $entropyBytes, [System.Security.Cryptography.DataProtectionScope]::CurrentUser);
[Array]::Clear($secretBytes, 0, $secretBytes.Length);
[Console]::Out.Write([Convert]::ToBase64String($protectedBytes));
"#;
        let input = Zeroizing::new(STANDARD_NO_PAD.encode(secret));
        let output = powershell_secret(
            script,
            input.as_bytes(),
            "COYOTE_DPAPI_ENTROPY",
            &entropy,
            NON_INTERACTIVE_TIMEOUT,
        )?;
        if output.is_empty() {
            return Err(VaultError::AuthenticationFailed);
        }
        super::write_new_private_file(&blob_path(state_dir, slot_id), &output)?;
        super::verify_stored_biometric_secret(load_biometric_secret_at(state_dir, slot_id), secret)
    }

    pub fn load_biometric_secret_at(
        state_dir: &Path,
        slot_id: &Uuid,
    ) -> Result<LockedKey, VaultError> {
        let encrypted = Zeroizing::new(fs::read(blob_path(state_dir, slot_id))?);
        let entropy = format!("coyote:v1:cnsa2:winhello-dpapi:{slot_id}");
        let script = r#"
Add-Type -AssemblyName System.Security;
$protectedBytes = [Convert]::FromBase64String([Console]::In.ReadToEnd().Trim());
$entropyBytes = [Text.Encoding]::UTF8.GetBytes($env:COYOTE_DPAPI_ENTROPY);
$secretBytes = [System.Security.Cryptography.ProtectedData]::Unprotect($protectedBytes, $entropyBytes, [System.Security.Cryptography.DataProtectionScope]::CurrentUser);
[Console]::Out.Write([Convert]::ToBase64String($secretBytes));
[Array]::Clear($secretBytes, 0, $secretBytes.Length);
"#;
        let output = powershell_secret(
            script,
            &encrypted,
            "COYOTE_DPAPI_ENTROPY",
            &entropy,
            NON_INTERACTIVE_TIMEOUT,
        )?;
        decode_locked_key(&output)
    }

    pub fn delete_biometric_secret(state_dir: &Path, slot_id: &Uuid) -> Result<(), VaultError> {
        super::zero_wipe_and_remove_file(&blob_path(state_dir, slot_id))
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use std::{fs, process::Command};

    use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
    use coyote_vault_core::VaultError;
    use uuid::Uuid;
    use zeroize::Zeroizing;

    use crate::subprocess::{
        INTERACTIVE_TIMEOUT, NON_INTERACTIVE_TIMEOUT, PROBE_TIMEOUT, run_command_with_timeout,
    };

    use super::{LockedKey, decode_locked_key};

    const SERVICE: &str = "coyote.vault.biometric.v1";

    const SECRET_TOOL_CANDIDATES: &[&str] = &[
        "/usr/bin/secret-tool",
        "/bin/secret-tool",
        "/run/current-system/sw/bin/secret-tool",
    ];
    const PKCHECK_CANDIDATES: &[&str] = &[
        "/usr/bin/pkcheck",
        "/bin/pkcheck",
        "/run/current-system/sw/bin/pkcheck",
    ];
    const FPRINTD_VERIFY_CANDIDATES: &[&str] = &[
        "/usr/bin/fprintd-verify",
        "/bin/fprintd-verify",
        "/run/current-system/sw/bin/fprintd-verify",
    ];

    fn trusted_linux_tool(candidates: &[&'static str]) -> Option<&'static str> {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        candidates.iter().copied().find(|path| {
            fs::symlink_metadata(path).is_ok_and(|meta| {
                if meta.is_file() && !meta.file_type().is_symlink() {
                    return meta.uid() == 0 && meta.permissions().mode() & 0o022 == 0;
                }
                if meta.file_type().is_symlink() && path.starts_with("/run/current-system/sw/bin/")
                {
                    return fs::canonicalize(path).is_ok_and(|resolved| {
                        resolved.starts_with("/nix/store/")
                            && fs::symlink_metadata(&resolved).is_ok_and(|target_meta| {
                                target_meta.is_file()
                                    && !target_meta.file_type().is_symlink()
                                    && target_meta.uid() == 0
                                    && target_meta.permissions().mode() & 0o022 == 0
                            })
                    });
                }
                false
            })
        })
    }

    fn secret_tool_bin() -> Result<&'static str, VaultError> {
        trusted_linux_tool(SECRET_TOOL_CANDIDATES).ok_or(VaultError::AuthenticationFailed)
    }

    pub fn backend_name() -> &'static str {
        "linux-secret-service"
    }

    pub fn is_available() -> bool {
        let Some(secret_tool) = trusted_linux_tool(SECRET_TOOL_CANDIDATES) else {
            return false;
        };
        let secret_service = std::env::var_os("DBUS_SESSION_BUS_ADDRESS")
            .is_some_and(|value| !value.is_empty())
            && {
                let mut cmd = Command::new(secret_tool);
                cmd.arg("--version");
                run_command_with_timeout(&mut cmd, None, PROBE_TIMEOUT)
                    .is_ok_and(|output| output.status.success())
            };
        if !secret_service {
            return false;
        }
        let polkit = trusted_linux_tool(PKCHECK_CANDIDATES).is_some_and(|bin| {
            let mut cmd = Command::new(bin);
            cmd.arg("--version");
            run_command_with_timeout(&mut cmd, None, PROBE_TIMEOUT)
                .is_ok_and(|output| output.status.success())
        });
        let fingerprint = trusted_linux_tool(FPRINTD_VERIFY_CANDIDATES).is_some_and(|bin| {
            let mut cmd = Command::new(bin);
            cmd.arg("--help");
            match run_command_with_timeout(&mut cmd, None, PROBE_TIMEOUT) {
                Ok(_) => true,
                Err(error) => error.kind() != std::io::ErrorKind::NotFound,
            }
        });
        polkit || fingerprint
    }

    pub fn verify_presence(_reason: &str) -> Result<(), VaultError> {
        if let Some(fprintd) = trusted_linux_tool(FPRINTD_VERIFY_CANDIDATES) {
            let mut cmd = Command::new(fprintd);
            cmd.env("LC_ALL", "C");
            match run_command_with_timeout(&mut cmd, None, INTERACTIVE_TIMEOUT) {
                Ok(output) => {
                    if let Some(result) = super::classify_fprintd_result(
                        output.status.success(),
                        &output.stdout,
                        &output.stderr,
                    ) {
                        return result;
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return Err(VaultError::AuthenticationFailed),
            }
        }
        let pkcheck =
            trusted_linux_tool(PKCHECK_CANDIDATES).ok_or(VaultError::AuthenticationFailed)?;
        let stat = fs::read_to_string("/proc/self/stat")?;
        let closing = stat.rfind(')').ok_or(VaultError::AuthenticationFailed)?;
        let remainder = stat
            .get(closing + 1..)
            .ok_or(VaultError::AuthenticationFailed)?;
        let start_time = remainder
            .split_whitespace()
            .nth(19)
            .ok_or(VaultError::AuthenticationFailed)?;
        use std::os::unix::fs::MetadataExt;
        let uid = fs::metadata("/proc/self")?.uid();
        let process = format!("{},{},{}", std::process::id(), start_time, uid);
        let mut cmd = Command::new(pkcheck);
        cmd.args(["--action-id", "org.freedesktop.policykit.exec", "--process"])
            .arg(process)
            .arg("--allow-user-interaction");
        match run_command_with_timeout(&mut cmd, None, INTERACTIVE_TIMEOUT) {
            Ok(output) => super::classify_pkcheck_status(output.status.code()),
            Err(_) => Err(VaultError::AuthenticationFailed),
        }
    }

    pub fn store_biometric_secret(slot_id: &Uuid, secret: &[u8; 32]) -> Result<(), VaultError> {
        let encoded = Zeroizing::new(STANDARD_NO_PAD.encode(secret));
        let mut cmd = Command::new(secret_tool_bin()?);
        cmd.args([
            "store",
            "--label=Coyote Biometric Slot",
            "service",
            SERVICE,
            "slot_id",
        ])
        .arg(slot_id.to_string());
        let output =
            run_command_with_timeout(&mut cmd, Some(encoded.as_bytes()), NON_INTERACTIVE_TIMEOUT)
                .map_err(|_| VaultError::AuthenticationFailed)?;
        if !output.status.success() {
            return Err(VaultError::AuthenticationFailed);
        }
        super::verify_stored_biometric_secret(load_biometric_secret(slot_id), secret)
    }

    pub fn load_biometric_secret(slot_id: &Uuid) -> Result<LockedKey, VaultError> {
        let mut cmd = Command::new(secret_tool_bin()?);
        cmd.args(["lookup", "service", SERVICE, "slot_id"])
            .arg(slot_id.to_string());
        let output = run_command_with_timeout(&mut cmd, None, NON_INTERACTIVE_TIMEOUT)
            .map_err(|_| VaultError::AuthenticationFailed)?;
        if !output.status.success() {
            return Err(VaultError::AuthenticationFailed);
        }
        decode_locked_key(output.stdout.as_slice())
    }

    pub fn delete_biometric_secret(slot_id: &Uuid) -> Result<(), VaultError> {
        let mut cmd = Command::new(secret_tool_bin()?);
        cmd.args(["clear", "service", SERVICE, "slot_id"])
            .arg(slot_id.to_string());
        let output = run_command_with_timeout(&mut cmd, None, NON_INTERACTIVE_TIMEOUT)
            .map_err(|_| VaultError::AuthenticationFailed)?;
        if output.status.success() {
            Ok(())
        } else {
            Err(VaultError::AuthenticationFailed)
        }
    }
}

#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
mod platform {
    use coyote_vault_core::VaultError;
    use uuid::Uuid;

    use super::LockedKey;

    pub fn backend_name() -> &'static str {
        "unavailable"
    }
    pub fn is_available() -> bool {
        false
    }
    pub fn verify_presence(_reason: &str) -> Result<(), VaultError> {
        Err(VaultError::AuthenticationFailed)
    }
    pub fn store_biometric_secret(_slot_id: &Uuid, _secret: &[u8; 32]) -> Result<(), VaultError> {
        Err(VaultError::AuthenticationFailed)
    }
    pub fn load_biometric_secret(_slot_id: &Uuid) -> Result<LockedKey, VaultError> {
        Err(VaultError::AuthenticationFailed)
    }
    pub fn delete_biometric_secret(_slot_id: &Uuid) -> Result<(), VaultError> {
        Err(VaultError::AuthenticationFailed)
    }
}

#[cfg(test)]
mod tests {
    use coyote_vault_core::VaultError;

    #[cfg(target_os = "macos")]
    use super::BiometricProvider;
    use super::{classify_fprintd_result, classify_pkcheck_status, verify_stored_biometric_secret};

    #[test]
    fn biometric_secret_readback_requires_constant_time_exact_match() {
        let expected = [0x42; 32];
        let mut copied = zeroize::Zeroizing::new(expected);
        let loaded = coyote_vault_core::memory::LockedKey::from_mut_array(&mut copied).unwrap();
        assert!(verify_stored_biometric_secret(Ok(loaded), &expected).is_ok());
        let mut different = zeroize::Zeroizing::new([0x24; 32]);
        let loaded = coyote_vault_core::memory::LockedKey::from_mut_array(&mut different).unwrap();
        assert!(matches!(
            verify_stored_biometric_secret(Ok(loaded), &expected),
            Err(VaultError::AuthenticationFailed)
        ));
        assert!(matches!(
            verify_stored_biometric_secret(Err(VaultError::AuthenticationFailed), &expected),
            Err(VaultError::AuthenticationFailed)
        ));
    }

    #[test]
    fn fprintd_only_falls_through_for_absent_or_unenrolled_devices() {
        assert!(matches!(
            classify_fprintd_result(true, b"", b""),
            Some(Ok(()))
        ));
        for diagnostic in [
            "No devices available",
            "List_Devices failed",
            "No fingers enrolled",
            "NoEnrolledFingers",
        ] {
            assert!(classify_fprintd_result(false, diagnostic.as_bytes(), b"").is_none());
            assert!(classify_fprintd_result(false, b"", diagnostic.as_bytes()).is_none());
        }
        for diagnostic in [
            "fingerprint did not match",
            "verification timed out",
            "cancelled",
        ] {
            assert!(matches!(
                classify_fprintd_result(false, diagnostic.as_bytes(), b""),
                Some(Err(VaultError::AuthenticationFailed))
            ));
        }
    }

    #[test]
    fn pkcheck_cancel_no_agent_and_unknown_statuses_fail_closed() {
        assert!(classify_pkcheck_status(Some(0)).is_ok());
        for code in [Some(1), Some(2), Some(3), None] {
            assert!(matches!(
                classify_pkcheck_status(code),
                Err(VaultError::AuthenticationFailed)
            ));
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn native_touchid_bundle_is_private_signed_and_digest_verified() {
        use sha2::{Digest, Sha384};
        use std::os::unix::fs::PermissionsExt;
        use subtle::ConstantTimeEq;

        let directory = tempfile::TempDir::new().unwrap();
        let state = directory.path().join("state");
        let provider = super::SystemBiometricProvider::new(state.clone());
        let _available = provider.is_available();
        let app = super::platform::app_path(&state);
        let plist = std::fs::read_to_string(app.join("Contents/Info.plist")).unwrap();
        assert!(plist.contains("<key>CFBundleDisplayName</key><string>Coyote Vault</string>"));
        assert!(plist.contains("<key>CFBundleExecutable</key><string>Coyote Vault</string>"));
        assert!(
            std::process::Command::new("/usr/bin/codesign")
                .arg("--verify")
                .arg(&app)
                .status()
                .unwrap()
                .success()
        );
        let contents = app.join("Contents");
        let icon_path = contents.join("Resources/AppIcon.icns");
        let icon = std::fs::read(&icon_path).unwrap();
        assert!(icon.starts_with(b"icns"));
        assert!(icon.ends_with(include_bytes!("../assets/app-icon.png")));
        for directory in [app.parent().unwrap(), &contents.join("_CodeSignature")] {
            assert_eq!(
                std::fs::symlink_metadata(directory)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
        }
        let files = [
            (contents.join("Info.plist"), super::platform::HELPER_PLIST),
            (icon_path, super::platform::HELPER_ICNS),
            (
                contents.join("_CodeSignature/CodeResources"),
                super::platform::HELPER_CODE_RESOURCES,
            ),
            (
                contents.join("MacOS/Coyote Vault"),
                super::platform::HELPER_MACHO,
            ),
        ];
        for (path, expected) in files {
            let metadata = std::fs::symlink_metadata(&path).unwrap();
            assert!(metadata.is_file() && !metadata.file_type().is_symlink());
            assert_eq!(metadata.permissions().mode() & 0o022, 0);
            let digest = Sha384::digest(std::fs::read(&path).unwrap());
            assert!(bool::from(digest.ct_eq(&Sha384::digest(expected))));
            std::fs::write(&path, b"changed").unwrap();
            let _available = provider.is_available();
            let repaired = Sha384::digest(std::fs::read(&path).unwrap());
            assert!(bool::from(repaired.ct_eq(&Sha384::digest(expected))));
        }
        let source = include_str!("biometrics.rs");
        let production = source.split("#[cfg(test)]").next().unwrap();
        assert!(production.contains("cleaned.trim_end_matches('.')"));
        assert!(!production.contains("Coyote Vault is trying to"));
        let runtime_signing = ["/usr/bin/", "code", "sign"].concat();
        assert!(!production.contains(&runtime_signing));
        let retired = ["/usr/bin/", "osa", "script"].concat();
        assert!(!source.contains(&retired));
        // Unregister the temporary test bundle from LaunchServices so it never lingers in the Apps launcher.
        let _ = std::process::Command::new(
            "/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister",
        )
        .args(["-u"])
        .arg(&app)
        .status();
    }
}
