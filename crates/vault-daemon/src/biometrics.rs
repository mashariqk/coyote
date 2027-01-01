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
//!
//! Platform verification and trust boundaries:
//! - **macOS (`macos-touch-id`):** Extracts and SHA-384 digest-verifies the embedded ad-hoc signed
//!   LocalAuthentication helper bundle inside `0700` `state_dir/macos-auth/` before prompting for
//!   Touch ID, and stores the OS secret half in the macOS Keychain via `/usr/bin/security -i`.
//! - **Windows (`windows-hello`):** Signs a random 32-byte challenge through WinRT
//!   `KeyCredentialManager` (Windows Hello) and protects the OS secret half under `CurrentUser`
//!   DPAPI (`state_dir/biometrics/<slot_id>.dpapi`) with slot-bound entropy.
//! - **Linux (`linux-secret-service`):** Verifies presence via root-owned `fprintd-verify` or
//!   `pkcheck` Polkit user interaction and stores the OS secret half in D-Bus Secret Service.
//! - Biometric slots never store the human Master Password, and biometric Step-Up operations
//!   cryptographically re-derive and verify the slot's `DEK` rather than trusting bare presence.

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
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::Zeroizing;

/// Subdirectory inside `state_dir` holding private `0600` `.bio` split-key files and Windows `.dpapi` blobs.
const BIOMETRIC_DIRECTORY: &str = "biometrics";
/// File extension for device-local biometric split-key files (`<slot_id>.bio`).
const BIOMETRIC_SUFFIX: &str = "bio";
/// Maximum allowed Unicode scalar character length for a user-supplied biometric device label.
const MAX_BIOMETRIC_DEVICE_LABEL_CHARS: usize = 54;

/// Cross-platform abstraction over OS biometric user-presence prompts and OS-held 32-byte
/// biometric slot secrets.
pub trait BiometricProvider: Send + Sync {
    /// Returns the static identifier of the active biometric backend (e.g. `"macos-touch-id"`,
    /// `"windows-hello"`, `"linux-secret-service"`, `"simulated-biometric"`, or `"unavailable"`).
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// A `'static` string naming the biometric provider backend.
    fn backend_name(&self) -> &'static str;

    /// Reports whether biometric hardware/policy verification and OS secret storage are currently
    /// available on this machine.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// `true` if biometric enrollment and unlock are supported; `false` otherwise.
    fn is_available(&self) -> bool;

    /// Prompts the user for live biometric or OS-policy presence verification using `reason`.
    ///
    /// # Arguments
    /// * `reason` - Human-readable action phrase displayed in the OS biometric prompt.
    ///
    /// # Returns
    /// `Ok(())` when the user completes biometric verification, or
    /// `VaultError::AuthenticationFailed` if cancelled, denied, timed out, or unavailable.
    fn verify_presence(&self, reason: &str) -> Result<(), VaultError>;

    /// Persists the 32-byte OS half of a biometric unlock slot's split secret under `slot_id` and
    /// verifies constant-time read-back.
    ///
    /// # Arguments
    /// * `slot_id` - Unlock slot UUID identifying the enrolled biometric slot.
    /// * `secret` - Raw 256-bit (`[u8; 32]`) OS split-secret half.
    ///
    /// # Returns
    /// `Ok(())` once persisted and verified, or a `VaultError` on storage or read-back failure.
    fn store_biometric_secret(&self, slot_id: &Uuid, secret: &[u8; 32]) -> Result<(), VaultError>;

    /// Verifies live biometric presence for `reason` and loads the 32-byte OS split-secret half
    /// for `slot_id` into page-locked memory.
    ///
    /// # Arguments
    /// * `slot_id` - Unlock slot UUID whose OS split-secret half is requested.
    /// * `reason` - Human-readable action phrase displayed in the OS biometric prompt.
    ///
    /// # Returns
    /// `Ok(LockedKey)` containing the 32-byte OS split secret, or `VaultError::AuthenticationFailed`
    /// (or `VaultError::MemoryLock`) if presence fails or the secret is missing/corrupt.
    fn load_biometric_secret(&self, slot_id: &Uuid, reason: &str) -> Result<LockedKey, VaultError>;

    /// Deletes the OS-stored 32-byte biometric split-secret half associated with `slot_id`.
    ///
    /// # Arguments
    /// * `slot_id` - Unlock slot UUID whose OS biometric secret must be destroyed.
    ///
    /// # Returns
    /// `Ok(())` when deleted, or a `VaultError` if the OS credential store rejects deletion.
    fn delete_biometric_secret(&self, slot_id: &Uuid) -> Result<(), VaultError>;
}

/// Production `BiometricProvider` dispatching to macOS Touch ID, Windows Hello, or Linux
/// `fprintd`/Polkit + Secret Service with a 60-second availability cache.
pub struct SystemBiometricProvider {
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    state_dir: PathBuf,
    availability_cache: Mutex<Option<(std::time::Instant, bool)>>,
}

impl SystemBiometricProvider {
    /// Creates a `SystemBiometricProvider` rooted at `state_dir` with an empty availability cache.
    ///
    /// # Arguments
    /// * `state_dir` - Daemon private state root directory for staging the macOS Touch ID helper
    ///   and storing Windows Hello DPAPI blobs.
    ///
    /// # Returns
    /// A new `SystemBiometricProvider` instance.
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

/// Time-to-live (`60s`) for cached platform biometric availability probes so repeated status queries
/// spawn zero background helper processes while still re-verifying macOS helper integrity.
const BIOMETRIC_AVAILABILITY_TTL: std::time::Duration = std::time::Duration::from_secs(60);

impl BiometricProvider for SystemBiometricProvider {
    /// Returns the compile-time platform biometric backend identifier.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// `"macos-touch-id"`, `"windows-hello"`, `"linux-secret-service"`, or `"unavailable"`.
    fn backend_name(&self) -> &'static str {
        platform::backend_name()
    }

    /// Checks whether the platform biometric subsystem is available, verifying/repairing the
    /// embedded macOS Touch ID helper first on macOS and caching the hardware probe for 60 seconds.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// `true` when the OS biometric backend is operational; `false` otherwise.
    fn is_available(&self) -> bool {
        #[cfg(target_os = "macos")]
        if platform::resolve_touchid_helper(&self.state_dir).is_err() {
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

    /// Prompts for live biometric presence using the active platform provider.
    ///
    /// # Arguments
    /// * `reason` - Human-readable prompt reason sanitized before display.
    ///
    /// # Returns
    /// `Ok(())` when presence verification succeeds, or `VaultError::AuthenticationFailed` on
    /// denial, cancellation, or error.
    fn verify_presence(&self, reason: &str) -> Result<(), VaultError> {
        #[cfg(any(target_os = "macos", target_os = "windows"))]
        return platform::verify_presence(&self.state_dir, reason);
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        platform::verify_presence(reason)
    }

    /// Stores the 32-byte OS split-secret half for `slot_id` in the platform credential store and
    /// verifies constant-time read-back.
    ///
    /// # Arguments
    /// * `slot_id` - Enrolled biometric unlock slot UUID.
    /// * `secret` - Raw 32-byte OS split-secret bytes.
    ///
    /// # Returns
    /// `Ok(())` once persisted and verified, or a `VaultError` on failure.
    fn store_biometric_secret(&self, slot_id: &Uuid, secret: &[u8; 32]) -> Result<(), VaultError> {
        #[cfg(target_os = "windows")]
        return platform::store_biometric_secret_at(&self.state_dir, slot_id, secret);
        #[cfg(not(target_os = "windows"))]
        platform::store_biometric_secret(slot_id, secret)
    }

    /// Prompts for live biometric presence and loads the 32-byte OS split-secret half for
    /// `slot_id` into a page-locked `LockedKey`.
    ///
    /// # Arguments
    /// * `slot_id` - Enrolled biometric unlock slot UUID.
    /// * `reason` - Human-readable prompt reason displayed during presence verification.
    ///
    /// # Returns
    /// `Ok(LockedKey)` containing the 32-byte OS secret, or a `VaultError` if presence verification
    /// or secret retrieval fails.
    fn load_biometric_secret(&self, slot_id: &Uuid, reason: &str) -> Result<LockedKey, VaultError> {
        self.verify_presence(reason)?;
        #[cfg(target_os = "windows")]
        return platform::load_biometric_secret_at(&self.state_dir, slot_id);
        #[cfg(not(target_os = "windows"))]
        platform::load_biometric_secret(slot_id)
    }

    /// Deletes the OS-held biometric split-secret half for `slot_id` from the platform store.
    ///
    /// # Arguments
    /// * `slot_id` - Biometric unlock slot UUID to delete.
    ///
    /// # Returns
    /// `Ok(())` when deleted, or a `VaultError` if removal fails.
    fn delete_biometric_secret(&self, slot_id: &Uuid) -> Result<(), VaultError> {
        #[cfg(target_os = "windows")]
        return platform::delete_biometric_secret(&self.state_dir, slot_id);
        #[cfg(not(target_os = "windows"))]
        platform::delete_biometric_secret(slot_id)
    }
}

/// Deterministic in-memory `BiometricProvider` recording presence prompts, stored page-locked
/// secrets, and configurable denial/deletion faults for automated tests.
pub struct SimulatedBiometricProvider {
    secrets: Mutex<BTreeMap<Uuid, LockedKey>>,
    available: AtomicBool,
    allowed: AtomicBool,
    deletion_allowed: AtomicBool,
    presence_calls: AtomicUsize,
    successful_stores: AtomicUsize,
}

impl SimulatedBiometricProvider {
    /// Creates an initially available and authorized `SimulatedBiometricProvider` with zero stored
    /// secrets.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// A new `SimulatedBiometricProvider`.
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

    /// Sets whether simulated biometric hardware is reported as available.
    ///
    /// # Arguments
    /// * `available` - `true` to report biometric support; `false` to simulate unsupported hardware.
    ///
    /// # Returns
    /// `()` after updating the atomic availability flag.
    pub fn set_available(&self, available: bool) {
        self.available.store(available, Ordering::SeqCst);
    }

    /// Sets whether simulated biometric presence checks succeed (`true`) or fail closed (`false`).
    ///
    /// # Arguments
    /// * `allowed` - `true` to approve presence prompts; `false` to simulate user cancellation or mismatch.
    ///
    /// # Returns
    /// `()` after updating the atomic authorization flag.
    pub fn set_allowed(&self, allowed: bool) {
        self.allowed.store(allowed, Ordering::SeqCst);
    }

    /// Sets whether `delete_biometric_secret` is permitted (`true`) or injects a failure (`false`).
    ///
    /// # Arguments
    /// * `allowed` - `true` to allow secret deletion; `false` to simulate an OS deletion error.
    ///
    /// # Returns
    /// `()` after updating the deletion fault-injection flag.
    pub fn set_deletion_allowed(&self, allowed: bool) {
        self.deletion_allowed.store(allowed, Ordering::SeqCst);
    }

    /// Returns the cumulative count of `verify_presence` invocations observed on this provider.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// Total number of presence verification attempts recorded so far.
    pub fn presence_calls(&self) -> usize {
        self.presence_calls.load(Ordering::SeqCst)
    }

    /// Returns the cumulative count of successful `store_biometric_secret` operations.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// Total number of completed biometric secret stores.
    pub fn successful_stores(&self) -> usize {
        self.successful_stores.load(Ordering::SeqCst)
    }

    /// Returns the current number of active biometric slot secrets stored in memory.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// Number of currently enrolled biometric slot secrets (`0` if poisoned).
    pub fn stored_secret_count(&self) -> usize {
        self.secrets.lock().map_or(0, |secrets| secrets.len())
    }

    /// Verifies the slot-separation security invariant that no stored biometric secret equals
    /// `human_password`.
    ///
    /// # Arguments
    /// * `human_password` - Human Master Password string checked against every stored secret.
    ///
    /// # Returns
    /// `true` when every stored biometric secret differs from `human_password`; `false` otherwise.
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
    /// Constructs a default `SimulatedBiometricProvider` via `Self::new()`.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// A fresh `SimulatedBiometricProvider`.
    fn default() -> Self {
        Self::new()
    }
}

impl BiometricProvider for SimulatedBiometricProvider {
    /// Returns `"simulated-biometric"` as the simulated backend identifier.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// `"simulated-biometric"`.
    fn backend_name(&self) -> &'static str {
        "simulated-biometric"
    }

    /// Reports the current simulated hardware availability toggle.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// `true` when simulated availability is enabled; `false` otherwise.
    fn is_available(&self) -> bool {
        self.available.load(Ordering::SeqCst)
    }

    /// Increments `presence_calls` and succeeds only when both `available` and `allowed` are `true`.
    ///
    /// # Arguments
    /// * `_reason` - Prompt reason string (recorded via call count).
    ///
    /// # Returns
    /// `Ok(())` when available and allowed, or `VaultError::AuthenticationFailed` otherwise.
    fn verify_presence(&self, _reason: &str) -> Result<(), VaultError> {
        self.presence_calls.fetch_add(1, Ordering::SeqCst);
        if self.is_available() && self.allowed.load(Ordering::SeqCst) {
            Ok(())
        } else {
            Err(VaultError::AuthenticationFailed)
        }
    }

    /// Verifies simulated presence and stores a page-locked copy of `secret` under `slot_id`.
    ///
    /// # Arguments
    /// * `slot_id` - Biometric unlock slot UUID.
    /// * `secret` - Raw 32-byte OS split-secret half.
    ///
    /// # Returns
    /// `Ok(())` once stored in `LockedKey` memory, or a `VaultError` if presence or memory locking
    /// fails.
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

    /// Verifies simulated presence and clones the stored `LockedKey` for `slot_id`.
    ///
    /// # Arguments
    /// * `slot_id` - Biometric unlock slot UUID.
    /// * `reason` - Human-readable prompt reason forwarded to `verify_presence`.
    ///
    /// # Returns
    /// `Ok(LockedKey)` containing the 32-byte simulated OS secret, or
    /// `VaultError::AuthenticationFailed` if presence fails or `slot_id` is absent.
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

    /// Removes `slot_id` from the simulated biometric secret map unless `deletion_allowed` is
    /// `false` or `slot_id` is absent.
    ///
    /// # Arguments
    /// * `slot_id` - Biometric unlock slot UUID to remove.
    ///
    /// # Returns
    /// `Ok(())` when removed, or `VaultError::AuthenticationFailed` if disallowed or missing.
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

/// Returns the private biometric split-key directory (`state_dir/biometrics`).
///
/// # Arguments
/// * `state_dir` - Daemon private state root directory.
///
/// # Returns
/// `PathBuf` pointing to `state_dir/biometrics`.
pub fn biometric_directory(state_dir: &Path) -> PathBuf {
    state_dir.join(BIOMETRIC_DIRECTORY)
}

/// Scans `state_dir/biometrics` and returns sorted, deduplicated UUIDs for all regular non-symlink
/// `<slot_id>.bio` split-key files present on disk.
///
/// # Arguments
/// * `state_dir` - Daemon private state root directory.
///
/// # Returns
/// Sorted `Vec<Uuid>` of locally present biometric split-key slot identifiers (empty if none).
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

/// Validates that `device_label` is non-empty, within `MAX_BIOMETRIC_DEVICE_LABEL_CHARS` (`54`
/// Unicode scalars), and free of control or bidirectional override characters.
///
/// # Arguments
/// * `device_label` - Human-readable device label for the `biometric:<label>` unlock slot.
///
/// # Returns
/// `Ok(())` when `device_label` is valid, or `VaultError::Crypto` otherwise.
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

/// Returns the platform-appropriate biometric enrollment prompt action phrase
/// (`"enable Touch ID unlock"` on macOS, `"enable biometric unlock"` elsewhere).
///
/// # Arguments
/// * None.
///
/// # Returns
/// A `'static` localized action string for the enrollment presence prompt.
pub fn enroll_biometric_presence_prompt() -> &'static str {
    if cfg!(target_os = "macos") {
        "enable Touch ID unlock"
    } else {
        "enable biometric unlock"
    }
}

/// Verifies live biometric presence and enrolls a new split-secret `biometric:<device_label>`
/// unlock slot on `vault` without storing the human Master Password in the OS provider.
///
/// # Arguments
/// * `vault` - Mutable unlocked `Vault` receiving the new secondary biometric slot.
/// * `current_factors` - Verified human `UnlockFactors` authorizing slot enrollment.
/// * `state_dir` - Daemon private state root directory for `<slot_id>.bio` storage.
/// * `biometric` - Active `BiometricProvider` verifying presence and storing the OS secret half.
/// * `device_label` - Validated human-readable device name (`<= 54` chars).
/// * `yubikey` - Optional `(YubiKeyConfig, HardwareKeyProvider)` additionally binding a YubiKey.
/// * `kdf_params` - Validated Argon2id cost parameters for the new biometric slot.
///
/// # Returns
/// `Ok(Uuid)` identifying the newly enrolled biometric slot, or a `VaultError` (rolling back any
/// partial SQLite slot or `.bio` file) on failure.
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

/// Pre-staged split-secret biometric enrollment material generated outside `Session`'s mutex so
/// disk creation, key derivation, and zero-wipe rollback I/O never stall daemon status/ping calls.
pub(crate) struct PreparedBiometricEnrollment {
    pub(crate) temporary_path: PathBuf,
    pub(crate) keyfile_factor: LockedKey,
    pub(crate) bio_secret_os: LockedKey,
    pub(crate) master_password: SecretString,
}

/// Validates `device_label`, writes a private `0600` temporary `.bio` split-key file under
/// `<state_dir>/biometrics/`, derives its `keyfile_factor`, and generates the page-locked OS half
/// of the biometric split secret outside `Session`'s mutex.
///
/// # Arguments
/// * `state_dir` - Daemon private state root directory.
/// * `device_label` - Human-readable biometric device label.
///
/// # Returns
/// `Ok(PreparedBiometricEnrollment)` ready for `Vault::add_slot`, or `Err(VaultError)` after
/// zero-wiping any partial temporary `.bio` file.
pub(crate) fn stage_biometric_slot_material(
    state_dir: &Path,
    device_label: &str,
) -> Result<PreparedBiometricEnrollment, VaultError> {
    validate_biometric_device_label(device_label)?;
    let directory = biometric_directory(state_dir);
    create_private_directory(&directory)?;
    let temporary_id = random_uuid()?;
    let temporary_path = directory.join(format!("{temporary_id}.{BIOMETRIC_SUFFIX}"));
    write_new_private_file(&temporary_path, generate_keyfile_bytes()?.as_bytes())?;
    let staged = (|| -> Result<PreparedBiometricEnrollment, VaultError> {
        let keyfile_factor = derive_keyfiles_factor(&[&temporary_path])?;
        let bio_secret_os = LockedKey::generate()?;
        let master_password = SecretString::from(STANDARD_NO_PAD.encode(bio_secret_os.expose()));
        Ok(PreparedBiometricEnrollment {
            temporary_path: temporary_path.clone(),
            keyfile_factor,
            bio_secret_os,
            master_password,
        })
    })();
    if staged.is_err() {
        let _ = zero_wipe_and_remove_file(&temporary_path);
    }
    staged
}

/// Enrolls a split-secret biometric unlock slot after the caller has already completed the initial
/// biometric presence verification, rolling back both the SQLite slot and `.bio` file on failure.
///
/// # Arguments
/// * `vault` - Mutable unlocked `Vault` receiving the new biometric slot.
/// * `current_factors` - Verified human `UnlockFactors` authorizing slot addition.
/// * `state_dir` - Daemon private state root directory for `<slot_id>.bio`.
/// * `biometric` - Active `BiometricProvider` storing the 32-byte OS split-secret half.
/// * `device_label` - Validated human-readable device name (`<= 54` chars).
/// * `yubikey` - Optional `(YubiKeyConfig, HardwareKeyProvider)` binding an additive YubiKey.
/// * `kdf_params` - Validated Argon2id cost parameters for the new slot.
///
/// # Returns
/// `Ok(Uuid)` of the committed biometric slot, or a `VaultError` after rolling back partial state.
pub(crate) fn enroll_biometric_slot_preverified(
    vault: &mut Vault,
    current_factors: UnlockFactors<'_>,
    state_dir: &Path,
    biometric: &dyn BiometricProvider,
    device_label: &str,
    yubikey: Option<(&YubiKeyConfig, &dyn HardwareKeyProvider)>,
    kdf_params: KdfParams,
) -> Result<Uuid, VaultError> {
    let staged = stage_biometric_slot_material(state_dir, device_label)?;
    let temporary_path = staged.temporary_path.clone();
    let outcome = (|| {
        let current_copy = copy_factors(&current_factors);
        let slot_id = vault.add_slot(
            current_factors,
            NewSlotEnrollment {
                label: format!("biometric:{device_label}"),
                master_password: &staged.master_password,
                keyfile_factor: &staged.keyfile_factor,
                yubikey,
                kdf_params,
            },
        )?;
        let (committed_commitment, committed_stamp) =
            match vault.authenticated_slot_dek_stamp(&slot_id) {
                Ok(authenticated) => authenticated,
                Err(error) => {
                    rollback_slot(vault, current_copy, &slot_id);
                    return Err(error);
                }
            };
        let final_path = biometric_file(state_dir, &slot_id);
        if final_path.symlink_metadata().is_ok() {
            rollback_slot(vault, current_copy, &slot_id);
            return Err(VaultError::AuthenticationFailed);
        }
        if let Err(error) = crate::atomic_fs::replace_file(&temporary_path, &final_path) {
            rollback_slot(vault, current_copy, &slot_id);
            return Err(VaultError::Io(error));
        }
        if let Err(error) =
            biometric.store_biometric_secret(&slot_id, staged.bio_secret_os.expose())
        {
            rollback_slot(vault, current_copy, &slot_id);
            let _ = zero_wipe_and_remove_file(&final_path);
            return Err(error);
        }
        let post_store_valid =
            vault
                .authenticated_slot_dek_stamp(&slot_id)
                .is_ok_and(|(post_commit, post_stamp)| {
                    bool::from(post_commit.ct_eq(&committed_commitment))
                        && bool::from(post_stamp.0.ct_eq(&committed_stamp.0))
                        && bool::from(post_stamp.1.ct_eq(&committed_stamp.1))
                        && bool::from(post_stamp.2.ct_eq(&committed_stamp.2))
                });
        if !post_store_valid {
            let _ = biometric.delete_biometric_secret(&slot_id);
            let _ = zero_wipe_and_remove_file(&final_path);
            return Err(VaultError::AuthenticationFailed);
        }
        Ok(slot_id)
    })();
    if outcome.is_err() {
        let _ = zero_wipe_and_remove_file(&temporary_path);
    }
    outcome
}

/// Opens `vault_path` using an enrolled split-secret biometric slot (combining the OS-gated
/// 32-byte secret, the local `.bio` split-key file, and any required YubiKey response) and drops
/// transient unlock factors before returning the opened `Vault`.
///
/// # Arguments
/// * `vault_path` - Path to the local SQLite `.vault` cache file.
/// * `state_dir` - Daemon private state root directory containing `biometrics/<slot_id>.bio`.
/// * `biometric` - Active `BiometricProvider` verifying presence and releasing the OS secret half.
/// * `requested_slot` - Optional specific biometric slot UUID to try (`None` tries local `.bio` candidates).
/// * `hardware_provider` - Optional `HardwareKeyProvider` when the biometric slot requires a YubiKey.
///
/// # Returns
/// `Ok(Vault)` on successful split-secret biometric unlock, or a `VaultError` if presence fails,
/// a required YubiKey is absent, or no enrolled biometric slot unwraps the `DEK`.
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

/// Opens `vault_path` via an enrolled split-secret biometric slot and returns the opened `Vault`
/// alongside its reconstructed session unlock factors and `.bio` path for daemon session tracking.
///
/// # Arguments
/// * `vault_path` - Path to the local SQLite `.vault` cache file.
/// * `state_dir` - Daemon private state root directory containing `biometrics/<slot_id>.bio`.
/// * `biometric` - Active `BiometricProvider` verifying presence and releasing the OS secret half.
/// * `requested_slot` - Optional specific biometric slot UUID to target.
/// * `hardware_provider` - Optional `HardwareKeyProvider` for YubiKey-bound biometric slots.
///
/// # Returns
/// `Ok((Vault, SecretString, LockedKey, PathBuf))` containing the unlocked vault, OS-derived
/// secret string, `.bio` keyfile factor, and `.bio` file path, or a `VaultError` on failure.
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

/// Revokes the secondary biometric unlock slot `slot_id` from `vault` using verified human
/// `current_factors`, zero-wipes its local `.bio` split-key file, and deletes its OS biometric
/// secret without touching any remaining human slot.
///
/// # Arguments
/// * `vault` - Mutable unlocked `Vault` from which `slot_id` is revoked.
/// * `current_factors` - Verified human `UnlockFactors` authorizing slot revocation.
/// * `state_dir` - Daemon private state root directory containing `biometrics/<slot_id>.bio`.
/// * `biometric` - Active `BiometricProvider` deleting the OS split-secret half.
/// * `slot_id` - Target biometric slot UUID to revoke (rejected if it is not a biometric slot).
///
/// # Returns
/// `Ok(())` once the slot is revoked from SQLite and its local `.bio` / OS secrets are deleted, or
/// a `VaultError` if `slot_id` is missing, non-biometric, or credential cleanup fails.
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

/// Computes the filesystem path `state_dir/biometrics/<slot_id>.bio` for a biometric slot's local
/// split-key file.
///
/// # Arguments
/// * `state_dir` - Daemon private state root directory.
/// * `slot_id` - Biometric unlock slot UUID.
///
/// # Returns
/// `PathBuf` pointing to `<slot_id>.bio`.
pub fn biometric_file(state_dir: &Path, slot_id: &Uuid) -> PathBuf {
    biometric_directory(state_dir).join(format!("{slot_id}.{BIOMETRIC_SUFFIX}"))
}

/// Prompts for biometric presence and reconstructs both halves of an enrolled biometric slot's
/// split secret: the OS-held 32-byte secret (released only after Touch ID / Windows Hello / Linux
/// presence) and the device-local `.bio` keyfile factor.
///
/// Used by step-up authentication so callers can **cryptographically** verify the slot with
/// `Vault::verify_slot` instead of trusting a bare presence prompt; a stale `.bio` file whose OS
/// secret is gone, or an orphaned file for a revoked slot, therefore fails closed.
///
/// # Arguments
/// * `state_dir` - Daemon private state root directory containing `biometrics/<slot_id>.bio`.
/// * `biometric` - Active `BiometricProvider` verifying presence and loading the OS secret half.
/// * `slot_id` - Enrolled biometric unlock slot UUID to reconstruct.
/// * `reason` - Human-readable action phrase displayed in the OS biometric prompt.
///
/// # Returns
/// `Ok((SecretString, LockedKey))` containing the Base64-encoded OS secret and derived `.bio`
/// keyfile factor for `Vault::verify_slot`, or a `VaultError` if either half is missing or invalid.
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

/// Best-effort revokes a newly added `slot_id` from `vault` when a later filesystem or OS
/// biometric enrollment step fails.
///
/// # Arguments
/// * `vault` - Mutable unlocked `Vault` whose uncommitted biometric slot is rolled back.
/// * `factors` - Borrowed human `UnlockFactors` authorizing slot revocation.
/// * `slot_id` - Newly created biometric slot UUID to remove.
///
/// # Returns
/// `()` after attempting `Vault::revoke_slot`.
fn rollback_slot(vault: &mut Vault, factors: UnlockFactors<'_>, slot_id: &Uuid) {
    let _ = vault.revoke_slot(factors, slot_id);
}

/// Creates a shallow borrowed copy of `UnlockFactors` so enrollment rollback retains the caller's
/// factor references after `Vault::add_slot` consumes the first struct value.
///
/// # Arguments
/// * `factors` - Borrowed `UnlockFactors` to duplicate by reference.
///
/// # Returns
/// A new `UnlockFactors` borrowing the same password, keyfile factor, hardware provider, and slot target.
fn copy_factors<'a>(factors: &UnlockFactors<'a>) -> UnlockFactors<'a> {
    UnlockFactors {
        master_password: factors.master_password,
        keyfile_factor: factors.keyfile_factor,
        hardware_provider: factors.hardware_provider,
        target_slot_id: factors.target_slot_id,
    }
}

/// Generates a random v4 `Uuid` directly from the OS CSPRNG (`getrandom::fill`).
///
/// # Arguments
/// * None.
///
/// # Returns
/// `Ok(Uuid)` built from 16 fresh OS random bytes, or `VaultError::Rng` if CSPRNG access fails.
fn random_uuid() -> Result<Uuid, VaultError> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| VaultError::Rng)?;
    Ok(uuid::Builder::from_random_bytes(bytes).into_uuid())
}

/// Creates a `0700` private directory on disk (and strips inherited NTFS ACLs to `SYSTEM`,
/// `Administrators`, and the current user on Windows) while refusing symbolic links or
/// non-directory filesystem entries.
///
/// # Arguments
/// * `path` - Target directory path to create and harden with private permissions.
///
/// # Returns
/// `Ok(())` once `path` exists as a verified real directory with private permissions, or
/// `VaultError::Crypto` / `VaultError::Io` if `path` is a symlink, non-directory, or permission
/// hardening fails.
pub fn create_private_directory(path: &Path) -> Result<(), VaultError> {
    if path.as_os_str().is_empty() {
        return Err(VaultError::Crypto("private directory path cannot be empty"));
    }
    let abs = std::path::absolute(path).map_err(VaultError::Io)?;
    let mut missing = Vec::new();
    let mut cursor = abs.as_path();
    loop {
        match fs::symlink_metadata(cursor) {
            Ok(_) => break,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                missing.push(cursor.to_path_buf());
                cursor = cursor
                    .parent()
                    .ok_or(VaultError::Crypto("private directory has no valid root"))?;
            }
            Err(error) => return Err(VaultError::Io(error)),
        }
    }
    if missing.is_empty() {
        let metadata = fs::symlink_metadata(&abs)?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(VaultError::Crypto("private path must be a real directory"));
        }
        harden_single_private_directory(&abs)?;
        return Ok(());
    }
    let ancestor_meta = fs::metadata(cursor)?;
    if !ancestor_meta.is_dir() {
        return Err(VaultError::Crypto(
            "private directory ancestor must be an existing directory",
        ));
    }
    for dir in missing.iter().rev() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            let mut builder = fs::DirBuilder::new();
            builder.mode(0o700);
            match builder.create(dir) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(VaultError::Io(error)),
            }
        }
        #[cfg(windows)]
        {
            match fs::create_dir(dir) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(VaultError::Io(error)),
            }
        }
        #[cfg(not(any(unix, windows)))]
        {
            match fs::create_dir(dir) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(VaultError::Io(error)),
            }
        }
        harden_single_private_directory(dir)?;
    }
    Ok(())
}

/// Process-wide cache of canonical directory paths already hardened by [`create_private_directory`]
/// so repeat writes inside `state_dir` or `runtime_dir` inherit `(OI)(CI)F` NTFS DACLs without
/// spawning `icacls.exe` on every temporary file save.
///
/// # Arguments
/// * None.
///
/// # Returns
/// `'static` [`std::sync::Mutex`] protecting the `BTreeSet<PathBuf>` of verified directories.
fn hardened_private_dirs_cache() -> &'static std::sync::Mutex<std::collections::BTreeSet<PathBuf>> {
    static HARDENED_DIRS: std::sync::OnceLock<
        std::sync::Mutex<std::collections::BTreeSet<PathBuf>>,
    > = std::sync::OnceLock::new();
    HARDENED_DIRS.get_or_init(|| std::sync::Mutex::new(std::collections::BTreeSet::new()))
}

/// Checks whether `dir` is an existing non-symlink directory already recorded as hardened in this
/// process (and still mode `0700` on Unix, evicting the cached entry if external permissions drifted).
///
/// # Arguments
/// * `dir` - Directory path to probe against the verified private-directory cache.
///
/// # Returns
/// `true` when `dir` is a live non-symlink private directory already hardened in this process; `false` otherwise.
pub fn is_cached_hardened_private_directory(dir: &Path) -> bool {
    let Ok(metadata) = fs::symlink_metadata(dir) else {
        return false;
    };
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return false;
    }
    let Ok(canonical) = fs::canonicalize(dir) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o777 != 0o700 {
            if let Ok(mut guard) = hardened_private_dirs_cache().lock() {
                guard.remove(&canonical);
            }
            return false;
        }
    }
    hardened_private_dirs_cache()
        .lock()
        .is_ok_and(|guard| guard.contains(&canonical))
}

/// Records canonical directory `dir` inside [`hardened_private_dirs_cache`] (capping capacity at `1,024`).
///
/// # Arguments
/// * `dir` - Newly verified private directory path.
///
/// # Returns
/// `()` after caching `dir`'s canonical path.
fn note_hardened_private_directory(dir: &Path) {
    if let Ok(canonical) = fs::canonicalize(dir)
        && let Ok(mut guard) = hardened_private_dirs_cache().lock()
    {
        if guard.len() >= 1_024 && !guard.contains(&canonical) {
            guard.clear();
        }
        guard.insert(canonical);
    }
}

/// Verifies that `dir` is a non-symlink directory and enforces `0700` permissions on Unix or
/// restricted current-user NTFS DACLs on Windows (skipping redundant `icacls.exe` spawns once cached).
///
/// # Arguments
/// * `dir` - Newly created or existing directory path to verify and harden.
///
/// # Returns
/// `Ok(())` when `dir` is a real directory with private permissions, or `Err(VaultError)` otherwise.
fn harden_single_private_directory(dir: &Path) -> Result<(), VaultError> {
    let metadata = fs::symlink_metadata(dir)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(VaultError::Crypto("private path must be a real directory"));
    }
    if is_cached_hardened_private_directory(dir) {
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        let verified = fs::symlink_metadata(dir)?;
        if verified.file_type().is_symlink()
            || !verified.is_dir()
            || verified.permissions().mode() & 0o777 != 0o700
        {
            return Err(VaultError::Crypto("private directory permissions mismatch"));
        }
    }
    #[cfg(windows)]
    {
        restrict_windows_path_to_current_user(dir, true, false)?;
    }
    note_hardened_private_directory(dir);
    Ok(())
}

#[cfg(any(windows, test))]
/// Extracts the `"S-1-..."` current-user SID from `whoami.exe /user /fo csv /nh` output.
///
/// # Arguments
/// * `output` - Standard output captured from `whoami.exe /user /fo csv /nh`.
///
/// # Returns
/// `Some(String)` containing the validated `"S-1-..."` SID token, or `None` if malformed.
pub(crate) fn parse_whoami_user_sid_csv(output: &str) -> Option<String> {
    for line in output.lines() {
        let trimmed = line.trim_ascii();
        let Some(sid_start) = trimmed.rfind("\"S-1-") else {
            continue;
        };
        let after_quote = trimmed.get(sid_start + 1..)?;
        let end_quote = after_quote.find('"')?;
        let candidate = after_quote.get(..end_quote)?;
        let valid = candidate.len() > 4
            && candidate.starts_with("S-1-")
            && candidate
                .bytes()
                .skip(2)
                .all(|byte| byte.is_ascii_digit() || byte == b'-');
        if valid {
            return Some(candidate.to_owned());
        }
    }
    None
}

#[cfg(windows)]
/// Resolves and caches the current Windows process user's `*S-1-...` SID principal (falling back to
/// `USERDOMAIN\USERNAME` / `USERNAME`) for locale-independent `icacls.exe` DACL grants.
///
/// # Arguments
/// * None.
///
/// # Returns
/// `Ok(String)` principal token ready for `icacls.exe /grant:r`, or `Err(VaultError::Crypto)` if
/// neither `whoami.exe` nor the Windows user environment variables yield an identity.
fn current_windows_icacls_principal() -> Result<String, VaultError> {
    use std::{os::windows::process::CommandExt, sync::OnceLock};
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    static CACHED_SID: OnceLock<Option<String>> = OnceLock::new();
    let sid = CACHED_SID.get_or_init(|| {
        let system_root = std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        let whoami = system_root.join(r"System32\whoami.exe");
        if !whoami.is_file() {
            return None;
        }
        let mut cmd = std::process::Command::new(whoami);
        cmd.creation_flags(CREATE_NO_WINDOW)
            .args(["/user", "/fo", "csv", "/nh"]);
        let output = crate::subprocess::run_command_with_timeout(
            &mut cmd,
            None,
            crate::subprocess::NON_INTERACTIVE_TIMEOUT,
        )
        .ok()?;
        if !output.status.success() {
            return None;
        }
        let text = std::str::from_utf8(&output.stdout).ok()?;
        parse_whoami_user_sid_csv(text)
    });
    if let Some(sid) = sid {
        return Ok(format!("*{sid}"));
    }
    let username = std::env::var("USERNAME")
        .ok()
        .filter(|name| !name.trim().is_empty())
        .ok_or(VaultError::Crypto(
            "unable to determine current Windows user principal for private DACL",
        ))?;
    if let Ok(domain) = std::env::var("USERDOMAIN")
        && !domain.trim().is_empty()
    {
        Ok(format!(r"{domain}\{username}"))
    } else {
        Ok(username)
    }
}

#[cfg(any(windows, test))]
/// Normalizes an absolute Windows filesystem path string for safe positional passing to `icacls.exe`,
/// stripping `\\?\` verbatim prefixes (`\\?\UNC\server\share` -> `\\server\share`) and rejecting
/// device namespaces (`\\.\`), leading `/` switch prefixes, wildcards (`*`, `?`), BiDi overrides,
/// and control characters.
///
/// # Arguments
/// * `raw` - UTF-8 path string resolved from `std::path::absolute`.
///
/// # Returns
/// `Ok(String)` sanitized non-verbatim absolute Windows path, or `Err(VaultError::Crypto)` if disallowed.
pub(crate) fn normalize_windows_icacls_path_str(raw: &str) -> Result<String, VaultError> {
    if raw.is_empty() || raw.starts_with('/') || raw.starts_with(r"\\.\") {
        return Err(VaultError::Crypto(
            "refusing disallowed or wildcard path for Windows NTFS DACL",
        ));
    }
    let normalized = if let Some(unc_rest) = raw
        .strip_prefix(r"\\?\UNC\")
        .or_else(|| raw.strip_prefix(r"\\?\unc\"))
    {
        if unc_rest.is_empty() || unc_rest.starts_with('\\') {
            return Err(VaultError::Crypto("invalid empty UNC path for NTFS DACL"));
        }
        format!(r"\\{unc_rest}")
    } else if let Some(disk_rest) = raw.strip_prefix(r"\\?\") {
        let bytes = disk_rest.as_bytes();
        let has_drive_prefix = bytes.first().is_some_and(u8::is_ascii_alphabetic)
            && bytes.get(1) == Some(&b':')
            && bytes.get(2) == Some(&b'\\');
        if !has_drive_prefix {
            return Err(VaultError::Crypto(
                "invalid verbatim device path for Windows NTFS DACL",
            ));
        }
        disk_rest.to_owned()
    } else {
        raw.to_owned()
    };
    if normalized.is_empty()
        || normalized.starts_with('/')
        || normalized.starts_with(r"\\.\")
        || normalized.starts_with(r"\\?\")
        || normalized.chars().any(|ch| {
            ch == '*'
                || ch == '?'
                || ch.is_control()
                || coyote_vault_core::envelope::is_bidi_control(ch)
        })
    {
        return Err(VaultError::Crypto(
            "refusing disallowed or wildcard path for Windows NTFS DACL",
        ));
    }
    Ok(normalized)
}

#[cfg(windows)]
/// Resolves `path` to an absolute non-verbatim Windows `PathBuf` validated against wildcards,
/// control characters, and `icacls.exe` switch injection.
///
/// # Arguments
/// * `path` - Target file or directory path on disk.
///
/// # Returns
/// `Ok(PathBuf)` ready to pass to `icacls.exe`, or `Err(VaultError)` if resolution or validation fails.
fn resolve_windows_icacls_target_path(path: &Path) -> Result<PathBuf, VaultError> {
    let abs = if let (Some(parent), Some(name)) = (path.parent(), path.file_name())
        && !parent.as_os_str().is_empty()
        && let Ok(canon_parent) = fs::canonicalize(parent)
    {
        canon_parent.join(name)
    } else {
        std::path::absolute(path).map_err(VaultError::Io)?
    };
    let raw_str = abs.to_str().ok_or(VaultError::Crypto(
        "Windows private path must be valid UTF-8 for NTFS DACL hardening",
    ))?;
    let clean = normalize_windows_icacls_path_str(raw_str)?;
    Ok(PathBuf::from(clean))
}

/// Classifies `icacls.exe` Win32 exit codes that indicate the target volume's filesystem lacks
/// persistent security descriptors (`ERROR_INVALID_FUNCTION = 1` or `ERROR_NOT_SUPPORTED = 50` on
/// `FAT32`/`exFAT` removable drives), distinct from NTFS permission or argument failures.
///
/// # Arguments
/// * `code` - Optional process exit status code returned by `icacls.exe`.
///
/// # Returns
/// `true` strictly for Win32 codes `1` and `50`; `false` for `0`, `None`, or NTFS error codes (`5`, `87`, `1332`, etc.).
pub(crate) fn is_windows_non_acl_volume_exit_code(code: Option<i32>) -> bool {
    matches!(code, Some(1 | 50))
}

/// Evaluates whether a non-zero `icacls.exe` exit status code is tolerated under the caller's
/// filesystem trust-zone policy (`false` for Zone-1 machine-local private state; `true` strictly
/// for Win32 `ERROR_INVALID_FUNCTION (1)` and `ERROR_NOT_SUPPORTED (50)` when
/// `allow_non_acl_volume` is `true` for Zone-3 external user exports or removable `.key` backups).
///
/// # Arguments
/// * `code` - Optional process exit status code returned by `icacls.exe`.
/// * `allow_non_acl_volume` - `true` strictly for Zone-3 user-selected external file writes;
///   `false` for Zone-1 machine-local `state_dir` / `runtime_dir` writes.
///
/// # Returns
/// `true` when `allow_non_acl_volume` is `true` and `code` is `Some(1)` or `Some(50)`; `false`
/// for all Zone-1 paths and all NTFS permission, argument, or signal failures.
pub fn should_tolerate_windows_icacls_exit_code(
    code: Option<i32>,
    allow_non_acl_volume: bool,
) -> bool {
    allow_non_acl_volume && is_windows_non_acl_volume_exit_code(code)
}

#[cfg(windows)]
/// Strips inherited NTFS ACL entries from `path` via `%SystemRoot%\System32\icacls.exe` and grants
/// full control exclusively to `SYSTEM` (`*S-1-5-18`), `Administrators` (`*S-1-5-32-544`), and the
/// current user principal.
///
/// # Arguments
/// * `path` - File or directory path whose NTFS DACL must be restricted.
/// * `is_dir` - `true` to apply `(OI)(CI)F` container/object inheritance; `false` for file-only `F`.
/// * `allow_non_acl_volume` - When `true` (Zone-3 standalone external user exports/keys only), treats
///   `FAT32`/`exFAT` `ERROR_INVALID_FUNCTION (1)` / `ERROR_NOT_SUPPORTED (50)` as non-fatal while
///   failing closed on NTFS symlink, argument, or permission errors.
///
/// # Returns
/// `Ok(())` when `icacls.exe` succeeds (or target external volume lacks ACL support), or `Err(VaultError)` if
/// `path` is a symlink, contains wildcards/disallowed characters, `icacls.exe` is missing, or DACL application fails.
pub(crate) fn restrict_windows_path_to_current_user(
    path: &Path,
    is_dir: bool,
    allow_non_acl_volume: bool,
) -> Result<(), VaultError> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() {
        return Err(VaultError::Crypto("refusing to modify symlink NTFS DACL"));
    }
    let resolved_path = resolve_windows_icacls_target_path(path)?;
    let verified = fs::symlink_metadata(&resolved_path)?;
    if verified.file_type().is_symlink() {
        return Err(VaultError::Crypto("refusing to modify symlink NTFS DACL"));
    }
    let system_root = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    let icacls = system_root.join(r"System32\icacls.exe");
    if !icacls.is_file() {
        return Err(VaultError::Crypto(
            "System32\\icacls.exe is required to harden private NTFS permissions",
        ));
    }
    let principal = current_windows_icacls_principal()?;
    let perm = if is_dir { "(OI)(CI)F" } else { "F" };
    let mut cmd = std::process::Command::new(icacls);
    cmd.creation_flags(CREATE_NO_WINDOW)
        .arg(&resolved_path)
        .args(["/inheritance:r", "/grant:r"])
        .arg(format!("*S-1-5-18:{perm}"))
        .arg(format!("*S-1-5-32-544:{perm}"))
        .arg(format!("{principal}:{perm}"));
    let output = crate::subprocess::run_command_with_timeout(
        &mut cmd,
        None,
        crate::subprocess::NON_INTERACTIVE_TIMEOUT,
    )
    .map_err(VaultError::Io)?;
    if !output.status.success() {
        if !is_dir
            && should_tolerate_windows_icacls_exit_code(output.status.code(), allow_non_acl_volume)
        {
            return Ok(());
        }
        return Err(VaultError::Crypto(
            "failed to harden Windows NTFS DACL on private path",
        ));
    }
    Ok(())
}

/// Streams a `64 KiB` zero buffer across regular non-symlink files (up to `4 GiB`), `fsync`s
/// best-effort without skipping removal on `ENOSPC`/`EIO`, clears read-only flags, and removes
/// `path` (retrying transient Windows sharing violations).
///
/// # Arguments
/// * `path` - Filesystem path to zero-wipe (when a regular non-symlink file) and unlink.
///
/// # Returns
/// `Ok(())` once removed, or a `VaultError` if metadata inspection or final removal fails.
pub(crate) fn zero_wipe_and_remove_file(path: &Path) -> Result<(), VaultError> {
    const MAX_WIPE_BYTES: u64 = 4 * 1024 * 1024 * 1024;
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.file_type().is_symlink() {
        #[cfg(not(unix))]
        {
            let mut perms = metadata.permissions();
            if perms.readonly() {
                #[allow(clippy::permissions_set_readonly_false)]
                perms.set_readonly(false);
                let _ = fs::set_permissions(path, perms);
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        }
        if metadata.is_file() && metadata.len() > 0 && metadata.len() <= MAX_WIPE_BYTES {
            let chunk_cap = usize::try_from(metadata.len().min(65_536)).unwrap_or(65_536);
            let zeros = Zeroizing::new(vec![0u8; chunk_cap]);
            let mut opened = None;
            for attempt in 0..20u8 {
                match OpenOptions::new().write(true).open(path) {
                    Ok(handle) => {
                        opened = Some(handle);
                        break;
                    }
                    Err(_err) if cfg!(windows) && attempt < 19 => {
                        std::thread::sleep(std::time::Duration::from_millis(25));
                    }
                    Err(_) => break,
                }
            }
            if let Some(mut file) = opened {
                let mut remaining = metadata.len();
                while remaining > 0 {
                    let step = usize::try_from(remaining.min(zeros.len() as u64)).unwrap_or(0);
                    let Some(slice) = zeros.get(..step) else {
                        break;
                    };
                    if file.write_all(slice).is_err() {
                        break;
                    }
                    remaining -= step as u64;
                }
                let _ = file.sync_all();
            }
        }
    }
    for attempt in 0..20u8 {
        match fs::remove_file(path) {
            Ok(()) => return Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(err)
                if cfg!(windows)
                    && attempt < 19
                    && (err.kind() == std::io::ErrorKind::PermissionDenied
                        || matches!(err.raw_os_error(), Some(5 | 32 | 303))) =>
            {
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            Err(err) => return Err(VaultError::Io(err)),
        }
    }
    Ok(())
}

/// Shared implementation creating a brand-new restricted file (`create_new(true)`, mode `0600` on
/// Unix) and applying Windows NTFS current-user DACL isolation while still `0` bytes before writing
/// `bytes` and calling `sync_all()`.
///
/// # Arguments
/// * `path` - Destination file path that must not already exist.
/// * `bytes` - Payload byte slice to write after permission hardening succeeds.
/// * `allow_non_acl_volume` - `false` for Zone-1 machine-local private state (requires NTFS ACLs on
///   Windows); `true` for Zone-3 user-selected external exports/keys (hardens NTFS/ReFS while
///   tolerating `FAT32`/`exFAT` Win32 codes `1` and `50`).
///
/// # Returns
/// `Ok(())` once durably written, or `Err(VaultError)` after removing/zero-wiping any partial file.
fn create_new_restricted_file_inner(
    path: &Path,
    bytes: &[u8],
    allow_non_acl_volume: bool,
) -> Result<(), VaultError> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    #[cfg(windows)]
    {
        let inherited_from_hardened_parent = !allow_non_acl_volume
            && path
                .parent()
                .is_some_and(is_cached_hardened_private_directory);
        if !inherited_from_hardened_parent
            && let Err(error) =
                restrict_windows_path_to_current_user(path, false, allow_non_acl_volume)
        {
            drop(file);
            let _ = fs::remove_file(path);
            return Err(error);
        }
    }
    #[cfg(not(windows))]
    let _ = allow_non_acl_volume;
    let write_outcome = (|| -> Result<(), VaultError> {
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();
    drop(file);
    if let Err(error) = write_outcome {
        let _ = zero_wipe_and_remove_file(path);
        let _ = fs::remove_file(path);
        return Err(error);
    }
    Ok(())
}

/// Exclusively creates a new Zone-1 machine-local private file (`create_new(true)`, mode `0600` on
/// Unix), enforces strict Windows NTFS DACL hardening (`allow_non_acl_volume = false`) while still
/// `0` bytes **before** writing any payload, writes `bytes`, and flushes data + metadata via
/// `sync_all()` (zero-wiping and removing `path` on any failure).
///
/// # Arguments
/// * `path` - Destination file path inside private machine-local state (`state_dir` / `runtime_dir`).
/// * `bytes` - Raw secret, auth cookie, keyfile, or configuration byte slice to persist.
///
/// # Returns
/// `Ok(())` once durably written with verified ACL/mode restrictions, or `Err(VaultError)` if
/// `path` already exists, resides on a non-ACL Windows volume, or disk I/O fails.
pub fn create_new_private_file_sync(path: &Path, bytes: &[u8]) -> Result<(), VaultError> {
    create_new_restricted_file_inner(path, bytes, false)
}

/// Exclusively creates a new Zone-3 user-selected external file (`create_new(true)`, mode `0600`
/// on Unix), restricts its Windows NTFS/ReFS DACL to the current user pre-write while permitting
/// `FAT32`/`exFAT` removable media (`ERROR_INVALID_FUNCTION = 1`, `ERROR_NOT_SUPPORTED = 50`),
/// writes `bytes`, and flushes data + metadata via `sync_all()`.
///
/// # Arguments
/// * `path` - User-chosen external destination path (outside `state_dir`, `runtime_dir`, and `data_dir`).
/// * `bytes` - Exported file, public key, invite, QR image, or backup `.key` byte slice to persist.
///
/// # Returns
/// `Ok(())` once durably written, or `Err(VaultError)` on collision, NTFS DACL failure, or I/O error.
pub fn create_new_external_user_file_sync(path: &Path, bytes: &[u8]) -> Result<(), VaultError> {
    create_new_restricted_file_inner(path, bytes, true)
}

/// Internal wrapper around [`create_new_private_file_sync`] for biometric split-secret staging.
///
/// # Arguments
/// * `path` - Destination file path that must not already exist.
/// * `bytes` - Raw secret or DPAPI byte slice to persist.
///
/// # Returns
/// `Ok(())` once written and `fsync`ed with restricted permissions, or `VaultError` on failure.
fn write_new_private_file(path: &Path, bytes: &[u8]) -> Result<(), VaultError> {
    create_new_private_file_sync(path, bytes)
}

/// Verifies in constant time that a read-back `LockedKey` loaded from the OS biometric secret store
/// matches the 32-byte `expected` secret just written.
///
/// # Arguments
/// * `loaded` - Result returned by the platform's biometric secret loader.
/// * `expected` - Raw 32-byte secret expected to match in constant time.
///
/// # Returns
/// `Ok(())` when `loaded` succeeds and equals `expected` in constant time, or
/// `VaultError::AuthenticationFailed` (or loader error) otherwise.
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

/// Trims ASCII whitespace from `encoded`, decodes unpadded Base64 into a zeroizing 32-byte buffer,
/// and pins the secret inside a page-locked `LockedKey`.
///
/// # Arguments
/// * `encoded` - UTF-8 unpadded Base64 byte slice read from an OS keychain or DPAPI helper.
///
/// # Returns
/// `Ok(LockedKey)` holding the decoded 32-byte secret, or `VaultError::AuthenticationFailed` /
/// `VaultError::MemoryLock` if decoding, length checks, or page locking fail.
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

/// Classifies `fprintd-verify` exit status and output so absent or unenrolled fingerprint readers
/// return `None` (allowing Polkit `pkcheck` fallback), whereas actual match failures, cancellations,
/// or timeouts fail closed immediately with `Some(Err(VaultError::AuthenticationFailed))`.
///
/// # Arguments
/// * `success` - Whether `fprintd-verify` exited with status code `0`.
/// * `stdout` - Captured `stdout` bytes from `fprintd-verify`.
/// * `stderr` - Captured `stderr` bytes from `fprintd-verify`.
///
/// # Returns
/// `Some(Ok(()))` on verified fingerprint match, `None` when no reader or enrolled finger exists,
/// or `Some(Err(VaultError::AuthenticationFailed))` on failed/cancelled verification.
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

/// Maps a Polkit `pkcheck` exit status code to `Ok(())` strictly on exit code `0`, failing closed
/// on user cancellation, missing agent, denial, or signal termination.
///
/// # Arguments
/// * `code` - Optional exit code returned by `pkcheck`.
///
/// # Returns
/// `Ok(())` when `code == Some(0)`, or `Err(VaultError::AuthenticationFailed)` otherwise.
#[cfg(any(target_os = "linux", test))]
fn classify_pkcheck_status(code: Option<i32>) -> Result<(), VaultError> {
    if code == Some(0) {
        Ok(())
    } else {
        Err(VaultError::AuthenticationFailed)
    }
}

/// Canonical `CFBundleIdentifier` required on the bundled macOS LocalAuthentication Touch ID helper.
#[cfg(any(target_os = "macos", test))]
pub(crate) const EXPECTED_TOUCHID_HELPER_BUNDLE_ID: &str = "com.coyotevault.touchid";

/// Parsed code-signing `Identifier`, optional Apple Developer `TeamIdentifier`, and ad-hoc flag
/// extracted from `/usr/bin/codesign -dv` diagnostic output.
#[cfg(any(target_os = "macos", test))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CodesignIdentityInfo {
    /// Code-signing identifier (`CFBundleIdentifier` or Mach-O identifier) bound into the signature.
    pub identifier: String,
    /// Apple Developer `TeamIdentifier` (`None` for ad-hoc or teamless signatures).
    pub team_identifier: Option<String>,
    /// Whether `codesign -dv` reported an ad-hoc signature (`Signature=adhoc` or `(adhoc)` flags).
    pub is_adhoc: bool,
}

/// Extracts and validates the signed bundle/binary `Identifier`, optional Apple Developer
/// `TeamIdentifier`, and ad-hoc signature status from `/usr/bin/codesign -dv` diagnostic output,
/// failing closed (`None`) on missing/duplicate `Identifier=` or `TeamIdentifier=` lines,
/// control characters, non-alphanumeric team identifiers, or ad-hoc signatures claiming a team ID.
///
/// # Arguments
/// * `output` - Captured `stderr` (or `stdout`) bytes from `codesign -dv`.
///
/// # Returns
/// `Some(CodesignIdentityInfo)` when exactly one valid `Identifier=` and one `TeamIdentifier=`
/// line are present without ambiguity, or `None` otherwise.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn parse_codesign_identity_info(output: &[u8]) -> Option<CodesignIdentityInfo> {
    let text = String::from_utf8_lossy(output);
    let mut identifier: Option<String> = None;
    let mut team_identifier: Option<String> = None;
    let mut saw_team_identifier = false;
    let mut is_adhoc = false;
    for line in text.lines() {
        let trimmed_line = line.trim();
        if let Some(raw_id) = trimmed_line.strip_prefix("Identifier=") {
            if identifier.is_some() {
                return None;
            }
            let clean = raw_id.trim();
            if clean.is_empty()
                || clean.eq_ignore_ascii_case("not set")
                || clean.bytes().any(|b| b.is_ascii_control())
            {
                return None;
            }
            identifier = Some(clean.to_owned());
        } else if let Some(raw_team) = trimmed_line.strip_prefix("TeamIdentifier=") {
            if saw_team_identifier {
                return None;
            }
            saw_team_identifier = true;
            let clean = raw_team.trim();
            if clean.is_empty() {
                return None;
            }
            if !clean.eq_ignore_ascii_case("not set") {
                if clean.len() > 32 || !clean.bytes().all(|b| b.is_ascii_alphanumeric()) {
                    return None;
                }
                team_identifier = Some(clean.to_owned());
            }
        } else if let Some(raw_sig) = trimmed_line.strip_prefix("Signature=") {
            if raw_sig.trim().eq_ignore_ascii_case("adhoc") {
                is_adhoc = true;
            }
        } else if trimmed_line.starts_with("CodeDirectory ") && trimmed_line.contains("(adhoc)") {
            is_adhoc = true;
        }
    }
    if !saw_team_identifier || (is_adhoc && team_identifier.is_some()) {
        return None;
    }
    identifier.map(|id| CodesignIdentityInfo {
        identifier: id,
        team_identifier,
        is_adhoc,
    })
}

/// Stages the compile-time embedded macOS LocalAuthentication Touch ID helper bundle
/// (`HELPER_PLIST`, `HELPER_ICNS`, `HELPER_CODE_RESOURCES`, and `HELPER_MACHO`) into
/// `dest_app_dir` (`0755` directories, `0644` resources, `0755` Mach-O executable) and verifies
/// every written file via constant-time `SHA-384` against the embedded slices.
///
/// # Arguments
/// * `dest_app_dir` - Destination `.app` bundle directory (such as
///   `Contents/Helpers/Coyote Vault Auth.app`).
///
/// # Returns
/// `Ok(())` once all four embedded files are atomically staged and `SHA-384`-verified on disk, or
/// `Err(VaultError)` if `dest_app_dir` is invalid, contains symlinks, or fails digest verification.
#[cfg(target_os = "macos")]
pub fn stage_embedded_macos_touchid_helper_bundle(
    dest_app_dir: &std::path::Path,
) -> Result<(), VaultError> {
    platform::stage_embedded_helper_bundle(dest_app_dir)
}

/// macOS Touch ID LocalAuthentication helper and Keychain secret backend.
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

    /// macOS Keychain `service` name storing OS-half biometric slot secrets.
    const SERVICE: &str = "coyote.vault.biometric.v1";

    /// Compile-time embedded Mach-O executable for the signed macOS Touch ID helper bundle.
    pub(crate) const HELPER_MACHO: &[u8] =
        include_bytes!(concat!(env!("OUT_DIR"), "/touchid_helper.macho"));
    /// Compile-time embedded `Info.plist` for the signed macOS Touch ID helper bundle.
    pub(crate) const HELPER_PLIST: &[u8] =
        include_bytes!(concat!(env!("OUT_DIR"), "/touchid_helper.plist"));
    /// Compile-time embedded `AppIcon.icns` resource for the signed macOS Touch ID helper bundle.
    pub(crate) const HELPER_ICNS: &[u8] =
        include_bytes!(concat!(env!("OUT_DIR"), "/touchid_helper.icns"));
    /// Compile-time embedded `_CodeSignature/CodeResources` manifest for the Touch ID helper bundle.
    pub(crate) const HELPER_CODE_RESOURCES: &[u8] =
        include_bytes!(concat!(env!("OUT_DIR"), "/touchid_helper.coderesources"));
    use sha2::{Digest, Sha384};
    use std::{
        fs::{self, OpenOptions},
        path::{Path, PathBuf},
    };
    use subtle::ConstantTimeEq;

    /// Returns the private staging bundle path `state_dir/macos-auth/Coyote Vault.app` for the
    /// embedded LocalAuthentication Touch ID helper.
    ///
    /// # Arguments
    /// * `state_dir` - Daemon private state root directory.
    ///
    /// # Returns
    /// `PathBuf` pointing to `state_dir/macos-auth/Coyote Vault.app`.
    pub(crate) fn app_path(state_dir: &Path) -> PathBuf {
        state_dir.join("macos-auth").join("Coyote Vault.app")
    }

    /// Checks in constant time whether `path` is a regular non-symlink file free of group/world
    /// write bits (`0o022 == 0`) whose SHA-384 digest equals `Sha384::digest(expected)`.
    ///
    /// # Arguments
    /// * `path` - On-disk helper bundle component path to verify.
    /// * `expected` - Compile-time embedded byte slice for that component.
    ///
    /// # Returns
    /// `Ok(true)` when permissions, file type, length, and SHA-384 digest all match, `Ok(false)` on
    /// mismatch or missing file, or `VaultError::Io` if reading fails.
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

    /// Verifies that every file inside `state_dir/macos-auth/Coyote Vault.app` matches its
    /// compile-time SHA-384 digest and private permissions before executing the Touch ID helper.
    ///
    /// # Arguments
    /// * `state_dir` - Daemon private state root directory.
    ///
    /// # Returns
    /// `Ok(PathBuf)` to the verified helper Mach-O executable, or
    /// `VaultError::AuthenticationFailed` if any bundle file was tampered with or has bad permissions.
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

    /// Writes `bytes` to a new private temporary sibling file with Unix permissions `mode`,
    /// `fsync`s it, and atomically renames it over `path`.
    ///
    /// # Arguments
    /// * `path` - Destination file path inside the private `macos-auth` helper bundle.
    /// * `bytes` - Compile-time embedded component payload bytes.
    /// * `mode` - Unix octal permission bits (`0o600` for resources, `0o755` for Mach-O binary).
    ///
    /// # Returns
    /// `Ok(())` once atomically written, or a `VaultError` after removing any temporary file.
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

    /// Atomically writes `bytes` to `path` only when `file_matches(path, bytes)` reports missing,
    /// altered, or mis-permissioned contents.
    ///
    /// # Arguments
    /// * `path` - Destination file path inside the private `macos-auth` helper bundle.
    /// * `bytes` - Expected compile-time embedded component bytes.
    /// * `mode` - Unix octal permission bits to apply when writing.
    ///
    /// # Returns
    /// `Ok(())` when `path` already matches or is atomically repaired, or a `VaultError` on failure.
    fn write_if_changed(path: &Path, bytes: &[u8], mode: u32) -> Result<(), VaultError> {
        if !file_matches(path, bytes)? {
            write_atomic(path, bytes, mode)?;
        }
        Ok(())
    }

    /// Creates or verifies a non-symlink `0755` directory inside a packaged `.app` bundle
    /// hierarchy, rejecting `..` traversal, intermediate symlinks, or group/world write
    /// permissions (`0o022 != 0`).
    ///
    /// # Arguments
    /// * `dir` - Directory path inside the destination `.app` bundle.
    ///
    /// # Returns
    /// `Ok(())` once `dir` exists as a non-symlink `0755` directory, or `Err(VaultError)` on failure.
    fn ensure_bundle_directory_0755(dir: &Path) -> Result<(), VaultError> {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
        if dir
            .components()
            .any(|component| matches!(component, std::path::Component::ParentDir))
        {
            return Err(VaultError::AuthenticationFailed);
        }
        let abs = std::path::absolute(dir)?;
        let mut ancestors: Vec<&Path> = abs.ancestors().collect();
        ancestors.reverse();
        for anc in ancestors {
            if anc.as_os_str().is_empty() {
                continue;
            }
            let is_target = anc == abs.as_path();
            match fs::symlink_metadata(anc) {
                Ok(existing) => {
                    if existing.file_type().is_symlink() {
                        let is_root_top_level_link = anc.parent() == Some(Path::new("/"))
                            && existing.uid() == 0
                            && fs::metadata(anc).map(|m| m.is_dir()).unwrap_or(false);
                        if !is_root_top_level_link {
                            return Err(VaultError::AuthenticationFailed);
                        }
                        continue;
                    }
                    if !existing.is_dir() {
                        return Err(VaultError::AuthenticationFailed);
                    }
                    if is_target {
                        fs::set_permissions(anc, fs::Permissions::from_mode(0o755))?;
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    let mut builder = fs::DirBuilder::new();
                    builder.mode(0o755);
                    match builder.create(anc) {
                        Ok(()) => {}
                        Err(create_err)
                            if create_err.kind() == std::io::ErrorKind::AlreadyExists => {}
                        Err(create_err) => return Err(create_err.into()),
                    }
                    fs::set_permissions(anc, fs::Permissions::from_mode(0o755))?;
                    let created_meta = fs::symlink_metadata(anc)?;
                    if created_meta.file_type().is_symlink()
                        || !created_meta.is_dir()
                        || created_meta.permissions().mode() & 0o022 != 0
                    {
                        return Err(VaultError::AuthenticationFailed);
                    }
                }
                Err(error) => return Err(error.into()),
            }
        }
        let meta = fs::symlink_metadata(&abs)?;
        if meta.file_type().is_symlink() || !meta.is_dir() || meta.permissions().mode() & 0o022 != 0
        {
            return Err(VaultError::AuthenticationFailed);
        }
        Ok(())
    }

    /// Writes `bytes` to a fresh temporary sibling file inside `0755` bundle directory `parent`
    /// with Unix mode `mode`, `fsync`s it, and atomically renames it over `path`.
    ///
    /// # Arguments
    /// * `path` - Destination file path inside the packaged Touch ID helper `.app` bundle.
    /// * `bytes` - Compile-time embedded helper payload slice.
    /// * `mode` - Unix octal file permissions (`0o644` for resources, `0o755` for executable).
    ///
    /// # Returns
    /// `Ok(())` once `path` is durably written, or `Err(VaultError)` after cleaning up any temp file.
    fn write_bundle_component_atomic(
        path: &Path,
        bytes: &[u8],
        mode: u32,
    ) -> Result<(), VaultError> {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let parent = path.parent().ok_or(VaultError::AuthenticationFailed)?;
        ensure_bundle_directory_0755(parent)?;
        if let Ok(existing) = fs::symlink_metadata(path)
            && (existing.file_type().is_symlink() || existing.is_dir())
        {
            return Err(VaultError::AuthenticationFailed);
        }
        let temporary = parent.join(format!(".coyote-bundle-{}.tmp", Uuid::new_v4()));
        let result = (|| -> Result<(), VaultError> {
            let mut options = OpenOptions::new();
            options.write(true).create_new(true).mode(mode);
            let mut file = options.open(&temporary)?;
            file.write_all(bytes)?;
            file.set_permissions(fs::Permissions::from_mode(mode))?;
            file.sync_all()?;
            fs::rename(&temporary, path)?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(temporary);
        }
        result
    }

    /// Stages the compile-time embedded Touch ID helper bundle into `dest_app_dir` (`0755`
    /// directories, `0644` `Info.plist`/`AppIcon.icns`/`CodeResources`, `0755` `Coyote Vault`)
    /// and verifies all four files via constant-time `SHA-384` against the embedded slices.
    ///
    /// # Arguments
    /// * `dest_app_dir` - Target `.app` bundle directory to populate.
    ///
    /// # Returns
    /// `Ok(())` when all four embedded files match `SHA-384` and safe permissions on disk, or
    /// `Err(VaultError)` otherwise.
    pub(super) fn stage_embedded_helper_bundle(dest_app_dir: &Path) -> Result<(), VaultError> {
        use std::os::unix::fs::PermissionsExt;
        if dest_app_dir.as_os_str().is_empty()
            || dest_app_dir.extension().and_then(|ext| ext.to_str()) != Some("app")
            || dest_app_dir
                .components()
                .any(|component| matches!(component, std::path::Component::ParentDir))
            || dest_app_dir
                .as_os_str()
                .as_encoded_bytes()
                .iter()
                .any(|b| matches!(*b, b'\n' | b'\r' | b'\0'))
        {
            return Err(VaultError::AuthenticationFailed);
        }
        let contents = dest_app_dir.join("Contents");
        let executables = contents.join("MacOS");
        let resources = contents.join("Resources");
        let signatures = contents.join("_CodeSignature");
        for dir in [
            dest_app_dir,
            &contents,
            &executables,
            &resources,
            &signatures,
        ] {
            ensure_bundle_directory_0755(dir)?;
        }
        let plist_path = contents.join("Info.plist");
        let icns_path = resources.join("AppIcon.icns");
        let code_resources_path = signatures.join("CodeResources");
        let executable_path = executables.join("Coyote Vault");
        write_bundle_component_atomic(&plist_path, HELPER_PLIST, 0o644)?;
        write_bundle_component_atomic(&icns_path, HELPER_ICNS, 0o644)?;
        write_bundle_component_atomic(&code_resources_path, HELPER_CODE_RESOURCES, 0o644)?;
        write_bundle_component_atomic(&executable_path, HELPER_MACHO, 0o755)?;

        for (path, expected) in [
            (&plist_path, HELPER_PLIST),
            (&icns_path, HELPER_ICNS),
            (&code_resources_path, HELPER_CODE_RESOURCES),
            (&executable_path, HELPER_MACHO),
        ] {
            if !file_matches(path, expected)? {
                return Err(VaultError::AuthenticationFailed);
            }
        }
        let exec_meta = fs::symlink_metadata(&executable_path)?;
        if exec_meta.permissions().mode() & 0o111 == 0 {
            return Err(VaultError::AuthenticationFailed);
        }
        Ok(())
    }

    /// Cached `(dev, ino, len, mtime, ctime)` metadata stamps for a SHA-384-verified standalone
    /// `state_dir/macos-auth/Coyote Vault.app` bundle so repeated `Status` polls avoid re-reading
    /// and re-hashing the embedded Mach-O and icon payloads when on-disk files have not changed.
    #[derive(Clone, Debug, PartialEq, Eq)]
    struct VerifiedStandaloneHelperStamp {
        app_dir: PathBuf,
        app_dir_stamp: UnixFileStamp,
        contents_dir_stamp: UnixFileStamp,
        macos_dir_stamp: UnixFileStamp,
        resources_dir_stamp: UnixFileStamp,
        sig_dir_stamp: UnixFileStamp,
        bin_stamp: UnixFileStamp,
        plist_stamp: UnixFileStamp,
        icns_stamp: UnixFileStamp,
        code_resources_stamp: UnixFileStamp,
    }

    static VERIFIED_STANDALONE_HELPER_CACHE: std::sync::OnceLock<
        std::sync::Mutex<Option<VerifiedStandaloneHelperStamp>>,
    > = std::sync::OnceLock::new();

    /// Captures the full `VerifiedStandaloneHelperStamp` for `state_dir/macos-auth/Coyote Vault.app`
    /// while verifying private non-symlink directory and file permissions (`0o022 == 0`).
    ///
    /// # Arguments
    /// * `state_dir` - Daemon private state root directory.
    ///
    /// # Returns
    /// `Some(VerifiedStandaloneHelperStamp)` when all bundle directories and files exist with safe
    /// permissions; `None` otherwise.
    fn capture_standalone_helper_stamp(state_dir: &Path) -> Option<VerifiedStandaloneHelperStamp> {
        use std::os::unix::fs::PermissionsExt;
        let app = app_path(state_dir);
        let auth_dir = app.parent()?;
        let contents = app.join("Contents");
        let resources = contents.join("Resources");
        let executables = contents.join("MacOS");
        let signatures = contents.join("_CodeSignature");
        for dir in [
            auth_dir,
            &app,
            &contents,
            &resources,
            &executables,
            &signatures,
        ] {
            let meta = fs::symlink_metadata(dir).ok()?;
            if meta.file_type().is_symlink()
                || !meta.is_dir()
                || meta.permissions().mode() & 0o077 != 0
            {
                return None;
            }
        }
        let plist = contents.join("Info.plist");
        let icns = resources.join("AppIcon.icns");
        let code_resources = signatures.join("CodeResources");
        let bin = executables.join("Coyote Vault");
        for (file, expected_len) in [
            (&plist, HELPER_PLIST.len() as u64),
            (&icns, HELPER_ICNS.len() as u64),
            (&code_resources, HELPER_CODE_RESOURCES.len() as u64),
            (&bin, HELPER_MACHO.len() as u64),
        ] {
            let meta = fs::symlink_metadata(file).ok()?;
            if meta.file_type().is_symlink()
                || !meta.is_file()
                || meta.permissions().mode() & 0o022 != 0
                || meta.len() != expected_len
            {
                return None;
            }
        }
        Some(VerifiedStandaloneHelperStamp {
            app_dir: app.clone(),
            app_dir_stamp: capture_unix_entry_stamp(&app, true)?,
            contents_dir_stamp: capture_unix_entry_stamp(&contents, true)?,
            macos_dir_stamp: capture_unix_entry_stamp(&executables, true)?,
            resources_dir_stamp: capture_unix_entry_stamp(&resources, true)?,
            sig_dir_stamp: capture_unix_entry_stamp(&signatures, true)?,
            bin_stamp: capture_unix_entry_stamp(&bin, false)?,
            plist_stamp: capture_unix_entry_stamp(&plist, false)?,
            icns_stamp: capture_unix_entry_stamp(&icns, false)?,
            code_resources_stamp: capture_unix_entry_stamp(&code_resources, false)?,
        })
    }

    /// Ensures the `0700` `state_dir/macos-auth/Coyote Vault.app` directory hierarchy exists,
    /// repairs any missing or modified helper bundle component, and returns the SHA-384 verified
    /// Mach-O executable path.
    ///
    /// # Arguments
    /// * `state_dir` - Daemon private state root directory.
    ///
    /// # Returns
    /// `Ok(PathBuf)` pointing to the verified Touch ID helper executable, or a `VaultError` if
    /// directory hardening, atomic repair, or SHA-384 verification fails.
    pub(super) fn ensure_helper(state_dir: &Path) -> Result<PathBuf, VaultError> {
        let app = app_path(state_dir);
        let executable = app.join("Contents").join("MacOS").join("Coyote Vault");
        let cache = VERIFIED_STANDALONE_HELPER_CACHE.get_or_init(|| std::sync::Mutex::new(None));
        if let Some(stamp) = capture_standalone_helper_stamp(state_dir)
            && cache
                .lock()
                .ok()
                .is_some_and(|guard| guard.as_ref() == Some(&stamp))
        {
            return Ok(executable);
        }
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
        let verified = verified_helper(state_dir)?;
        if let Some(stamp) = capture_standalone_helper_stamp(state_dir)
            && let Ok(mut guard) = cache.lock()
        {
            *guard = Some(stamp);
        }
        Ok(verified)
    }

    /// Inspects `exe_path` to determine whether the running binary resides inside a macOS
    /// application bundle (`<Bundle>.app/Contents/MacOS/<binary>`).
    ///
    /// # Arguments
    /// * `exe_path` - Canonical path of the running `coyoted` or `coyote` executable.
    ///
    /// # Returns
    /// `Some((outer_app, contents_dir))` when `exe_path` is located inside `<Bundle>.app/Contents/MacOS`,
    /// or `None` for standalone CLI/Cargo binaries.
    pub(super) fn enclosing_macos_app_bundle(exe_path: &Path) -> Option<(&Path, &Path)> {
        let macos_dir = exe_path.parent()?;
        if macos_dir.file_name().and_then(|n| n.to_str()) != Some("MacOS") {
            return None;
        }
        let contents_dir = macos_dir.parent()?;
        if contents_dir.file_name().and_then(|n| n.to_str()) != Some("Contents") {
            return None;
        }
        let outer_app = contents_dir.parent()?;
        if outer_app.extension().and_then(|e| e.to_str()) != Some("app") {
            return None;
        }
        Some((outer_app, contents_dir))
    }

    /// Resolves a Touch ID helper bundled inside `<Bundle>.app/Contents/Helpers/Coyote Vault Auth.app`
    /// relative to `exe_path` (`<Bundle>.app/Contents/MacOS/<binary>`), verifying every directory and
    /// file in the hierarchy is non-symlink, owned by `expected_euid` or `root` (`0`), and free of
    /// group/world write bits (`0o022 == 0`).
    ///
    /// # Arguments
    /// * `exe_path` - Canonical path of the running `coyoted` or `coyote` executable.
    /// * `expected_euid` - Effective Unix UID of the current process.
    ///
    /// # Returns
    /// `Some(PathBuf)` to the bundled helper Mach-O executable when valid, or `None` when running
    /// outside an `.app` bundle or if any ownership/permission check fails.
    pub(super) fn resolve_bundled_helper_from_exe_path(
        exe_path: &Path,
        expected_euid: u32,
    ) -> Option<PathBuf> {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if exe_path
            .as_os_str()
            .as_encoded_bytes()
            .iter()
            .any(|b| matches!(*b, b'\n' | b'\r' | b'\0'))
        {
            return None;
        }
        let (outer_app, contents_dir) = enclosing_macos_app_bundle(exe_path)?;
        let macos_dir = exe_path.parent()?;
        let helpers_dir = contents_dir.join("Helpers");
        let helper_app = helpers_dir.join("Coyote Vault Auth.app");
        let helper_contents = helper_app.join("Contents");
        let helper_macos = helper_contents.join("MacOS");
        let helper_resources = helper_contents.join("Resources");
        let helper_sig_dir = helper_contents.join("_CodeSignature");
        let helper_plist = helper_contents.join("Info.plist");
        let helper_icns = helper_resources.join("AppIcon.icns");
        let helper_code_resources = helper_sig_dir.join("CodeResources");
        let helper_bin = helper_macos.join("Coyote Vault");

        for dir in [
            outer_app,
            contents_dir,
            macos_dir,
            &helpers_dir,
            &helper_app,
            &helper_contents,
            &helper_macos,
            &helper_resources,
            &helper_sig_dir,
        ] {
            let meta = fs::symlink_metadata(dir).ok()?;
            if meta.file_type().is_symlink()
                || !meta.is_dir()
                || !(meta.uid() == expected_euid || meta.uid() == 0)
                || meta.permissions().mode() & 0o022 != 0
            {
                return None;
            }
        }
        for file in [&helper_plist, &helper_icns, &helper_code_resources] {
            let file_meta = fs::symlink_metadata(file).ok()?;
            if file_meta.file_type().is_symlink()
                || !file_meta.is_file()
                || !(file_meta.uid() == expected_euid || file_meta.uid() == 0)
                || file_meta.permissions().mode() & 0o022 != 0
            {
                return None;
            }
        }
        let bin_meta = fs::symlink_metadata(&helper_bin).ok()?;
        if bin_meta.file_type().is_symlink()
            || !bin_meta.is_file()
            || !(bin_meta.uid() == expected_euid || bin_meta.uid() == 0)
            || bin_meta.permissions().mode() & 0o022 != 0
            || bin_meta.permissions().mode() & 0o100 == 0
        {
            return None;
        }
        Some(helper_bin)
    }

    /// Snapshot of `(dev, ino, len, mtime, ctime)` metadata identifying an immutable verified file
    /// inside a signed macOS `.app` bundle.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct UnixFileStamp {
        dev: u64,
        ino: u64,
        len: u64,
        mtime: i64,
        mtime_nsec: i64,
        ctime: i64,
        ctime_nsec: i64,
    }

    /// Captures a `UnixFileStamp` via `symlink_metadata`, rejecting symbolic links and requiring a
    /// regular file (`expect_dir = false`) or directory (`expect_dir = true`).
    ///
    /// # Arguments
    /// * `path` - File or directory path inside the bundle to inspect.
    /// * `expect_dir` - `true` when `path` must be a directory; `false` when it must be a regular file.
    ///
    /// # Returns
    /// `Some(UnixFileStamp)` when `path` matches the expected non-symlink entry type; `None` otherwise.
    fn capture_unix_entry_stamp(path: &Path, expect_dir: bool) -> Option<UnixFileStamp> {
        use std::os::unix::fs::MetadataExt;
        let meta = fs::symlink_metadata(path).ok()?;
        if meta.file_type().is_symlink()
            || (expect_dir != meta.is_dir())
            || (!expect_dir && !meta.is_file())
        {
            return None;
        }
        Some(UnixFileStamp {
            dev: meta.dev(),
            ino: meta.ino(),
            len: meta.len(),
            mtime: meta.mtime(),
            mtime_nsec: meta.mtime_nsec(),
            ctime: meta.ctime(),
            ctime_nsec: meta.ctime_nsec(),
        })
    }

    /// Cached inode and timestamp evidence for a `codesign`-verified bundled Touch ID helper and
    /// its sealed resource directories.
    #[derive(Clone, Debug, PartialEq, Eq)]
    struct VerifiedBundledHelperStamp {
        exe_path: PathBuf,
        helper_bin: PathBuf,
        exe_stamp: UnixFileStamp,
        bin_stamp: UnixFileStamp,
        plist_stamp: UnixFileStamp,
        icns_stamp: UnixFileStamp,
        code_resources_stamp: UnixFileStamp,
        contents_dir_stamp: UnixFileStamp,
        macos_dir_stamp: UnixFileStamp,
        resources_dir_stamp: UnixFileStamp,
        sig_dir_stamp: UnixFileStamp,
    }

    /// Process-local cache avoiding redundant `/usr/bin/codesign` subprocess spawns while the
    /// verified `.app` bundle's executables, `Info.plist`, and `CodeResources` remain unchanged.
    static VERIFIED_BUNDLED_HELPER_CACHE: std::sync::OnceLock<
        std::sync::Mutex<Option<VerifiedBundledHelperStamp>>,
    > = std::sync::OnceLock::new();

    /// Queries `/usr/bin/codesign -dv <target>` under `PROBE_TIMEOUT` and extracts the signed
    /// `Identifier` and any Apple Developer `TeamIdentifier` (`None` for ad-hoc signatures).
    ///
    /// # Arguments
    /// * `target` - Mach-O executable or `.app` bundle path to inspect.
    ///
    /// # Returns
    /// `Ok(CodesignIdentityInfo)` when `codesign -dv` succeeds and reports a valid `Identifier`,
    /// or `Err(VaultError::AuthenticationFailed)` if `target` is unsigned or `codesign` fails.
    fn query_codesign_identity_info(
        target: &Path,
    ) -> Result<super::CodesignIdentityInfo, VaultError> {
        if target
            .as_os_str()
            .as_encoded_bytes()
            .iter()
            .any(|b| matches!(*b, b'\n' | b'\r' | b'\0'))
        {
            return Err(VaultError::AuthenticationFailed);
        }
        let mut cmd = Command::new("/usr/bin/codesign");
        cmd.arg("-dv").arg("--").arg(target);
        let output = run_command_with_timeout(&mut cmd, None, PROBE_TIMEOUT)
            .map_err(|_| VaultError::AuthenticationFailed)?;
        if !output.status.success() {
            return Err(VaultError::AuthenticationFailed);
        }
        super::parse_codesign_identity_info(&output.stderr)
            .or_else(|| super::parse_codesign_identity_info(&output.stdout))
            .ok_or(VaultError::AuthenticationFailed)
    }

    /// Verifies directory/file ownership and permissions, `/usr/bin/codesign --verify --deep --strict`
    /// cryptographic signature integrity (anchored to `anchor apple generic` + leaf `subject.OU`
    /// when a `TeamIdentifier` is present), `Identifier=com.coyotevault.touchid` pinning,
    /// `TeamIdentifier` parity between `exe_path` and `Contents/Helpers/Coyote Vault Auth.app`,
    /// and constant-time `SHA-384` `HELPER_MACHO` / `HELPER_PLIST` parity on ad-hoc builds.
    ///
    /// # Arguments
    /// * `exe_path` - Canonical path of the running `coyoted` executable inside `Contents/MacOS`.
    /// * `expected_euid` - Effective Unix UID of the current process.
    ///
    /// # Returns
    /// `Ok(PathBuf)` to the verified helper Mach-O executable, or
    /// `Err(VaultError::AuthenticationFailed)` if missing, mis-permissioned, tampered, or signed
    /// under a mismatched `TeamIdentifier`.
    pub(super) fn verify_bundled_helper_for_exe(
        exe_path: &Path,
        expected_euid: u32,
    ) -> Result<PathBuf, VaultError> {
        let helper_bin = resolve_bundled_helper_from_exe_path(exe_path, expected_euid)
            .ok_or(VaultError::AuthenticationFailed)?;
        let helper_macos = helper_bin
            .parent()
            .ok_or(VaultError::AuthenticationFailed)?;
        let helper_contents = helper_macos
            .parent()
            .ok_or(VaultError::AuthenticationFailed)?;
        let helper_app = helper_contents
            .parent()
            .ok_or(VaultError::AuthenticationFailed)?;
        let helper_resources = helper_contents.join("Resources");
        let helper_sig_dir = helper_contents.join("_CodeSignature");
        let helper_plist = helper_contents.join("Info.plist");
        let helper_icns = helper_resources.join("AppIcon.icns");
        let helper_code_resources = helper_sig_dir.join("CodeResources");

        let candidate_stamp = VerifiedBundledHelperStamp {
            exe_path: exe_path.to_path_buf(),
            helper_bin: helper_bin.clone(),
            exe_stamp: capture_unix_entry_stamp(exe_path, false)
                .ok_or(VaultError::AuthenticationFailed)?,
            bin_stamp: capture_unix_entry_stamp(&helper_bin, false)
                .ok_or(VaultError::AuthenticationFailed)?,
            plist_stamp: capture_unix_entry_stamp(&helper_plist, false)
                .ok_or(VaultError::AuthenticationFailed)?,
            icns_stamp: capture_unix_entry_stamp(&helper_icns, false)
                .ok_or(VaultError::AuthenticationFailed)?,
            code_resources_stamp: capture_unix_entry_stamp(&helper_code_resources, false)
                .ok_or(VaultError::AuthenticationFailed)?,
            contents_dir_stamp: capture_unix_entry_stamp(helper_contents, true)
                .ok_or(VaultError::AuthenticationFailed)?,
            macos_dir_stamp: capture_unix_entry_stamp(helper_macos, true)
                .ok_or(VaultError::AuthenticationFailed)?,
            resources_dir_stamp: capture_unix_entry_stamp(&helper_resources, true)
                .ok_or(VaultError::AuthenticationFailed)?,
            sig_dir_stamp: capture_unix_entry_stamp(&helper_sig_dir, true)
                .ok_or(VaultError::AuthenticationFailed)?,
        };

        let cache = VERIFIED_BUNDLED_HELPER_CACHE.get_or_init(|| std::sync::Mutex::new(None));
        if cache
            .lock()
            .ok()
            .is_some_and(|guard| guard.as_ref() == Some(&candidate_stamp))
        {
            return Ok(helper_bin);
        }

        let check_outcome = (|| -> Result<(), VaultError> {
            let exe_info = query_codesign_identity_info(exe_path)?;
            let helper_info = query_codesign_identity_info(helper_app)?;
            if helper_info.identifier != super::EXPECTED_TOUCHID_HELPER_BUNDLE_ID
                || exe_info.team_identifier != helper_info.team_identifier
                || exe_info.is_adhoc != helper_info.is_adhoc
            {
                return Err(VaultError::AuthenticationFailed);
            }

            let mut verify_exe_cmd = Command::new("/usr/bin/codesign");
            verify_exe_cmd.args(["--verify", "--strict"]);
            if let Some(ref team_id) = exe_info.team_identifier {
                if exe_info.is_adhoc
                    || team_id.is_empty()
                    || !team_id.bytes().all(|b| b.is_ascii_alphanumeric())
                {
                    return Err(VaultError::AuthenticationFailed);
                }
                let exe_req = format!(
                    "=anchor apple generic and certificate leaf[subject.OU] = \"{team_id}\""
                );
                verify_exe_cmd.arg("-R").arg(exe_req);
            }
            verify_exe_cmd.arg("--").arg(exe_path);
            let verify_exe_out = run_command_with_timeout(&mut verify_exe_cmd, None, PROBE_TIMEOUT)
                .map_err(|_| VaultError::AuthenticationFailed)?;
            if !verify_exe_out.status.success() {
                return Err(VaultError::AuthenticationFailed);
            }

            let mut verify_cmd = Command::new("/usr/bin/codesign");
            verify_cmd.args(["--verify", "--deep", "--strict"]);
            if let Some(ref team_id) = helper_info.team_identifier {
                let helper_req = format!(
                    "=anchor apple generic and identifier \"{}\" and certificate leaf[subject.OU] = \"{team_id}\"",
                    super::EXPECTED_TOUCHID_HELPER_BUNDLE_ID
                );
                verify_cmd.arg("-R").arg(helper_req);
            }
            verify_cmd.arg("--").arg(helper_app);
            let verify_out = run_command_with_timeout(&mut verify_cmd, None, PROBE_TIMEOUT)
                .map_err(|_| VaultError::AuthenticationFailed)?;
            if !verify_out.status.success() {
                return Err(VaultError::AuthenticationFailed);
            }

            if (exe_info.team_identifier.is_none() || helper_info.team_identifier.is_none())
                && !(file_matches(&helper_bin, HELPER_MACHO)?
                    && file_matches(&helper_plist, HELPER_PLIST)?)
            {
                return Err(VaultError::AuthenticationFailed);
            }
            Ok(())
        })();

        if let Err(err) = check_outcome {
            if let Ok(mut guard) = cache.lock() {
                *guard = None;
            }
            return Err(err);
        }

        if let Ok(mut guard) = cache.lock() {
            *guard = Some(candidate_stamp);
        }
        Ok(helper_bin)
    }

    /// Selects and `codesign`-verifies `Contents/Helpers/Coyote Vault Auth.app` whenever `exe_path`
    /// runs inside a macOS `.app` bundle (failing closed without falling back if missing or tampered),
    /// and uses `ensure_helper(state_dir)` strictly for standalone non-bundle binaries.
    ///
    /// # Arguments
    /// * `exe_path` - Canonical path of the running `coyoted` executable.
    /// * `expected_euid` - Effective Unix UID of the current process.
    /// * `state_dir` - Daemon private state root directory used only for standalone non-bundle installs.
    ///
    /// # Returns
    /// `Ok(PathBuf)` to the verified Touch ID helper executable, or `Err(VaultError)` if bundle
    /// verification or standalone fallback staging fails.
    pub(super) fn resolve_touchid_helper_for_exe(
        exe_path: &Path,
        expected_euid: u32,
        state_dir: &Path,
    ) -> Result<PathBuf, VaultError> {
        if enclosing_macos_app_bundle(exe_path).is_some() {
            verify_bundled_helper_for_exe(exe_path, expected_euid)
        } else {
            ensure_helper(state_dir)
        }
    }

    /// Resolves `std::env::current_exe()` and selects either the `codesign`-verified bundled Touch ID
    /// helper (when running inside an `.app` bundle) or the SHA-384-verified standalone helper in
    /// `state_dir/macos-auth/`.
    ///
    /// # Arguments
    /// * `state_dir` - Daemon private state root directory used only for standalone installs.
    ///
    /// # Returns
    /// `Ok(PathBuf)` to the verified Touch ID helper executable, or `Err(VaultError)` on verification failure.
    pub(super) fn resolve_touchid_helper(state_dir: &Path) -> Result<PathBuf, VaultError> {
        let euid =
            crate::archive_worker::current_unix_euid().ok_or(VaultError::AuthenticationFailed)?;
        let current_exe = std::env::current_exe().map_err(|_| VaultError::AuthenticationFailed)?;
        let resolved_exe =
            fs::canonicalize(current_exe).map_err(|_| VaultError::AuthenticationFailed)?;
        resolve_touchid_helper_for_exe(&resolved_exe, euid, state_dir)
    }

    /// Returns `"macos-touch-id"` as the macOS biometric backend identifier.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// `"macos-touch-id"`.
    pub fn backend_name() -> &'static str {
        "macos-touch-id"
    }

    /// Invokes the digest-verified macOS Touch ID helper in `check` mode under `PROBE_TIMEOUT` to
    /// determine whether LocalAuthentication biometric evaluation is currently available.
    ///
    /// # Arguments
    /// * `state_dir` - Daemon private state root directory housing `macos-auth/`.
    ///
    /// # Returns
    /// `true` when the helper exits with status `0` and prints `"available"`; `false` otherwise.
    pub fn is_available(state_dir: &Path) -> bool {
        let Ok(executable) = resolve_touchid_helper(state_dir) else {
            return false;
        };
        let mut cmd = Command::new(executable);
        cmd.arg("check");
        run_command_with_timeout(&mut cmd, None, PROBE_TIMEOUT).is_ok_and(|output| {
            output.status.success() && output.stdout.trim_ascii() == b"available"
        })
    }

    /// Sanitizes `reason` and runs the digest-verified macOS Touch ID helper in interactive
    /// `verify` mode under `INTERACTIVE_TIMEOUT`.
    ///
    /// # Arguments
    /// * `state_dir` - Daemon private state root directory housing `macos-auth/`.
    /// * `reason` - Human-readable action phrase passed via `COYOTE_BIO_REASON`.
    ///
    /// # Returns
    /// `Ok(())` when Touch ID evaluation succeeds (`stdout == "ok"`), or
    /// `VaultError::AuthenticationFailed` if denied, cancelled, timed out, or tampered.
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
        let executable = resolve_touchid_helper(state_dir)?;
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

    /// Stores the unpadded Base64 32-byte biometric OS secret for `slot_id` in the macOS Keychain
    /// via `/usr/bin/security -i` `stdin` and verifies constant-time read-back.
    ///
    /// # Arguments
    /// * `slot_id` - Enrolled biometric unlock slot UUID.
    /// * `secret` - Raw 32-byte OS split-secret half.
    ///
    /// # Returns
    /// `Ok(())` once stored and verified in constant time, or a `VaultError` on Keychain or
    /// read-back failure.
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

    /// Loads and Base64-decodes the 32-byte biometric OS secret for `slot_id` from the macOS
    /// Keychain into a page-locked `LockedKey`.
    ///
    /// # Arguments
    /// * `slot_id` - Enrolled biometric unlock slot UUID.
    ///
    /// # Returns
    /// `Ok(LockedKey)` containing the 32-byte OS secret, or `VaultError::AuthenticationFailed` /
    /// `VaultError::MemoryLock` if missing or invalid.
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

    /// Deletes the biometric OS secret for `slot_id` from the macOS Keychain.
    ///
    /// # Arguments
    /// * `slot_id` - Enrolled biometric unlock slot UUID to remove.
    ///
    /// # Returns
    /// `Ok(())` when `security delete-generic-password` succeeds, or
    /// `VaultError::AuthenticationFailed` otherwise.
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
pub(crate) use self::platform::system_powershell_path;

/// Windows Hello (`KeyCredentialManager`) presence and `CurrentUser` DPAPI biometric secret backend.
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

    /// PowerShell helper prelude bridging WinRT `IAsyncOperation<T>` calls onto `.NET` `Task` waits.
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

    /// Returns `"windows-hello"` as the Windows biometric backend identifier.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// `"windows-hello"`.
    pub fn backend_name() -> &'static str {
        "windows-hello"
    }

    /// Resolves the canonical `%SYSTEMROOT%\System32\WindowsPowerShell\v1.0\powershell.exe` binary
    /// path on Windows.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// `Ok(PathBuf)` pointing to system `powershell.exe`, or `VaultError::AuthenticationFailed` if
    /// unavailable.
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

    /// Executes a non-interactive PowerShell `script` with optional `stdin` bytes under `timeout`.
    ///
    /// # Arguments
    /// * `script` - PowerShell command body executed with `-NoProfile -NonInteractive`.
    /// * `input` - Optional byte slice piped to PowerShell `stdin`.
    /// * `timeout` - Maximum execution time before the child process is terminated.
    ///
    /// # Returns
    /// `Ok(Zeroizing<Vec<u8>>)` containing captured `stdout`, or `VaultError::AuthenticationFailed`
    /// on timeout, spawn error, or non-zero exit status.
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

    /// Executes a non-interactive PowerShell `script` piping `input` over `stdin` and passing one
    /// non-secret context variable (`environment_name = environment_value`) under `timeout`.
    ///
    /// # Arguments
    /// * `script` - PowerShell command body executed with `-NoProfile -NonInteractive`.
    /// * `input` - Secret or challenge bytes written exclusively to `stdin`.
    /// * `environment_name` - Non-secret context environment variable name (e.g. DPAPI entropy label).
    /// * `environment_value` - Non-secret context value assigned to `environment_name`.
    /// * `timeout` - Maximum execution duration before child termination.
    ///
    /// # Returns
    /// `Ok(Zeroizing<Vec<u8>>)` containing captured `stdout`, or `VaultError::AuthenticationFailed`
    /// on failure.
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

    /// Queries WinRT `KeyCredentialManager::IsSupportedAsync()` to check whether Windows Hello is
    /// configured and available for the current Windows user.
    ///
    /// # Arguments
    /// * `_state_dir` - Daemon private state root directory (unused during probe).
    ///
    /// # Returns
    /// `true` when Windows Hello reports `"available"`; `false` otherwise.
    pub fn is_available(_state_dir: &Path) -> bool {
        let script = format!(
            "{WINRT_PRELUDE}\n$op = [Windows.Security.Credentials.KeyCredentialManager,Windows.Security.Credentials,ContentType=WindowsRuntime]::IsSupportedAsync();\n$result = Await-WinRt $op ([bool]);\nif ($result) {{ [Console]::Out.Write('available') }} else {{ [Console]::Out.Write('unavailable') }}"
        );
        powershell(&script, None, NON_INTERACTIVE_TIMEOUT)
            .is_ok_and(|output| output.trim_ascii() == b"available")
    }

    /// Verifies live Windows Hello user presence by requesting a `KeyCredentialManager` signature
    /// over a fresh 32-byte CSPRNG challenge.
    ///
    /// # Arguments
    /// * `_state_dir` - Daemon private state root directory (unused during presence prompt).
    /// * `reason` - Sanitized human-readable prompt reason passed via `COYOTE_BIO_REASON`.
    ///
    /// # Returns
    /// `Ok(())` when Windows Hello signs the challenge with a non-empty signature, or
    /// `VaultError::Rng` / `VaultError::AuthenticationFailed` on failure or cancellation.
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

    /// Computes the Windows DPAPI biometric secret blob path `state_dir/biometrics/<slot_id>.dpapi`.
    ///
    /// # Arguments
    /// * `state_dir` - Daemon private state root directory.
    /// * `slot_id` - Enrolled biometric unlock slot UUID.
    ///
    /// # Returns
    /// `PathBuf` pointing to `<slot_id>.dpapi`.
    fn blob_path(state_dir: &Path, slot_id: &Uuid) -> PathBuf {
        super::biometric_directory(state_dir).join(format!("{slot_id}.dpapi"))
    }

    /// Protects the 32-byte biometric OS secret under Windows `CurrentUser` DPAPI with slot-bound
    /// entropy (`coyote:v1:cnsa2:winhello-dpapi:<slot_id>`), writes `<slot_id>.dpapi`, and verifies
    /// constant-time read-back.
    ///
    /// # Arguments
    /// * `state_dir` - Daemon private state root directory.
    /// * `slot_id` - Enrolled biometric unlock slot UUID.
    /// * `secret` - Raw 32-byte OS split-secret half.
    ///
    /// # Returns
    /// `Ok(())` once written and verified in constant time, or a `VaultError` on failure.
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
        let destination = blob_path(state_dir, slot_id);
        if destination
            .symlink_metadata()
            .is_ok_and(|meta| meta.file_type().is_symlink() || !meta.is_file())
        {
            return Err(VaultError::AuthenticationFailed);
        }
        let temp_path = super::biometric_directory(state_dir)
            .join(format!(".{slot_id}.{}.dpapi.tmp", Uuid::new_v4()));
        super::create_new_private_file_sync(&temp_path, &output)?;
        if let Err(error) = crate::atomic_fs::replace_file(&temp_path, &destination) {
            let _ = super::zero_wipe_and_remove_file(&temp_path);
            return Err(VaultError::Io(error));
        }
        super::verify_stored_biometric_secret(load_biometric_secret_at(state_dir, slot_id), secret)
    }

    /// Reads and DPAPI-unprotects `state_dir/biometrics/<slot_id>.dpapi` into a page-locked
    /// `LockedKey`, rejecting symlinks, non-regular files, and oversized blobs (`> 64 KiB`).
    ///
    /// # Arguments
    /// * `state_dir` - Daemon private state root directory.
    /// * `slot_id` - Enrolled biometric unlock slot UUID.
    ///
    /// # Returns
    /// `Ok(LockedKey)` containing the 32-byte OS split secret, or a `VaultError` if the blob is
    /// missing, a symlink, oversized, DPAPI decryption fails, or decoding fails.
    pub fn load_biometric_secret_at(
        state_dir: &Path,
        slot_id: &Uuid,
    ) -> Result<LockedKey, VaultError> {
        use std::io::Read;
        const MAX_DPAPI_BLOB_BYTES: u64 = 65_536;
        let path = blob_path(state_dir, slot_id);
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink()
            || !meta.is_file()
            || meta.len() == 0
            || meta.len() > MAX_DPAPI_BLOB_BYTES
        {
            return Err(VaultError::AuthenticationFailed);
        }
        let mut encrypted = Zeroizing::new(Vec::with_capacity(meta.len() as usize));
        fs::File::open(&path)?
            .take(MAX_DPAPI_BLOB_BYTES + 1)
            .read_to_end(&mut encrypted)?;
        if encrypted.is_empty() || (encrypted.len() as u64) > MAX_DPAPI_BLOB_BYTES {
            return Err(VaultError::AuthenticationFailed);
        }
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

    /// Zero-wipes and deletes `state_dir/biometrics/<slot_id>.dpapi` on Windows.
    ///
    /// # Arguments
    /// * `state_dir` - Daemon private state root directory.
    /// * `slot_id` - Enrolled biometric unlock slot UUID to remove.
    ///
    /// # Returns
    /// `Ok(())` once overwritten and removed, or a `VaultError` if deletion fails.
    pub fn delete_biometric_secret(state_dir: &Path, slot_id: &Uuid) -> Result<(), VaultError> {
        super::zero_wipe_and_remove_file(&blob_path(state_dir, slot_id))
    }
}

/// Linux `fprintd-verify` / Polkit `pkcheck` presence and Secret Service (`secret-tool`) backend.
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

    /// D-Bus Secret Service `service` identifier for OS-half biometric slot secrets on Linux.
    const SERVICE: &str = "coyote.vault.biometric.v1";

    /// Fixed system and NixOS paths probed for a root-owned `secret-tool` binary.
    const SECRET_TOOL_CANDIDATES: &[&str] = &[
        "/usr/bin/secret-tool",
        "/bin/secret-tool",
        "/run/current-system/sw/bin/secret-tool",
    ];
    /// Fixed system and NixOS paths probed for a root-owned Polkit `pkcheck` binary.
    const PKCHECK_CANDIDATES: &[&str] = &[
        "/usr/bin/pkcheck",
        "/bin/pkcheck",
        "/run/current-system/sw/bin/pkcheck",
    ];
    /// Fixed system and NixOS paths probed for a root-owned `fprintd-verify` binary.
    const FPRINTD_VERIFY_CANDIDATES: &[&str] = &[
        "/usr/bin/fprintd-verify",
        "/bin/fprintd-verify",
        "/run/current-system/sw/bin/fprintd-verify",
    ];

    /// Selects the first root-owned (`uid == 0`), non-group/world-writable (`0o022 == 0`) Linux
    /// helper binary from `candidates`, permitting NixOS `/run/current-system/sw/bin/` symlinks
    /// whose canonical target resides under `/nix/store/`.
    ///
    /// # Arguments
    /// * `candidates` - Static allowlist of absolute binary paths to inspect.
    ///
    /// # Returns
    /// `Some(&'static str)` for the first trusted binary, or `None` if none pass verification.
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

    /// Resolves a trusted `secret-tool` executable on Linux or fails closed with
    /// `VaultError::AuthenticationFailed`.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// `Ok(&'static str)` path to `secret-tool`, or `Err(VaultError::AuthenticationFailed)`.
    fn secret_tool_bin() -> Result<&'static str, VaultError> {
        trusted_linux_tool(SECRET_TOOL_CANDIDATES).ok_or(VaultError::AuthenticationFailed)
    }

    /// Returns `"linux-secret-service"` as the Linux biometric backend identifier.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// `"linux-secret-service"`.
    pub fn backend_name() -> &'static str {
        "linux-secret-service"
    }

    /// Checks that an active D-Bus session bus, a trusted `secret-tool`, and at least one trusted
    /// presence verifier (`pkcheck` or `fprintd-verify`) are available on Linux.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// `true` when Secret Service and either Polkit or `fprintd` are available; `false` otherwise.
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

    /// Verifies live user presence on Linux via `fprintd-verify` first (falling through strictly
    /// when no fingerprint reader or enrolled finger exists) and interactive Polkit `pkcheck`
    /// (`pid,start_time,uid`) second.
    ///
    /// # Arguments
    /// * `_reason` - Human-readable prompt reason (handled natively by `fprintd`/Polkit agent).
    ///
    /// # Returns
    /// `Ok(())` on verified fingerprint or Polkit authorization, or
    /// `VaultError::AuthenticationFailed` / `VaultError::Io` on denial, cancellation, or error.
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

    /// Stores the unpadded Base64 32-byte biometric OS secret for `slot_id` in Linux Secret
    /// Service via `secret-tool store` `stdin` and verifies constant-time read-back.
    ///
    /// # Arguments
    /// * `slot_id` - Enrolled biometric unlock slot UUID.
    /// * `secret` - Raw 32-byte OS split-secret half.
    ///
    /// # Returns
    /// `Ok(())` once stored and verified in constant time, or `VaultError::AuthenticationFailed`
    /// on failure.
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

    /// Queries `secret-tool lookup` for `slot_id` and decodes the 32-byte biometric OS secret into
    /// a page-locked `LockedKey`.
    ///
    /// # Arguments
    /// * `slot_id` - Enrolled biometric unlock slot UUID.
    ///
    /// # Returns
    /// `Ok(LockedKey)` containing the 32-byte OS secret, or `VaultError::AuthenticationFailed` /
    /// `VaultError::MemoryLock` if missing or invalid.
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

    /// Clears the biometric OS secret for `slot_id` from Linux Secret Service via
    /// `secret-tool clear`.
    ///
    /// # Arguments
    /// * `slot_id` - Enrolled biometric unlock slot UUID to remove.
    ///
    /// # Returns
    /// `Ok(())` when `secret-tool clear` succeeds, or `VaultError::AuthenticationFailed` on error.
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

/// Fail-closed fallback biometric backend compiled on targets other than macOS, Windows, and Linux.
#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
mod platform {
    use coyote_vault_core::VaultError;
    use uuid::Uuid;

    use super::LockedKey;

    /// Returns `"unavailable"` on unsupported target operating systems.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// `"unavailable"`.
    pub fn backend_name() -> &'static str {
        "unavailable"
    }

    /// Always reports `false` on unsupported target operating systems.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// `false`.
    pub fn is_available() -> bool {
        false
    }

    /// Fails closed with `VaultError::AuthenticationFailed` on unsupported platforms.
    ///
    /// # Arguments
    /// * `_reason` - Unused prompt reason.
    ///
    /// # Returns
    /// `Err(VaultError::AuthenticationFailed)`.
    pub fn verify_presence(_reason: &str) -> Result<(), VaultError> {
        Err(VaultError::AuthenticationFailed)
    }

    /// Fails closed with `VaultError::AuthenticationFailed` on unsupported platforms.
    ///
    /// # Arguments
    /// * `_slot_id` - Unused slot UUID.
    /// * `_secret` - Unused 32-byte secret.
    ///
    /// # Returns
    /// `Err(VaultError::AuthenticationFailed)`.
    pub fn store_biometric_secret(_slot_id: &Uuid, _secret: &[u8; 32]) -> Result<(), VaultError> {
        Err(VaultError::AuthenticationFailed)
    }

    /// Fails closed with `VaultError::AuthenticationFailed` on unsupported platforms.
    ///
    /// # Arguments
    /// * `_slot_id` - Unused slot UUID.
    ///
    /// # Returns
    /// `Err(VaultError::AuthenticationFailed)`.
    pub fn load_biometric_secret(_slot_id: &Uuid) -> Result<LockedKey, VaultError> {
        Err(VaultError::AuthenticationFailed)
    }

    /// Fails closed with `VaultError::AuthenticationFailed` on unsupported platforms.
    ///
    /// # Arguments
    /// * `_slot_id` - Unused slot UUID.
    ///
    /// # Returns
    /// `Err(VaultError::AuthenticationFailed)`.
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
        assert!(!production.contains("--sign"));
        assert!(production.contains("--verify"));
        assert!(production.contains("--strict"));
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

    #[test]
    fn parses_windows_whoami_sid_csv_safely() {
        assert_eq!(
            super::parse_whoami_user_sid_csv(
                "\"desktop-pc\\alice, jr.\",\"S-1-5-21-3623811015-3361044348-30300820-1013\"\r\n"
            ),
            Some("S-1-5-21-3623811015-3361044348-30300820-1013".to_owned())
        );
        assert_eq!(
            super::parse_whoami_user_sid_csv("\"bad\",\"S-1-5-21-abc\""),
            None
        );
    }

    #[test]
    fn normalizes_verbatim_windows_paths_and_rejects_icacls_injection_tokens() {
        assert_eq!(
            super::normalize_windows_icacls_path_str(r"\\?\C:\Users\alice\coyote.key").ok(),
            Some(r"C:\Users\alice\coyote.key".to_owned())
        );
        assert_eq!(
            super::normalize_windows_icacls_path_str(r"\\?\UNC\filesrv\share\coyote.key").ok(),
            Some(r"\\filesrv\share\coyote.key".to_owned())
        );
        assert_eq!(
            super::normalize_windows_icacls_path_str(r"C:\Users\alice\AppData\Local\Coyote").ok(),
            Some(r"C:\Users\alice\AppData\Local\Coyote".to_owned())
        );
        for invalid in [
            "",
            "/grant",
            r"\\.\PhysicalDrive0",
            r"\\?\GLOBALROOT\Device\HarddiskVolume1",
            r"C:\Users\alice\*.key",
            r"C:\Users\alice\key?.bin",
            "C:\\Users\\alice\\evil\n/grant",
            "C:\\Users\\alice\\\u{202E}yek.exe",
        ] {
            assert_eq!(
                super::normalize_windows_icacls_path_str(invalid).ok(),
                None,
                "must reject malformed icacls path: {invalid:?}"
            );
        }
    }

    #[test]
    fn classifies_windows_non_acl_volume_exit_codes_strictly() {
        assert!(super::is_windows_non_acl_volume_exit_code(Some(1)));
        assert!(super::is_windows_non_acl_volume_exit_code(Some(50)));
        for fail_closed in [
            Some(0),
            Some(2),
            Some(3),
            Some(5),
            Some(32),
            Some(87),
            Some(1332),
            None,
        ] {
            assert!(
                !super::is_windows_non_acl_volume_exit_code(fail_closed),
                "NTFS error/status code {fail_closed:?} must never be treated as non-ACL volume"
            );
        }
    }

    #[test]
    fn zone1_private_file_rejects_non_acl_volume_while_zone3_external_file_allows_exfat_codes() {
        for exfat_code in [Some(1), Some(50)] {
            assert!(
                !super::should_tolerate_windows_icacls_exit_code(exfat_code, false),
                "Zone-1 machine-local private state must reject non-ACL volume exit code {exfat_code:?}"
            );
            assert!(
                super::should_tolerate_windows_icacls_exit_code(exfat_code, true),
                "Zone-3 external user file write must tolerate FAT32/exFAT exit code {exfat_code:?}"
            );
        }
        for ntfs_failure in [
            Some(0),
            Some(2),
            Some(3),
            Some(5),
            Some(32),
            Some(87),
            Some(1332),
            None,
        ] {
            assert!(
                !super::should_tolerate_windows_icacls_exit_code(ntfs_failure, false),
                "Zone-1 must fail closed on code {ntfs_failure:?}"
            );
            assert!(
                !super::should_tolerate_windows_icacls_exit_code(ntfs_failure, true),
                "Zone-3 must still fail closed on NTFS error/status code {ntfs_failure:?}"
            );
        }

        let temp = tempfile::TempDir::new().unwrap();
        let zone1_path = temp.path().join("zone1-state.auth");
        let zone3_path = temp.path().join("zone3-export.pub");
        super::create_new_private_file_sync(&zone1_path, b"zone1-secret").unwrap();
        super::create_new_external_user_file_sync(&zone3_path, b"zone3-public").unwrap();
        assert_eq!(std::fs::read(&zone1_path).unwrap(), b"zone1-secret");
        assert_eq!(std::fs::read(&zone3_path).unwrap(), b"zone3-public");
        assert!(super::create_new_private_file_sync(&zone1_path, b"dup").is_err());
        assert!(super::create_new_external_user_file_sync(&zone3_path, b"dup").is_err());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::symlink_metadata(&zone1_path)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
            assert_eq!(
                std::fs::symlink_metadata(&zone3_path)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn macos_codesign_parser_enforces_helper_bundle_identifier_and_team_parity() {
        let dev_helper = b"Executable=/Applications/Coyote Vault.app/Contents/Helpers/Coyote Vault Auth.app/Contents/MacOS/Coyote Vault\nIdentifier=com.coyotevault.touchid\nTeamIdentifier=ABCDE12345\n";
        let parsed_dev = super::parse_codesign_identity_info(dev_helper)
            .expect("expected valid Developer ID Touch ID helper metadata");
        assert_eq!(
            parsed_dev.identifier,
            super::EXPECTED_TOUCHID_HELPER_BUNDLE_ID
        );
        assert_eq!(parsed_dev.team_identifier.as_deref(), Some("ABCDE12345"));
        assert!(!parsed_dev.is_adhoc);

        let wrong_id_same_team = b"Executable=/Applications/Coyote Vault.app/Contents/MacOS/coyote-desktop\nIdentifier=com.coyotevault.desktop\nTeamIdentifier=ABCDE12345\n";
        let parsed_wrong = super::parse_codesign_identity_info(wrong_id_same_team)
            .expect("expected parsed identity for wrong-identifier fixture");
        assert_ne!(
            parsed_wrong.identifier,
            super::EXPECTED_TOUCHID_HELPER_BUNDLE_ID,
            "same-team binary with non-Touch-ID bundle identifier must not match helper identifier"
        );
        assert_eq!(parsed_wrong.team_identifier, parsed_dev.team_identifier);

        let adhoc_helper = b"Executable=/tmp/Coyote Vault.app/Contents/Helpers/Coyote Vault Auth.app/Contents/MacOS/Coyote Vault\nIdentifier=com.coyotevault.touchid\nSignature=adhoc\nTeamIdentifier=not set\n";
        let parsed_adhoc = super::parse_codesign_identity_info(adhoc_helper)
            .expect("expected parsed ad-hoc helper metadata");
        assert_eq!(
            parsed_adhoc.identifier,
            super::EXPECTED_TOUCHID_HELPER_BUNDLE_ID
        );
        assert_eq!(parsed_adhoc.team_identifier, None);
        assert!(parsed_adhoc.is_adhoc);
        assert_eq!(
            super::parse_codesign_identity_info(
                b"Identifier=com.coyotevault.touchid\nTeamIdentifier=   \n"
            ),
            None
        );
        assert_eq!(
            super::parse_codesign_identity_info(b"TeamIdentifier=ABCDE12345\n"),
            None,
            "missing Identifier= line must fail closed"
        );
        assert_eq!(
            super::parse_codesign_identity_info(b"Identifier=not set\nTeamIdentifier=ABCDE12345\n"),
            None
        );
        // Adversarial newline/duplicate line injection and ad-hoc + forged TeamIdentifier spoofing
        // must all fail closed (`None`).
        assert_eq!(
            super::parse_codesign_identity_info(
                b"Executable=/tmp/pwn\nTeamIdentifier=ABCDE12345\n/Coyote.app/Contents/MacOS/Coyote\nIdentifier=com.coyotevault.touchid\nSignature=adhoc\nTeamIdentifier=not set\n"
            ),
            None,
            "duplicate TeamIdentifier= injected via Executable= path newline must fail closed"
        );
        assert_eq!(
            super::parse_codesign_identity_info(
                b"Identifier=com.coyotevault.touchid\nIdentifier=com.evil.spoof\nTeamIdentifier=ABCDE12345\n"
            ),
            None,
            "duplicate Identifier= lines must fail closed"
        );
        assert_eq!(
            super::parse_codesign_identity_info(
                b"Identifier=com.coyotevault.touchid\nSignature=adhoc\nTeamIdentifier=ABCDE12345\n"
            ),
            None,
            "ad-hoc signature claiming a non-empty TeamIdentifier must fail closed"
        );
        assert_eq!(
            super::parse_codesign_identity_info(
                b"Identifier=com.coyotevault.touchid\nTeamIdentifier=ABC\" or anchor apple\n"
            ),
            None,
            "non-alphanumeric TeamIdentifier must fail closed against -R requirement injection"
        );
        assert_eq!(
            super::parse_codesign_identity_info(b"Identifier=com.coyotevault.touchid\n"),
            None,
            "missing TeamIdentifier= line must fail closed"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn resolves_bundled_macos_touchid_helper_and_rejects_writable_or_symlinked_bundles() {
        use std::os::unix::fs::PermissionsExt;

        let plist = std::str::from_utf8(super::platform::HELPER_PLIST).unwrap();
        assert!(plist.contains("<key>LSBackgroundOnly</key><true/>"));
        assert!(plist.contains("<key>LSUIElement</key><true/>"));

        let temp = tempfile::TempDir::new().unwrap();
        let state_dir = temp.path().join("state");
        std::fs::create_dir_all(&state_dir).unwrap();
        let outer_app = temp.path().join("Coyote Vault.app");
        let macos_dir = outer_app.join("Contents/MacOS");
        let helper_app = outer_app.join("Contents/Helpers/Coyote Vault Auth.app");
        let helper_contents = helper_app.join("Contents");
        let helper_macos = helper_contents.join("MacOS");
        let helper_resources = helper_contents.join("Resources");
        let helper_sig_dir = helper_contents.join("_CodeSignature");
        std::fs::create_dir_all(&macos_dir).unwrap();
        std::fs::create_dir_all(&helper_macos).unwrap();
        std::fs::create_dir_all(&helper_resources).unwrap();
        std::fs::create_dir_all(&helper_sig_dir).unwrap();

        let fake_daemon = macos_dir.join("coyoted");
        let helper_plist = helper_contents.join("Info.plist");
        let helper_icns = helper_resources.join("AppIcon.icns");
        let helper_code_resources = helper_sig_dir.join("CodeResources");
        let helper_bin = helper_macos.join("Coyote Vault");
        // Use valid Mach-O bytes so `/usr/bin/codesign --force --sign -` can sign both binaries.
        std::fs::write(&fake_daemon, super::platform::HELPER_MACHO).unwrap();
        std::fs::write(&helper_plist, super::platform::HELPER_PLIST).unwrap();
        std::fs::write(&helper_icns, super::platform::HELPER_ICNS).unwrap();
        std::fs::write(
            &helper_code_resources,
            super::platform::HELPER_CODE_RESOURCES,
        )
        .unwrap();
        std::fs::write(&helper_bin, super::platform::HELPER_MACHO).unwrap();
        for dir in [
            &outer_app,
            &outer_app.join("Contents"),
            &macos_dir,
            &outer_app.join("Contents/Helpers"),
            &helper_app,
            &helper_contents,
            &helper_macos,
            &helper_resources,
            &helper_sig_dir,
        ] {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        std::fs::set_permissions(&fake_daemon, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&helper_plist, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::set_permissions(&helper_icns, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::set_permissions(
            &helper_code_resources,
            std::fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        std::fs::set_permissions(&helper_bin, std::fs::Permissions::from_mode(0o755)).unwrap();

        assert!(
            std::process::Command::new("/usr/bin/codesign")
                .args(["--force", "--sign", "-"])
                .arg(&helper_app)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            std::process::Command::new("/usr/bin/codesign")
                .args(["--force", "--sign", "-"])
                .arg(&fake_daemon)
                .status()
                .unwrap()
                .success()
        );

        let euid = crate::archive_worker::current_unix_euid().unwrap();
        assert_eq!(
            super::platform::resolve_bundled_helper_from_exe_path(&fake_daemon, euid),
            Some(helper_bin.clone())
        );
        assert_eq!(
            super::platform::resolve_touchid_helper_for_exe(&fake_daemon, euid, &state_dir)
                .unwrap(),
            helper_bin
        );
        // Second call hits the verified inode/timestamp cache cleanly.
        assert_eq!(
            super::platform::resolve_touchid_helper_for_exe(&fake_daemon, euid, &state_dir)
                .unwrap(),
            helper_bin
        );

        // Group-writable helper executable must fail closed without falling back to `state_dir`.
        std::fs::set_permissions(&helper_bin, std::fs::Permissions::from_mode(0o775)).unwrap();
        assert_eq!(
            super::platform::resolve_bundled_helper_from_exe_path(&fake_daemon, euid),
            None
        );
        assert!(
            super::platform::resolve_touchid_helper_for_exe(&fake_daemon, euid, &state_dir)
                .is_err()
        );
        std::fs::set_permissions(&helper_bin, std::fs::Permissions::from_mode(0o755)).unwrap();

        // Wrong owner UID must be rejected.
        assert_eq!(
            super::platform::resolve_bundled_helper_from_exe_path(
                &fake_daemon,
                euid.wrapping_add(1)
            ),
            None
        );

        // Re-signing a bundle with a wrong `CFBundleIdentifier` (`com.coyotevault.desktop`) must fail
        // closed even when `codesign --verify --deep --strict` and `TeamIdentifier` parity pass.
        let wrong_id_plist = std::str::from_utf8(super::platform::HELPER_PLIST)
            .unwrap()
            .replace("com.coyotevault.touchid", "com.coyotevault.desktop");
        std::fs::write(&helper_plist, wrong_id_plist.as_bytes()).unwrap();
        assert!(
            std::process::Command::new("/usr/bin/codesign")
                .args(["--force", "--sign", "-"])
                .arg(&helper_app)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            super::platform::resolve_touchid_helper_for_exe(&fake_daemon, euid, &state_dir)
                .is_err(),
            "re-signed helper carrying wrong CFBundleIdentifier must be rejected"
        );

        // Restore valid `Info.plist`, substitute a different ad-hoc-signed Mach-O binary (`/usr/bin/true`)
        // under `com.coyotevault.touchid`, and verify ad-hoc `HELPER_MACHO` SHA-384 pinning rejects it.
        std::fs::write(&helper_plist, super::platform::HELPER_PLIST).unwrap();
        std::fs::copy("/usr/bin/true", &helper_bin).unwrap();
        std::fs::set_permissions(&helper_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            std::process::Command::new("/usr/bin/codesign")
                .args(["--force", "--sign", "-"])
                .arg(&helper_app)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            super::platform::resolve_touchid_helper_for_exe(&fake_daemon, euid, &state_dir)
                .is_err(),
            "substituted ad-hoc-signed Mach-O must fail HELPER_MACHO SHA-384 pinning"
        );
        std::fs::write(&helper_bin, super::platform::HELPER_MACHO).unwrap();
        std::fs::set_permissions(&helper_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            std::process::Command::new("/usr/bin/codesign")
                .args(["--force", "--sign", "-"])
                .arg(&helper_app)
                .status()
                .unwrap()
                .success()
        );
        assert_eq!(
            super::platform::resolve_touchid_helper_for_exe(&fake_daemon, euid, &state_dir)
                .unwrap(),
            helper_bin
        );

        // Post-sign tampering of `Info.plist` must invalidate the cached stamp, fail
        // `codesign --verify --deep --strict`, and refuse fallback to `state_dir/macos-auth`.
        let mut tampered_plist = super::platform::HELPER_PLIST.to_vec();
        tampered_plist.push(b'\n');
        std::fs::write(&helper_plist, tampered_plist).unwrap();
        assert!(
            super::platform::resolve_touchid_helper_for_exe(&fake_daemon, euid, &state_dir)
                .is_err(),
            "tampered bundled Touch ID helper must fail closed instead of falling back to state_dir"
        );
        assert!(
            !state_dir.join("macos-auth").exists(),
            "bundled .app execution must never fall back to staging macos-auth on tamper failure"
        );

        // Verify `stage_embedded_macos_touchid_helper_bundle` deterministically stages `0755`/`0644`
        // components matching `HELPER_*` SHA-384 digests AND passing `codesign --verify --deep --strict`
        // without re-running `codesign --sign -`.
        std::fs::remove_dir_all(&helper_app).unwrap();
        super::stage_embedded_macos_touchid_helper_bundle(&helper_app).unwrap();
        assert!(
            std::process::Command::new("/usr/bin/codesign")
                .args(["--verify", "--deep", "--strict"])
                .arg(&helper_app)
                .status()
                .unwrap()
                .success(),
            "deterministically staged embedded Touch ID helper bundle must pass codesign --verify"
        );
        assert_eq!(
            super::platform::resolve_touchid_helper_for_exe(&fake_daemon, euid, &state_dir)
                .unwrap(),
            helper_bin,
            "bundled ad-hoc verification must accept stage_embedded_macos_touchid_helper_bundle output without re-signing"
        );
        assert!(
            super::stage_embedded_macos_touchid_helper_bundle(&outer_app.join("NotABundle"))
                .is_err(),
            "staging must reject destinations without a .app extension"
        );
        assert!(
            super::stage_embedded_macos_touchid_helper_bundle(
                &outer_app.join("Contents/../Escape.app")
            )
            .is_err(),
            "staging must reject ParentDir traversal components"
        );
        let symlink_parent = outer_app.join("symlink-parent");
        std::os::unix::fs::symlink(&state_dir, &symlink_parent).unwrap();
        assert!(
            super::stage_embedded_macos_touchid_helper_bundle(&symlink_parent.join("Helper.app"))
                .is_err(),
            "staging must reject intermediate user symlinks"
        );
    }
}
