// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Cross-platform OS credential storage for 512-bit Device Key slot enrollments, HTTPS relay
//! bearer tokens, and 256-bit Emergency Distress PIN peppers.
//!
//! Platform backends, trust boundaries, and security invariants:
//! - **macOS (`macos-keychain`):** Stores and retrieves generic-password entries via
//!   `/usr/bin/security -i` interactive `stdin` pipes so secret material never appears in process
//!   `argv` or environment variables.
//! - **Windows (`windows-dpapi`):** Protects credentials under `CurrentUser` DPAPI
//!   (`System.Security.Cryptography.ProtectedData`) with domain-separated `coyote:v1:cnsa2:*`
//!   additional entropy and persists `.dpapi` blobs atomically inside `state_dir/keychain/`.
//! - **Linux (`linux-secret-service`):** Persists items in the `org.freedesktop.secrets` D-Bus
//!   Secret Service keyring via verified non-group/world-writable `secret-tool` binaries (including
//!   NixOS `/nix/store/` canonical targets), piping secrets exclusively over `stdin`.
//! - **Verification gates:** Every slot key is canonicalized as printable ASCII and validated
//!   through `derive_keyfile_slices_factor` before storage, every write performs a constant-time
//!   read-back check, and every slot-key deletion verifies absence afterwards so Distress PIN
//!   execution never trusts silent keyring deletion failures.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    process::Command,
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

use coyote_vault_core::{VaultError, keyfile::derive_keyfile_slices_factor, memory::LockedKey};
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::Zeroizing;

#[cfg(any(target_os = "macos", target_os = "linux"))]
use crate::subprocess::PROBE_TIMEOUT;
use crate::subprocess::{NON_INTERACTIVE_TIMEOUT, run_command_with_timeout};

#[cfg(any(target_os = "macos", target_os = "linux"))]
use crate::sync_transport::RELAY_TOKEN_SERVICE;
use crate::sync_transport::validate_relay_token;

#[cfg(target_os = "windows")]
use crate::{
    biometrics::{create_private_directory, zero_wipe_and_remove_file},
    ipc::write_new_private_file,
};

/// Subdirectory name inside `state_dir` holding Windows `.dpapi` blobs and headless Distress fallbacks.
pub const KEYCHAIN_DIRECTORY: &str = "keychain";
/// Keychain / Secret Service `service` identifier for per-slot 512-bit Device Key enrollments.
pub const SLOT_KEY_SERVICE: &str = "coyote.vault.slot-key.v1";
/// Keychain / Secret Service `service` identifier for 256-bit Emergency Distress PIN peppers.
pub const DISTRESS_PEPPER_SERVICE: &str = "coyote.vault.distress-pepper.v1";
/// Keychain / Secret Service `service` identifier for active pre-auth emergency recovery ceremonies.
pub const EMERGENCY_CEREMONY_SERVICE: &str = "coyote-emergency-ceremony";
/// Keychain / Secret Service `service` identifier for paired browser extension HMAC registries.
pub const BROWSER_PAIRING_SERVICE: &str = "coyote-browser-pairings";
pub(crate) mod provider_distress;

/// Expands the shared `SystemKeychainProvider` Distress PIN pepper and emergency ceremony key trait
/// methods delegating to `provider_distress`.
macro_rules! system_distress_methods {
    () => {
        /// Stores a 256-bit Emergency Distress PIN pepper for `locator_id` in the OS credential
        /// backend (or private `0600` fallback when unavailable) and verifies constant-time read-back.
        ///
        /// # Arguments
        /// * `locator_id` - 32-character lowercase hex Distress enrollment locator.
        /// * `pepper` - Raw 32-byte Distress PIN pepper bytes.
        ///
        /// # Returns
        /// `Ok(())` once persisted and verified, or a `VaultError` if storage or read-back fails.
        fn store_distress_pepper(
            &self,
            locator_id: &str,
            pepper: &[u8; 32],
        ) -> Result<(), VaultError> {
            provider_distress::store_system(self, locator_id, pepper)
        }

        /// Loads the 256-bit Emergency Distress PIN pepper for `locator_id` from the OS credential
        /// backend or private `0600` fallback store.
        ///
        /// # Arguments
        /// * `locator_id` - 32-character lowercase hex Distress enrollment locator.
        ///
        /// # Returns
        /// `Ok(Zeroizing<[u8; 32]>)` containing the 32-byte pepper, or a `VaultError` if absent or
        /// unreadable.
        fn load_distress_pepper(
            &self,
            locator_id: &str,
        ) -> Result<Zeroizing<[u8; 32]>, VaultError> {
            provider_distress::load_system(self, locator_id)
        }

        /// Deletes the Emergency Distress PIN pepper for `locator_id` from the active OS credential
        /// backend or private `0600` fallback store.
        ///
        /// # Arguments
        /// * `locator_id` - 32-character lowercase hex Distress enrollment locator.
        ///
        /// # Returns
        /// `Ok(())` when removed or already absent, or a `VaultError` if deletion fails.
        fn delete_distress_pepper(&self, locator_id: &str) -> Result<(), VaultError> {
            provider_distress::delete_system(self, locator_id)
        }

        /// Stores the 256-bit AEAD key protecting `<state_dir>/emergency-recovery/active.bin` in
        /// the OS credential backend (or private `0600` fallback when unavailable) and verifies read-back.
        ///
        /// # Arguments
        /// * `key` - Raw 32-byte emergency ceremony sealing key.
        ///
        /// # Returns
        /// `Ok(())` once persisted and verified, or a `VaultError` if storage or read-back fails.
        fn store_emergency_ceremony_key(&self, key: &[u8; 32]) -> Result<(), VaultError> {
            provider_distress::store_ceremony_system(self, key)
        }

        /// Loads the 256-bit AEAD key protecting `<state_dir>/emergency-recovery/active.bin`.
        ///
        /// # Arguments
        /// * None.
        ///
        /// # Returns
        /// `Ok(Zeroizing<[u8; 32]>)` containing the 32-byte key, or a `VaultError` if absent or unreadable.
        fn load_emergency_ceremony_key(&self) -> Result<Zeroizing<[u8; 32]>, VaultError> {
            provider_distress::load_ceremony_system(self)
        }

        /// Deletes the 256-bit emergency ceremony key from the OS credential backend and fallback store.
        ///
        /// # Arguments
        /// * None.
        ///
        /// # Returns
        /// `Ok(())` when removed or already absent, or a `VaultError` if deletion fails.
        fn delete_emergency_ceremony_key(&self) -> Result<(), VaultError> {
            provider_distress::delete_ceremony_system(self)
        }

        /// Stores the 256-bit AEAD key protecting `<state_dir>/browser-pairings/registry.bin` in
        /// the OS credential backend (or private `0600` fallback when unavailable) and verifies read-back.
        ///
        /// # Arguments
        /// * `key` - Raw 32-byte browser pairing registry sealing key.
        ///
        /// # Returns
        /// `Ok(())` once persisted and verified, or a `VaultError` if storage or read-back fails.
        fn store_browser_pairing_key(&self, key: &[u8; 32]) -> Result<(), VaultError> {
            provider_distress::store_browser_pairing_system(self, key)
        }

        /// Loads the 256-bit AEAD key protecting `<state_dir>/browser-pairings/registry.bin`.
        ///
        /// # Arguments
        /// * None.
        ///
        /// # Returns
        /// `Ok(Zeroizing<[u8; 32]>)` containing the 32-byte key, or a `VaultError` if absent or unreadable.
        fn load_browser_pairing_key(&self) -> Result<Zeroizing<[u8; 32]>, VaultError> {
            provider_distress::load_browser_pairing_system(self)
        }

        /// Deletes the 256-bit browser pairing registry key from the OS credential backend and fallback store.
        ///
        /// # Arguments
        /// * None.
        ///
        /// # Returns
        /// `Ok(())` when removed or already absent, or a `VaultError` if deletion fails.
        fn delete_browser_pairing_key(&self) -> Result<(), VaultError> {
            provider_distress::delete_browser_pairing_system(self)
        }
    };
}
/// Sentinel nil UUID queried during Linux Secret Service availability probes.
#[cfg(target_os = "linux")]
const MISSING_SLOT: &str = "00000000-0000-0000-0000-000000000000";

/// Cross-platform abstraction over OS credential stores (macOS Keychain, Windows DPAPI, Linux
/// Secret Service, and in-memory test simulation) for Device Keys, relay tokens, and Distress
/// peppers.
pub trait KeychainProvider: Send + Sync {
    /// Returns the static identifier of the active keychain backend (e.g. `"macos-keychain"`,
    /// `"windows-dpapi"`, `"linux-secret-service"`, or `"simulated-keychain"`).
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// A `'static` string naming the credential backend.
    fn backend_name(&self) -> &'static str;

    /// Reports whether the OS credential backend is reachable and operational in the current user
    /// session.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// `true` if credentials can be stored and queried; `false` when unavailable or headless.
    fn is_available(&self) -> bool;

    /// Probes whether a Device Key is enrolled for `slot_id`, distinguishing definitive absence
    /// (`Ok(false)`) from backend lookup errors (`Err(...)`).
    ///
    /// # Arguments
    /// * `slot_id` - Unlock slot UUID to query in the OS credential store.
    ///
    /// # Returns
    /// `Ok(true)` if an entry exists, `Ok(false)` if provably absent, or a `VaultError` if the
    /// lookup operation failed.
    fn try_has_slot_key(&self, slot_id: &Uuid) -> Result<bool, VaultError>;

    /// Convenience wrapper around `try_has_slot_key` that collapses lookup errors to `false` for
    /// non-destructive UI status checks.
    ///
    /// # Arguments
    /// * `slot_id` - Unlock slot UUID to query in the OS credential store.
    ///
    /// # Returns
    /// `true` when `try_has_slot_key(slot_id)` returns `Ok(true)`; `false` otherwise.
    fn has_slot_key(&self, slot_id: &Uuid) -> bool {
        self.try_has_slot_key(slot_id).unwrap_or(false)
    }

    /// Canonicalizes, stores, and read-back verifies the printable ASCII 512-bit Device Key
    /// material for `slot_id`.
    ///
    /// # Arguments
    /// * `slot_id` - Unlock slot UUID associated with the Device Key.
    /// * `keyfile_material` - Printable ASCII Device Key text read from the user's `.key` file.
    ///
    /// # Returns
    /// `Ok(())` once the canonical Device Key is stored and verified in constant time, or a
    /// `VaultError` if validation, storage, or read-back fails.
    fn store_slot_key(&self, slot_id: &Uuid, keyfile_material: &str) -> Result<(), VaultError>;

    /// Loads and canonicalizes the enrolled printable ASCII Device Key material for `slot_id`.
    ///
    /// # Arguments
    /// * `slot_id` - Unlock slot UUID whose Device Key material is requested.
    ///
    /// # Returns
    /// `Ok(Zeroizing<String>)` containing the canonical newline-terminated ASCII Device Key, or a
    /// `VaultError` if the slot is not enrolled or the stored payload is invalid.
    fn load_slot_key_material(&self, slot_id: &Uuid) -> Result<Zeroizing<String>, VaultError>;

    /// Deletes the enrolled Device Key for `slot_id` and verifies that the entry no longer exists
    /// in the credential store.
    ///
    /// # Arguments
    /// * `slot_id` - Unlock slot UUID whose keychain Device Key must be destroyed.
    ///
    /// # Returns
    /// `Ok(())` when the entry is provably absent, or a `VaultError` if deletion fails or the
    /// entry survives removal.
    fn delete_slot_key(&self, slot_id: &Uuid) -> Result<(), VaultError>;

    /// Validates, stores, and read-back verifies the optional sync relay bearer token.
    ///
    /// # Arguments
    /// * `token` - Bearer token string to validate and persist.
    ///
    /// # Returns
    /// `Ok(())` once persisted and verified in constant time, or a `VaultError` if invalid or
    /// rejected by the backend.
    fn store_relay_token(&self, token: &str) -> Result<(), VaultError>;

    /// Loads and validates the stored sync relay bearer token from the OS credential backend.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// `Ok(Zeroizing<String>)` containing the validated bearer token, or a `VaultError` if no
    /// token is stored or validation fails.
    fn load_relay_token(&self) -> Result<Zeroizing<String>, VaultError>;

    /// Removes any stored sync relay bearer token from the OS credential backend, treating absence
    /// as idempotent success.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// `Ok(())` when the relay token is removed or already absent, or a `VaultError` on failure.
    fn delete_relay_token(&self) -> Result<(), VaultError>;

    /// Stores a 256-bit Emergency Distress PIN pepper under `locator_id`.
    ///
    /// # Arguments
    /// * `locator_id` - 32-character lowercase hex Distress enrollment locator.
    /// * `pepper` - Raw 32-byte Distress PIN pepper bytes.
    ///
    /// # Returns
    /// `Ok(())` once stored and read-back verified, or a `VaultError` on failure.
    fn store_distress_pepper(&self, locator_id: &str, pepper: &[u8; 32]) -> Result<(), VaultError>;

    /// Loads the 256-bit Emergency Distress PIN pepper associated with `locator_id`.
    ///
    /// # Arguments
    /// * `locator_id` - 32-character lowercase hex Distress enrollment locator.
    ///
    /// # Returns
    /// `Ok(Zeroizing<[u8; 32]>)` containing the 32-byte pepper, or a `VaultError` if absent or
    /// unreadable.
    fn load_distress_pepper(&self, locator_id: &str) -> Result<Zeroizing<[u8; 32]>, VaultError>;

    /// Deletes the Emergency Distress PIN pepper associated with `locator_id`, treating absence as
    /// idempotent success.
    ///
    /// # Arguments
    /// * `locator_id` - 32-character lowercase hex Distress enrollment locator.
    ///
    /// # Returns
    /// `Ok(())` when removed or already absent, or a `VaultError` if deletion is refused.
    fn delete_distress_pepper(&self, locator_id: &str) -> Result<(), VaultError>;

    /// Stores the 256-bit AEAD key sealing `<state_dir>/emergency-recovery/active.bin`.
    ///
    /// # Arguments
    /// * `key` - Raw 32-byte emergency ceremony sealing key.
    ///
    /// # Returns
    /// `Ok(())` once stored and read-back verified, or a `VaultError` on failure.
    fn store_emergency_ceremony_key(&self, key: &[u8; 32]) -> Result<(), VaultError>;

    /// Loads the 256-bit AEAD key sealing `<state_dir>/emergency-recovery/active.bin`.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// `Ok(Zeroizing<[u8; 32]>)` containing the 32-byte ceremony key, or a `VaultError` if absent or unreadable.
    fn load_emergency_ceremony_key(&self) -> Result<Zeroizing<[u8; 32]>, VaultError>;

    /// Deletes any stored 256-bit emergency ceremony key, treating absence as idempotent success.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// `Ok(())` when removed or already absent, or a `VaultError` if deletion fails.
    fn delete_emergency_ceremony_key(&self) -> Result<(), VaultError>;

    /// Stores the 256-bit AEAD key sealing `<state_dir>/browser-pairings/registry.bin`.
    ///
    /// # Arguments
    /// * `key` - Raw 32-byte browser pairing registry sealing key.
    ///
    /// # Returns
    /// `Ok(())` once stored and read-back verified, or a `VaultError` on failure.
    fn store_browser_pairing_key(&self, key: &[u8; 32]) -> Result<(), VaultError>;

    /// Loads the 256-bit AEAD key sealing `<state_dir>/browser-pairings/registry.bin`.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// `Ok(Zeroizing<[u8; 32]>)` containing the 32-byte key, or a `VaultError` if absent or unreadable.
    fn load_browser_pairing_key(&self) -> Result<Zeroizing<[u8; 32]>, VaultError>;

    /// Deletes any stored 256-bit browser pairing registry key, treating absence as idempotent success.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// `Ok(())` when removed or already absent, or a `VaultError` if deletion fails.
    fn delete_browser_pairing_key(&self) -> Result<(), VaultError>;
}

/// Returns the private keychain storage directory (`state_dir/keychain`) used for Windows DPAPI
/// blobs and headless Distress PIN pepper fallback files.
///
/// # Arguments
/// * `state_dir` - Daemon private state root directory.
///
/// # Returns
/// `PathBuf` pointing to `state_dir/keychain`.
pub fn keychain_directory(state_dir: &Path) -> PathBuf {
    state_dir.join(KEYCHAIN_DIRECTORY)
}

/// Validates and canonicalizes printable ASCII Device Key text (rejecting control characters,
/// quotes, backslashes, non-ASCII bytes, and zero/invalid keyfile entropy) into a single
/// newline-terminated `Zeroizing<String>`.
///
/// # Arguments
/// * `keyfile_material` - Raw ASCII Device Key text loaded from `.key` or an OS keychain entry.
///
/// # Returns
/// `Ok(Zeroizing<String>)` containing the canonicalized newline-terminated keyfile material after
/// verifying `derive_keyfile_slices_factor`, or `VaultError::InvalidKeyfile` on invalid input.
pub fn canonicalize_slot_key_material(
    keyfile_material: &str,
) -> Result<Zeroizing<String>, VaultError> {
    let trimmed = keyfile_material.trim_ascii();
    if trimmed.is_empty()
        || trimmed.len() > 256
        || !trimmed.is_ascii()
        || trimmed.chars().any(|character| {
            character.is_control() || character == '"' || character == '\'' || character == '\\'
        })
    {
        return Err(VaultError::InvalidKeyfile(
            "keychain device key must be canonical printable ASCII".into(),
        ));
    }
    let canonical = Zeroizing::new(format!("{trimmed}\n"));
    let _ = derive_keyfile_slices_factor(&[canonical.as_bytes()])?;
    Ok(canonical)
}

/// Loads the enrolled Device Key material for `slot_id` from `provider` and derives its page-locked
/// 32-byte `LockedKey` slot unlock factor.
///
/// # Arguments
/// * `provider` - Active `KeychainProvider` queried for `slot_id`.
/// * `slot_id` - Target unlock slot UUID.
///
/// # Returns
/// `Ok((LockedKey, Zeroizing<String>))` containing the derived keyfile unlock factor and canonical
/// ASCII material, or a `VaultError` if the slot is not enrolled or factor derivation fails.
pub fn load_slot_locked_key(
    provider: &dyn KeychainProvider,
    slot_id: &Uuid,
) -> Result<(LockedKey, Zeroizing<String>), VaultError> {
    let material = provider.load_slot_key_material(slot_id)?;
    let factor = derive_keyfile_slices_factor(&[material.as_bytes()])?;
    Ok((factor, material))
}

/// Production `KeychainProvider` backed by macOS Keychain, Windows DPAPI, or Linux Secret Service.
pub struct SystemKeychainProvider {
    state_dir: PathBuf,
    #[cfg(target_os = "linux")]
    verified_available: AtomicBool,
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    availability_cache: Mutex<Option<(std::time::Instant, bool)>>,
}

/// Time-to-live (`60s`) for cached macOS and Linux keychain subprocess availability probes so
/// idle status polling causes zero background subprocess churn.
#[cfg(any(target_os = "macos", target_os = "linux"))]
const KEYCHAIN_AVAILABILITY_TTL: std::time::Duration = std::time::Duration::from_secs(60);

impl SystemKeychainProvider {
    /// Creates a `SystemKeychainProvider` rooted at `state_dir` with an initially empty
    /// availability cache.
    ///
    /// # Arguments
    /// * `state_dir` - Daemon private state root directory for DPAPI blobs and fallback files.
    ///
    /// # Returns
    /// A new `SystemKeychainProvider` instance.
    pub fn new(state_dir: PathBuf) -> Self {
        Self {
            state_dir,
            #[cfg(target_os = "linux")]
            verified_available: AtomicBool::new(false),
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            availability_cache: Mutex::new(None),
        }
    }

    /// Returns a cached keychain availability result within `KEYCHAIN_AVAILABILITY_TTL` (`60s`) or
    /// runs `probe` once and caches the fresh boolean result.
    ///
    /// # Arguments
    /// * `probe` - Closure executing the platform availability check when the cache is cold/expired.
    ///
    /// # Returns
    /// `true` if the platform credential store is available; `false` otherwise.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn cached_availability(&self, probe: impl FnOnce() -> bool) -> bool {
        let now = std::time::Instant::now();
        if let Ok(guard) = self.availability_cache.lock()
            && let Some((checked_at, cached)) = *guard
            && now.saturating_duration_since(checked_at) < KEYCHAIN_AVAILABILITY_TTL
        {
            return cached;
        }
        let available = probe();
        if let Ok(mut guard) = self.availability_cache.lock() {
            *guard = Some((now, available));
        }
        available
    }
}

/// Runs a non-interactive OS credential helper command under `NON_INTERACTIVE_TIMEOUT`, piping
/// optional secret `input` via `stdin` and returning zeroizing `stdout` bytes on exit code `0`.
///
/// # Arguments
/// * `command` - Pre-configured `Command` for `/usr/bin/security`, `powershell.exe`, or `secret-tool`.
/// * `input` - Optional secret byte slice written to the child's `stdin`.
///
/// # Returns
/// `Ok(Zeroizing<Vec<u8>>)` containing captured `stdout`, `VaultError::Io` on spawn/timeout error,
/// or `VaultError::InvalidKeyfile` if the subprocess exits with a non-zero status.
fn command_output(
    command: &mut Command,
    input: Option<&[u8]>,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let output = run_command_with_timeout(command, input, NON_INTERACTIVE_TIMEOUT)
        .map_err(VaultError::Io)?;
    if !output.status.success() {
        return Err(VaultError::InvalidKeyfile(
            "system keychain operation failed".into(),
        ));
    }
    Ok(output.stdout)
}

/// Reads back the stored Device Key material for `slot_id` and verifies constant-time byte
/// equality against `expected`.
///
/// # Arguments
/// * `provider` - `KeychainProvider` from which the newly written slot key is re-loaded.
/// * `slot_id` - Unlock slot UUID that was just written.
/// * `expected` - Canonical Device Key string expected from the read-back load.
///
/// # Returns
/// `Ok(())` when the read-back matches `expected` in constant time, or a `VaultError` if loading
/// fails or the returned bytes diverge.
fn verify_stored_material(
    provider: &dyn KeychainProvider,
    slot_id: &Uuid,
    expected: &Zeroizing<String>,
) -> Result<(), VaultError> {
    let loaded = provider.load_slot_key_material(slot_id)?;
    if !bool::from(loaded.as_bytes().ct_eq(expected.as_bytes())) {
        return Err(VaultError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "keychain read-back did not match the device key",
        )));
    }
    Ok(())
}

/// Reads back the stored sync relay bearer token from `provider` and verifies constant-time byte
/// equality against `expected`.
///
/// # Arguments
/// * `provider` - `KeychainProvider` from which the relay token is re-loaded.
/// * `expected` - Validated relay bearer token expected from the read-back load.
///
/// # Returns
/// `Ok(())` when the read-back matches `expected` in constant time, or a `VaultError` on load
/// failure or mismatch.
fn verify_stored_relay_token(
    provider: &dyn KeychainProvider,
    expected: &Zeroizing<String>,
) -> Result<(), VaultError> {
    let loaded = provider.load_relay_token()?;
    if !bool::from(loaded.as_bytes().ct_eq(expected.as_bytes())) {
        return Err(VaultError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "keychain read-back did not match the relay token",
        )));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
impl KeychainProvider for SystemKeychainProvider {
    system_distress_methods!();

    /// Returns `"macos-keychain"` as the active credential backend identifier.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// `"macos-keychain"`.
    fn backend_name(&self) -> &'static str {
        "macos-keychain"
    }

    /// Probes `/usr/bin/security default-keychain` (cached for 60 seconds) to confirm an active
    /// user login keychain is configured on macOS.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// `true` when `security default-keychain` exits cleanly with a non-empty path; `false`
    /// otherwise.
    fn is_available(&self) -> bool {
        self.cached_availability(|| {
            let mut cmd = Command::new("/usr/bin/security");
            cmd.arg("default-keychain");
            run_command_with_timeout(&mut cmd, None, PROBE_TIMEOUT).is_ok_and(|output| {
                output.status.success() && !output.stdout.trim_ascii().is_empty()
            })
        })
    }

    /// Queries the macOS Keychain for a generic-password entry under `SLOT_KEY_SERVICE` and
    /// `slot_id`, mapping `errSecItemNotFound` (`44`) to `Ok(false)`.
    ///
    /// # Arguments
    /// * `slot_id` - Unlock slot UUID queried as the Keychain account attribute.
    ///
    /// # Returns
    /// `Ok(true)` if found, `Ok(false)` on exit code `44`, or a `VaultError` on I/O or Keychain
    /// errors.
    fn try_has_slot_key(&self, slot_id: &Uuid) -> Result<bool, VaultError> {
        let mut cmd = Command::new("/usr/bin/security");
        cmd.args(["find-generic-password", "-s", SLOT_KEY_SERVICE, "-a"])
            .arg(slot_id.to_string());
        let output = run_command_with_timeout(&mut cmd, None, NON_INTERACTIVE_TIMEOUT)
            .map_err(VaultError::Io)?;
        let status = output.status;
        if status.success() {
            Ok(true)
        } else if status.code() == Some(44) {
            // `errSecItemNotFound` (`44`) is the explicit macOS `security` exit code for absence.
            Ok(false)
        } else {
            Err(VaultError::InvalidKeyfile(
                "system keychain lookup failed".into(),
            ))
        }
    }

    /// Canonicalizes `keyfile_material`, upserts it into the macOS Keychain via
    /// `/usr/bin/security -i` interactive `stdin`, and verifies constant-time read-back.
    ///
    /// # Arguments
    /// * `slot_id` - Unlock slot UUID stored as the Keychain account attribute.
    /// * `keyfile_material` - Printable ASCII 512-bit Device Key text.
    ///
    /// # Returns
    /// `Ok(())` once stored and verified, or a `VaultError` on invalid material, Keychain failure,
    /// or read-back mismatch.
    fn store_slot_key(&self, slot_id: &Uuid, keyfile_material: &str) -> Result<(), VaultError> {
        let canonical = canonicalize_slot_key_material(keyfile_material)?;
        let command = Zeroizing::new(format!(
            "add-generic-password -U -s \"{SLOT_KEY_SERVICE}\" -a \"{slot_id}\" -l \"Coyote Vault Device Key\" -w \"{}\"\n",
            canonical.trim_ascii()
        ));
        let _ = command_output(
            Command::new("/usr/bin/security").arg("-i"),
            Some(command.as_bytes()),
        )?;
        verify_stored_material(self, slot_id, &canonical)
    }

    /// Reads and canonicalizes the Device Key material for `slot_id` from the macOS Keychain.
    ///
    /// # Arguments
    /// * `slot_id` - Unlock slot UUID queried in `SLOT_KEY_SERVICE`.
    ///
    /// # Returns
    /// `Ok(Zeroizing<String>)` containing the canonical ASCII Device Key, or a `VaultError` if the
    /// entry is missing, non-UTF-8, or invalid.
    fn load_slot_key_material(&self, slot_id: &Uuid) -> Result<Zeroizing<String>, VaultError> {
        let output = command_output(
            Command::new("/usr/bin/security")
                .args(["find-generic-password", "-s", SLOT_KEY_SERVICE, "-a"])
                .arg(slot_id.to_string())
                .arg("-w"),
            None,
        )?;
        let text = std::str::from_utf8(output.as_slice())
            .map_err(|_| VaultError::InvalidKeyfile("keychain returned invalid text".into()))?;
        canonicalize_slot_key_material(text)
    }

    /// Deletes the macOS Keychain entry for `slot_id` and re-queries `try_has_slot_key` to confirm
    /// the entry did not survive deletion.
    ///
    /// # Arguments
    /// * `slot_id` - Unlock slot UUID to remove from `SLOT_KEY_SERVICE`.
    ///
    /// # Returns
    /// `Ok(())` when provably absent, or a `VaultError` if deletion fails or the item survives.
    fn delete_slot_key(&self, slot_id: &Uuid) -> Result<(), VaultError> {
        if matches!(self.try_has_slot_key(slot_id), Ok(false)) {
            return Ok(());
        }
        let _ = command_output(
            Command::new("/usr/bin/security")
                .args(["delete-generic-password", "-s", SLOT_KEY_SERVICE, "-a"])
                .arg(slot_id.to_string()),
            None,
        )?;
        match self.try_has_slot_key(slot_id)? {
            false => Ok(()),
            true => Err(VaultError::InvalidKeyfile(
                "system keychain entry survived deletion".into(),
            )),
        }
    }

    /// Validates and stores the sync relay bearer token in the macOS Keychain via
    /// `/usr/bin/security -i` `stdin` and verifies constant-time read-back.
    ///
    /// # Arguments
    /// * `token` - Sync relay bearer token string.
    ///
    /// # Returns
    /// `Ok(())` once stored and verified, or a `VaultError` on invalid token or Keychain error.
    fn store_relay_token(&self, token: &str) -> Result<(), VaultError> {
        let canonical = validate_relay_token(token)?;
        let command = Zeroizing::new(format!(
            "add-generic-password -U -s \"{RELAY_TOKEN_SERVICE}\" -a \"default\" -l \"Coyote Sync Relay Token\" -w \"{}\"\n",
            canonical.as_str()
        ));
        let _ = command_output(
            Command::new("/usr/bin/security").arg("-i"),
            Some(command.as_bytes()),
        )?;
        verify_stored_relay_token(self, &canonical)
    }

    /// Loads and validates the sync relay bearer token from the macOS Keychain.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// `Ok(Zeroizing<String>)` containing the validated bearer token, or a `VaultError` if absent
    /// or malformed.
    fn load_relay_token(&self) -> Result<Zeroizing<String>, VaultError> {
        let output = command_output(
            Command::new("/usr/bin/security").args([
                "find-generic-password",
                "-s",
                RELAY_TOKEN_SERVICE,
                "-a",
                "default",
                "-w",
            ]),
            None,
        )?;
        let text = std::str::from_utf8(output.as_slice())
            .map_err(|_| VaultError::InvalidKeyfile("keychain returned invalid text".into()))?;
        validate_relay_token(text)
    }

    /// Deletes the sync relay bearer token from the macOS Keychain if present.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// `Ok(())` when deleted or already absent, or a `VaultError` if deletion fails.
    fn delete_relay_token(&self) -> Result<(), VaultError> {
        let mut find_cmd = Command::new("/usr/bin/security");
        find_cmd.args([
            "find-generic-password",
            "-s",
            RELAY_TOKEN_SERVICE,
            "-a",
            "default",
        ]);
        let exists = run_command_with_timeout(&mut find_cmd, None, NON_INTERACTIVE_TIMEOUT)
            .is_ok_and(|output| output.status.success());
        if !exists {
            return Ok(());
        }
        let _ = command_output(
            Command::new("/usr/bin/security").args([
                "delete-generic-password",
                "-s",
                RELAY_TOKEN_SERVICE,
                "-a",
                "default",
            ]),
            None,
        )?;
        Ok(())
    }
}

/// Builds the Windows DPAPI slot-key blob path `state_dir/keychain/<slot_id>.dpapi`.
///
/// # Arguments
/// * `state_dir` - Daemon private state root directory.
/// * `slot_id` - Unlock slot UUID.
///
/// # Returns
/// `PathBuf` pointing to the slot's DPAPI ciphertext file.
#[cfg(target_os = "windows")]
fn slot_blob_path(state_dir: &Path, slot_id: &Uuid) -> PathBuf {
    keychain_directory(state_dir).join(format!("{slot_id}.dpapi"))
}

/// Builds the Windows DPAPI sync relay bearer token path `state_dir/keychain/relay-token.dpapi`.
///
/// # Arguments
/// * `state_dir` - Daemon private state root directory.
///
/// # Returns
/// `PathBuf` pointing to the DPAPI-protected relay token file.
#[cfg(target_os = "windows")]
fn relay_token_path(state_dir: &Path) -> PathBuf {
    keychain_directory(state_dir).join("relay-token.dpapi")
}

/// Resolves the canonical `%SYSTEMROOT%\System32\WindowsPowerShell\v1.0\powershell.exe` binary path
/// on Windows without searching untrusted relative directories.
///
/// # Arguments
/// * None.
///
/// # Returns
/// `Ok(PathBuf)` to the system `powershell.exe`, or `VaultError::InvalidKeyfile` if `SYSTEMROOT` /
/// `WINDIR` or `powershell.exe` is unavailable.
#[cfg(target_os = "windows")]
fn system_powershell_exe() -> Result<PathBuf, VaultError> {
    let root = std::env::var_os("SYSTEMROOT")
        .or_else(|| std::env::var_os("WINDIR"))
        .map(PathBuf::from)
        .ok_or_else(|| VaultError::InvalidKeyfile("Windows system root is unavailable".into()))?;
    let candidate = root
        .join("System32")
        .join("WindowsPowerShell")
        .join("v1.0")
        .join("powershell.exe");
    if candidate.is_file() {
        Ok(candidate)
    } else {
        Err(VaultError::InvalidKeyfile(
            "Windows PowerShell executable is unavailable".into(),
        ))
    }
}

/// Encrypts `input` under Windows `CurrentUser` DPAPI (`ProtectedData::Protect`) bound to
/// non-secret domain `entropy`, piping `input` over `stdin` and clearing temporary managed arrays.
///
/// # Arguments
/// * `input` - UTF-8 secret byte slice written to PowerShell `stdin`.
/// * `entropy` - Domain-separation string passed as DPAPI additional entropy.
///
/// # Returns
/// `Ok(Zeroizing<Vec<u8>>)` containing Base64-encoded DPAPI ciphertext bytes, or a `VaultError` if
/// PowerShell execution or DPAPI protection fails.
#[cfg(target_os = "windows")]
fn dpapi_protect(input: &[u8], entropy: &str) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let script = r#"
Add-Type -AssemblyName System.Security;
$plain = [Console]::In.ReadToEnd();
$bytes = [Text.Encoding]::UTF8.GetBytes($plain);
$entropy = [Text.Encoding]::UTF8.GetBytes($env:COYOTE_SLOT_ENTROPY);
$protected = [Security.Cryptography.ProtectedData]::Protect($bytes, $entropy, [Security.Cryptography.DataProtectionScope]::CurrentUser);
[Console]::Out.Write([Convert]::ToBase64String($protected));
[Array]::Clear($bytes, 0, $bytes.Length);
[Array]::Clear($protected, 0, $protected.Length);
"#;
    command_output(
        Command::new(system_powershell_exe()?)
            .args(["-NoProfile", "-NonInteractive", "-Command", script])
            .env("COYOTE_SLOT_ENTROPY", entropy),
        Some(input),
    )
}

/// Decrypts Base64-encoded `input` under Windows `CurrentUser` DPAPI (`ProtectedData::Unprotect`)
/// using domain `entropy` and clears temporary managed byte arrays before process exit.
///
/// # Arguments
/// * `input` - Base64-encoded DPAPI ciphertext piped over `stdin`.
/// * `entropy` - Domain-separation string matching the `entropy` supplied during `dpapi_protect`.
///
/// # Returns
/// `Ok(Zeroizing<Vec<u8>>)` containing the unprotected plaintext bytes, or a `VaultError` if DPAPI
/// authentication/decryption fails.
#[cfg(target_os = "windows")]
fn dpapi_unprotect(input: &[u8], entropy: &str) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let script = r#"
Add-Type -AssemblyName System.Security;
$protected = [Convert]::FromBase64String([Console]::In.ReadToEnd());
$entropy = [Text.Encoding]::UTF8.GetBytes($env:COYOTE_SLOT_ENTROPY);
$bytes = [Security.Cryptography.ProtectedData]::Unprotect($protected, $entropy, [Security.Cryptography.DataProtectionScope]::CurrentUser);
$stdout = [Console]::OpenStandardOutput();
$stdout.Write($bytes, 0, $bytes.Length);
[Array]::Clear($bytes, 0, $bytes.Length);
[Array]::Clear($protected, 0, $protected.Length);
"#;
    command_output(
        Command::new(system_powershell_exe()?)
            .args(["-NoProfile", "-NonInteractive", "-Command", script])
            .env("COYOTE_SLOT_ENTROPY", entropy),
        Some(input),
    )
}

/// Maximum accepted on-disk byte size for a Windows DPAPI credential blob (`64 KiB`).
#[cfg(target_os = "windows")]
const MAX_KEYCHAIN_DPAPI_BLOB_BYTES: u64 = 65_536;

/// Reads a regular non-symlink Windows `.dpapi` credential blob bounded to
/// `MAX_KEYCHAIN_DPAPI_BLOB_BYTES` (`64 KiB`) into a `Zeroizing<Vec<u8>>`.
///
/// # Arguments
/// * `path` - Filesystem path to the private `.dpapi` file inside `state_dir/keychain/`.
///
/// # Returns
/// `Ok(Zeroizing<Vec<u8>>)` containing the bounded DPAPI ciphertext bytes, or a `VaultError` if
/// `path` is missing, a symlink, non-regular, empty, or larger than `64 KiB`.
#[cfg(target_os = "windows")]
pub(crate) fn read_bounded_dpapi_blob(path: &Path) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    use std::io::Read;
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink()
        || !meta.is_file()
        || meta.len() == 0
        || meta.len() > MAX_KEYCHAIN_DPAPI_BLOB_BYTES
    {
        return Err(VaultError::InvalidKeyfile(
            "keychain DPAPI blob is invalid or oversized".into(),
        ));
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(meta.len() as usize));
    std::fs::File::open(path)?
        .take(MAX_KEYCHAIN_DPAPI_BLOB_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.is_empty() || (bytes.len() as u64) > MAX_KEYCHAIN_DPAPI_BLOB_BYTES {
        return Err(VaultError::InvalidKeyfile(
            "keychain DPAPI blob exceeds size limit".into(),
        ));
    }
    Ok(bytes)
}

#[cfg(target_os = "windows")]
impl KeychainProvider for SystemKeychainProvider {
    system_distress_methods!();

    /// Returns `"windows-dpapi"` as the active credential backend identifier.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// `"windows-dpapi"`.
    fn backend_name(&self) -> &'static str {
        "windows-dpapi"
    }

    /// Reports `true` on Windows because per-user DPAPI is natively available in user sessions.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// `true`.
    fn is_available(&self) -> bool {
        true
    }

    /// Checks whether a regular non-symlink `<slot_id>.dpapi` blob exists under
    /// `state_dir/keychain/`.
    ///
    /// # Arguments
    /// * `slot_id` - Unlock slot UUID to inspect.
    ///
    /// # Returns
    /// `Ok(true)` if a regular file exists, `Ok(false)` if `NotFound`, or a `VaultError` if the
    /// path is a symlink/non-file or metadata inspection fails.
    fn try_has_slot_key(&self, slot_id: &Uuid) -> Result<bool, VaultError> {
        let path = slot_blob_path(&self.state_dir, slot_id);
        match std::fs::symlink_metadata(&path) {
            Ok(meta) if meta.is_file() && !meta.file_type().is_symlink() => Ok(true),
            Ok(_) => Err(VaultError::InvalidKeyfile(
                "keychain slot blob is not a regular file".into(),
            )),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(VaultError::Io(error)),
        }
    }

    /// Canonicalizes `keyfile_material`, encrypts it under Windows `CurrentUser` DPAPI with
    /// per-slot entropy, atomically writes `<slot_id>.dpapi`, and verifies constant-time read-back.
    ///
    /// # Arguments
    /// * `slot_id` - Unlock slot UUID bound into the filename and DPAPI entropy.
    /// * `keyfile_material` - Printable ASCII 512-bit Device Key text.
    ///
    /// # Returns
    /// `Ok(())` once atomically persisted and verified, or a `VaultError` on validation, DPAPI,
    /// filesystem, or read-back failure.
    fn store_slot_key(&self, slot_id: &Uuid, keyfile_material: &str) -> Result<(), VaultError> {
        let canonical = canonicalize_slot_key_material(keyfile_material)?;
        create_private_directory(&keychain_directory(&self.state_dir))?;
        let entropy = format!("coyote:v1:cnsa2:slot-key-dpapi:{slot_id}");
        let protected = dpapi_protect(canonical.trim_ascii().as_bytes(), &entropy)?;
        let directory = keychain_directory(&self.state_dir);
        let destination = slot_blob_path(&self.state_dir, slot_id);
        if destination
            .symlink_metadata()
            .is_ok_and(|meta| meta.file_type().is_symlink() || !meta.is_file())
        {
            return Err(VaultError::InvalidKeyfile(
                "keychain slot blob path must not be a symlink".into(),
            ));
        }
        let temporary = directory.join(format!("{}.tmp", Uuid::new_v4()));
        write_new_private_file(&temporary, protected.as_slice())?;
        if let Err(error) = crate::atomic_fs::replace_file(&temporary, &destination) {
            let _ = zero_wipe_and_remove_file(&temporary);
            return Err(VaultError::Io(error));
        }
        verify_stored_material(self, slot_id, &canonical)
    }

    /// Reads and unprotects `<slot_id>.dpapi` via Windows `CurrentUser` DPAPI and canonicalizes the
    /// resulting ASCII Device Key material.
    ///
    /// # Arguments
    /// * `slot_id` - Unlock slot UUID whose DPAPI blob is loaded.
    ///
    /// # Returns
    /// `Ok(Zeroizing<String>)` containing the canonical ASCII Device Key, or a `VaultError` if the
    /// blob is missing, DPAPI decryption fails, or the plaintext is invalid.
    fn load_slot_key_material(&self, slot_id: &Uuid) -> Result<Zeroizing<String>, VaultError> {
        let encrypted = read_bounded_dpapi_blob(&slot_blob_path(&self.state_dir, slot_id))?;
        let entropy = format!("coyote:v1:cnsa2:slot-key-dpapi:{slot_id}");
        let plaintext = dpapi_unprotect(encrypted.as_slice(), &entropy)?;
        let text = std::str::from_utf8(plaintext.as_slice())
            .map_err(|_| VaultError::InvalidKeyfile("keychain returned invalid text".into()))?;
        canonicalize_slot_key_material(text)
    }

    /// Zero-wipes and removes `<slot_id>.dpapi` and verifies via `try_has_slot_key` that the blob
    /// no longer exists on disk.
    ///
    /// # Arguments
    /// * `slot_id` - Unlock slot UUID whose DPAPI blob must be destroyed.
    ///
    /// # Returns
    /// `Ok(())` when provably absent, or a `VaultError` if wiping/unlinking fails or the file
    /// survives deletion.
    fn delete_slot_key(&self, slot_id: &Uuid) -> Result<(), VaultError> {
        match zero_wipe_and_remove_file(&slot_blob_path(&self.state_dir, slot_id)) {
            Err(VaultError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
            Ok(()) => {}
        }
        match self.try_has_slot_key(slot_id)? {
            false => Ok(()),
            true => Err(VaultError::InvalidKeyfile(
                "keychain slot blob survived deletion".into(),
            )),
        }
    }

    /// Validates, DPAPI-protects, atomically stores, and read-back verifies the sync relay bearer
    /// token inside `state_dir/keychain/relay-token.dpapi`.
    ///
    /// # Arguments
    /// * `token` - Sync relay bearer token string.
    ///
    /// # Returns
    /// `Ok(())` once persisted and verified, or a `VaultError` on invalid token, DPAPI failure, or
    /// I/O error.
    fn store_relay_token(&self, token: &str) -> Result<(), VaultError> {
        let canonical = validate_relay_token(token)?;
        create_private_directory(&keychain_directory(&self.state_dir))?;
        let protected =
            dpapi_protect(canonical.as_bytes(), "coyote:v1:cnsa2:relay-token-dpapi:v1")?;
        let directory = keychain_directory(&self.state_dir);
        let destination = relay_token_path(&self.state_dir);
        if destination
            .symlink_metadata()
            .is_ok_and(|meta| meta.file_type().is_symlink() || !meta.is_file())
        {
            return Err(VaultError::InvalidKeyfile(
                "relay token blob path must not be a symlink".into(),
            ));
        }
        let temporary = directory.join(format!("{}.tmp", Uuid::new_v4()));
        write_new_private_file(&temporary, protected.as_slice())?;
        if let Err(error) = crate::atomic_fs::replace_file(&temporary, &destination) {
            let _ = zero_wipe_and_remove_file(&temporary);
            return Err(VaultError::Io(error));
        }
        verify_stored_relay_token(self, &canonical)
    }

    /// Reads, DPAPI-unprotects, and validates the sync relay bearer token from
    /// `state_dir/keychain/relay-token.dpapi`.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// `Ok(Zeroizing<String>)` containing the validated bearer token, or a `VaultError` if missing,
    /// corrupt, or invalid.
    fn load_relay_token(&self) -> Result<Zeroizing<String>, VaultError> {
        let encrypted = read_bounded_dpapi_blob(&relay_token_path(&self.state_dir))?;
        let plaintext =
            dpapi_unprotect(encrypted.as_slice(), "coyote:v1:cnsa2:relay-token-dpapi:v1")?;
        let text = std::str::from_utf8(plaintext.as_slice())
            .map_err(|_| VaultError::InvalidKeyfile("keychain returned invalid text".into()))?;
        validate_relay_token(text)
    }

    /// Zero-wipes and deletes `state_dir/keychain/relay-token.dpapi`, treating `NotFound` as
    /// idempotent success.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// `Ok(())` when removed or already absent, or a `VaultError` if deletion fails.
    fn delete_relay_token(&self) -> Result<(), VaultError> {
        match zero_wipe_and_remove_file(&relay_token_path(&self.state_dir)) {
            Err(VaultError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            result => result,
        }
    }
}

/// Locates a trusted, non-group/world-writable `secret-tool` binary across standard Linux FHS
/// locations and NixOS `/run/current-system/sw/bin/secret-tool` (`/nix/store/` canonical target).
///
/// # Arguments
/// * None.
///
/// # Returns
/// `Ok(&'static str)` path to the verified `secret-tool` binary, or `VaultError::InvalidKeyfile`
/// if no trusted installation is present.
#[cfg(target_os = "linux")]
fn linux_secret_tool_bin() -> Result<&'static str, VaultError> {
    use std::os::unix::fs::PermissionsExt;
    [
        "/usr/bin/secret-tool",
        "/bin/secret-tool",
        "/run/current-system/sw/bin/secret-tool",
    ]
    .into_iter()
    .find(|path| {
        std::fs::symlink_metadata(path).is_ok_and(|meta| {
            if meta.is_file() && !meta.file_type().is_symlink() {
                return meta.permissions().mode() & 0o022 == 0;
            }
            if meta.file_type().is_symlink() && path.starts_with("/run/current-system/sw/bin/") {
                return std::fs::canonicalize(path).is_ok_and(|resolved| {
                    resolved.starts_with("/nix/store/")
                        && std::fs::symlink_metadata(&resolved).is_ok_and(|target_meta| {
                            target_meta.is_file()
                                && !target_meta.file_type().is_symlink()
                                && target_meta.permissions().mode() & 0o022 == 0
                        })
                });
            }
            false
        })
    })
    .ok_or_else(|| VaultError::InvalidKeyfile("secret-tool is unavailable".into()))
}

#[cfg(target_os = "linux")]
impl KeychainProvider for SystemKeychainProvider {
    system_distress_methods!();

    /// Returns `"linux-secret-service"` as the active credential backend identifier.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// `"linux-secret-service"`.
    fn backend_name(&self) -> &'static str {
        "linux-secret-service"
    }

    /// Checks whether a trusted `secret-tool` binary and an active `DBUS_SESSION_BUS_ADDRESS`
    /// Secret Service daemon respond cleanly to a sentinel `lookup` probe (cached once verified).
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// `true` when D-Bus Secret Service is reachable and unlocked; `false` otherwise.
    fn is_available(&self) -> bool {
        if self.verified_available.load(Ordering::SeqCst) {
            return true;
        }
        self.cached_availability(|| {
            let Ok(secret_tool) = linux_secret_tool_bin() else {
                return false;
            };
            let bus_present =
                std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some_and(|value| !value.is_empty());
            let ok = bus_present && {
                let mut cmd = Command::new(secret_tool);
                cmd.args([
                    "lookup",
                    "service",
                    SLOT_KEY_SERVICE,
                    "slot_id",
                    MISSING_SLOT,
                ]);
                run_command_with_timeout(&mut cmd, None, PROBE_TIMEOUT).is_ok_and(|output| {
                    output.status.success() || output.stderr.trim_ascii().is_empty()
                })
            };
            if ok {
                self.verified_available.store(true, Ordering::SeqCst);
            }
            ok
        })
    }

    /// Queries `secret-tool lookup` for `slot_id` under `SLOT_KEY_SERVICE`, distinguishing clean
    /// empty-stderr absence (`Ok(false)`) from D-Bus or keyring failures (`Err(...)`).
    ///
    /// # Arguments
    /// * `slot_id` - Unlock slot UUID queried in the Secret Service keyring.
    ///
    /// # Returns
    /// `Ok(true)` if an entry exists, `Ok(false)` on a clean miss, or a `VaultError` if the
    /// keyring lookup fails.
    fn try_has_slot_key(&self, slot_id: &Uuid) -> Result<bool, VaultError> {
        let mut cmd = Command::new(linux_secret_tool_bin()?);
        cmd.args(["lookup", "service", SLOT_KEY_SERVICE, "slot_id"])
            .arg(slot_id.to_string());
        let output = run_command_with_timeout(&mut cmd, None, NON_INTERACTIVE_TIMEOUT)
            .map_err(VaultError::Io)?;
        let status = output.status;
        let stdout_non_empty = !output.stdout.trim_ascii().is_empty();
        let stderr_empty = output.stderr.trim_ascii().is_empty();
        if status.success() || stdout_non_empty {
            Ok(true)
        } else if status.code().is_some() && stderr_empty {
            Ok(false)
        } else {
            Err(VaultError::InvalidKeyfile(
                "system keychain lookup failed".into(),
            ))
        }
    }

    /// Canonicalizes `keyfile_material`, pipes it over `stdin` to `secret-tool store`, and
    /// verifies constant-time read-back.
    ///
    /// # Arguments
    /// * `slot_id` - Unlock slot UUID stored as the `slot_id` keyring attribute.
    /// * `keyfile_material` - Printable ASCII 512-bit Device Key text.
    ///
    /// # Returns
    /// `Ok(())` once stored and verified, or a `VaultError` on invalid material, `secret-tool`
    /// failure, or read-back mismatch.
    fn store_slot_key(&self, slot_id: &Uuid, keyfile_material: &str) -> Result<(), VaultError> {
        let canonical = canonicalize_slot_key_material(keyfile_material)?;
        let _ = command_output(
            Command::new(linux_secret_tool_bin()?)
                .args([
                    "store",
                    "--label=Coyote Vault Device Key",
                    "service",
                    SLOT_KEY_SERVICE,
                    "slot_id",
                ])
                .arg(slot_id.to_string()),
            Some(canonical.trim_ascii().as_bytes()),
        )?;
        verify_stored_material(self, slot_id, &canonical)
    }

    /// Loads and canonicalizes the ASCII Device Key material for `slot_id` via `secret-tool lookup`.
    ///
    /// # Arguments
    /// * `slot_id` - Unlock slot UUID queried in `SLOT_KEY_SERVICE`.
    ///
    /// # Returns
    /// `Ok(Zeroizing<String>)` containing the canonical ASCII Device Key, or a `VaultError` if
    /// missing, non-UTF-8, or invalid.
    fn load_slot_key_material(&self, slot_id: &Uuid) -> Result<Zeroizing<String>, VaultError> {
        let output = command_output(
            Command::new(linux_secret_tool_bin()?)
                .args(["lookup", "service", SLOT_KEY_SERVICE, "slot_id"])
                .arg(slot_id.to_string()),
            None,
        )?;
        let text = std::str::from_utf8(output.as_slice())
            .map_err(|_| VaultError::InvalidKeyfile("keychain returned invalid text".into()))?;
        canonicalize_slot_key_material(text)
    }

    /// Clears the Secret Service item for `slot_id` via `secret-tool clear` and verifies via
    /// `try_has_slot_key` that the entry did not survive deletion.
    ///
    /// # Arguments
    /// * `slot_id` - Unlock slot UUID to remove from `SLOT_KEY_SERVICE`.
    ///
    /// # Returns
    /// `Ok(())` when provably absent, or a `VaultError` if deletion fails or the entry survives.
    fn delete_slot_key(&self, slot_id: &Uuid) -> Result<(), VaultError> {
        if matches!(self.try_has_slot_key(slot_id), Ok(false)) {
            return Ok(());
        }
        let _ = command_output(
            Command::new(linux_secret_tool_bin()?)
                .args(["clear", "service", SLOT_KEY_SERVICE, "slot_id"])
                .arg(slot_id.to_string()),
            None,
        )?;
        match self.try_has_slot_key(slot_id)? {
            false => Ok(()),
            true => Err(VaultError::InvalidKeyfile(
                "system keychain entry survived deletion".into(),
            )),
        }
    }

    /// Validates and stores the sync relay bearer token in Linux Secret Service via `secret-tool`
    /// `stdin` and verifies constant-time read-back.
    ///
    /// # Arguments
    /// * `token` - Sync relay bearer token string.
    ///
    /// # Returns
    /// `Ok(())` once stored and verified, or a `VaultError` on invalid token or keyring error.
    fn store_relay_token(&self, token: &str) -> Result<(), VaultError> {
        let canonical = validate_relay_token(token)?;
        let _ = command_output(
            Command::new(linux_secret_tool_bin()?).args([
                "store",
                "--label=Coyote Sync Relay Token",
                "service",
                RELAY_TOKEN_SERVICE,
                "account",
                "default",
            ]),
            Some(canonical.as_bytes()),
        )?;
        verify_stored_relay_token(self, &canonical)
    }

    /// Loads and validates the sync relay bearer token from Linux Secret Service.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// `Ok(Zeroizing<String>)` containing the validated bearer token, or a `VaultError` if absent
    /// or invalid.
    fn load_relay_token(&self) -> Result<Zeroizing<String>, VaultError> {
        let output = command_output(
            Command::new(linux_secret_tool_bin()?).args([
                "lookup",
                "service",
                RELAY_TOKEN_SERVICE,
                "account",
                "default",
            ]),
            None,
        )?;
        let text = std::str::from_utf8(output.as_slice())
            .map_err(|_| VaultError::InvalidKeyfile("keychain returned invalid text".into()))?;
        validate_relay_token(text)
    }

    /// Clears any stored sync relay bearer token from Linux Secret Service.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// `Ok(())` when cleared or already absent, or a `VaultError` if `secret-tool clear` fails.
    fn delete_relay_token(&self) -> Result<(), VaultError> {
        if self.load_relay_token().is_err() {
            return Ok(());
        }
        let _ = command_output(
            Command::new(linux_secret_tool_bin()?).args([
                "clear",
                "service",
                RELAY_TOKEN_SERVICE,
                "account",
                "default",
            ]),
            None,
        )?;
        Ok(())
    }
}

/// Deterministic in-memory `KeychainProvider` with configurable availability and deletion/lookup
/// fault-injection toggles for integration and coercion-resilience tests.
pub struct SimulatedKeychainProvider {
    available: AtomicBool,
    /// Fault injection: when `false`, `delete_slot_key` fails and leaves the entry in place.
    slot_deletion_allowed: AtomicBool,
    /// Fault injection: when `false`, `try_has_slot_key` fails with an I/O lookup error.
    slot_lookup_allowed: AtomicBool,
    /// Fault injection: when `false`, `delete_distress_pepper` fails with an I/O deletion error.
    pepper_deletion_allowed: AtomicBool,
    slots: Mutex<BTreeMap<Uuid, Zeroizing<String>>>,
    relay_token: Mutex<Option<Zeroizing<String>>>,
    distress_peppers: Mutex<BTreeMap<String, Zeroizing<[u8; 32]>>>,
    emergency_ceremony_key: Mutex<Option<Zeroizing<[u8; 32]>>>,
    browser_pairing_key: Mutex<Option<Zeroizing<[u8; 32]>>>,
}

impl SimulatedKeychainProvider {
    /// Creates an initially available, empty `SimulatedKeychainProvider` with all operations
    /// permitted.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// A new `SimulatedKeychainProvider`.
    pub fn new() -> Self {
        Self {
            available: AtomicBool::new(true),
            slot_deletion_allowed: AtomicBool::new(true),
            slot_lookup_allowed: AtomicBool::new(true),
            pepper_deletion_allowed: AtomicBool::new(true),
            slots: Mutex::new(BTreeMap::new()),
            relay_token: Mutex::new(None),
            distress_peppers: Mutex::new(BTreeMap::new()),
            emergency_ceremony_key: Mutex::new(None),
            browser_pairing_key: Mutex::new(None),
        }
    }

    /// Toggles simulated OS keychain availability (for headless fallback and error-path tests).
    ///
    /// # Arguments
    /// * `available` - `true` when the simulated keychain is reachable; `false` when offline.
    ///
    /// # Returns
    /// `()` after updating the atomic availability flag.
    pub fn set_available(&self, available: bool) {
        self.available.store(available, Ordering::SeqCst);
    }

    /// Simulates an OS keychain that refuses to delete slot-key entries (e.g. locked keyring or
    /// denied MDM ACL).
    ///
    /// # Arguments
    /// * `allowed` - `true` to permit `delete_slot_key`; `false` to inject a deletion refusal.
    ///
    /// # Returns
    /// `()` after updating the slot-deletion fault toggle.
    pub fn set_slot_deletion_allowed(&self, allowed: bool) {
        self.slot_deletion_allowed.store(allowed, Ordering::SeqCst);
    }

    /// Simulates an OS keychain that refuses to delete the Distress PIN pepper entry.
    ///
    /// # Arguments
    /// * `allowed` - `true` to permit `delete_distress_pepper`; `false` to inject a refusal.
    ///
    /// # Returns
    /// `()` after updating the pepper-deletion fault toggle.
    pub fn set_pepper_deletion_allowed(&self, allowed: bool) {
        self.pepper_deletion_allowed
            .store(allowed, Ordering::SeqCst);
    }

    /// Simulates an OS keychain whose lookup/existence probe returns an error (e.g. D-Bus or
    /// `security` failure).
    ///
    /// # Arguments
    /// * `allowed` - `true` to permit `try_has_slot_key`; `false` to inject an I/O lookup error.
    ///
    /// # Returns
    /// `()` after updating the slot-lookup fault toggle.
    pub fn set_slot_lookup_allowed(&self, allowed: bool) {
        self.slot_lookup_allowed.store(allowed, Ordering::SeqCst);
    }

    /// Returns the number of Device Key slot entries currently held in the simulated keychain.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// Count of enrolled slot keys currently stored in memory (`0` if poisoned).
    pub fn stored_count(&self) -> usize {
        self.slots.lock().map(|slots| slots.len()).unwrap_or(0)
    }

    /// Returns the number of Distress PIN peppers currently held in the simulated keychain.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// Count of Distress PIN peppers currently stored in memory (`0` if poisoned).
    pub fn stored_distress_pepper_count(&self) -> usize {
        self.distress_peppers
            .lock()
            .map(|peppers| peppers.len())
            .unwrap_or(0)
    }
}

impl Default for SimulatedKeychainProvider {
    /// Constructs a default available `SimulatedKeychainProvider` via `Self::new()`.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// A fresh `SimulatedKeychainProvider`.
    fn default() -> Self {
        Self::new()
    }
}

impl KeychainProvider for SimulatedKeychainProvider {
    /// Stores a zeroizing copy of `pepper` under `locator_id` inside the simulated in-memory map.
    ///
    /// # Arguments
    /// * `locator_id` - 32-character lowercase hex Distress enrollment locator.
    /// * `pepper` - Raw 32-byte Distress PIN pepper bytes.
    ///
    /// # Returns
    /// `Ok(())` when stored, or `VaultError::InvalidKeyfile` / `VaultError::Io` if unavailable or
    /// poisoned.
    fn store_distress_pepper(&self, locator_id: &str, pepper: &[u8; 32]) -> Result<(), VaultError> {
        if !self.is_available() {
            return Err(VaultError::InvalidKeyfile(
                "system keychain is unavailable".into(),
            ));
        }
        self.distress_peppers
            .lock()
            .map_err(|_| VaultError::Io(std::io::Error::other("simulated keychain lock failed")))?
            .insert(locator_id.to_owned(), Zeroizing::new(*pepper));
        Ok(())
    }

    /// Loads a zeroizing copy of the 32-byte Distress PIN pepper for `locator_id` from memory.
    ///
    /// # Arguments
    /// * `locator_id` - 32-character lowercase hex Distress enrollment locator.
    ///
    /// # Returns
    /// `Ok(Zeroizing<[u8; 32]>)` if enrolled, or `VaultError::InvalidKeyfile` /
    /// `VaultError::AuthenticationFailed` if unavailable or absent.
    fn load_distress_pepper(&self, locator_id: &str) -> Result<Zeroizing<[u8; 32]>, VaultError> {
        if !self.is_available() {
            return Err(VaultError::InvalidKeyfile(
                "system keychain is unavailable".into(),
            ));
        }
        self.distress_peppers
            .lock()
            .map_err(|_| VaultError::Io(std::io::Error::other("simulated keychain lock failed")))?
            .get(locator_id)
            .map(|pepper| Zeroizing::new(**pepper))
            .ok_or(VaultError::AuthenticationFailed)
    }

    /// Removes the simulated Distress PIN pepper for `locator_id` unless unavailability or
    /// `pepper_deletion_allowed == false` injects a failure.
    ///
    /// # Arguments
    /// * `locator_id` - 32-character lowercase hex Distress enrollment locator.
    ///
    /// # Returns
    /// `Ok(())` when removed or already absent, or a `VaultError` if deletion is blocked.
    fn delete_distress_pepper(&self, locator_id: &str) -> Result<(), VaultError> {
        let mut peppers = self
            .distress_peppers
            .lock()
            .map_err(|_| VaultError::Io(std::io::Error::other("simulated keychain lock failed")))?;
        if !peppers.contains_key(locator_id) {
            return Ok(());
        }
        if !self.is_available() {
            return Err(VaultError::InvalidKeyfile(
                "system keychain is unavailable".into(),
            ));
        }
        if !self.pepper_deletion_allowed.load(Ordering::SeqCst) {
            return Err(VaultError::Io(std::io::Error::other(
                "simulated keychain refused distress pepper deletion",
            )));
        }
        peppers.remove(locator_id);
        Ok(())
    }

    /// Stores a zeroizing copy of the 32-byte emergency ceremony key inside the simulated keychain.
    ///
    /// # Arguments
    /// * `key` - Raw 32-byte emergency ceremony sealing key.
    ///
    /// # Returns
    /// `Ok(())` when stored, or `VaultError::InvalidKeyfile` / `VaultError::Io` if unavailable or poisoned.
    fn store_emergency_ceremony_key(&self, key: &[u8; 32]) -> Result<(), VaultError> {
        if !self.is_available() {
            return Err(VaultError::InvalidKeyfile(
                "system keychain is unavailable".into(),
            ));
        }
        *self.emergency_ceremony_key.lock().map_err(|_| {
            VaultError::Io(std::io::Error::other("simulated keychain lock failed"))
        })? = Some(Zeroizing::new(*key));
        Ok(())
    }

    /// Loads a zeroizing copy of the 32-byte emergency ceremony key from the simulated keychain.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// `Ok(Zeroizing<[u8; 32]>)` if stored, or `VaultError::InvalidKeyfile` / `VaultError::AuthenticationFailed`.
    fn load_emergency_ceremony_key(&self) -> Result<Zeroizing<[u8; 32]>, VaultError> {
        if !self.is_available() {
            return Err(VaultError::InvalidKeyfile(
                "system keychain is unavailable".into(),
            ));
        }
        self.emergency_ceremony_key
            .lock()
            .map_err(|_| VaultError::Io(std::io::Error::other("simulated keychain lock failed")))?
            .as_ref()
            .map(|key| Zeroizing::new(**key))
            .ok_or(VaultError::AuthenticationFailed)
    }

    /// Clears any simulated emergency ceremony key in memory.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// `Ok(())` once cleared, or `VaultError::Io` if the mutex is poisoned.
    fn delete_emergency_ceremony_key(&self) -> Result<(), VaultError> {
        *self.emergency_ceremony_key.lock().map_err(|_| {
            VaultError::Io(std::io::Error::other("simulated keychain lock failed"))
        })? = None;
        Ok(())
    }

    /// Stores a zeroizing copy of the 32-byte browser pairing registry key inside the simulated keychain.
    ///
    /// # Arguments
    /// * `key` - Raw 32-byte browser pairing registry sealing key.
    ///
    /// # Returns
    /// `Ok(())` when stored, or `VaultError::InvalidKeyfile` / `VaultError::Io` if unavailable or poisoned.
    fn store_browser_pairing_key(&self, key: &[u8; 32]) -> Result<(), VaultError> {
        if !self.is_available() {
            return Err(VaultError::InvalidKeyfile(
                "system keychain is unavailable".into(),
            ));
        }
        *self.browser_pairing_key.lock().map_err(|_| {
            VaultError::Io(std::io::Error::other("simulated keychain lock failed"))
        })? = Some(Zeroizing::new(*key));
        Ok(())
    }

    /// Loads a zeroizing copy of the 32-byte browser pairing registry key from the simulated keychain.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// `Ok(Zeroizing<[u8; 32]>)` if stored, or `VaultError::InvalidKeyfile` / `VaultError::AuthenticationFailed`.
    fn load_browser_pairing_key(&self) -> Result<Zeroizing<[u8; 32]>, VaultError> {
        if !self.is_available() {
            return Err(VaultError::InvalidKeyfile(
                "system keychain is unavailable".into(),
            ));
        }
        self.browser_pairing_key
            .lock()
            .map_err(|_| VaultError::Io(std::io::Error::other("simulated keychain lock failed")))?
            .as_ref()
            .map(|key| Zeroizing::new(**key))
            .ok_or(VaultError::AuthenticationFailed)
    }

    /// Clears any simulated browser pairing registry key in memory.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// `Ok(())` once cleared, or `VaultError::Io` if the mutex is poisoned.
    fn delete_browser_pairing_key(&self) -> Result<(), VaultError> {
        *self.browser_pairing_key.lock().map_err(|_| {
            VaultError::Io(std::io::Error::other("simulated keychain lock failed"))
        })? = None;
        Ok(())
    }

    /// Returns `"simulated-keychain"` as the simulated backend identifier.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// `"simulated-keychain"`.
    fn backend_name(&self) -> &'static str {
        "simulated-keychain"
    }

    /// Reports the current atomic availability flag of the simulated keychain.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// `true` when simulated availability is enabled; `false` otherwise.
    fn is_available(&self) -> bool {
        self.available.load(Ordering::SeqCst)
    }

    /// Checks whether `slot_id` is stored in the simulated map unless fault injection blocks lookup.
    ///
    /// # Arguments
    /// * `slot_id` - Unlock slot UUID to inspect.
    ///
    /// # Returns
    /// `Ok(true)` if present, `Ok(false)` if absent, or a `VaultError` when unavailable or
    /// `slot_lookup_allowed` is `false`.
    fn try_has_slot_key(&self, slot_id: &Uuid) -> Result<bool, VaultError> {
        if !self.is_available() {
            return Err(VaultError::InvalidKeyfile(
                "system keychain is unavailable".into(),
            ));
        }
        if !self.slot_lookup_allowed.load(Ordering::SeqCst) {
            return Err(VaultError::Io(std::io::Error::other(
                "simulated keychain lookup failed",
            )));
        }
        let slots = self
            .slots
            .lock()
            .map_err(|_| VaultError::Io(std::io::Error::other("simulated keychain lock failed")))?;
        Ok(slots.contains_key(slot_id))
    }

    /// Canonicalizes `keyfile_material`, inserts it into the simulated map under `slot_id`, and
    /// verifies constant-time read-back.
    ///
    /// # Arguments
    /// * `slot_id` - Unlock slot UUID.
    /// * `keyfile_material` - Printable ASCII 512-bit Device Key text.
    ///
    /// # Returns
    /// `Ok(())` once stored and verified, or a `VaultError` if unavailable or invalid.
    fn store_slot_key(&self, slot_id: &Uuid, keyfile_material: &str) -> Result<(), VaultError> {
        if !self.is_available() {
            return Err(VaultError::InvalidKeyfile(
                "system keychain is unavailable".into(),
            ));
        }
        let canonical = canonicalize_slot_key_material(keyfile_material)?;
        let expected = Zeroizing::new(canonical.as_str().to_owned());
        let mut slots = self
            .slots
            .lock()
            .map_err(|_| VaultError::Io(std::io::Error::other("simulated keychain lock failed")))?;
        slots.insert(*slot_id, canonical);
        drop(slots);
        verify_stored_material(self, slot_id, &expected)
    }

    /// Loads and canonicalizes the simulated Device Key material for `slot_id`.
    ///
    /// # Arguments
    /// * `slot_id` - Unlock slot UUID.
    ///
    /// # Returns
    /// `Ok(Zeroizing<String>)` containing the canonical ASCII Device Key, or
    /// `VaultError::InvalidKeyfile` if unavailable or not enrolled.
    fn load_slot_key_material(&self, slot_id: &Uuid) -> Result<Zeroizing<String>, VaultError> {
        if !self.is_available() {
            return Err(VaultError::InvalidKeyfile(
                "system keychain is unavailable".into(),
            ));
        }
        let material = self
            .slots
            .lock()
            .map_err(|_| VaultError::Io(std::io::Error::other("simulated keychain lock failed")))?
            .get(slot_id)
            .map(|material| Zeroizing::new(material.as_str().to_owned()))
            .ok_or_else(|| VaultError::InvalidKeyfile("device key is not enrolled".into()))?;
        canonicalize_slot_key_material(&material)
    }

    /// Removes `slot_id` from the simulated slot map and verifies deletion unless
    /// `slot_deletion_allowed == false` injects an error.
    ///
    /// # Arguments
    /// * `slot_id` - Unlock slot UUID to remove.
    ///
    /// # Returns
    /// `Ok(())` when provably absent, or a `VaultError` if deletion is refused or lookup fails.
    fn delete_slot_key(&self, slot_id: &Uuid) -> Result<(), VaultError> {
        if matches!(self.try_has_slot_key(slot_id), Ok(false)) {
            return Ok(());
        }
        if !self.slot_deletion_allowed.load(Ordering::SeqCst) {
            return Err(VaultError::Io(std::io::Error::other(
                "simulated keychain refused deletion",
            )));
        }
        self.slots
            .lock()
            .map_err(|_| VaultError::Io(std::io::Error::other("simulated keychain lock failed")))?
            .remove(slot_id);
        match self.try_has_slot_key(slot_id)? {
            false => Ok(()),
            true => Err(VaultError::InvalidKeyfile(
                "simulated keychain entry survived deletion".into(),
            )),
        }
    }

    /// Validates, stores, and read-back verifies `token` in the simulated relay-token slot.
    ///
    /// # Arguments
    /// * `token` - Sync relay bearer token string.
    ///
    /// # Returns
    /// `Ok(())` once stored and verified, or a `VaultError` if unavailable or invalid.
    fn store_relay_token(&self, token: &str) -> Result<(), VaultError> {
        if !self.is_available() {
            return Err(VaultError::InvalidKeyfile(
                "system keychain is unavailable".into(),
            ));
        }
        let canonical = validate_relay_token(token)?;
        let expected = Zeroizing::new(canonical.as_str().to_owned());
        *self.relay_token.lock().map_err(|_| {
            VaultError::Io(std::io::Error::other("simulated keychain lock failed"))
        })? = Some(canonical);
        verify_stored_relay_token(self, &expected)
    }

    /// Loads the simulated sync relay bearer token from memory.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// `Ok(Zeroizing<String>)` containing the stored bearer token, or `VaultError::InvalidKeyfile`
    /// if unavailable or unset.
    fn load_relay_token(&self) -> Result<Zeroizing<String>, VaultError> {
        if !self.is_available() {
            return Err(VaultError::InvalidKeyfile(
                "system keychain is unavailable".into(),
            ));
        }
        self.relay_token
            .lock()
            .map_err(|_| VaultError::Io(std::io::Error::other("simulated keychain lock failed")))?
            .as_ref()
            .map(|token| Zeroizing::new(token.as_str().to_owned()))
            .ok_or_else(|| VaultError::InvalidKeyfile("relay token is not enrolled".into()))
    }

    /// Clears any stored sync relay bearer token from the simulated keychain.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// `Ok(())` once cleared, or `VaultError::Io` if the mutex is poisoned.
    fn delete_relay_token(&self) -> Result<(), VaultError> {
        *self.relay_token.lock().map_err(|_| {
            VaultError::Io(std::io::Error::other("simulated keychain lock failed"))
        })? = None;
        Ok(())
    }
}
