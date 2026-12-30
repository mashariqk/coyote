// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Cross-platform OS credential persistence for 256-bit Emergency Distress PIN peppers.
//!
//! Platform backends and trust boundaries:
//! - **macOS:** Keychain generic-password item under `DISTRESS_PEPPER_SERVICE` written and queried
//!   via `/usr/bin/security -i` stdin so pepper material never appears in `argv` or environment.
//! - **Windows:** Per-user DPAPI encrypted blob (`distress-<locator_id>.dpapi`) inside
//!   `state_dir/keychain/` bound to `coyote:v1:cnsa2:distress-pepper-dpapi:<locator_id>` entropy.
//! - **Linux:** `org.freedesktop.secrets` Secret Service item managed via `secret-tool` stdin.
//! - **Encoding & Fallback Invariants:** Peppers are encoded as exact 43-character unpadded Base64
//!   so arbitrary binary bytes (NUL, Ctrl-Z, CRLF) round-trip losslessly across OS CLI tools,
//!   every write performs a constant-time read-back check, and a private `0600` file fallback
//!   (`distress-<locator_id>.bin`) inside `state_dir/keychain/` is used strictly when no active OS
//!   keychain backend is available (`is_available() == false`).

use std::path::{Path, PathBuf};

use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use coyote_vault_core::VaultError;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

#[cfg(any(target_os = "macos", target_os = "linux"))]
use super::{BROWSER_PAIRING_SERVICE, DISTRESS_PEPPER_SERVICE, EMERGENCY_CEREMONY_SERVICE};
use super::{KeychainProvider, SystemKeychainProvider, keychain_directory};

/// Derives a deterministic 32-character lowercase hexadecimal OS keychain `account` identifier
/// from the ancestor-resolved `state_dir` path so independent `--state-dir` roots never overwrite
/// or delete each other's in-progress emergency recovery ceremony keys.
///
/// # Arguments
/// * `state_dir` - Daemon private state root directory.
///
/// # Returns
/// 32-character lowercase hexadecimal `SHA-384` prefix bound to `state_dir`.
fn ceremony_account_id(state_dir: &Path) -> String {
    use sha2::{Digest, Sha384};

    let resolved = crate::profiles::resolve_with_existing_ancestor(state_dir)
        .unwrap_or_else(|_| state_dir.to_path_buf());
    let mut hasher = Sha384::new();
    hasher.update(b"coyote:v1:cnsa2:emergency-ceremony-state-dir:");
    hasher.update(resolved.to_string_lossy().as_bytes());
    let digest = hasher.finalize();
    let mut prefix = [0u8; 16];
    if let Some(src) = digest.get(..16) {
        prefix.copy_from_slice(src);
    }
    coyote_vault_core::sync::hex_lower(&prefix)
}

/// Derives a deterministic 32-character lowercase hexadecimal OS keychain `account` identifier
/// from the ancestor-resolved `state_dir` path so independent `--state-dir` roots never overwrite
/// or delete each other's browser extension pairing registry keys.
///
/// # Arguments
/// * `state_dir` - Daemon private state root directory.
///
/// # Returns
/// 32-character lowercase hexadecimal `SHA-384` prefix bound to `state_dir`.
fn browser_pairing_account_id(state_dir: &Path) -> String {
    use sha2::{Digest, Sha384};

    let resolved = crate::profiles::resolve_with_existing_ancestor(state_dir)
        .unwrap_or_else(|_| state_dir.to_path_buf());
    let mut hasher = Sha384::new();
    hasher.update(b"coyote:v1:cnsa2:browser-pairing-state-dir:");
    hasher.update(resolved.to_string_lossy().as_bytes());
    let digest = hasher.finalize();
    let mut prefix = [0u8; 16];
    if let Some(src) = digest.get(..16) {
        prefix.copy_from_slice(src);
    }
    coyote_vault_core::sync::hex_lower(&prefix)
}

/// Exact ASCII byte length of a 32-byte Distress PIN pepper encoded with unpadded standard Base64.
const ENCODED_DISTRESS_PEPPER_LEN: usize = 43;

/// Encodes a 32-byte binary Distress PIN pepper into a zeroizing 43-character unpadded Base64
/// ASCII string suitable for OS keychain CLIs and DPAPI text pipes.
///
/// # Arguments
/// * `pepper` - Raw 256-bit (`[u8; 32]`) Distress PIN pepper bytes.
///
/// # Returns
/// A `Zeroizing<String>` of length `ENCODED_DISTRESS_PEPPER_LEN` (`43`).
pub(crate) fn encode_distress_pepper(pepper: &[u8; 32]) -> Zeroizing<String> {
    Zeroizing::new(STANDARD_NO_PAD.encode(pepper))
}

/// Decodes an unpadded 43-character Base64 ASCII slice (ignoring leading/trailing ASCII whitespace)
/// back into a zeroizing 32-byte Distress PIN pepper.
///
/// # Arguments
/// * `raw` - Raw byte slice read from an OS keychain command or DPAPI decryption output.
///
/// # Returns
/// `Ok(Zeroizing<[u8; 32]>)` containing the decoded 256-bit pepper, or
/// `VaultError::InvalidKeyfile` if the trimmed length is not `43` or Base64 decoding fails.
pub(crate) fn decode_distress_pepper(raw: &[u8]) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    let trimmed = raw.trim_ascii();
    if trimmed.len() != ENCODED_DISTRESS_PEPPER_LEN {
        return Err(VaultError::InvalidKeyfile(
            "invalid distress pepper payload length".into(),
        ));
    }
    let decoded = Zeroizing::new(
        STANDARD_NO_PAD
            .decode(trimmed)
            .map_err(|_| VaultError::InvalidKeyfile("invalid distress pepper encoding".into()))?,
    );
    let bytes: [u8; 32] = decoded
        .as_slice()
        .try_into()
        .map_err(|_| VaultError::InvalidKeyfile("invalid distress pepper size".into()))?;
    Ok(Zeroizing::new(bytes))
}

/// Validates that `locator_id` is an exact 32-character lowercase hexadecimal string (16 bytes)
/// preventing path traversal or malformed keychain account identifiers.
///
/// # Arguments
/// * `locator_id` - Candidate HMAC-SHA384 Distress enrollment locator hex string.
///
/// # Returns
/// `Ok(())` when `locator_id` is valid 32-character lowercase hex, or `VaultError::Crypto`
/// otherwise.
fn validate_locator(locator_id: &str) -> Result<(), VaultError> {
    if locator_id.len() != 32
        || locator_id
            .bytes()
            .any(|byte| !byte.is_ascii_lowercase() && !byte.is_ascii_digit())
    {
        return Err(VaultError::Crypto("invalid distress locator"));
    }
    let _ = coyote_vault_core::sync::parse_hex_array::<16>(locator_id)?;
    Ok(())
}

/// Resolves the validated private file fallback path `state_dir/keychain/distress-<locator_id>.bin`
/// used only when no OS keychain service is available.
///
/// # Arguments
/// * `state_dir` - Daemon private state root directory.
/// * `locator_id` - 32-character lowercase hex Distress enrollment locator.
///
/// # Returns
/// `Ok(PathBuf)` pointing to the fallback `.bin` file, or `VaultError::Crypto` if `locator_id` is
/// invalid.
fn fallback_path(state_dir: &Path, locator_id: &str) -> Result<PathBuf, VaultError> {
    validate_locator(locator_id)?;
    Ok(keychain_directory(state_dir).join(format!("distress-{locator_id}.bin")))
}

/// Atomically writes a raw 32-byte Distress PIN pepper to a `0600` private fallback file under
/// `state_dir/keychain/` when no active OS keychain is available, zero-wiping the temporary staging
/// file on error.
///
/// # Arguments
/// * `state_dir` - Daemon private state root directory.
/// * `locator_id` - 32-character lowercase hex Distress enrollment locator.
/// * `pepper` - Raw 256-bit (`[u8; 32]`) Distress PIN pepper bytes to persist.
///
/// # Returns
/// `Ok(())` once the fallback file is atomically replaced into place, or a `VaultError` if locator
/// validation, symlink checks, directory creation, or atomic file replacement fails.
pub(crate) fn fallback_store(
    state_dir: &Path,
    locator_id: &str,
    pepper: &[u8; 32],
) -> Result<(), VaultError> {
    let destination = fallback_path(state_dir, locator_id)?;
    let directory = destination
        .parent()
        .ok_or(VaultError::Crypto("invalid distress fallback directory"))?;
    super::super::biometrics::create_private_directory(directory)?;
    if destination
        .symlink_metadata()
        .is_ok_and(|meta| meta.file_type().is_symlink() || !meta.is_file())
    {
        return Err(VaultError::Crypto("invalid distress fallback path"));
    }
    let temporary = directory.join(format!(".distress-{}.tmp", uuid::Uuid::new_v4()));
    let outcome = (|| {
        crate::ipc::write_new_private_file(&temporary, pepper)?;
        crate::atomic_fs::replace_file(&temporary, &destination)?;
        Ok(())
    })();
    if outcome.is_err() {
        let _ = super::super::biometrics::zero_wipe_and_remove_file(&temporary);
    }
    outcome
}

/// Loads a 32-byte Distress PIN pepper from the private `0600` fallback file under
/// `state_dir/keychain/`, rejecting symlinks, non-regular files, or unexpected byte lengths.
///
/// # Arguments
/// * `state_dir` - Daemon private state root directory.
/// * `locator_id` - 32-character lowercase hex Distress enrollment locator.
///
/// # Returns
/// `Ok(Zeroizing<[u8; 32]>)` containing the 32-byte pepper, or `VaultError::Io` /
/// `VaultError::AuthenticationFailed` if the file is missing, symlinked, or malformed.
pub(crate) fn fallback_load(
    state_dir: &Path,
    locator_id: &str,
) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    let path = fallback_path(state_dir, locator_id)?;
    let metadata = std::fs::symlink_metadata(&path)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() || metadata.len() != 32 {
        return Err(VaultError::AuthenticationFailed);
    }
    let bytes = Zeroizing::new(std::fs::read(path)?);
    let pepper =
        <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| VaultError::AuthenticationFailed)?;
    Ok(Zeroizing::new(pepper))
}

/// Zero-wipes and removes the private fallback pepper file for `locator_id` under
/// `state_dir/keychain/`, treating an already-absent file as `Ok(())`.
///
/// # Arguments
/// * `state_dir` - Daemon private state root directory.
/// * `locator_id` - 32-character lowercase hex Distress enrollment locator.
///
/// # Returns
/// `Ok(())` when the fallback file is wiped and unlinked (or already absent), or a `VaultError` if
/// locator validation or deletion fails.
pub(crate) fn fallback_delete(state_dir: &Path, locator_id: &str) -> Result<(), VaultError> {
    match super::super::biometrics::zero_wipe_and_remove_file(&fallback_path(
        state_dir, locator_id,
    )?) {
        Err(VaultError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

/// Stores `pepper` in the active platform OS credential backend (or the private `0600` fallback
/// when `provider.is_available()` is `false`) and verifies constant-time read-back equality.
///
/// # Arguments
/// * `provider` - Concrete `SystemKeychainProvider` owning `state_dir` and availability state.
/// * `locator_id` - 32-character lowercase hex Distress enrollment locator.
/// * `pepper` - Raw 256-bit (`[u8; 32]`) Distress PIN pepper bytes.
///
/// # Returns
/// `Ok(())` once `pepper` is persisted and read-back verified in constant time, or a `VaultError`
/// if storage, load, or constant-time comparison fails.
pub(super) fn store_system(
    provider: &SystemKeychainProvider,
    locator_id: &str,
    pepper: &[u8; 32],
) -> Result<(), VaultError> {
    validate_locator(locator_id)?;
    if provider.is_available() {
        platform::store(provider, locator_id, pepper)?;
    } else {
        fallback_store(&provider.state_dir, locator_id, pepper)?;
    }
    let read_back = if provider.is_available() {
        platform::load(provider, locator_id)?
    } else {
        fallback_load(&provider.state_dir, locator_id)?
    };
    if !bool::from(read_back.as_slice().ct_eq(pepper)) {
        return Err(VaultError::Crypto("distress pepper read-back failed"));
    }
    Ok(())
}

/// Loads the 32-byte Distress PIN pepper for `locator_id` from `SystemKeychainProvider`, probing
/// the primary OS backend first when available and falling back cleanly across headless sessions.
///
/// # Arguments
/// * `provider` - Concrete `SystemKeychainProvider` owning `state_dir` and availability state.
/// * `locator_id` - 32-character lowercase hex Distress enrollment locator.
///
/// # Returns
/// `Ok(Zeroizing<[u8; 32]>)` containing the loaded pepper, or a `VaultError` if neither the OS
/// backend nor the fallback store contains a valid 32-byte entry.
pub(super) fn load_system(
    provider: &SystemKeychainProvider,
    locator_id: &str,
) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    validate_locator(locator_id)?;
    if provider.is_available() {
        platform::load(provider, locator_id)
            .or_else(|_| fallback_load(&provider.state_dir, locator_id))
    } else {
        fallback_load(&provider.state_dir, locator_id)
            .or_else(|_| platform::load(provider, locator_id))
    }
}

/// Deletes the Distress PIN pepper for `locator_id` from the active OS credential backend or the
/// private file fallback when the OS keychain is unavailable.
///
/// # Arguments
/// * `provider` - Concrete `SystemKeychainProvider` owning `state_dir` and availability state.
/// * `locator_id` - 32-character lowercase hex Distress enrollment locator.
///
/// # Returns
/// `Ok(())` when the pepper entry is removed or already absent, or a `VaultError` if deletion
/// fails.
pub(super) fn delete_system(
    provider: &SystemKeychainProvider,
    locator_id: &str,
) -> Result<(), VaultError> {
    validate_locator(locator_id)?;
    if provider.is_available() {
        platform::delete(provider, locator_id)
    } else {
        fallback_delete(&provider.state_dir, locator_id)
    }
}

/// Resolves the private `0600` file fallback path `state_dir/keychain/emergency-ceremony-v1.bin`
/// used strictly when no OS keychain backend is available.
///
/// # Arguments
/// * `state_dir` - Daemon private state root directory.
///
/// # Returns
/// `PathBuf` pointing to `state_dir/keychain/emergency-ceremony-v1.bin`.
pub(crate) fn ceremony_fallback_path(state_dir: &Path) -> PathBuf {
    keychain_directory(state_dir).join("emergency-ceremony-v1.bin")
}

/// Atomically writes a 32-byte emergency ceremony key to `state_dir/keychain/emergency-ceremony-v1.bin`
/// (`0600`) when no active OS keychain is available, zero-wiping temporary staging files on error.
///
/// # Arguments
/// * `state_dir` - Daemon private state root directory.
/// * `key` - Raw 32-byte emergency ceremony key to persist.
///
/// # Returns
/// `Ok(())` once atomically replaced into place, or a `VaultError` on symlink or I/O failure.
pub(crate) fn ceremony_fallback_store(state_dir: &Path, key: &[u8; 32]) -> Result<(), VaultError> {
    let destination = ceremony_fallback_path(state_dir);
    let directory = destination
        .parent()
        .ok_or(VaultError::Crypto("invalid ceremony fallback directory"))?;
    super::super::biometrics::create_private_directory(directory)?;
    if destination
        .symlink_metadata()
        .is_ok_and(|meta| meta.file_type().is_symlink() || !meta.is_file())
    {
        return Err(VaultError::Crypto("invalid ceremony fallback path"));
    }
    let temporary = directory.join(format!(".ceremony-key-{}.tmp", uuid::Uuid::new_v4()));
    let outcome = (|| {
        crate::ipc::write_new_private_file(&temporary, key)?;
        crate::atomic_fs::replace_file(&temporary, &destination)?;
        Ok(())
    })();
    if outcome.is_err() {
        let _ = super::super::biometrics::zero_wipe_and_remove_file(&temporary);
    }
    outcome
}

/// Loads a 32-byte emergency ceremony key from `state_dir/keychain/emergency-ceremony-v1.bin`,
/// rejecting symlinks, non-regular files, or unexpected lengths.
///
/// # Arguments
/// * `state_dir` - Daemon private state root directory.
///
/// # Returns
/// `Ok(Zeroizing<[u8; 32]>)` containing the 32-byte key, or `VaultError::Io` / `VaultError::AuthenticationFailed`.
pub(crate) fn ceremony_fallback_load(state_dir: &Path) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    let path = ceremony_fallback_path(state_dir);
    let metadata = std::fs::symlink_metadata(&path)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() || metadata.len() != 32 {
        return Err(VaultError::AuthenticationFailed);
    }
    let bytes = Zeroizing::new(std::fs::read(path)?);
    if bytes.len() != 32 {
        return Err(VaultError::AuthenticationFailed);
    }
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(bytes.as_slice());
    Ok(key)
}

/// Zero-wipes and deletes `state_dir/keychain/emergency-ceremony-v1.bin`, treating `NotFound` as `Ok(())`.
///
/// # Arguments
/// * `state_dir` - Daemon private state root directory.
///
/// # Returns
/// `Ok(())` when wiped and removed (or already absent), or a `VaultError` on removal failure.
pub(crate) fn ceremony_fallback_delete(state_dir: &Path) -> Result<(), VaultError> {
    match super::super::biometrics::zero_wipe_and_remove_file(&ceremony_fallback_path(state_dir)) {
        Err(VaultError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

/// Stores the 32-byte emergency ceremony key via `SystemKeychainProvider` (or the private `0600`
/// fallback strictly when `!provider.is_available()`) and verifies constant-time read-back.
///
/// # Arguments
/// * `provider` - Concrete `SystemKeychainProvider` owning `state_dir` and availability state.
/// * `key` - Raw 32-byte emergency ceremony key bytes.
///
/// # Returns
/// `Ok(())` once persisted and read-back verified, or a `VaultError` on failure.
pub(super) fn store_ceremony_system(
    provider: &SystemKeychainProvider,
    key: &[u8; 32],
) -> Result<(), VaultError> {
    if provider.is_available() {
        platform::store_ceremony(provider, key)?;
    } else {
        ceremony_fallback_store(&provider.state_dir, key)?;
    }
    let read_back = if provider.is_available() {
        platform::load_ceremony(provider)?
    } else {
        ceremony_fallback_load(&provider.state_dir)?
    };
    if !bool::from(read_back.as_slice().ct_eq(key)) {
        return Err(VaultError::Crypto(
            "emergency ceremony key read-back failed",
        ));
    }
    Ok(())
}

/// Loads the 32-byte emergency ceremony key from `SystemKeychainProvider` or its headless fallback.
///
/// # Arguments
/// * `provider` - Concrete `SystemKeychainProvider` owning `state_dir` and availability state.
///
/// # Returns
/// `Ok(Zeroizing<[u8; 32]>)` containing the loaded key, or a `VaultError` if absent or invalid.
pub(super) fn load_ceremony_system(
    provider: &SystemKeychainProvider,
) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    if provider.is_available() {
        platform::load_ceremony(provider).or_else(|_| ceremony_fallback_load(&provider.state_dir))
    } else {
        ceremony_fallback_load(&provider.state_dir).or_else(|_| platform::load_ceremony(provider))
    }
}

/// Deletes the 32-byte emergency ceremony key from both the active OS credential backend and any
/// private `0600` fallback file under `state_dir/keychain/`.
///
/// # Arguments
/// * `provider` - `SystemKeychainProvider` owning `state_dir` and availability state.
///
/// # Returns
/// `Ok(())` when removed or already absent, or a `VaultError` if deletion fails.
pub(super) fn delete_ceremony_system(provider: &SystemKeychainProvider) -> Result<(), VaultError> {
    let primary_res = if provider.is_available() {
        platform::delete_ceremony(provider)
    } else {
        Ok(())
    };
    let fallback_res = ceremony_fallback_delete(&provider.state_dir);
    primary_res?;
    fallback_res
}

/// Resolves the private `0600` file fallback path `state_dir/keychain/browser-pairing-v1.bin`
/// used strictly when no OS keychain backend is available.
///
/// # Arguments
/// * `state_dir` - Daemon private state root directory.
///
/// # Returns
/// `PathBuf` pointing to `state_dir/keychain/browser-pairing-v1.bin`.
pub(crate) fn browser_pairing_fallback_path(state_dir: &Path) -> PathBuf {
    keychain_directory(state_dir).join("browser-pairing-v1.bin")
}

/// Atomically writes a 32-byte browser pairing registry key to `state_dir/keychain/browser-pairing-v1.bin`
/// (`0600`) when no active OS keychain is available, zero-wiping temporary staging files on error.
///
/// # Arguments
/// * `state_dir` - Daemon private state root directory.
/// * `key` - Raw 32-byte browser pairing registry key to persist.
///
/// # Returns
/// `Ok(())` once atomically replaced into place, or a `VaultError` on symlink or I/O failure.
pub(crate) fn browser_pairing_fallback_store(
    state_dir: &Path,
    key: &[u8; 32],
) -> Result<(), VaultError> {
    let destination = browser_pairing_fallback_path(state_dir);
    let directory = destination.parent().ok_or(VaultError::Crypto(
        "invalid browser pairing fallback directory",
    ))?;
    super::super::biometrics::create_private_directory(directory)?;
    if destination
        .symlink_metadata()
        .is_ok_and(|meta| meta.file_type().is_symlink() || !meta.is_file())
    {
        return Err(VaultError::Crypto("invalid browser pairing fallback path"));
    }
    let temporary = directory.join(format!(".browser-pairing-key-{}.tmp", uuid::Uuid::new_v4()));
    let outcome = (|| {
        crate::ipc::write_new_private_file(&temporary, key)?;
        crate::atomic_fs::replace_file(&temporary, &destination)?;
        Ok(())
    })();
    if outcome.is_err() {
        let _ = super::super::biometrics::zero_wipe_and_remove_file(&temporary);
    }
    outcome
}

/// Loads a 32-byte browser pairing registry key from `state_dir/keychain/browser-pairing-v1.bin`,
/// rejecting symlinks, non-regular files, or unexpected lengths.
///
/// # Arguments
/// * `state_dir` - Daemon private state root directory.
///
/// # Returns
/// `Ok(Zeroizing<[u8; 32]>)` containing the 32-byte key, or `VaultError::Io` / `VaultError::AuthenticationFailed`.
pub(crate) fn browser_pairing_fallback_load(
    state_dir: &Path,
) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    let path = browser_pairing_fallback_path(state_dir);
    let metadata = std::fs::symlink_metadata(&path)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() || metadata.len() != 32 {
        return Err(VaultError::AuthenticationFailed);
    }
    let bytes = Zeroizing::new(std::fs::read(path)?);
    if bytes.len() != 32 {
        return Err(VaultError::AuthenticationFailed);
    }
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(bytes.as_slice());
    Ok(key)
}

/// Zero-wipes and deletes `state_dir/keychain/browser-pairing-v1.bin`, treating `NotFound` as `Ok(())`.
///
/// # Arguments
/// * `state_dir` - Daemon private state root directory.
///
/// # Returns
/// `Ok(())` when wiped and removed (or already absent), or a `VaultError` on removal failure.
pub(crate) fn browser_pairing_fallback_delete(state_dir: &Path) -> Result<(), VaultError> {
    match super::super::biometrics::zero_wipe_and_remove_file(&browser_pairing_fallback_path(
        state_dir,
    )) {
        Err(VaultError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

/// Stores the 32-byte browser pairing registry key via `SystemKeychainProvider` (or the private
/// `0600` fallback strictly when `!provider.is_available()`) and verifies constant-time read-back.
///
/// # Arguments
/// * `provider` - Concrete `SystemKeychainProvider` owning `state_dir` and availability state.
/// * `key` - Raw 32-byte browser pairing registry key bytes.
///
/// # Returns
/// `Ok(())` once persisted and read-back verified, or a `VaultError` on failure.
pub(super) fn store_browser_pairing_system(
    provider: &SystemKeychainProvider,
    key: &[u8; 32],
) -> Result<(), VaultError> {
    if provider.is_available() {
        platform::store_browser_pairing(provider, key)?;
    } else {
        browser_pairing_fallback_store(&provider.state_dir, key)?;
    }
    let read_back = if provider.is_available() {
        platform::load_browser_pairing(provider)?
    } else {
        browser_pairing_fallback_load(&provider.state_dir)?
    };
    if !bool::from(read_back.as_slice().ct_eq(key)) {
        return Err(VaultError::Crypto("browser pairing key read-back failed"));
    }
    Ok(())
}

/// Loads the 32-byte browser pairing registry key from `SystemKeychainProvider` or its headless fallback.
///
/// # Arguments
/// * `provider` - Concrete `SystemKeychainProvider` owning `state_dir` and availability state.
///
/// # Returns
/// `Ok(Zeroizing<[u8; 32]>)` containing the loaded key, or a `VaultError` if absent or invalid.
pub(super) fn load_browser_pairing_system(
    provider: &SystemKeychainProvider,
) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    if provider.is_available() {
        platform::load_browser_pairing(provider)
            .or_else(|_| browser_pairing_fallback_load(&provider.state_dir))
    } else {
        browser_pairing_fallback_load(&provider.state_dir)
            .or_else(|_| platform::load_browser_pairing(provider))
    }
}

/// Deletes the 32-byte browser pairing registry key from both the active OS credential backend and
/// any private `0600` fallback file under `state_dir/keychain/`.
///
/// # Arguments
/// * `provider` - `SystemKeychainProvider` owning `state_dir` and availability state.
///
/// # Returns
/// `Ok(())` when removed or already absent, or a `VaultError` if deletion fails.
pub(super) fn delete_browser_pairing_system(
    provider: &SystemKeychainProvider,
) -> Result<(), VaultError> {
    let primary_res = if provider.is_available() {
        platform::delete_browser_pairing(provider)
    } else {
        let _ = platform::delete_browser_pairing(provider);
        Ok(())
    };
    let fallback_res = browser_pairing_fallback_delete(&provider.state_dir);
    primary_res?;
    fallback_res
}

/// macOS Keychain backend for Distress PIN peppers via `/usr/bin/security`.
#[cfg(target_os = "macos")]
mod platform {
    use std::process::Command;

    use crate::subprocess::{NON_INTERACTIVE_TIMEOUT, run_command_with_timeout};

    use super::*;

    /// Stores an unpadded Base64 Distress PIN pepper in the macOS Keychain under
    /// `DISTRESS_PEPPER_SERVICE` via `/usr/bin/security -i` interactive `stdin`.
    ///
    /// # Arguments
    /// * `_provider` - `SystemKeychainProvider` handle (unused on macOS).
    /// * `locator_id` - Validated 32-character hex account name for the Keychain item.
    /// * `pepper` - Raw 32-byte Distress PIN pepper to encode and store.
    ///
    /// # Returns
    /// `Ok(())` when `security add-generic-password -U` succeeds, or a `VaultError` on timeout or
    /// Keychain refusal.
    pub fn store(
        _provider: &SystemKeychainProvider,
        locator_id: &str,
        pepper: &[u8; 32],
    ) -> Result<(), VaultError> {
        let encoded = encode_distress_pepper(pepper);
        let command = Zeroizing::new(format!(
            "add-generic-password -U -s \"{DISTRESS_PEPPER_SERVICE}\" -a \"{locator_id}\" -l \"Coyote Distress Pepper\" -w \"{}\"\n",
            encoded.as_str()
        ));
        let _ = super::super::command_output(
            Command::new("/usr/bin/security").arg("-i"),
            Some(command.as_bytes()),
        )?;
        Ok(())
    }

    /// Loads and decodes the 32-byte Distress PIN pepper for `locator_id` from the macOS Keychain.
    ///
    /// # Arguments
    /// * `_provider` - `SystemKeychainProvider` handle (unused on macOS).
    /// * `locator_id` - Validated 32-character hex account name for the Keychain item.
    ///
    /// # Returns
    /// `Ok(Zeroizing<[u8; 32]>)` containing the decoded pepper, or a `VaultError` if the item is
    /// missing, inaccessible, or fails Base64 decoding.
    pub fn load(
        _provider: &SystemKeychainProvider,
        locator_id: &str,
    ) -> Result<Zeroizing<[u8; 32]>, VaultError> {
        let output = super::super::command_output(
            Command::new("/usr/bin/security")
                .args(["find-generic-password", "-s", DISTRESS_PEPPER_SERVICE, "-a"])
                .arg(locator_id)
                .arg("-w"),
            None,
        )?;
        decode_distress_pepper(output.as_slice())
    }

    /// Deletes the Distress PIN pepper item for `locator_id` from the macOS Keychain, treating
    /// `errSecItemNotFound` (`44`) as idempotent success.
    ///
    /// # Arguments
    /// * `_provider` - `SystemKeychainProvider` handle (unused on macOS).
    /// * `locator_id` - Validated 32-character hex account name for the Keychain item.
    ///
    /// # Returns
    /// `Ok(())` when the Keychain item is removed or already absent (`44`), or a `VaultError` if
    /// lookup or deletion fails.
    pub fn delete(_provider: &SystemKeychainProvider, locator_id: &str) -> Result<(), VaultError> {
        let mut find_cmd = Command::new("/usr/bin/security");
        find_cmd
            .args(["find-generic-password", "-s", DISTRESS_PEPPER_SERVICE, "-a"])
            .arg(locator_id);
        let find_out = run_command_with_timeout(&mut find_cmd, None, NON_INTERACTIVE_TIMEOUT)
            .map_err(VaultError::Io)?;
        if find_out.status.success() {
            let _ = super::super::command_output(
                Command::new("/usr/bin/security")
                    .args([
                        "delete-generic-password",
                        "-s",
                        DISTRESS_PEPPER_SERVICE,
                        "-a",
                    ])
                    .arg(locator_id),
                None,
            )?;
            Ok(())
        } else if find_out.status.code() == Some(44) {
            Ok(())
        } else {
            Err(VaultError::InvalidKeyfile(
                "system keychain lookup failed".into(),
            ))
        }
    }

    /// Stores the unpadded Base64 emergency ceremony key in the macOS Keychain under
    /// `EMERGENCY_CEREMONY_SERVICE` scoped to `provider.state_dir` via `/usr/bin/security -i` `stdin`.
    ///
    /// # Arguments
    /// * `provider` - `SystemKeychainProvider` owning `state_dir`.
    /// * `key` - Raw 32-byte emergency ceremony key bytes.
    ///
    /// # Returns
    /// `Ok(())` when `security add-generic-password -U` succeeds, or a `VaultError` otherwise.
    pub fn store_ceremony(
        provider: &SystemKeychainProvider,
        key: &[u8; 32],
    ) -> Result<(), VaultError> {
        let account = ceremony_account_id(&provider.state_dir);
        let encoded = encode_distress_pepper(key);
        let command = Zeroizing::new(format!(
            "add-generic-password -U -s \"{EMERGENCY_CEREMONY_SERVICE}\" -a \"{account}\" -l \"Coyote Emergency Ceremony Key\" -w \"{}\"\n",
            encoded.as_str()
        ));
        let _ = super::super::command_output(
            Command::new("/usr/bin/security").arg("-i"),
            Some(command.as_bytes()),
        )?;
        Ok(())
    }

    /// Loads and decodes the 32-byte emergency ceremony key from the macOS Keychain.
    ///
    /// # Arguments
    /// * `provider` - `SystemKeychainProvider` owning `state_dir`.
    ///
    /// # Returns
    /// `Ok(Zeroizing<[u8; 32]>)` containing the decoded ceremony key, or a `VaultError` on failure.
    pub fn load_ceremony(
        provider: &SystemKeychainProvider,
    ) -> Result<Zeroizing<[u8; 32]>, VaultError> {
        let account = ceremony_account_id(&provider.state_dir);
        let output = super::super::command_output(
            Command::new("/usr/bin/security")
                .args([
                    "find-generic-password",
                    "-s",
                    EMERGENCY_CEREMONY_SERVICE,
                    "-a",
                ])
                .arg(&account)
                .arg("-w"),
            None,
        )?;
        decode_distress_pepper(output.as_slice())
    }

    /// Deletes the emergency ceremony key item from the macOS Keychain, treating `44` as `Ok(())`.
    ///
    /// # Arguments
    /// * `provider` - `SystemKeychainProvider` owning `state_dir`.
    ///
    /// # Returns
    /// `Ok(())` when removed or already absent (`44`), or a `VaultError` on failure.
    pub fn delete_ceremony(provider: &SystemKeychainProvider) -> Result<(), VaultError> {
        let account = ceremony_account_id(&provider.state_dir);
        let mut find_cmd = Command::new("/usr/bin/security");
        find_cmd
            .args([
                "find-generic-password",
                "-s",
                EMERGENCY_CEREMONY_SERVICE,
                "-a",
            ])
            .arg(&account);
        let find_out = run_command_with_timeout(&mut find_cmd, None, NON_INTERACTIVE_TIMEOUT)
            .map_err(VaultError::Io)?;
        if find_out.status.success() {
            let _ = super::super::command_output(
                Command::new("/usr/bin/security")
                    .args([
                        "delete-generic-password",
                        "-s",
                        EMERGENCY_CEREMONY_SERVICE,
                        "-a",
                    ])
                    .arg(&account),
                None,
            )?;
            Ok(())
        } else if find_out.status.code() == Some(44) {
            Ok(())
        } else {
            Err(VaultError::InvalidKeyfile(
                "system keychain lookup failed".into(),
            ))
        }
    }

    /// Stores the unpadded Base64 browser pairing registry key in the macOS Keychain under
    /// `BROWSER_PAIRING_SERVICE` scoped to `provider.state_dir` via `/usr/bin/security -i` `stdin`.
    ///
    /// # Arguments
    /// * `provider` - `SystemKeychainProvider` owning `state_dir`.
    /// * `key` - Raw 32-byte browser pairing registry key bytes.
    ///
    /// # Returns
    /// `Ok(())` when `security add-generic-password -U` succeeds, or a `VaultError` otherwise.
    pub fn store_browser_pairing(
        provider: &SystemKeychainProvider,
        key: &[u8; 32],
    ) -> Result<(), VaultError> {
        let account = browser_pairing_account_id(&provider.state_dir);
        let encoded = encode_distress_pepper(key);
        let command = Zeroizing::new(format!(
            "add-generic-password -U -s \"{BROWSER_PAIRING_SERVICE}\" -a \"{account}\" -l \"Coyote Browser Pairing Key\" -w \"{}\"\n",
            encoded.as_str()
        ));
        let _ = super::super::command_output(
            Command::new("/usr/bin/security").arg("-i"),
            Some(command.as_bytes()),
        )?;
        Ok(())
    }

    /// Loads and decodes the 32-byte browser pairing registry key from the macOS Keychain.
    ///
    /// # Arguments
    /// * `provider` - `SystemKeychainProvider` owning `state_dir`.
    ///
    /// # Returns
    /// `Ok(Zeroizing<[u8; 32]>)` containing the decoded key, or a `VaultError` on failure.
    pub fn load_browser_pairing(
        provider: &SystemKeychainProvider,
    ) -> Result<Zeroizing<[u8; 32]>, VaultError> {
        let account = browser_pairing_account_id(&provider.state_dir);
        let output = super::super::command_output(
            Command::new("/usr/bin/security")
                .args(["find-generic-password", "-s", BROWSER_PAIRING_SERVICE, "-a"])
                .arg(&account)
                .arg("-w"),
            None,
        )?;
        decode_distress_pepper(output.as_slice())
    }

    /// Deletes the browser pairing registry key item from the macOS Keychain, treating `44` as `Ok(())`.
    ///
    /// # Arguments
    /// * `provider` - `SystemKeychainProvider` owning `state_dir`.
    ///
    /// # Returns
    /// `Ok(())` when removed or already absent (`44`), or a `VaultError` on failure.
    pub fn delete_browser_pairing(provider: &SystemKeychainProvider) -> Result<(), VaultError> {
        let account = browser_pairing_account_id(&provider.state_dir);
        let mut find_cmd = Command::new("/usr/bin/security");
        find_cmd
            .args(["find-generic-password", "-s", BROWSER_PAIRING_SERVICE, "-a"])
            .arg(&account);
        let find_out = run_command_with_timeout(&mut find_cmd, None, NON_INTERACTIVE_TIMEOUT)
            .map_err(VaultError::Io)?;
        if find_out.status.success() {
            let _ = super::super::command_output(
                Command::new("/usr/bin/security")
                    .args([
                        "delete-generic-password",
                        "-s",
                        BROWSER_PAIRING_SERVICE,
                        "-a",
                    ])
                    .arg(&account),
                None,
            )?;
            Ok(())
        } else if find_out.status.code() == Some(44) {
            Ok(())
        } else {
            Err(VaultError::InvalidKeyfile(
                "system keychain lookup failed".into(),
            ))
        }
    }
}

/// Windows per-user DPAPI backend for Distress PIN peppers stored under `state_dir/keychain/`.
#[cfg(target_os = "windows")]
mod platform {
    use super::*;

    /// Builds the DPAPI blob file path `state_dir/keychain/distress-<locator_id>.dpapi`.
    ///
    /// # Arguments
    /// * `provider` - `SystemKeychainProvider` owning `state_dir`.
    /// * `locator_id` - Validated 32-character hex Distress enrollment locator.
    ///
    /// # Returns
    /// `PathBuf` pointing to the per-locator `.dpapi` blob file.
    fn path(provider: &SystemKeychainProvider, locator_id: &str) -> PathBuf {
        keychain_directory(&provider.state_dir).join(format!("distress-{locator_id}.dpapi"))
    }

    /// Encrypts the Base64-encoded Distress PIN pepper under Windows `CurrentUser` DPAPI with
    /// domain-separated locator entropy and atomically writes the `.dpapi` file.
    ///
    /// # Arguments
    /// * `provider` - `SystemKeychainProvider` owning `state_dir`.
    /// * `locator_id` - Validated 32-character hex Distress enrollment locator.
    /// * `pepper` - Raw 32-byte Distress PIN pepper to protect and persist.
    ///
    /// # Returns
    /// `Ok(())` once the DPAPI ciphertext is atomically moved into place, or a `VaultError` if
    /// directory setup, DPAPI protection, or atomic replacement fails.
    pub fn store(
        provider: &SystemKeychainProvider,
        locator_id: &str,
        pepper: &[u8; 32],
    ) -> Result<(), VaultError> {
        let directory = keychain_directory(&provider.state_dir);
        super::super::create_private_directory(&directory)?;
        let encoded = encode_distress_pepper(pepper);
        let entropy = format!("coyote:v1:cnsa2:distress-pepper-dpapi:{locator_id}");
        let protected = super::super::dpapi_protect(encoded.as_bytes(), &entropy)?;
        let destination = path(provider, locator_id);
        if destination
            .symlink_metadata()
            .is_ok_and(|meta| meta.file_type().is_symlink() || !meta.is_file())
        {
            return Err(VaultError::InvalidKeyfile(
                "distress pepper blob path must not be a symlink".into(),
            ));
        }
        let temporary = directory.join(format!(".distress-{}.tmp", uuid::Uuid::new_v4()));
        crate::ipc::write_new_private_file(&temporary, &protected)?;
        if let Err(error) = crate::atomic_fs::replace_file(&temporary, &destination) {
            let _ = super::super::zero_wipe_and_remove_file(&temporary);
            return Err(VaultError::Io(error));
        }
        Ok(())
    }

    /// Reads and unprotects the Windows `CurrentUser` DPAPI blob for `locator_id` back into a
    /// zeroizing 32-byte Distress PIN pepper.
    ///
    /// # Arguments
    /// * `provider` - `SystemKeychainProvider` owning `state_dir`.
    /// * `locator_id` - Validated 32-character hex Distress enrollment locator.
    ///
    /// # Returns
    /// `Ok(Zeroizing<[u8; 32]>)` containing the unprotected pepper, or a `VaultError` if the blob
    /// is missing, DPAPI decryption fails, or the decoded payload is malformed.
    pub fn load(
        provider: &SystemKeychainProvider,
        locator_id: &str,
    ) -> Result<Zeroizing<[u8; 32]>, VaultError> {
        let encrypted = super::super::read_bounded_dpapi_blob(&path(provider, locator_id))?;
        let entropy = format!("coyote:v1:cnsa2:distress-pepper-dpapi:{locator_id}");
        let plaintext = super::super::dpapi_unprotect(&encrypted, &entropy)?;
        decode_distress_pepper(plaintext.as_slice())
    }

    /// Zero-wipes and deletes the Windows DPAPI Distress PIN pepper blob for `locator_id`, treating
    /// `NotFound` as idempotent success.
    ///
    /// # Arguments
    /// * `provider` - `SystemKeychainProvider` owning `state_dir`.
    /// * `locator_id` - Validated 32-character hex Distress enrollment locator.
    ///
    /// # Returns
    /// `Ok(())` when the `.dpapi` file is wiped and unlinked (or already absent), or a
    /// `VaultError` if file removal fails.
    pub fn delete(provider: &SystemKeychainProvider, locator_id: &str) -> Result<(), VaultError> {
        match super::super::zero_wipe_and_remove_file(&path(provider, locator_id)) {
            Err(VaultError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            result => result,
        }
    }

    /// Builds the Windows DPAPI blob path `state_dir/keychain/emergency-ceremony-<account>.dpapi`.
    ///
    /// # Arguments
    /// * `provider` - `SystemKeychainProvider` owning `state_dir`.
    ///
    /// # Returns
    /// `PathBuf` pointing to the `.dpapi` blob file.
    fn ceremony_path(provider: &SystemKeychainProvider) -> PathBuf {
        let account = ceremony_account_id(&provider.state_dir);
        keychain_directory(&provider.state_dir).join(format!("emergency-ceremony-{account}.dpapi"))
    }

    /// Encrypts the Base64-encoded emergency ceremony key under Windows `CurrentUser` DPAPI and
    /// atomically writes the `.dpapi` file.
    ///
    /// # Arguments
    /// * `provider` - `SystemKeychainProvider` owning `state_dir`.
    /// * `key` - Raw 32-byte emergency ceremony key bytes.
    ///
    /// # Returns
    /// `Ok(())` once atomically replaced into place, or a `VaultError` on failure.
    pub fn store_ceremony(
        provider: &SystemKeychainProvider,
        key: &[u8; 32],
    ) -> Result<(), VaultError> {
        let directory = keychain_directory(&provider.state_dir);
        super::super::create_private_directory(&directory)?;
        let account = ceremony_account_id(&provider.state_dir);
        let encoded = encode_distress_pepper(key);
        let entropy = format!("coyote:v1:cnsa2:emergency-ceremony-dpapi:{account}");
        let protected = super::super::dpapi_protect(encoded.as_bytes(), &entropy)?;
        let destination = ceremony_path(provider);
        if destination
            .symlink_metadata()
            .is_ok_and(|meta| meta.file_type().is_symlink() || !meta.is_file())
        {
            return Err(VaultError::InvalidKeyfile(
                "emergency ceremony key blob path must not be a symlink".into(),
            ));
        }
        let temporary = directory.join(format!(".ceremony-dpapi-{}.tmp", uuid::Uuid::new_v4()));
        crate::ipc::write_new_private_file(&temporary, &protected)?;
        if let Err(error) = crate::atomic_fs::replace_file(&temporary, &destination) {
            let _ = super::super::zero_wipe_and_remove_file(&temporary);
            return Err(VaultError::Io(error));
        }
        Ok(())
    }

    /// Reads and unprotects the Windows `CurrentUser` DPAPI blob for the emergency ceremony key.
    ///
    /// # Arguments
    /// * `provider` - `SystemKeychainProvider` owning `state_dir`.
    ///
    /// # Returns
    /// `Ok(Zeroizing<[u8; 32]>)` containing the decoded ceremony key, or a `VaultError` on failure.
    pub fn load_ceremony(
        provider: &SystemKeychainProvider,
    ) -> Result<Zeroizing<[u8; 32]>, VaultError> {
        let account = ceremony_account_id(&provider.state_dir);
        let encrypted = super::super::read_bounded_dpapi_blob(&ceremony_path(provider))?;
        let entropy = format!("coyote:v1:cnsa2:emergency-ceremony-dpapi:{account}");
        let plaintext = super::super::dpapi_unprotect(&encrypted, &entropy)?;
        decode_distress_pepper(plaintext.as_slice())
    }

    /// Zero-wipes and deletes the Windows DPAPI emergency ceremony key blob, treating `NotFound` as `Ok(())`.
    ///
    /// # Arguments
    /// * `provider` - `SystemKeychainProvider` owning `state_dir`.
    ///
    /// # Returns
    /// `Ok(())` when removed or already absent, or a `VaultError` on failure.
    pub fn delete_ceremony(provider: &SystemKeychainProvider) -> Result<(), VaultError> {
        match super::super::zero_wipe_and_remove_file(&ceremony_path(provider)) {
            Err(VaultError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            result => result,
        }
    }

    /// Builds the Windows DPAPI blob path `state_dir/keychain/browser-pairing-<account>.dpapi`.
    ///
    /// # Arguments
    /// * `provider` - `SystemKeychainProvider` owning `state_dir`.
    ///
    /// # Returns
    /// `PathBuf` pointing to the `.dpapi` blob file.
    fn browser_pairing_path(provider: &SystemKeychainProvider) -> PathBuf {
        let account = browser_pairing_account_id(&provider.state_dir);
        keychain_directory(&provider.state_dir).join(format!("browser-pairing-{account}.dpapi"))
    }

    /// Encrypts the Base64-encoded browser pairing registry key under Windows `CurrentUser` DPAPI and
    /// atomically writes the `.dpapi` file.
    ///
    /// # Arguments
    /// * `provider` - `SystemKeychainProvider` owning `state_dir`.
    /// * `key` - Raw 32-byte browser pairing registry key bytes.
    ///
    /// # Returns
    /// `Ok(())` once atomically replaced into place, or a `VaultError` on failure.
    pub fn store_browser_pairing(
        provider: &SystemKeychainProvider,
        key: &[u8; 32],
    ) -> Result<(), VaultError> {
        let directory = keychain_directory(&provider.state_dir);
        super::super::create_private_directory(&directory)?;
        let account = browser_pairing_account_id(&provider.state_dir);
        let encoded = encode_distress_pepper(key);
        let entropy = format!("coyote:v1:cnsa2:browser-pairing-dpapi:{account}");
        let protected = super::super::dpapi_protect(encoded.as_bytes(), &entropy)?;
        let destination = browser_pairing_path(provider);
        if destination
            .symlink_metadata()
            .is_ok_and(|meta| meta.file_type().is_symlink() || !meta.is_file())
        {
            return Err(VaultError::InvalidKeyfile(
                "browser pairing key blob path must not be a symlink".into(),
            ));
        }
        let temporary = directory.join(format!(
            ".browser-pairing-dpapi-{}.tmp",
            uuid::Uuid::new_v4()
        ));
        crate::ipc::write_new_private_file(&temporary, &protected)?;
        if let Err(error) = crate::atomic_fs::replace_file(&temporary, &destination) {
            let _ = super::super::zero_wipe_and_remove_file(&temporary);
            return Err(VaultError::Io(error));
        }
        Ok(())
    }

    /// Reads and unprotects the Windows `CurrentUser` DPAPI blob for the browser pairing registry key.
    ///
    /// # Arguments
    /// * `provider` - `SystemKeychainProvider` owning `state_dir`.
    ///
    /// # Returns
    /// `Ok(Zeroizing<[u8; 32]>)` containing the decoded key, or a `VaultError` on failure.
    pub fn load_browser_pairing(
        provider: &SystemKeychainProvider,
    ) -> Result<Zeroizing<[u8; 32]>, VaultError> {
        let account = browser_pairing_account_id(&provider.state_dir);
        let encrypted = super::super::read_bounded_dpapi_blob(&browser_pairing_path(provider))?;
        let entropy = format!("coyote:v1:cnsa2:browser-pairing-dpapi:{account}");
        let plaintext = super::super::dpapi_unprotect(&encrypted, &entropy)?;
        decode_distress_pepper(plaintext.as_slice())
    }

    /// Zero-wipes and deletes the Windows DPAPI browser pairing registry key blob, treating `NotFound` as `Ok(())`.
    ///
    /// # Arguments
    /// * `provider` - `SystemKeychainProvider` owning `state_dir`.
    ///
    /// # Returns
    /// `Ok(())` when removed or already absent, or a `VaultError` on failure.
    pub fn delete_browser_pairing(provider: &SystemKeychainProvider) -> Result<(), VaultError> {
        match super::super::zero_wipe_and_remove_file(&browser_pairing_path(provider)) {
            Err(VaultError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            result => result,
        }
    }
}

/// Linux Secret Service (`secret-tool`) backend for Distress PIN peppers.
#[cfg(target_os = "linux")]
mod platform {
    use std::process::Command;

    use super::*;

    /// Stores an unpadded Base64 Distress PIN pepper in the Linux Secret Service keyring under
    /// `DISTRESS_PEPPER_SERVICE` via `secret-tool store` `stdin`.
    ///
    /// # Arguments
    /// * `_provider` - `SystemKeychainProvider` handle (unused on Linux).
    /// * `locator_id` - Validated 32-character hex `account` attribute for the keyring item.
    /// * `pepper` - Raw 32-byte Distress PIN pepper to encode and store.
    ///
    /// # Returns
    /// `Ok(())` when `secret-tool store` succeeds, or a `VaultError` if `secret-tool` is missing or
    /// the D-Bus Secret Service operation fails.
    pub fn store(
        _provider: &SystemKeychainProvider,
        locator_id: &str,
        pepper: &[u8; 32],
    ) -> Result<(), VaultError> {
        let encoded = encode_distress_pepper(pepper);
        let _ = super::super::command_output(
            Command::new(super::super::linux_secret_tool_bin()?).args([
                "store",
                "--label=Coyote Distress Pepper",
                "service",
                DISTRESS_PEPPER_SERVICE,
                "account",
                locator_id,
            ]),
            Some(encoded.as_bytes()),
        )?;
        Ok(())
    }

    /// Queries `secret-tool lookup` for `locator_id` and decodes the 32-byte Distress PIN pepper.
    ///
    /// # Arguments
    /// * `_provider` - `SystemKeychainProvider` handle (unused on Linux).
    /// * `locator_id` - Validated 32-character hex `account` attribute for the keyring item.
    ///
    /// # Returns
    /// `Ok(Zeroizing<[u8; 32]>)` containing the decoded pepper, or a `VaultError` if the entry is
    /// absent, `secret-tool` fails, or Base64 decoding rejects the payload.
    pub fn load(
        _provider: &SystemKeychainProvider,
        locator_id: &str,
    ) -> Result<Zeroizing<[u8; 32]>, VaultError> {
        let output = super::super::command_output(
            Command::new(super::super::linux_secret_tool_bin()?).args([
                "lookup",
                "service",
                DISTRESS_PEPPER_SERVICE,
                "account",
                locator_id,
            ]),
            None,
        )?;
        decode_distress_pepper(output.as_slice())
    }

    /// Clears the Distress PIN pepper item for `locator_id` from the Linux Secret Service keyring,
    /// treating a clean empty `lookup` miss as idempotent success.
    ///
    /// # Arguments
    /// * `_provider` - `SystemKeychainProvider` handle (unused on Linux).
    /// * `locator_id` - Validated 32-character hex `account` attribute for the keyring item.
    ///
    /// # Returns
    /// `Ok(())` when the item is cleared or already absent, or a `VaultError` if `secret-tool`
    /// lookup or deletion fails with a keyring error.
    pub fn delete(_provider: &SystemKeychainProvider, locator_id: &str) -> Result<(), VaultError> {
        let bin = super::super::linux_secret_tool_bin()?;
        let mut find_cmd = Command::new(bin);
        find_cmd.args([
            "lookup",
            "service",
            DISTRESS_PEPPER_SERVICE,
            "account",
            locator_id,
        ]);
        let find_out = crate::subprocess::run_command_with_timeout(
            &mut find_cmd,
            None,
            crate::subprocess::NON_INTERACTIVE_TIMEOUT,
        )
        .map_err(VaultError::Io)?;
        if find_out.status.success() || !find_out.stdout.trim_ascii().is_empty() {
            let _ = super::super::command_output(
                Command::new(bin).args([
                    "clear",
                    "service",
                    DISTRESS_PEPPER_SERVICE,
                    "account",
                    locator_id,
                ]),
                None,
            )?;
            Ok(())
        } else if find_out.status.code().is_some() && find_out.stderr.trim_ascii().is_empty() {
            Ok(())
        } else {
            Err(VaultError::InvalidKeyfile(
                "system keychain lookup failed".into(),
            ))
        }
    }

    /// Stores the unpadded Base64 emergency ceremony key in the Linux Secret Service keyring under
    /// `EMERGENCY_CEREMONY_SERVICE` scoped to `provider.state_dir` via `secret-tool store` `stdin`.
    ///
    /// # Arguments
    /// * `provider` - `SystemKeychainProvider` owning `state_dir`.
    /// * `key` - Raw 32-byte emergency ceremony key bytes.
    ///
    /// # Returns
    /// `Ok(())` when `secret-tool store` succeeds, or a `VaultError` on failure.
    pub fn store_ceremony(
        provider: &SystemKeychainProvider,
        key: &[u8; 32],
    ) -> Result<(), VaultError> {
        let account = ceremony_account_id(&provider.state_dir);
        let encoded = encode_distress_pepper(key);
        let _ = super::super::command_output(
            Command::new(super::super::linux_secret_tool_bin()?)
                .args([
                    "store",
                    "--label=Coyote Emergency Ceremony Key",
                    "service",
                    EMERGENCY_CEREMONY_SERVICE,
                    "account",
                ])
                .arg(&account),
            Some(encoded.as_bytes()),
        )?;
        Ok(())
    }

    /// Queries `secret-tool lookup` and decodes the 32-byte emergency ceremony key on Linux.
    ///
    /// # Arguments
    /// * `provider` - `SystemKeychainProvider` owning `state_dir`.
    ///
    /// # Returns
    /// `Ok(Zeroizing<[u8; 32]>)` containing the decoded ceremony key, or a `VaultError` on failure.
    pub fn load_ceremony(
        provider: &SystemKeychainProvider,
    ) -> Result<Zeroizing<[u8; 32]>, VaultError> {
        let account = ceremony_account_id(&provider.state_dir);
        let output = super::super::command_output(
            Command::new(super::super::linux_secret_tool_bin()?)
                .args(["lookup", "service", EMERGENCY_CEREMONY_SERVICE, "account"])
                .arg(&account),
            None,
        )?;
        decode_distress_pepper(output.as_slice())
    }

    /// Clears the emergency ceremony key item from the Linux Secret Service keyring.
    ///
    /// # Arguments
    /// * `provider` - `SystemKeychainProvider` owning `state_dir`.
    ///
    /// # Returns
    /// `Ok(())` when cleared or already absent, or a `VaultError` on failure.
    pub fn delete_ceremony(provider: &SystemKeychainProvider) -> Result<(), VaultError> {
        let account = ceremony_account_id(&provider.state_dir);
        let bin = super::super::linux_secret_tool_bin()?;
        let mut find_cmd = Command::new(bin);
        find_cmd
            .args(["lookup", "service", EMERGENCY_CEREMONY_SERVICE, "account"])
            .arg(&account);
        let find_out = crate::subprocess::run_command_with_timeout(
            &mut find_cmd,
            None,
            crate::subprocess::NON_INTERACTIVE_TIMEOUT,
        )
        .map_err(VaultError::Io)?;
        if find_out.status.success() || !find_out.stdout.trim_ascii().is_empty() {
            let _ = super::super::command_output(
                Command::new(bin)
                    .args(["clear", "service", EMERGENCY_CEREMONY_SERVICE, "account"])
                    .arg(&account),
                None,
            )?;
            Ok(())
        } else if find_out.status.code().is_some() && find_out.stderr.trim_ascii().is_empty() {
            Ok(())
        } else {
            Err(VaultError::InvalidKeyfile(
                "system keychain lookup failed".into(),
            ))
        }
    }

    /// Stores the unpadded Base64 browser pairing registry key in the Linux Secret Service keyring
    /// under `BROWSER_PAIRING_SERVICE` scoped to `provider.state_dir` via `secret-tool store` `stdin`.
    ///
    /// # Arguments
    /// * `provider` - `SystemKeychainProvider` owning `state_dir`.
    /// * `key` - Raw 32-byte browser pairing registry key bytes.
    ///
    /// # Returns
    /// `Ok(())` when `secret-tool store` succeeds, or a `VaultError` on failure.
    pub fn store_browser_pairing(
        provider: &SystemKeychainProvider,
        key: &[u8; 32],
    ) -> Result<(), VaultError> {
        let account = browser_pairing_account_id(&provider.state_dir);
        let encoded = encode_distress_pepper(key);
        let _ = super::super::command_output(
            Command::new(super::super::linux_secret_tool_bin()?)
                .args([
                    "store",
                    "--label=Coyote Browser Pairing Key",
                    "service",
                    BROWSER_PAIRING_SERVICE,
                    "account",
                ])
                .arg(&account),
            Some(encoded.as_bytes()),
        )?;
        Ok(())
    }

    /// Queries `secret-tool lookup` and decodes the 32-byte browser pairing registry key on Linux.
    ///
    /// # Arguments
    /// * `provider` - `SystemKeychainProvider` owning `state_dir`.
    ///
    /// # Returns
    /// `Ok(Zeroizing<[u8; 32]>)` containing the decoded key, or a `VaultError` on failure.
    pub fn load_browser_pairing(
        provider: &SystemKeychainProvider,
    ) -> Result<Zeroizing<[u8; 32]>, VaultError> {
        let account = browser_pairing_account_id(&provider.state_dir);
        let output = super::super::command_output(
            Command::new(super::super::linux_secret_tool_bin()?)
                .args(["lookup", "service", BROWSER_PAIRING_SERVICE, "account"])
                .arg(&account),
            None,
        )?;
        decode_distress_pepper(output.as_slice())
    }

    /// Clears the browser pairing registry key item from the Linux Secret Service keyring.
    ///
    /// # Arguments
    /// * `provider` - `SystemKeychainProvider` owning `state_dir`.
    ///
    /// # Returns
    /// `Ok(())` when cleared or already absent, or a `VaultError` on failure.
    pub fn delete_browser_pairing(provider: &SystemKeychainProvider) -> Result<(), VaultError> {
        let account = browser_pairing_account_id(&provider.state_dir);
        let bin = super::super::linux_secret_tool_bin()?;
        let mut find_cmd = Command::new(bin);
        find_cmd
            .args(["lookup", "service", BROWSER_PAIRING_SERVICE, "account"])
            .arg(&account);
        let find_out = crate::subprocess::run_command_with_timeout(
            &mut find_cmd,
            None,
            crate::subprocess::NON_INTERACTIVE_TIMEOUT,
        )
        .map_err(VaultError::Io)?;
        if find_out.status.success() || !find_out.stdout.trim_ascii().is_empty() {
            let _ = super::super::command_output(
                Command::new(bin)
                    .args(["clear", "service", BROWSER_PAIRING_SERVICE, "account"])
                    .arg(&account),
                None,
            )?;
            Ok(())
        } else if find_out.status.code().is_some() && find_out.stderr.trim_ascii().is_empty() {
            Ok(())
        } else {
            Err(VaultError::InvalidKeyfile(
                "system keychain lookup failed".into(),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{ENCODED_DISTRESS_PEPPER_LEN, decode_distress_pepper, encode_distress_pepper};

    #[test]
    fn distress_pepper_codec_preserves_non_utf8_ctrl_z_nul_and_newlines() {
        let edge_vector: [u8; 32] = [
            0x00, 0x1A, 0x0D, 0x0A, 0x80, 0x81, 0xFE, 0xFF, 0x7F, 0x1B, 0x00, 0xC3, 0x28, 0xA0,
            0xA1, 0xE2, 0x28, 0xA1, 0xF0, 0x28, 0x8C, 0xBC, 0x1A, 0x00, 0x0A, 0x0D, 0x9F, 0xEF,
            0xBF, 0xBD, 0x5C, 0x22,
        ];
        for sample in [[0x00u8; 32], [0xFFu8; 32], edge_vector] {
            let encoded = encode_distress_pepper(&sample);
            assert_eq!(encoded.len(), ENCODED_DISTRESS_PEPPER_LEN);
            assert!(encoded.is_ascii());
            assert!(!encoded.contains('='));
            assert_eq!(*decode_distress_pepper(encoded.as_bytes()).unwrap(), sample);
            let with_crlf = format!("{}\r\n", encoded.as_str());
            assert_eq!(
                *decode_distress_pepper(with_crlf.as_bytes()).unwrap(),
                sample
            );
            let with_lf = format!("  {}\n", encoded.as_str());
            assert_eq!(*decode_distress_pepper(with_lf.as_bytes()).unwrap(), sample);
        }

        // Reject raw 32-byte binary, 44-byte padded Base64, empty strings, and invalid characters.
        assert!(decode_distress_pepper(&edge_vector).is_err());
        let padded = format!("{}=", encode_distress_pepper(&edge_vector).as_str());
        assert_eq!(padded.len(), 44);
        assert!(decode_distress_pepper(padded.as_bytes()).is_err());
        assert!(decode_distress_pepper(b"").is_err());
        assert!(decode_distress_pepper(&[b'*'; ENCODED_DISTRESS_PEPPER_LEN]).is_err());
    }
}
