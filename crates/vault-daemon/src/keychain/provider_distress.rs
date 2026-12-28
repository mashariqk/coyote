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
use super::DISTRESS_PEPPER_SERVICE;
use super::{KeychainProvider, SystemKeychainProvider, keychain_directory};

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
