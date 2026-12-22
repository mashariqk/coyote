// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Cross-platform OS Keychain / DPAPI / Secret Service persistence for 32-byte Distress PIN peppers,
//! falling back to a `0600` file inside `state_dir/keychain/` only when `is_available() == false`.

use std::path::{Path, PathBuf};

#[cfg(target_os = "macos")]
use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use coyote_vault_core::VaultError;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::{
    DISTRESS_PEPPER_SERVICE, KeychainProvider, SystemKeychainProvider, keychain_directory,
};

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

fn fallback_path(state_dir: &Path, locator_id: &str) -> Result<PathBuf, VaultError> {
    validate_locator(locator_id)?;
    Ok(keychain_directory(state_dir).join(format!("distress-{locator_id}.bin")))
}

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
        #[cfg(windows)]
        if destination.exists() {
            std::fs::remove_file(&destination)?;
        }
        std::fs::rename(&temporary, &destination)?;
        Ok(())
    })();
    if outcome.is_err() {
        let _ = super::super::biometrics::zero_wipe_and_remove_file(&temporary);
    }
    outcome
}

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

pub(crate) fn fallback_delete(state_dir: &Path, locator_id: &str) -> Result<(), VaultError> {
    match super::super::biometrics::zero_wipe_and_remove_file(&fallback_path(
        state_dir, locator_id,
    )?) {
        Err(VaultError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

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

pub(super) fn load_system(
    provider: &SystemKeychainProvider,
    locator_id: &str,
) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    validate_locator(locator_id)?;
    if provider.is_available() {
        platform::load(provider, locator_id)
    } else {
        fallback_load(&provider.state_dir, locator_id)
    }
}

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

#[cfg(target_os = "macos")]
mod platform {
    use std::process::Command;

    use super::*;

    pub fn store(
        _provider: &SystemKeychainProvider,
        locator_id: &str,
        pepper: &[u8; 32],
    ) -> Result<(), VaultError> {
        let encoded = Zeroizing::new(STANDARD_NO_PAD.encode(pepper));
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
        let text =
            std::str::from_utf8(output.as_slice()).map_err(|_| VaultError::AuthenticationFailed)?;
        let decoded = Zeroizing::new(
            STANDARD_NO_PAD
                .decode(text.trim_ascii())
                .map_err(|_| VaultError::AuthenticationFailed)?,
        );
        Ok(Zeroizing::new(
            <[u8; 32]>::try_from(decoded.as_slice())
                .map_err(|_| VaultError::AuthenticationFailed)?,
        ))
    }

    pub fn delete(_provider: &SystemKeychainProvider, locator_id: &str) -> Result<(), VaultError> {
        let exists = Command::new("/usr/bin/security")
            .args(["find-generic-password", "-s", DISTRESS_PEPPER_SERVICE, "-a"])
            .arg(locator_id)
            .output()
            .is_ok_and(|output| output.status.success());
        if exists {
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
        }
        Ok(())
    }
}

#[cfg(target_os = "windows")]
mod platform {
    use super::*;

    fn path(provider: &SystemKeychainProvider, locator_id: &str) -> PathBuf {
        keychain_directory(&provider.state_dir).join(format!("distress-{locator_id}.dpapi"))
    }

    pub fn store(
        provider: &SystemKeychainProvider,
        locator_id: &str,
        pepper: &[u8; 32],
    ) -> Result<(), VaultError> {
        let directory = keychain_directory(&provider.state_dir);
        super::super::create_private_directory(&directory)?;
        let entropy = format!("coyote:v1:cnsa2:distress-pepper-dpapi:{locator_id}");
        let protected = super::super::dpapi_protect(pepper, &entropy)?;
        let temporary = directory.join(format!(".distress-{}.tmp", uuid::Uuid::new_v4()));
        crate::ipc::write_new_private_file(&temporary, &protected)?;
        let destination = path(provider, locator_id);
        if destination.exists() {
            let _ = std::fs::remove_file(&destination);
        }
        if let Err(error) = std::fs::rename(&temporary, &destination) {
            let _ = super::super::zero_wipe_and_remove_file(&temporary);
            return Err(VaultError::Io(error));
        }
        Ok(())
    }

    pub fn load(
        provider: &SystemKeychainProvider,
        locator_id: &str,
    ) -> Result<Zeroizing<[u8; 32]>, VaultError> {
        let encrypted = Zeroizing::new(std::fs::read(path(provider, locator_id))?);
        let entropy = format!("coyote:v1:cnsa2:distress-pepper-dpapi:{locator_id}");
        let plaintext = super::super::dpapi_unprotect(&encrypted, &entropy)?;
        Ok(Zeroizing::new(
            <[u8; 32]>::try_from(plaintext.as_slice())
                .map_err(|_| VaultError::AuthenticationFailed)?,
        ))
    }

    pub fn delete(provider: &SystemKeychainProvider, locator_id: &str) -> Result<(), VaultError> {
        match super::super::zero_wipe_and_remove_file(&path(provider, locator_id)) {
            Err(VaultError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            result => result,
        }
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use std::process::Command;

    use super::*;

    pub fn store(
        _provider: &SystemKeychainProvider,
        locator_id: &str,
        pepper: &[u8; 32],
    ) -> Result<(), VaultError> {
        let _ = super::super::command_output(
            Command::new(super::super::linux_secret_tool_bin()?).args([
                "store",
                "--label=Coyote Distress Pepper",
                "service",
                DISTRESS_PEPPER_SERVICE,
                "account",
                locator_id,
            ]),
            Some(pepper),
        )?;
        Ok(())
    }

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
        Ok(Zeroizing::new(
            <[u8; 32]>::try_from(output.as_slice())
                .map_err(|_| VaultError::AuthenticationFailed)?,
        ))
    }

    pub fn delete(_provider: &SystemKeychainProvider, locator_id: &str) -> Result<(), VaultError> {
        let _ = super::super::command_output(
            Command::new(super::super::linux_secret_tool_bin()?).args([
                "clear",
                "service",
                DISTRESS_PEPPER_SERVICE,
                "account",
                locator_id,
            ]),
            None,
        )?;
        Ok(())
    }
}
