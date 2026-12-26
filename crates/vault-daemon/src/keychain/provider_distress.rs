// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Cross-platform OS Keychain / DPAPI / Secret Service persistence for 32-byte Distress PIN peppers,
//! falling back to a `0600` file inside `state_dir/keychain/` only when `is_available() == false`.

use std::path::{Path, PathBuf};

use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use coyote_vault_core::VaultError;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

#[cfg(any(target_os = "macos", target_os = "linux"))]
use super::DISTRESS_PEPPER_SERVICE;
use super::{KeychainProvider, SystemKeychainProvider, keychain_directory};

const ENCODED_DISTRESS_PEPPER_LEN: usize = 43;

pub(crate) fn encode_distress_pepper(pepper: &[u8; 32]) -> Zeroizing<String> {
    Zeroizing::new(STANDARD_NO_PAD.encode(pepper))
}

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
        crate::atomic_fs::replace_file(&temporary, &destination)?;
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
            .or_else(|_| fallback_load(&provider.state_dir, locator_id))
    } else {
        fallback_load(&provider.state_dir, locator_id)
            .or_else(|_| platform::load(provider, locator_id))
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

    use crate::subprocess::{NON_INTERACTIVE_TIMEOUT, run_command_with_timeout};

    use super::*;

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
        let encoded = encode_distress_pepper(pepper);
        let entropy = format!("coyote:v1:cnsa2:distress-pepper-dpapi:{locator_id}");
        let protected = super::super::dpapi_protect(encoded.as_bytes(), &entropy)?;
        let temporary = directory.join(format!(".distress-{}.tmp", uuid::Uuid::new_v4()));
        crate::ipc::write_new_private_file(&temporary, &protected)?;
        let destination = path(provider, locator_id);
        if let Err(error) = crate::atomic_fs::replace_file(&temporary, &destination) {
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
        decode_distress_pepper(plaintext.as_slice())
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
