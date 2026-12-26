// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Concrete YubiKey OTP challenge-response (`ykman`) and FIDO2 `hmac-secret` hardware providers.
//!
//! Validates executable permissions before invoking `ykman` for OTP Slot 1/2 HMAC-SHA1 challenges
//! and optionally drives native USB/HID CTAP2 `hmac-secret` assertions behind the `fido2-hid`
//! feature flag without leaking FIDO2 PINs via process arguments or environment variables.

use std::{
    path::{Path, PathBuf},
    process::Command,
    sync::{Arc, Mutex},
};

use coyote_vault_core::{
    VaultError,
    hardware::{HardwareKeyProvider, HardwareResponse, YubiKeyConfig, YubiKeyOtpSlot},
};
use rpassword as _;
use zeroize::Zeroizing;

use crate::subprocess::{
    HARDWARE_TOUCH_TIMEOUT, NON_INTERACTIVE_TIMEOUT, run_command_with_timeout,
};

fn is_trusted_ykman_binary(path: &Path) -> bool {
    if !path.is_absolute() {
        return false;
    }
    let Ok(metadata) = std::fs::metadata(path) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        metadata.is_file()
            && metadata.permissions().mode() & 0o111 != 0
            && metadata.permissions().mode() & 0o002 == 0
            && !std::fs::symlink_metadata(path)
                .is_ok_and(|raw| raw.permissions().mode() & 0o002 != 0)
            && path
                .parent()
                .and_then(|parent| std::fs::metadata(parent).ok())
                .is_some_and(|parent| parent.permissions().mode() & 0o002 == 0)
    }
    #[cfg(not(unix))]
    {
        metadata.is_file()
    }
}

pub trait HardwareProviderFactory: Send + Sync {
    fn create(
        &self,
        serial_override: Option<u32>,
        pin: Option<Zeroizing<String>>,
    ) -> Arc<dyn HardwareKeyProvider>;

    fn enroll_fido2(
        &self,
        serial_override: Option<u32>,
        pin: Option<Zeroizing<String>>,
        rp_id: &str,
    ) -> Result<(Arc<dyn HardwareKeyProvider>, Vec<u8>), VaultError>;
}

pub struct SystemHardwareProviderFactory;

impl HardwareProviderFactory for SystemHardwareProviderFactory {
    fn create(
        &self,
        serial_override: Option<u32>,
        pin: Option<Zeroizing<String>>,
    ) -> Arc<dyn HardwareKeyProvider> {
        Arc::new(SystemHardwareProvider::headless(serial_override, pin))
    }

    fn enroll_fido2(
        &self,
        serial_override: Option<u32>,
        pin: Option<Zeroizing<String>>,
        rp_id: &str,
    ) -> Result<(Arc<dyn HardwareKeyProvider>, Vec<u8>), VaultError> {
        let provider = Arc::new(SystemHardwareProvider::headless(serial_override, pin));
        let credential_id = provider.enroll_fido2_credential(rp_id)?;
        Ok((provider, credential_id))
    }
}

pub struct SystemHardwareProvider {
    pub serial_override: Option<u32>,
    interactive_tty: bool,
    cached_otp_serials: Mutex<Option<Option<Vec<u32>>>>,
    #[cfg(feature = "fido2-hid")]
    caller_supplied_pin: bool,
    #[cfg(feature = "fido2-hid")]
    cached_fido2_pin: Mutex<Option<Zeroizing<String>>>,
}

impl SystemHardwareProvider {
    pub fn new(serial_override: Option<u32>) -> Self {
        Self {
            serial_override,
            interactive_tty: true,
            cached_otp_serials: Mutex::new(None),
            #[cfg(feature = "fido2-hid")]
            caller_supplied_pin: false,
            #[cfg(feature = "fido2-hid")]
            cached_fido2_pin: Mutex::new(None),
        }
    }

    pub fn headless(serial_override: Option<u32>, pin: Option<Zeroizing<String>>) -> Self {
        let provider = Self::with_fido2_pin(serial_override, pin);
        Self {
            interactive_tty: false,
            ..provider
        }
    }

    pub fn with_fido2_pin(serial_override: Option<u32>, pin: Option<Zeroizing<String>>) -> Self {
        #[cfg(feature = "fido2-hid")]
        {
            let has_caller_pin = pin.is_some();
            let mut provider = Self::new(serial_override);
            provider.caller_supplied_pin = has_caller_pin;
            if let Ok(mut cached) = provider.cached_fido2_pin.lock() {
                *cached = pin;
            }
            provider
        }
        #[cfg(not(feature = "fido2-hid"))]
        {
            drop(pin);
            Self::new(serial_override)
        }
    }

    fn locate_trusted_ykman() -> Option<PathBuf> {
        #[cfg(unix)]
        let candidates = [
            "/opt/homebrew/bin/ykman",
            "/usr/local/bin/ykman",
            "/opt/local/bin/ykman",
            "/usr/bin/ykman",
            "/bin/ykman",
            "/snap/bin/ykman",
        ]
        .into_iter()
        .map(PathBuf::from)
        .collect::<Vec<_>>();
        #[cfg(windows)]
        let candidates = {
            let mut candidates = Vec::new();
            for variable in ["ProgramFiles", "ProgramFiles(x86)"] {
                if let Some(base) = std::env::var_os(variable) {
                    for directory in ["YubiKey Manager", "YubiKey Manager CLI"] {
                        candidates.push(
                            PathBuf::from(&base)
                                .join("Yubico")
                                .join(directory)
                                .join("ykman.exe"),
                        );
                    }
                }
            }
            candidates
        };
        if let Some(path) = candidates
            .into_iter()
            .find(|path| is_trusted_ykman_binary(path))
        {
            return Some(path);
        }
        #[cfg(windows)]
        let binary_name = "ykman.exe";
        #[cfg(not(windows))]
        let binary_name = "ykman";
        let path = std::env::var_os("PATH")?;
        std::env::split_paths(&path)
            .filter(|directory| directory.is_absolute())
            .map(|directory| directory.join(binary_name))
            .find(|path| is_trusted_ykman_binary(path))
    }

    fn connected_otp_serials(&self) -> Option<Vec<u32>> {
        let mut cached = self.cached_otp_serials.lock().ok()?;
        if let Some(serials) = cached.as_ref() {
            return serials.clone();
        }
        let ykman = Self::locate_trusted_ykman()?;
        let mut cmd = Command::new(ykman);
        cmd.args(["list", "--serials"]);
        let serials = run_command_with_timeout(&mut cmd, None, NON_INTERACTIVE_TIMEOUT)
            .ok()
            .and_then(|output| {
                if !output.status.success() {
                    return None;
                }
                let text = std::str::from_utf8(output.stdout.as_slice()).ok()?;
                Some(
                    text.lines()
                        .filter_map(|line| line.trim_ascii().parse().ok())
                        .collect(),
                )
            });
        *cached = Some(serials.clone());
        serials
    }

    fn otp_challenge(
        &self,
        slot: YubiKeyOtpSlot,
        configured_serial: Option<u32>,
        challenge: &[u8; 32],
    ) -> Result<HardwareResponse, VaultError> {
        if let (Some(expected), Some(override_serial)) = (configured_serial, self.serial_override)
            && expected != override_serial
        {
            return Err(VaultError::AuthenticationFailed);
        }
        let effective_serial = configured_serial.or(self.serial_override);
        if let Some(serials) = self.connected_otp_serials() {
            if effective_serial.is_none() && serials.len() > 1 {
                return Err(VaultError::HardwareKey(
                    "multiple YubiKeys detected; unplug extra keys or select a serial".into(),
                ));
            }
            if serials.is_empty() {
                return Err(VaultError::HardwareKey(
                    "no YubiKey detected by ykman".into(),
                ));
            }
            if let Some(serial) = effective_serial
                && !serials.contains(&serial)
            {
                return Err(VaultError::HardwareKey(format!(
                    "YubiKey [serial {serial}] is not connected"
                )));
            }
        }
        let ykman = Self::locate_trusted_ykman().ok_or_else(|| {
            VaultError::HardwareKey(
                "ykman CLI not found in trusted system path (install yubikey-manager for OTP slot challenge-response)".into(),
            )
        })?;
        let mut command = Command::new(ykman);
        if let Some(serial) = effective_serial {
            command.arg("--device").arg(serial.to_string());
        }
        let encoded_challenge = Zeroizing::new(hex::encode(challenge));
        command
            .args(["otp", "calculate"])
            .arg(slot.number().to_string())
            .arg(encoded_challenge.as_str());
        if self.interactive_tty {
            eprintln!(
                "Touch your YubiKey{} (OTP slot {})...",
                effective_serial
                    .map(|serial| format!(" [serial {serial}]"))
                    .unwrap_or_default(),
                slot.number()
            );
        }
        let output =
            run_command_with_timeout(&mut command, None, HARDWARE_TOUCH_TIMEOUT).map_err(|_| {
                VaultError::HardwareKey("ykman OTP challenge failed or timed out".into())
            })?;
        if !output.status.success() {
            return Err(VaultError::HardwareKey(
                "ykman OTP challenge failed or timed out".into(),
            ));
        }
        let decoded = Zeroizing::new(
            hex::decode(output.stdout.as_slice().trim_ascii())
                .map_err(|_| VaultError::HardwareKey("invalid ykman response".into()))?,
        );
        if decoded.len() != 20 {
            return Err(VaultError::HardwareKey("invalid ykman response".into()));
        }
        let mut response = Zeroizing::new([0u8; 20]);
        response.copy_from_slice(&decoded);
        Ok(HardwareResponse::OtpHmacSha1(response))
    }

    #[cfg(feature = "fido2-hid")]
    fn fido2_pin(&self) -> Result<Zeroizing<String>, VaultError> {
        let mut cached = self
            .cached_fido2_pin
            .lock()
            .map_err(|_| VaultError::HardwareKey("FIDO2 PIN cache is unavailable".into()))?;
        if let Some(pin) = cached.as_ref() {
            return Ok(Zeroizing::new(pin.to_string()));
        }
        if !self.interactive_tty {
            return Ok(Zeroizing::new(String::new()));
        }
        use std::io::IsTerminal;
        if !std::io::stdin().is_terminal() {
            return Err(VaultError::HardwareKey(
                "interactive TTY is required to prompt for FIDO2 PIN".into(),
            ));
        }
        let pin = Zeroizing::new(
            rpassword::prompt_password("YubiKey FIDO2 PIN (leave empty if none): ")
                .map_err(|_| VaultError::HardwareKey("failed to read FIDO2 PIN from TTY".into()))?,
        );
        *cached = Some(Zeroizing::new(pin.to_string()));
        Ok(pin)
    }

    #[cfg(feature = "fido2-hid")]
    fn fido2_response(
        &self,
        rp_id: &str,
        credential_id: &[u8],
        challenge: &[u8; 32],
    ) -> Result<HardwareResponse, VaultError> {
        use ctap_hid_fido2::fidokey::AssertionExtension;

        let device = fido2_device()?;
        let pin = self.fido2_pin()?;
        let pin = if pin.is_empty() {
            None
        } else {
            Some(pin.as_str())
        };
        let extensions = vec![AssertionExtension::HmacSecret(Some(*challenge))];
        if self.interactive_tty {
            eprintln!("Touch your YubiKey to derive FIDO2 slot secret...");
        }
        let assertion = match device.get_assertion_with_extensions(
            rp_id,
            challenge,
            &[credential_id.to_vec()],
            pin,
            Some(&extensions),
        ) {
            Ok(assertion) => assertion,
            Err(_) => {
                if !self.caller_supplied_pin
                    && let Ok(mut cached) = self.cached_fido2_pin.lock()
                {
                    *cached = None;
                }
                return Err(VaultError::HardwareKey(
                    "FIDO2 hmac-secret challenge failed".into(),
                ));
            }
        };
        for extension in assertion.extensions {
            if let AssertionExtension::HmacSecret(Some(secret)) = extension {
                return Ok(HardwareResponse::Fido2HmacSecret(Zeroizing::new(secret)));
            }
        }
        Err(VaultError::HardwareKey(
            "FIDO2 response omitted hmac-secret".into(),
        ))
    }

    #[cfg(not(feature = "fido2-hid"))]
    fn fido2_response(&self) -> Result<HardwareResponse, VaultError> {
        Err(VaultError::HardwareKey(
            "FIDO2 support requires a fido2-hid build; alternatively use an OTP slot".into(),
        ))
    }

    #[cfg(feature = "fido2-hid")]
    pub fn enroll_fido2_credential(&self, rp_id: &str) -> Result<Vec<u8>, VaultError> {
        use ctap_hid_fido2::fidokey::CredentialExtension;

        let device = fido2_device()?;
        let pin = self.fido2_pin()?;
        let pin = if pin.is_empty() {
            None
        } else {
            Some(pin.as_str())
        };
        let mut challenge = Zeroizing::new([0u8; 32]);
        getrandom::fill(challenge.as_mut_slice()).map_err(|_| VaultError::Rng)?;
        let extensions = vec![CredentialExtension::HmacSecret(Some(true))];
        if self.interactive_tty {
            eprintln!("Touch your YubiKey to create FIDO2 credential...");
        }
        let attestation = match device.make_credential_with_extensions(
            rp_id,
            challenge.as_slice(),
            pin,
            Some(&extensions),
        ) {
            Ok(attestation) => attestation,
            Err(_) => {
                if let Ok(mut cached) = self.cached_fido2_pin.lock() {
                    *cached = None;
                }
                return Err(VaultError::HardwareKey(
                    "FIDO2 credential enrollment failed".into(),
                ));
            }
        };
        if !attestation
            .extensions
            .iter()
            .any(|extension| matches!(extension, CredentialExtension::HmacSecret(Some(true))))
        {
            return Err(VaultError::HardwareKey(
                "FIDO2 credential did not enable hmac-secret".into(),
            ));
        }
        Ok(attestation.credential_descriptor.id)
    }

    #[cfg(not(feature = "fido2-hid"))]
    pub fn enroll_fido2_credential(&self, _rp_id: &str) -> Result<Vec<u8>, VaultError> {
        Err(VaultError::HardwareKey(
            "FIDO2 enrollment requires a fido2-hid build; alternatively use an OTP slot".into(),
        ))
    }
}

impl HardwareKeyProvider for SystemHardwareProvider {
    fn challenge_response(
        &self,
        config: &YubiKeyConfig,
        challenge: &[u8; 32],
    ) -> Result<HardwareResponse, VaultError> {
        config.validate()?;
        match config {
            YubiKeyConfig::OtpHmacSha1 { slot, serial } => {
                self.otp_challenge(*slot, *serial, challenge)
            }
            YubiKeyConfig::Fido2HmacSecret {
                rp_id,
                credential_id,
            } => {
                #[cfg(feature = "fido2-hid")]
                {
                    self.fido2_response(rp_id, credential_id, challenge)
                }
                #[cfg(not(feature = "fido2-hid"))]
                {
                    let _ = (rp_id, credential_id);
                    self.fido2_response()
                }
            }
        }
    }
}

#[cfg(feature = "fido2-hid")]
fn fido2_device() -> Result<ctap_hid_fido2::FidoKeyHid, VaultError> {
    ctap_hid_fido2::FidoKeyHidFactory::create(&ctap_hid_fido2::LibCfg::init())
        .map_err(|_| VaultError::HardwareKey("FIDO2 YubiKey not found or busy".into()))
}

#[cfg(test)]
mod tests {
    use super::is_trusted_ykman_binary;

    #[test]
    fn trusted_ykman_rejects_relative_paths() {
        assert!(!is_trusted_ykman_binary(std::path::Path::new("ykman")));
    }

    #[cfg(unix)]
    #[test]
    fn trusted_ykman_checks_executable_file_and_parent_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::TempDir::new().unwrap();
        let path = directory.path().join("ykman");
        std::fs::write(&path, b"test executable").unwrap();
        for mode in [0o775, 0o700] {
            std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(mode))
                .unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
            assert!(is_trusted_ykman_binary(&path));
        }
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(!is_trusted_ykman_binary(&path));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(!is_trusted_ykman_binary(&path));
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(!is_trusted_ykman_binary(&path));
    }
}
