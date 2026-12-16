// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

use std::process::Command;

use vault_core::{
    VaultError,
    hardware::{HardwareKeyProvider, HardwareResponse, YubiKeyConfig, YubiKeyOtpSlot},
};
use zeroize::Zeroizing;

pub struct CliHardwareProvider {
    pub serial_override: Option<u32>,
}

impl CliHardwareProvider {
    fn otp_challenge(
        &self,
        slot: YubiKeyOtpSlot,
        configured_serial: Option<u32>,
        challenge: &[u8; 32],
    ) -> Result<HardwareResponse, VaultError> {
        eprintln!("Touch your YubiKey (OTP slot {})...", slot.number());
        let serial = self.serial_override.or(configured_serial);
        #[cfg(not(target_os = "windows"))]
        if challenge.last() != Some(&0)
            && let Ok(response) = native_otp(slot, serial, challenge)
        {
            return Ok(response);
        }
        ykman_otp(slot, serial, challenge)
    }
}

impl HardwareKeyProvider for CliHardwareProvider {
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
            } => fido2_response(rp_id, credential_id, challenge),
        }
    }
}

#[cfg(not(target_os = "windows"))]
fn native_otp(
    slot: YubiKeyOtpSlot,
    serial: Option<u32>,
    challenge: &[u8; 32],
) -> Result<HardwareResponse, VaultError> {
    use challenge_response::{
        ChallengeResponse,
        config::{Config, Slot},
    };

    let mut client = ChallengeResponse::new()
        .map_err(|_| VaultError::HardwareKey("native YubiKey USB unavailable".into()))?;
    let device = match serial {
        Some(serial) => client.find_device_from_serial(serial),
        None => client.find_device(),
    }
    .map_err(|_| VaultError::HardwareKey("YubiKey not found".into()))?;
    let native_slot = match slot {
        YubiKeyOtpSlot::Slot1 => Slot::Slot1,
        YubiKeyOtpSlot::Slot2 => Slot::Slot2,
    };
    let config = Config::new_from(device).set_slot(native_slot);
    let response = client
        .challenge_response_hmac(challenge, config)
        .map_err(|_| VaultError::HardwareKey("YubiKey OTP challenge failed".into()))?;
    let mut bytes = Zeroizing::new([0u8; 20]);
    bytes.copy_from_slice(&response);
    Ok(HardwareResponse::OtpHmacSha1(bytes))
}

fn ykman_otp(
    slot: YubiKeyOtpSlot,
    serial: Option<u32>,
    challenge: &[u8; 32],
) -> Result<HardwareResponse, VaultError> {
    let mut command = Command::new("ykman");
    if let Some(serial) = serial {
        command.arg("--device").arg(serial.to_string());
    }
    let encoded_challenge = Zeroizing::new(hex::encode(challenge));
    let output = command
        .args(["otp", "calculate"])
        .arg(slot.number().to_string())
        .arg(encoded_challenge.as_str())
        .output()
        .map_err(|_| VaultError::HardwareKey("ykman is unavailable".into()))?;
    if !output.status.success() {
        return Err(VaultError::HardwareKey(
            "ykman OTP challenge failed or timed out".into(),
        ));
    }
    let stdout = Zeroizing::new(output.stdout);
    let text = Zeroizing::new(
        String::from_utf8(stdout.to_vec())
            .map_err(|_| VaultError::HardwareKey("invalid ykman response".into()))?,
    );
    let decoded = Zeroizing::new(
        hex::decode(text.trim_ascii())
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
fn fido2_device() -> Result<ctap_hid_fido2::FidoKeyHid, VaultError> {
    ctap_hid_fido2::FidoKeyHidFactory::create(&ctap_hid_fido2::LibCfg::init())
        .map_err(|_| VaultError::HardwareKey("FIDO2 YubiKey not found or busy".into()))
}

#[cfg(feature = "fido2-hid")]
fn fido2_pin() -> Result<Zeroizing<String>, VaultError> {
    rpassword::prompt_password("YubiKey FIDO2 PIN (leave empty if none): ")
        .map(Zeroizing::new)
        .map_err(|_| VaultError::HardwareKey("failed to read FIDO2 PIN from TTY".into()))
}

#[cfg(feature = "fido2-hid")]
fn fido2_response(
    rp_id: &str,
    credential_id: &[u8],
    challenge: &[u8; 32],
) -> Result<HardwareResponse, VaultError> {
    use ctap_hid_fido2::fidokey::AssertionExtension;

    eprintln!("Touch your YubiKey (FIDO2 hmac-secret)...");
    let pin = fido2_pin()?;
    let pin = if pin.is_empty() {
        None
    } else {
        Some(pin.as_str())
    };
    let device = fido2_device()?;
    let extensions = vec![AssertionExtension::HmacSecret(Some(*challenge))];
    let assertion = device
        .get_assertion_with_extensions(
            rp_id,
            challenge,
            &[credential_id.to_vec()],
            pin,
            Some(&extensions),
        )
        .map_err(|_| VaultError::HardwareKey("FIDO2 hmac-secret challenge failed".into()))?;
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
fn fido2_response(
    _rp_id: &str,
    _credential_id: &[u8],
    _challenge: &[u8; 32],
) -> Result<HardwareResponse, VaultError> {
    Err(VaultError::HardwareKey(
        "FIDO2 support requires cargo build --release --features fido2-hid; alternatively use --yubikey-slot 1|2".into(),
    ))
}

#[cfg(feature = "fido2-hid")]
pub fn enroll_fido2_credential(rp_id: &str) -> Result<Vec<u8>, VaultError> {
    use ctap_hid_fido2::fidokey::CredentialExtension;

    eprintln!("Touch your YubiKey to enroll FIDO2 hmac-secret...");
    let pin = fido2_pin()?;
    let pin = if pin.is_empty() {
        None
    } else {
        Some(pin.as_str())
    };
    let mut challenge = Zeroizing::new([0u8; 32]);
    getrandom::fill(challenge.as_mut_slice()).map_err(|_| VaultError::Rng)?;
    let device = fido2_device()?;
    let extensions = vec![CredentialExtension::HmacSecret(Some(true))];
    let attestation = device
        .make_credential_with_extensions(rp_id, challenge.as_slice(), pin, Some(&extensions))
        .map_err(|_| VaultError::HardwareKey("FIDO2 credential enrollment failed".into()))?;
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
pub fn enroll_fido2_credential(_rp_id: &str) -> Result<Vec<u8>, VaultError> {
    Err(VaultError::HardwareKey(
        "FIDO2 enrollment requires cargo build --release --features fido2-hid; alternatively use --yubikey-slot 1|2".into(),
    ))
}
