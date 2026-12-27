// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Shared hardware-token test fixtures for `coyote-vault-core` integration tests.
//!
//! Provides deterministic, RAM-pinned [`SimulatedYubiKey`] and fallback chain providers
//! implementing [`coyote_vault_core::hardware::HardwareKeyProvider`] for offline YubiKey
//! `HMAC-SHA1` and FIDO2 `hmac-secret` slot enrollment, unlock, and tamper tests.

use coyote_vault_core::{
    VaultError,
    hardware::{HardwareKeyProvider, HardwareResponse, YubiKeyConfig},
    memory::{LockedBuffer, LockedKey},
};
use hmac::Hmac;
use sha1::Sha1;
use sha2::Sha256;
use zeroize::Zeroizing;

pub struct SimulatedYubiKey {
    otp_secret: LockedBuffer<20>,
    fido2_cred_random: LockedKey,
    serial: Option<u32>,
    credential_id: Vec<u8>,
}

impl SimulatedYubiKey {
    pub fn new(
        mut otp_secret: [u8; 20],
        mut fido2_cred_random: [u8; 32],
        serial: Option<u32>,
        credential_id: Vec<u8>,
    ) -> Result<Self, VaultError> {
        if !(16..=512).contains(&credential_id.len()) {
            return Err(VaultError::HardwareKey(
                "simulated credential ID must contain 16 to 512 bytes".into(),
            ));
        }
        Ok(Self {
            otp_secret: LockedBuffer::from_mut_array(&mut otp_secret)?,
            fido2_cred_random: LockedKey::from_mut_array(&mut fido2_cred_random)?,
            serial,
            credential_id,
        })
    }
}

pub struct SimulatedHardwareChain<'a> {
    devices: Vec<&'a SimulatedYubiKey>,
}

impl<'a> SimulatedHardwareChain<'a> {
    pub fn new(devices: Vec<&'a SimulatedYubiKey>) -> Self {
        Self { devices }
    }
}

impl HardwareKeyProvider for SimulatedHardwareChain<'_> {
    fn challenge_response(
        &self,
        config: &YubiKeyConfig,
        challenge: &[u8; 32],
    ) -> Result<HardwareResponse, VaultError> {
        for device in &self.devices {
            let matches = match config {
                YubiKeyConfig::OtpHmacSha1 { serial, .. } => *serial == device.serial,
                YubiKeyConfig::Fido2HmacSecret { credential_id, .. } => {
                    credential_id == &device.credential_id
                }
            };
            if matches {
                return device.challenge_response(config, challenge);
            }
        }
        Err(VaultError::AuthenticationFailed)
    }
}

impl HardwareKeyProvider for SimulatedYubiKey {
    fn challenge_response(
        &self,
        config: &YubiKeyConfig,
        challenge: &[u8; 32],
    ) -> Result<HardwareResponse, VaultError> {
        config.validate()?;
        match config {
            YubiKeyConfig::OtpHmacSha1 { serial, .. } => {
                if serial.is_some() && *serial != self.serial {
                    return Err(VaultError::AuthenticationFailed);
                }
                let mut mac =
                    <Hmac<Sha1> as hmac::digest::KeyInit>::new_from_slice(self.otp_secret.expose())
                        .map_err(|_| VaultError::Crypto("invalid OTP HMAC key"))?;
                hmac::Mac::update(&mut mac, challenge);
                let mut response = Zeroizing::new([0u8; 20]);
                response.copy_from_slice(&hmac::Mac::finalize(mac).into_bytes());
                Ok(HardwareResponse::OtpHmacSha1(response))
            }
            YubiKeyConfig::Fido2HmacSecret { credential_id, .. } => {
                if credential_id != &self.credential_id {
                    return Err(VaultError::AuthenticationFailed);
                }
                let mut mac = <Hmac<Sha256> as hmac::digest::KeyInit>::new_from_slice(
                    self.fido2_cred_random.expose(),
                )
                .map_err(|_| VaultError::Crypto("invalid FIDO2 HMAC key"))?;
                hmac::Mac::update(&mut mac, challenge);
                let mut response = Zeroizing::new([0u8; 32]);
                response.copy_from_slice(&hmac::Mac::finalize(mac).into_bytes());
                Ok(HardwareResponse::Fido2HmacSecret(response))
            }
        }
    }
}
