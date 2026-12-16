// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

use hkdf::Hkdf;
use hmac::Hmac;
use hmac012::Hmac as Hmac012;
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Sha256, Sha384};
use zeroize::Zeroizing;

use crate::{
    VaultError,
    memory::{LockedBuffer, LockedKey},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum YubiKeyOtpSlot {
    Slot1,
    Slot2,
}

impl YubiKeyOtpSlot {
    pub fn number(self) -> u8 {
        match self {
            Self::Slot1 => 1,
            Self::Slot2 => 2,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "protocol", rename_all = "snake_case", deny_unknown_fields)]
pub enum YubiKeyConfig {
    OtpHmacSha1 {
        slot: YubiKeyOtpSlot,
        serial: Option<u32>,
    },
    Fido2HmacSecret {
        rp_id: String,
        #[serde(with = "crate::pqc::vec_base64_flexible")]
        credential_id: Vec<u8>,
    },
}

impl YubiKeyConfig {
    pub fn validate(&self) -> Result<(), VaultError> {
        if let Self::Fido2HmacSecret {
            rp_id,
            credential_id,
        } = self
            && (rp_id.is_empty()
                || rp_id.len() > 253
                || !rp_id.is_ascii()
                || !(16..=512).contains(&credential_id.len()))
        {
            return Err(VaultError::HardwareKey(
                "invalid FIDO2 relying party or credential ID".into(),
            ));
        }
        Ok(())
    }

    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut output = Vec::new();
        match self {
            Self::OtpHmacSha1 { slot, serial } => {
                output.push(1);
                output.push(slot.number());
                match serial {
                    Some(serial) => {
                        output.push(1);
                        output.extend_from_slice(&serial.to_le_bytes());
                    }
                    None => output.push(0),
                }
            }
            Self::Fido2HmacSecret {
                rp_id,
                credential_id,
            } => {
                output.push(2);
                push_length_prefixed(&mut output, rp_id.as_bytes());
                push_length_prefixed(&mut output, credential_id);
            }
        }
        output
    }
}

pub enum HardwareResponse {
    OtpHmacSha1(Zeroizing<[u8; 20]>),
    Fido2HmacSecret(Zeroizing<[u8; 32]>),
}

pub trait HardwareKeyProvider {
    fn challenge_response(
        &self,
        config: &YubiKeyConfig,
        challenge: &[u8; 32],
    ) -> Result<HardwareResponse, VaultError>;
}

pub struct NoHardwareProvider;

impl HardwareKeyProvider for NoHardwareProvider {
    fn challenge_response(
        &self,
        _config: &YubiKeyConfig,
        _challenge: &[u8; 32],
    ) -> Result<HardwareResponse, VaultError> {
        Err(VaultError::HardwareKey(
            "no YubiKey provider configured".into(),
        ))
    }
}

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

impl HardwareKeyProvider for SimulatedYubiKey {
    fn challenge_response(
        &self,
        config: &YubiKeyConfig,
        challenge: &[u8; 32],
    ) -> Result<HardwareResponse, VaultError> {
        config.validate()?;
        match config {
            YubiKeyConfig::OtpHmacSha1 { slot: _, serial } => {
                if serial.is_some() && *serial != self.serial {
                    return Err(VaultError::AuthenticationFailed);
                }
                let mut mac =
                    <Hmac012<Sha1> as hmac012::Mac>::new_from_slice(self.otp_secret.expose())
                        .map_err(|_| VaultError::Crypto("invalid OTP HMAC key"))?;
                hmac012::Mac::update(&mut mac, challenge);
                let mut response = Zeroizing::new([0u8; 20]);
                response.copy_from_slice(&hmac012::Mac::finalize(mac).into_bytes());
                Ok(HardwareResponse::OtpHmacSha1(response))
            }
            YubiKeyConfig::Fido2HmacSecret {
                rp_id: _,
                credential_id,
            } => {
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

pub fn derive_hardware_factor(
    config: &YubiKeyConfig,
    challenge: &[u8; 32],
    response: HardwareResponse,
) -> Result<LockedKey, VaultError> {
    config.validate()?;
    let (response_bytes, domain_info): (&[u8], &[u8]) = match (config, &response) {
        (YubiKeyConfig::OtpHmacSha1 { .. }, HardwareResponse::OtpHmacSha1(bytes)) => {
            (bytes.as_slice(), b"coyote:v3:cnsa2:hw-factor:otp-hmac-sha1")
        }
        (YubiKeyConfig::Fido2HmacSecret { .. }, HardwareResponse::Fido2HmacSecret(bytes)) => (
            bytes.as_slice(),
            b"coyote:v3:cnsa2:hw-factor:fido2-hmac-secret",
        ),
        _ => return Err(VaultError::AuthenticationFailed),
    };
    let hkdf = Hkdf::<Sha384>::new(Some(challenge), response_bytes);
    let mut output = Zeroizing::new([0u8; 32]);
    hkdf.expand(domain_info, output.as_mut_slice())
        .map_err(|_| VaultError::Crypto("HKDF-SHA384 expansion failed"))?;
    LockedKey::from_mut_array(&mut output)
}

fn push_length_prefixed(output: &mut Vec<u8>, bytes: &[u8]) {
    output.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    output.extend_from_slice(bytes);
}
