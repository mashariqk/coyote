// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Transport-agnostic hardware security key traits and HKDF factor derivation.
//!
//! `vault-core` remains headless and free of USB/HID/PC-SC dependencies: concrete YubiKey OTP
//! challenge-response (`HMAC-SHA1`) and FIDO2 `hmac-secret` transports live in `vault-daemon` and
//! implement [`HardwareKeyProvider`]. Hardware responses are strictly an **additive third factor**
//! combined with the Master Password and mandatory 512-bit `.key` Device Key—never a substitute
//! for `.key`.

use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha384;
use zeroize::Zeroizing;

use crate::{VaultError, memory::LockedKey};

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

fn valid_fido2_rp_id(rp_id: &str) -> bool {
    if rp_id.is_empty() || rp_id.len() > 253 {
        return false;
    }
    if !(rp_id == "coyote.local" || rp_id.ends_with(".coyote.local")) {
        return false;
    }
    rp_id.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    })
}

impl YubiKeyConfig {
    pub fn validate(&self) -> Result<(), VaultError> {
        match self {
            Self::OtpHmacSha1 {
                serial: Some(0), ..
            } => {
                return Err(VaultError::HardwareKey(
                    "invalid YubiKey serial number".into(),
                ));
            }
            Self::OtpHmacSha1 { .. } => {}
            Self::Fido2HmacSecret {
                rp_id,
                credential_id,
            } if !valid_fido2_rp_id(rp_id) || !(16..=512).contains(&credential_id.len()) => {
                return Err(VaultError::HardwareKey(
                    "invalid FIDO2 relying party or credential ID".into(),
                ));
            }
            Self::Fido2HmacSecret { .. } => {}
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

    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, VaultError> {
        let tag = bytes.first().ok_or(VaultError::AuthenticationFailed)?;
        let config = match *tag {
            1 => {
                let slot = match bytes.get(1).ok_or(VaultError::AuthenticationFailed)? {
                    1 => YubiKeyOtpSlot::Slot1,
                    2 => YubiKeyOtpSlot::Slot2,
                    _ => return Err(VaultError::AuthenticationFailed),
                };
                match bytes.get(2).ok_or(VaultError::AuthenticationFailed)? {
                    0 if bytes.len() == 3 => Self::OtpHmacSha1 { slot, serial: None },
                    1 if bytes.len() == 7 => Self::OtpHmacSha1 {
                        slot,
                        serial: Some(u32::from_le_bytes(crate::crypto::bytes_to_array(
                            bytes.get(3..7).ok_or(VaultError::AuthenticationFailed)?,
                        )?)),
                    },
                    _ => return Err(VaultError::AuthenticationFailed),
                }
            }
            2 => {
                let mut offset = 1usize;
                let rp_bytes = take_length_prefixed(bytes, &mut offset)?;
                let credential_id = take_length_prefixed(bytes, &mut offset)?.to_vec();
                if offset != bytes.len() {
                    return Err(VaultError::AuthenticationFailed);
                }
                Self::Fido2HmacSecret {
                    rp_id: std::str::from_utf8(rp_bytes)
                        .map_err(|_| VaultError::AuthenticationFailed)?
                        .to_owned(),
                    credential_id,
                }
            }
            _ => return Err(VaultError::AuthenticationFailed),
        };
        config
            .validate()
            .map_err(|_| VaultError::AuthenticationFailed)?;
        Ok(config)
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

pub fn derive_hardware_factor(
    config: &YubiKeyConfig,
    challenge: &[u8; 32],
    response: HardwareResponse,
) -> Result<LockedKey, VaultError> {
    config.validate()?;
    let (response_bytes, domain_info): (&[u8], &[u8]) = match (config, &response) {
        (YubiKeyConfig::OtpHmacSha1 { .. }, HardwareResponse::OtpHmacSha1(bytes)) => {
            (bytes.as_slice(), b"coyote:v1:cnsa2:hw-factor:otp-hmac-sha1")
        }
        (YubiKeyConfig::Fido2HmacSecret { .. }, HardwareResponse::Fido2HmacSecret(bytes)) => (
            bytes.as_slice(),
            b"coyote:v1:cnsa2:hw-factor:fido2-hmac-secret",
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

fn take_length_prefixed<'a>(bytes: &'a [u8], offset: &mut usize) -> Result<&'a [u8], VaultError> {
    let end = offset
        .checked_add(4)
        .ok_or(VaultError::AuthenticationFailed)?;
    let length = u32::from_le_bytes(crate::crypto::bytes_to_array(
        bytes
            .get(*offset..end)
            .ok_or(VaultError::AuthenticationFailed)?,
    )?);
    *offset = end;
    let length = usize::try_from(length).map_err(|_| VaultError::AuthenticationFailed)?;
    let end = offset
        .checked_add(length)
        .ok_or(VaultError::AuthenticationFailed)?;
    let value = bytes
        .get(*offset..end)
        .ok_or(VaultError::AuthenticationFailed)?;
    *offset = end;
    Ok(value)
}
