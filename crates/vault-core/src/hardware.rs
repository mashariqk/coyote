// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Transport-agnostic hardware security key traits, canonical slot descriptors, and HKDF factor
//! derivation.
//!
//! `vault-core` remains headless and free of USB, HID, or PC/SC driver dependencies: concrete
//! YubiKey OTP challenge-response (`HMAC-SHA1` on configuration slots 1 or 2) and FIDO2 CTAP2
//! `hmac-secret` transports live in `vault-daemon` and implement [`HardwareKeyProvider`].
//! [`YubiKeyConfig`] encodes and validates slot parameters into compact canonical binary form for
//! `vault_key_slots.yubikey_config` and `AES-256-GCM` slot Associated Data without leaking JSON
//! field names on disk.
//!
//! Hardware responses ([`HardwareResponse`]) are strictly an **additive third factor** combined
//! with the Master Password and the mandatory 512-bit `.key` Device Key via
//! [`derive_hardware_factor`] (`HKDF-SHA384` under `coyote:v1:cnsa2:hw-factor:*`)—never a
//! substitute for `.key`.

use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha384;
use zeroize::Zeroizing;

use crate::{VaultError, memory::LockedKey};

/// YubiKey OTP configuration slot (`Slot1` or `Slot2`) programmed for `HMAC-SHA1`
/// challenge-response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum YubiKeyOtpSlot {
    /// YubiKey OTP configuration slot 1.
    Slot1,
    /// YubiKey OTP configuration slot 2.
    Slot2,
}

impl YubiKeyOtpSlot {
    /// Maps the OTP slot enum variant to its canonical 1-based hardware slot byte (`1` or `2`).
    ///
    /// # Arguments
    ///
    /// * `self` - The [`YubiKeyOtpSlot`] variant to convert.
    ///
    /// # Returns
    ///
    /// Returns `1` for [`YubiKeyOtpSlot::Slot1`] and `2` for [`YubiKeyOtpSlot::Slot2`].
    pub fn number(self) -> u8 {
        match self {
            Self::Slot1 => 1,
            Self::Slot2 => 2,
        }
    }
}

/// Protocol configuration for an enrolled YubiKey or FIDO2 hardware challenge-response factor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "protocol", rename_all = "snake_case", deny_unknown_fields)]
pub enum YubiKeyConfig {
    /// Classic YubiKey OTP `HMAC-SHA1` challenge-response on slot 1 or 2, optionally pinned to a
    /// non-zero 32-bit device serial number.
    OtpHmacSha1 {
        slot: YubiKeyOtpSlot,
        serial: Option<u32>,
    },
    /// CTAP2 / FIDO2 `hmac-secret` assertion bound to a `coyote.local` relying-party identifier
    /// and a 16-to-512-byte credential ID.
    Fido2HmacSecret {
        rp_id: String,
        #[serde(with = "crate::pqc::vec_base64_flexible")]
        credential_id: Vec<u8>,
    },
}

/// Validates that a FIDO2 relying-party ID is non-empty, `<= 253` bytes, equal to `"coyote.local"`
/// or a valid lowercase ASCII DNS subdomain `*.coyote.local` with 1-to-63-byte hyphen-safe labels.
///
/// # Arguments
///
/// * `rp_id` - Candidate FIDO2 relying-party identifier string.
///
/// # Returns
///
/// Returns `true` if `rp_id` satisfies Coyote's local FIDO2 relying-party domain rules, or
/// `false` otherwise.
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
    /// Checks structural invariants on hardware slot parameters: rejects zero OTP serial numbers
    /// and enforces FIDO2 `coyote.local` relying-party syntax plus `16..=512`-byte credential IDs.
    ///
    /// # Arguments
    ///
    /// * `&self` - The [`YubiKeyConfig`] descriptor to validate.
    ///
    /// # Returns
    ///
    /// Returns `Ok(())` when the configuration is well-formed, or [`VaultError::HardwareKey`] if
    /// the serial number, relying-party ID, or credential ID violates protocol bounds.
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

    /// Serializes this hardware configuration into a deterministic tag-prefixed binary representation
    /// used in `vault_key_slots.yubikey_config` and slot `AES-256-GCM` Associated Data (with zero
    /// plaintext JSON keys on disk).
    ///
    /// # Arguments
    ///
    /// * `&self` - The [`YubiKeyConfig`] to encode into canonical wire bytes.
    ///
    /// # Returns
    ///
    /// Returns a `Vec<u8>` starting with protocol tag `1` (`OtpHmacSha1`, 3 or 7 bytes) or tag `2`
    /// (`Fido2HmacSecret` with `u32` little-endian length-prefixed `rp_id` and `credential_id`).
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

    /// Decodes and validates a canonical binary hardware configuration blob from SQLite, collapsing
    /// any trailing bytes, invalid tags, UTF-8 errors, or invariant failures into
    /// [`VaultError::AuthenticationFailed`].
    ///
    /// # Arguments
    ///
    /// * `bytes` - Raw binary slice read from `vault_key_slots.yubikey_config`.
    ///
    /// # Returns
    ///
    /// Returns the validated [`YubiKeyConfig`], or [`VaultError::AuthenticationFailed`] if `bytes`
    /// is malformed or fails [`YubiKeyConfig::validate`].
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

/// Zeroizing raw secret digest returned by a YubiKey OTP or FIDO2 `hmac-secret` hardware exchange.
pub enum HardwareResponse {
    /// 160-bit (`20`-byte) `HMAC-SHA1` digest returned by a YubiKey OTP challenge-response slot.
    OtpHmacSha1(Zeroizing<[u8; 20]>),
    /// 256-bit (`32`-byte) secret output returned by a FIDO2 `hmac-secret` assertion.
    Fido2HmacSecret(Zeroizing<[u8; 32]>),
}

/// Transport abstraction implemented by `vault-daemon` to perform physical YubiKey / FIDO2
/// challenge-response operations outside headless `vault-core`.
pub trait HardwareKeyProvider {
    /// Executes a hardware challenge-response exchange against the token matching `config` using
    /// the slot's 32-byte random `challenge`.
    ///
    /// # Arguments
    ///
    /// * `&self` - Concrete hardware transport provider.
    /// * `config` - Enrolled [`YubiKeyConfig`] selecting the protocol, slot/serial, or FIDO2
    ///   credential.
    /// * `challenge` - Per-slot 32-byte challenge stored in `vault_key_slots.yubikey_challenge`.
    ///
    /// # Returns
    ///
    /// Returns a zeroizing [`HardwareResponse`] matching `config`'s protocol, or a [`VaultError`]
    /// (typically [`VaultError::HardwareKey`]) if no matching token is present or touch times out.
    fn challenge_response(
        &self,
        config: &YubiKeyConfig,
        challenge: &[u8; 32],
    ) -> Result<HardwareResponse, VaultError>;
}

/// Fallback [`HardwareKeyProvider`] for headless callers without hardware-token transport support.
pub struct NoHardwareProvider;

impl HardwareKeyProvider for NoHardwareProvider {
    /// Rejects every hardware challenge-response attempt with [`VaultError::HardwareKey`] when no
    /// concrete USB/HID/FIDO2 provider is wired into the caller.
    ///
    /// # Arguments
    ///
    /// * `&self` - Stateless [`NoHardwareProvider`] instance.
    /// * `_config` - Unused hardware slot configuration.
    /// * `_challenge` - Unused 32-byte slot challenge.
    ///
    /// # Returns
    ///
    /// Always returns `Err(VaultError::HardwareKey(_))`.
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

/// Validates `config`, verifies that `response` matches `config`'s protocol variant, and derives a
/// 32-byte page-pinned additive hardware factor via `HKDF-SHA384` salted with `challenge` and
/// domain-separated under `coyote:v1:cnsa2:hw-factor:otp-hmac-sha1` or
/// `coyote:v1:cnsa2:hw-factor:fido2-hmac-secret`.
///
/// # Arguments
///
/// * `config` - Enrolled [`YubiKeyConfig`] specifying the expected hardware protocol.
/// * `challenge` - 32-byte slot challenge used as the `HKDF-SHA384` salt.
/// * `response` - Zeroizing [`HardwareResponse`] returned by [`HardwareKeyProvider`].
///
/// # Returns
///
/// Returns a 32-byte page-locked [`LockedKey`] ready for [`crate::crypto::derive_composite_pepper`],
/// or [`VaultError::HardwareKey`] if `config` is invalid, [`VaultError::AuthenticationFailed`] on
/// protocol mismatch, or [`VaultError::MemoryLock`] / [`VaultError::Crypto`] on derivation failure.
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

/// Appends a 32-bit little-endian byte-length prefix followed by `bytes` into `output`.
///
/// # Arguments
///
/// * `output` - Destination byte buffer receiving the length-prefixed field.
/// * `bytes` - Payload slice whose length and contents are appended.
///
/// # Returns
///
/// Returns `()` after extending `output`.
fn push_length_prefixed(output: &mut Vec<u8>, bytes: &[u8]) {
    output.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    output.extend_from_slice(bytes);
}

/// Reads a `u32` little-endian length prefix at `*offset` in `bytes`, advances `*offset` across
/// the payload with checked arithmetic, and returns the borrowed subslice.
///
/// # Arguments
///
/// * `bytes` - Input buffer containing canonical binary hardware configuration fields.
/// * `offset` - Mutable byte cursor updated past the consumed 4-byte length and payload bytes.
///
/// # Returns
///
/// Returns the borrowed `&[u8]` field slice, or [`VaultError::AuthenticationFailed`] if `bytes` is
/// truncated or an arithmetic overflow occurs.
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
