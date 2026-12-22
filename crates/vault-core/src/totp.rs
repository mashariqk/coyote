// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! RFC 6238 TOTP authenticator parser (`otpauth://totp/...` & Base32) and code generator.
//!
//! Supports `SHA1`, `SHA256`, and `SHA512` HMAC algorithms, `6..=8` digit codes, and `15..=300`
//! second periods while zeroizing decoded Base32 secrets, intermediate HMAC digests, and generated
//! OTP strings on [`Drop`].

use std::{
    collections::BTreeMap,
    time::{SystemTime, UNIX_EPOCH},
};

use hmac::{Hmac, Mac, digest::KeyInit};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::VaultError;

pub const DEFAULT_TOTP_DIGITS: u8 = 6;
pub const MIN_TOTP_DIGITS: u8 = 6;
pub const MAX_TOTP_DIGITS: u8 = 8;
pub const DEFAULT_TOTP_PERIOD: u16 = 30;
pub const MIN_TOTP_PERIOD: u16 = 15;
pub const MAX_TOTP_PERIOD: u16 = 300;
pub const MAX_TOTP_SECRET_BYTES: usize = 512;
pub const MAX_TOTP_URI_CHARS: usize = 2048;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
pub enum TotpAlgorithm {
    #[default]
    Sha1,
    Sha256,
    Sha512,
}

impl TotpAlgorithm {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Sha1 => "SHA1",
            Self::Sha256 => "SHA256",
            Self::Sha512 => "SHA512",
        }
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct TotpConfig {
    pub secret: Zeroizing<Vec<u8>>,
    pub algorithm: TotpAlgorithm,
    pub digits: u8,
    pub period: u16,
    pub issuer: Option<String>,
    pub account_name: Option<String>,
}

impl std::fmt::Debug for TotpConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TotpConfig")
            .field("secret", &"[REDACTED]")
            .field("algorithm", &self.algorithm)
            .field("digits", &self.digits)
            .field("period", &self.period)
            .field("issuer", &self.issuer.as_ref().map(|_| "[REDACTED]"))
            .field(
                "account_name",
                &self.account_name.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct TotpSnapshot {
    pub code: Zeroizing<String>,
    pub period: u16,
    pub seconds_remaining: u16,
    pub digits: u8,
    pub algorithm: TotpAlgorithm,
    pub issuer: Option<String>,
}

impl std::fmt::Debug for TotpSnapshot {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TotpSnapshot")
            .field("code", &"[REDACTED]")
            .field("period", &self.period)
            .field("seconds_remaining", &self.seconds_remaining)
            .field("digits", &self.digits)
            .field("algorithm", &self.algorithm)
            .field("issuer", &self.issuer.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

fn invalid_totp() -> VaultError {
    VaultError::Crypto("invalid TOTP secret or otpauth URI")
}

fn valid_metadata(value: &str) -> bool {
    !value
        .chars()
        .any(|character| character.is_control() || crate::envelope::is_bidi_control(character))
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn percent_decode(input: &str) -> Result<Zeroizing<String>, VaultError> {
    let mut output = Zeroizing::new(Vec::with_capacity(input.len()));
    let mut bytes = input.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            let high = bytes.next().and_then(hex_nibble).ok_or_else(invalid_totp)?;
            let low = bytes.next().and_then(hex_nibble).ok_or_else(invalid_totp)?;
            output.push((high << 4) | low);
        } else {
            output.push(byte);
        }
    }
    let decoded = std::str::from_utf8(output.as_slice())
        .map_err(|_| invalid_totp())?
        .to_owned();
    Ok(Zeroizing::new(decoded))
}

fn decode_base32(input: &str) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let mut normalized = Zeroizing::new(String::with_capacity(input.len()));
    for character in input.chars() {
        if character.is_ascii_whitespace() || character == '-' {
            continue;
        }
        normalized.push(character);
    }
    let without_padding = normalized.trim_end_matches('=');
    let padding_len = normalized.len().saturating_sub(without_padding.len());
    if without_padding.is_empty()
        || padding_len > 6
        || (padding_len > 0 && !normalized.len().is_multiple_of(8))
        || matches!(without_padding.len() % 8, 1 | 3 | 6)
    {
        return Err(invalid_totp());
    }
    let mut decoded = Zeroizing::new(Vec::with_capacity(
        without_padding.len().saturating_mul(5) / 8,
    ));
    let mut accumulator = 0u32;
    let mut bits = 0u32;
    for character in without_padding.chars() {
        let upper = character.to_ascii_uppercase();
        if !upper.is_ascii() {
            return Err(invalid_totp());
        }
        let value = match upper {
            'A'..='Z' => u32::from(upper as u8 - b'A'),
            '2'..='7' => u32::from(upper as u8 - b'2' + 26),
            _ => return Err(invalid_totp()),
        };
        accumulator = (accumulator << 5) | value;
        bits += 5;
        while bits >= 8 {
            let shift = bits - 8;
            let byte = u8::try_from((accumulator >> shift) & 0xff).map_err(|_| invalid_totp())?;
            decoded.push(byte);
            bits -= 8;
            accumulator &= if bits == 0 {
                0
            } else {
                (1u32 << bits).saturating_sub(1)
            };
        }
    }
    if !(1..=MAX_TOTP_SECRET_BYTES).contains(&decoded.len()) {
        return Err(invalid_totp());
    }
    Ok(decoded)
}

fn parse_algorithm(value: Option<&str>) -> Result<TotpAlgorithm, VaultError> {
    let Some(value) = value else {
        return Ok(TotpAlgorithm::Sha1);
    };
    let normalized = value.to_ascii_uppercase().replace('-', "");
    match normalized.as_str() {
        "SHA1" | "HMACSHA1" => Ok(TotpAlgorithm::Sha1),
        "SHA256" | "HMACSHA256" => Ok(TotpAlgorithm::Sha256),
        "SHA512" | "HMACSHA512" => Ok(TotpAlgorithm::Sha512),
        _ => Err(invalid_totp()),
    }
}

fn parse_digits(value: Option<&str>) -> Result<u8, VaultError> {
    let digits = match value {
        Some(value) => value.parse::<u8>().map_err(|_| invalid_totp())?,
        None => DEFAULT_TOTP_DIGITS,
    };
    if !(MIN_TOTP_DIGITS..=MAX_TOTP_DIGITS).contains(&digits) {
        return Err(invalid_totp());
    }
    Ok(digits)
}

fn parse_period(value: Option<&str>) -> Result<u16, VaultError> {
    let period = match value {
        Some(value) => value.parse::<u16>().map_err(|_| invalid_totp())?,
        None => DEFAULT_TOTP_PERIOD,
    };
    if !(MIN_TOTP_PERIOD..=MAX_TOTP_PERIOD).contains(&period) {
        return Err(invalid_totp());
    }
    Ok(period)
}

impl TotpConfig {
    pub fn parse(input: &str) -> Result<Self, VaultError> {
        let input = input.trim_ascii();
        if input.is_empty()
            || input.chars().count() > MAX_TOTP_URI_CHARS
            || input.chars().any(char::is_control)
        {
            return Err(invalid_totp());
        }
        if input
            .get(..10)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("otpauth://"))
        {
            Self::parse_uri(input)
        } else if input.contains("://") {
            Err(invalid_totp())
        } else {
            Ok(Self {
                secret: decode_base32(input)?,
                algorithm: TotpAlgorithm::Sha1,
                digits: DEFAULT_TOTP_DIGITS,
                period: DEFAULT_TOTP_PERIOD,
                issuer: None,
                account_name: None,
            })
        }
    }

    fn parse_uri(input: &str) -> Result<Self, VaultError> {
        let remainder = input.get(10..).ok_or_else(invalid_totp)?;
        if remainder.contains('#') {
            return Err(invalid_totp());
        }
        let (path, query) = remainder
            .split_once('?')
            .map_or((remainder, ""), |(path, query)| (path, query));
        let (host, raw_label) = path
            .split_once('/')
            .map_or((path, None), |(host, label)| (host, Some(label)));
        if host.eq_ignore_ascii_case("hotp") {
            return Err(VaultError::Crypto(
                "HOTP counters are unsupported; supply a TOTP secret or otpauth://totp URI",
            ));
        }
        if !host.eq_ignore_ascii_case("totp") {
            return Err(invalid_totp());
        }
        let mut parameters = BTreeMap::new();
        for pair in query.split('&').filter(|pair| !pair.is_empty()) {
            let (key, value) = pair.split_once('=').ok_or_else(invalid_totp)?;
            let key = percent_decode(key)?.to_ascii_lowercase();
            let value = percent_decode(value)?;
            if parameters.insert(key, value).is_some() {
                return Err(invalid_totp());
            }
        }
        let secret = parameters.get("secret").ok_or_else(invalid_totp)?.as_str();
        let secret = decode_base32(secret)?;
        let algorithm = parse_algorithm(parameters.get("algorithm").map(|value| value.as_str()))?;
        let digits = parse_digits(parameters.get("digits").map(|value| value.as_str()))?;
        let period = parse_period(parameters.get("period").map(|value| value.as_str()))?;
        let mut issuer = None;
        let mut account_name = None;
        if let Some(raw_label) = raw_label.filter(|label| !label.is_empty()) {
            let label = percent_decode(raw_label)?;
            if let Some((label_issuer, account)) = label.split_once(':') {
                issuer = Some(label_issuer.trim().to_owned());
                account_name = Some(account.trim().to_owned());
            } else {
                account_name = Some(label.trim().to_owned());
            }
        }
        if let Some(value) = parameters.get("issuer") {
            let trimmed = value.trim();
            if trimmed.is_empty() {
                return Err(invalid_totp());
            }
            issuer = Some(trimmed.to_owned());
        }
        if issuer
            .as_deref()
            .is_some_and(|value| !valid_metadata(value))
            || account_name
                .as_deref()
                .is_some_and(|value| !valid_metadata(value))
        {
            return Err(invalid_totp());
        }
        Ok(Self {
            secret,
            algorithm,
            digits,
            period,
            issuer,
            account_name,
        })
    }

    fn validate(&self) -> Result<(), VaultError> {
        if !(1..=MAX_TOTP_SECRET_BYTES).contains(&self.secret.len())
            || !(MIN_TOTP_DIGITS..=MAX_TOTP_DIGITS).contains(&self.digits)
            || !(MIN_TOTP_PERIOD..=MAX_TOTP_PERIOD).contains(&self.period)
            || self
                .issuer
                .as_deref()
                .is_some_and(|value| !valid_metadata(value))
            || self
                .account_name
                .as_deref()
                .is_some_and(|value| !valid_metadata(value))
        {
            return Err(invalid_totp());
        }
        Ok(())
    }

    pub fn generate_at(&self, unix_seconds: u64) -> Result<TotpSnapshot, VaultError> {
        self.validate()?;
        let counter = unix_seconds
            .checked_div(u64::from(self.period))
            .ok_or(VaultError::Crypto("invalid TOTP period"))?;
        let rem = unix_seconds
            .checked_rem(u64::from(self.period))
            .ok_or(VaultError::Crypto("invalid TOTP period"))?;
        let seconds_remaining = u16::try_from(u64::from(self.period).saturating_sub(rem))
            .map_err(|_| VaultError::Crypto("invalid TOTP period"))?;
        let digest: Zeroizing<Vec<u8>> = match self.algorithm {
            TotpAlgorithm::Sha1 => {
                let mut mac = <Hmac<Sha1> as KeyInit>::new_from_slice(self.secret.as_slice())
                    .map_err(|_| invalid_totp())?;
                Mac::update(&mut mac, &counter.to_be_bytes());
                let mut raw = Mac::finalize(mac).into_bytes();
                let out = Zeroizing::new(raw.as_slice().to_vec());
                raw.as_mut_slice().zeroize();
                out
            }
            TotpAlgorithm::Sha256 => {
                let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(self.secret.as_slice())
                    .map_err(|_| invalid_totp())?;
                Mac::update(&mut mac, &counter.to_be_bytes());
                let mut raw = Mac::finalize(mac).into_bytes();
                let out = Zeroizing::new(raw.as_slice().to_vec());
                raw.as_mut_slice().zeroize();
                out
            }
            TotpAlgorithm::Sha512 => {
                let mut mac = <Hmac<Sha512> as KeyInit>::new_from_slice(self.secret.as_slice())
                    .map_err(|_| invalid_totp())?;
                Mac::update(&mut mac, &counter.to_be_bytes());
                let mut raw = Mac::finalize(mac).into_bytes();
                let out = Zeroizing::new(raw.as_slice().to_vec());
                raw.as_mut_slice().zeroize();
                out
            }
        };
        let offset = usize::from(digest.last().ok_or_else(invalid_totp)? & 0x0f);
        let selected = digest
            .get(offset..offset.saturating_add(4))
            .filter(|selected| selected.len() == 4)
            .ok_or_else(invalid_totp)?;
        let mut bytes = Zeroizing::new([0u8; 4]);
        bytes.copy_from_slice(selected);
        let binary = u32::from_be_bytes(*bytes) & 0x7fff_ffff;
        let modulus = 10u32
            .checked_pow(u32::from(self.digits))
            .ok_or_else(invalid_totp)?;
        let value = binary % modulus;
        let code = Zeroizing::new(format!("{value:0width$}", width = usize::from(self.digits)));
        Ok(TotpSnapshot {
            code,
            period: self.period,
            seconds_remaining,
            digits: self.digits,
            algorithm: self.algorithm,
            issuer: self.issuer.clone(),
        })
    }

    pub fn generate_now(&self) -> Result<TotpSnapshot, VaultError> {
        let unix_seconds = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| VaultError::Crypto("system clock is before Unix epoch"))?
            .as_secs();
        self.generate_at(unix_seconds)
    }
}
