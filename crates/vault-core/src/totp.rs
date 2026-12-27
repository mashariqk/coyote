// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! RFC 6238 Time-Based One-Time Password (`TOTP`) parser and code generator.
//!
//! Parses both standard `otpauth://totp/...` provisioning URIs (with percent-encoded labels,
//! issuer/account metadata, and duplicate-query rejection) and standalone whitespace- or
//! hyphen-separated RFC 4648 Base32 shared secrets into [`TotpConfig`]. Counter-based
//! `otpauth://hotp` URIs, URI fragments, ASCII control characters, and Unicode BiDi override
//! characters are rejected pre-evaluation.
//!
//! Supports `HMAC-SHA1`, `HMAC-SHA256`, and `HMAC-SHA512` ([`TotpAlgorithm`]), `6..=8` output
//! digits, `15..=300`-second time steps, and up to `512`-byte decoded secrets. Decoded secret
//! bytes, intermediate HMAC outputs, 4-byte dynamic truncation slices, and formatted OTP strings
//! in [`TotpSnapshot`] are wrapped in [`Zeroizing`] and redacted in [`std::fmt::Debug`].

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

/// Default RFC 6238 TOTP code width (`6` decimal digits).
pub const DEFAULT_TOTP_DIGITS: u8 = 6;
/// Minimum accepted TOTP code width (`6` decimal digits).
pub const MIN_TOTP_DIGITS: u8 = 6;
/// Maximum accepted TOTP code width (`8` decimal digits).
pub const MAX_TOTP_DIGITS: u8 = 8;
/// Default RFC 6238 TOTP time-step duration (`30` seconds).
pub const DEFAULT_TOTP_PERIOD: u16 = 30;
/// Minimum accepted TOTP time-step duration (`15` seconds).
pub const MIN_TOTP_PERIOD: u16 = 15;
/// Maximum accepted TOTP time-step duration (`300` seconds / `5` minutes).
pub const MAX_TOTP_PERIOD: u16 = 300;
/// Maximum decoded TOTP shared-secret length (`512` bytes).
pub const MAX_TOTP_SECRET_BYTES: usize = 512;
/// Maximum character count accepted for a raw Base32 secret or `otpauth://totp` URI (`2048`).
pub const MAX_TOTP_URI_CHARS: usize = 2048;

/// RFC 6238 HMAC digest algorithm used to derive TOTP dynamic truncation codes.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
pub enum TotpAlgorithm {
    /// `HMAC-SHA1` (`160`-bit digest, RFC 6238 default).
    #[default]
    Sha1,
    /// `HMAC-SHA256` (`256`-bit digest).
    Sha256,
    /// `HMAC-SHA512` (`512`-bit digest).
    Sha512,
}

impl TotpAlgorithm {
    /// Returns the canonical uppercase `otpauth://` algorithm identifier string.
    ///
    /// # Arguments
    ///
    /// * `&self` - The [`TotpAlgorithm`] variant to format.
    ///
    /// # Returns
    ///
    /// Returns `"SHA1"`, `"SHA256"`, or `"SHA512"`.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Sha1 => "SHA1",
            Self::Sha256 => "SHA256",
            Self::Sha512 => "SHA512",
        }
    }
}

/// Validated, zeroizing TOTP authenticator configuration holding the decoded binary shared secret,
/// HMAC digest algorithm, digit count, step period, and optional issuer/account metadata.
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
    /// Formats [`TotpConfig`] with `secret`, `issuer`, and `account_name` replaced by
    /// `"[REDACTED]"` so debug output exposes only non-sensitive step parameters.
    ///
    /// # Arguments
    ///
    /// * `&self` - The [`TotpConfig`] being formatted.
    /// * `formatter` - Destination [`std::fmt::Formatter`].
    ///
    /// # Returns
    ///
    /// Returns [`std::fmt::Result`] indicating whether formatting succeeded.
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

/// Point-in-time generated TOTP code paired with step countdown metadata and zeroized on drop.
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
    /// Formats [`TotpSnapshot`] with `code` and `issuer` redacted as `"[REDACTED]"` to prevent
    /// live OTP codes or service identifiers from leaking into logs.
    ///
    /// # Arguments
    ///
    /// * `&self` - The [`TotpSnapshot`] being formatted.
    /// * `formatter` - Destination [`std::fmt::Formatter`].
    ///
    /// # Returns
    ///
    /// Returns [`std::fmt::Result`] indicating whether formatting succeeded.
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

/// Constructs the canonical [`VaultError::Crypto`] error returned for malformed TOTP secrets or
/// `otpauth://` URIs.
///
/// # Arguments
///
/// * None.
///
/// # Returns
///
/// Returns `VaultError::Crypto("invalid TOTP secret or otpauth URI")`.
fn invalid_totp() -> VaultError {
    VaultError::Crypto("invalid TOTP secret or otpauth URI")
}

/// Verifies that an issuer or account label string contains no Unicode control or BiDi-override
/// characters.
///
/// # Arguments
///
/// * `value` - Decoded URI label, issuer, or account-name text to inspect.
///
/// # Returns
///
/// Returns `true` when every character is free of control and BiDi-spoofing code points, or
/// `false` otherwise.
fn valid_metadata(value: &str) -> bool {
    !value
        .chars()
        .any(|character| character.is_control() || crate::envelope::is_bidi_control(character))
}

/// Converts a single ASCII hexadecimal byte (`0-9`, `a-f`, `A-F`) into its 4-bit numeric value.
///
/// # Arguments
///
/// * `byte` - Single ASCII byte following a `'%'` escape in a URI component.
///
/// # Returns
///
/// Returns `Some(0..=15)` when `byte` is a valid ASCII hex digit, or `None` otherwise.
fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Percent-decodes an `otpauth://` URI path or query component into a valid UTF-8
/// `Zeroizing<String>`, rejecting truncated `%XX` escapes and non-UTF-8 byte sequences.
///
/// # Arguments
///
/// * `input` - Raw URI label, query parameter key, or query parameter value slice.
///
/// # Returns
///
/// Returns a `Zeroizing<String>` containing the decoded UTF-8 text, or [`VaultError::Crypto`] on
/// invalid `%XX` hex escapes or invalid UTF-8 bytes.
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

/// Strips ASCII whitespace and hyphens, validates RFC 4648 Base32 alphabet (`A-Z`, `2-7`,
/// case-insensitive) and optional `=` quantum padding, and decodes `1..=512` secret bytes into a
/// `Zeroizing<Vec<u8>>`.
///
/// # Arguments
///
/// * `input` - Base32-encoded TOTP secret string (from standalone user input or URI `secret=`).
///
/// # Returns
///
/// Returns a `Zeroizing<Vec<u8>>` containing the decoded secret key bytes, or
/// [`VaultError::Crypto`] if padding, quantum length, alphabet characters, or decoded byte bounds
/// (`1..=512`) are invalid.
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

/// Parses an optional `otpauth://` `algorithm` query parameter (such as `"SHA1"`, `"SHA256"`,
/// `"SHA-512"`, or `"HMAC-SHA256"`), defaulting to [`TotpAlgorithm::Sha1`].
///
/// # Arguments
///
/// * `value` - Optional percent-decoded `algorithm` query string.
///
/// # Returns
///
/// Returns the matching [`TotpAlgorithm`], or [`VaultError::Crypto`] if an unrecognized digest
/// algorithm is requested.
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

/// Parses an optional `otpauth://` `digits` query parameter and enforces `6..=8` output digits
/// (defaulting to [`DEFAULT_TOTP_DIGITS`]).
///
/// # Arguments
///
/// * `value` - Optional percent-decoded `digits` query string.
///
/// # Returns
///
/// Returns the validated `u8` digit count in `6..=8`, or [`VaultError::Crypto`] if non-numeric or
/// out of range.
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

/// Parses an optional `otpauth://` `period` query parameter and enforces `15..=300` seconds
/// (defaulting to [`DEFAULT_TOTP_PERIOD`]).
///
/// # Arguments
///
/// * `value` - Optional percent-decoded `period` query string.
///
/// # Returns
///
/// Returns the validated `u16` step duration in seconds, or [`VaultError::Crypto`] if non-numeric
/// or outside `15..=300`.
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
    /// Parses either an `otpauth://totp/...` URI or a raw Base32 shared secret into a validated
    /// [`TotpConfig`], enforcing character-count (`<= 2048`) and control-character checks first.
    ///
    /// # Arguments
    ///
    /// * `input` - Raw `otpauth://totp/...` URI or Base32 secret string.
    ///
    /// # Returns
    ///
    /// Returns a validated [`TotpConfig`] (defaulting raw Base32 secrets to `SHA1`, `6` digits,
    /// `30`s period), or [`VaultError::Crypto`] if the URI scheme, parameters, or Base32 secret
    /// are invalid.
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

    /// Parses a validated `otpauth://` URI, rejecting `#` fragments, `hotp` or unknown authority
    /// types, duplicate query keys, empty `issuer=` overrides, and BiDi/control characters.
    ///
    /// # Arguments
    ///
    /// * `input` - Trimmed string known to start with an ASCII case-insensitive `"otpauth://"`
    ///   prefix.
    ///
    /// # Returns
    ///
    /// Returns the populated [`TotpConfig`], or [`VaultError::Crypto`] if the authority is `hotp`
    /// or malformed, `secret` is missing/invalid, or any parameter fails validation.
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

    /// Re-verifies secret length (`1..=512`), digit width (`6..=8`), step period (`15..=300`), and
    /// BiDi/control hygiene on manually constructed [`TotpConfig`] instances prior to HMAC code
    /// generation.
    ///
    /// # Arguments
    ///
    /// * `&self` - The [`TotpConfig`] to validate before computing an OTP code.
    ///
    /// # Returns
    ///
    /// Returns `Ok(())` if all invariants hold, or [`VaultError::Crypto`] otherwise.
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

    /// Computes the RFC 6238 TOTP code and remaining time-step seconds at an explicit Unix
    /// timestamp using 8-byte big-endian step counter HMAC evaluation and RFC 4226 dynamic
    /// truncation while zeroizing all intermediate HMAC buffers.
    ///
    /// # Arguments
    ///
    /// * `&self` - Validated [`TotpConfig`] holding the shared secret and step parameters.
    /// * `unix_seconds` - Seconds elapsed since the Unix epoch (`1970-01-01T00:00:00Z`).
    ///
    /// # Returns
    ///
    /// Returns a zeroizing [`TotpSnapshot`] containing the zero-padded OTP code and countdown
    /// seconds, or [`VaultError::Crypto`] if configuration validation or arithmetic checks fail.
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

    /// Reads the current wall-clock Unix timestamp from [`SystemTime::now`] and generates the live
    /// RFC 6238 [`TotpSnapshot`].
    ///
    /// # Arguments
    ///
    /// * `&self` - Validated [`TotpConfig`] holding the shared secret and step parameters.
    ///
    /// # Returns
    ///
    /// Returns the live [`TotpSnapshot`], or [`VaultError::Crypto`] if the system clock precedes
    /// [`UNIX_EPOCH`] or [`TotpConfig::generate_at`] fails.
    pub fn generate_now(&self) -> Result<TotpSnapshot, VaultError> {
        let unix_seconds = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| VaultError::Crypto("system clock is before Unix epoch"))?
            .as_secs();
        self.generate_at(unix_seconds)
    }
}
