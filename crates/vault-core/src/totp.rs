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

/// Returns whether `byte` is an RFC 3986 unreserved ASCII byte (`A-Z`, `a-z`, `0-9`, `-`, `.`,
/// `_`, `~`) that requires no percent-encoding in `otpauth://` labels or query parameters.
///
/// # Arguments
///
/// * `byte` - Single UTF-8 byte to test.
///
/// # Returns
///
/// Returns `true` when `byte` may appear literally, or `false` when it must be emitted as `%XX`.
fn is_rfc3986_unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~')
}

/// RFC 3986 percent-encodes the longest UTF-8 scalar prefix of `input` whose encoded ASCII form
/// fits within `max_encoded_bytes`, pre-allocating exact capacity so no heap reallocation occurs.
///
/// # Arguments
///
/// * `input` - Raw UTF-8 issuer or account label string to percent-encode.
/// * `max_encoded_bytes` - Upper bound on the returned ASCII byte length.
///
/// # Returns
///
/// Returns a [`Zeroizing<String>`] containing the percent-encoded ASCII prefix (`<= max_encoded_bytes`).
fn percent_encode_bounded(input: &str, max_encoded_bytes: usize) -> Zeroizing<String> {
    const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";
    let mut prefix_bytes = 0usize;
    let mut exact_out_len = 0usize;
    let mut utf8_buf = [0u8; 4];
    for ch in input.chars() {
        let encoded_utf8 = ch.encode_utf8(&mut utf8_buf);
        let mut char_out_len = 0usize;
        for &byte in encoded_utf8.as_bytes() {
            char_out_len =
                char_out_len.saturating_add(if is_rfc3986_unreserved(byte) { 1 } else { 3 });
        }
        if exact_out_len.saturating_add(char_out_len) > max_encoded_bytes {
            break;
        }
        exact_out_len = exact_out_len.saturating_add(char_out_len);
        prefix_bytes = prefix_bytes.saturating_add(ch.len_utf8());
    }
    let mut encoded = Zeroizing::new(String::with_capacity(exact_out_len));
    if let Some(prefix) = input.get(..prefix_bytes) {
        for byte in prefix.bytes() {
            if is_rfc3986_unreserved(byte) {
                encoded.push(char::from(byte));
            } else {
                encoded.push('%');
                let hi = usize::from((byte >> 4) & 0x0f);
                let lo = usize::from(byte & 0x0f);
                if let Some(&ch) = HEX_UPPER.get(hi) {
                    encoded.push(char::from(ch));
                }
                if let Some(&ch) = HEX_UPPER.get(lo) {
                    encoded.push(char::from(ch));
                }
            }
        }
    }
    encoded
}

/// Encodes raw binary secret bytes into canonical uppercase unpadded RFC 4648 Base32 (`A-Z`,
/// `2-7`) inside a [`Zeroizing<String>`].
///
/// # Arguments
///
/// * `bytes` - Decoded binary TOTP shared secret slice.
///
/// # Returns
///
/// Returns a [`Zeroizing<String>`] containing the uppercase unpadded RFC 4648 Base32 secret.
fn encode_base32_unpadded(bytes: &[u8]) -> Zeroizing<String> {
    const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let capacity = bytes.len().saturating_mul(8).saturating_add(4) / 5;
    let mut output = Zeroizing::new(String::with_capacity(capacity));
    let mut accumulator = 0u32;
    let mut bits = 0u32;
    for &byte in bytes {
        accumulator = (accumulator << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = usize::try_from((accumulator >> bits) & 0x1f).unwrap_or(0);
            if let Some(&ch) = BASE32_ALPHABET.get(idx) {
                output.push(char::from(ch));
            }
            accumulator &= if bits == 0 {
                0
            } else {
                (1u32 << bits).saturating_sub(1)
            };
        }
    }
    if bits > 0 {
        let idx = usize::try_from((accumulator << (5 - bits)) & 0x1f).unwrap_or(0);
        if let Some(&ch) = BASE32_ALPHABET.get(idx) {
            output.push(char::from(ch));
        }
    }
    output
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

    /// Encodes this [`TotpConfig`]'s binary shared secret as canonical uppercase unpadded RFC 4648
    /// Base32 (`A-Z`, `2-7`) inside a [`Zeroizing<String>`] for standard interchange formats such
    /// as FIDO Alliance `CXF`.
    ///
    /// # Arguments
    ///
    /// * `&self` - The [`TotpConfig`] whose decoded shared secret should be Base32-encoded.
    ///
    /// # Returns
    ///
    /// Returns a [`Zeroizing<String>`] containing the uppercase unpadded RFC 4648 Base32 secret.
    pub fn encode_base32_secret(&self) -> Zeroizing<String> {
        encode_base32_unpadded(self.secret.as_slice())
    }

    /// Formats this [`TotpConfig`] as a canonical RFC 3986 percent-encoded `otpauth://totp/...`
    /// URI preserving `secret`, `algorithm`, `digits`, `period`, and optional `issuer` metadata
    /// strictly within [`MAX_TOTP_URI_CHARS`] (`2048` ASCII chars) with zero post-secret heap
    /// reallocation.
    ///
    /// # Arguments
    ///
    /// * `&self` - The [`TotpConfig`] to serialize.
    /// * `fallback_account` - Account name used in the URI label when `self.account_name` is
    ///   absent or blank (defaults to `"account"` if both are empty after sanitization).
    ///
    /// # Returns
    ///
    /// Returns a [`Zeroizing<String>`] holding the canonical `otpauth://totp/...` URI.
    pub fn to_otpauth_uri(&self, fallback_account: &str) -> Zeroizing<String> {
        let raw_account = self
            .account_name
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty() && valid_metadata(value))
            .unwrap_or_else(|| fallback_account.trim());
        let mut cleaned_account = Zeroizing::new(String::with_capacity(raw_account.len()));
        for character in raw_account.chars() {
            if !character.is_control() && !crate::envelope::is_bidi_control(character) {
                cleaned_account.push(character);
            }
        }
        let issuer = self
            .issuer
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty() && valid_metadata(value));

        let encoded_secret = self.encode_base32_secret();
        let alg_str = self.algorithm.as_str();
        let digits_str = self.digits.to_string();
        let period_str = self.period.to_string();

        // Fixed ASCII frame: "otpauth://totp/" + "?secret=" + secret + "&algorithm=" + alg
        //                  + "&digits=" + digits + "&period=" + period
        const SCHEME_PREFIX: &str = "otpauth://totp/";
        const SECRET_PARAM: &str = "?secret=";
        const ALG_PARAM: &str = "&algorithm=";
        const DIGITS_PARAM: &str = "&digits=";
        const PERIOD_PARAM: &str = "&period=";
        const ISSUER_PARAM: &str = "&issuer=";

        let fixed_len = SCHEME_PREFIX
            .len()
            .saturating_add(SECRET_PARAM.len())
            .saturating_add(encoded_secret.len())
            .saturating_add(ALG_PARAM.len())
            .saturating_add(alg_str.len())
            .saturating_add(DIGITS_PARAM.len())
            .saturating_add(digits_str.len())
            .saturating_add(PERIOD_PARAM.len())
            .saturating_add(period_str.len());
        let mut remaining_budget = MAX_TOTP_URI_CHARS.saturating_sub(fixed_len);

        // Allocate query `&issuer=` first (up to half of remaining budget while reserving space
        // for the path label so long non-ASCII issuers never truncate the URI past 2048 chars).
        let encoded_query_issuer: Option<Zeroizing<String>> = issuer.and_then(|iss| {
            let reserve_for_label = 64usize.min(remaining_budget);
            let avail_for_issuer_param = remaining_budget.saturating_sub(reserve_for_label);
            if avail_for_issuer_param <= ISSUER_PARAM.len() {
                return None;
            }
            let max_iss_bytes = (avail_for_issuer_param - ISSUER_PARAM.len()).min(512);
            let enc = percent_encode_bounded(iss, max_iss_bytes);
            if enc.is_empty() {
                return None;
            }
            remaining_budget =
                remaining_budget.saturating_sub(ISSUER_PARAM.len().saturating_add(enc.len()));
            Some(enc)
        });

        // Emit a colon-free `<label_issuer>:` prefix before `<account>` when an issuer is present
        // and fits within budget so `parse_uri`'s `split_once(':')` preserves colons inside
        // `account` (while `&issuer=` preserves any colons inside `issuer`).
        let encoded_label_issuer: Option<Zeroizing<String>> =
            if let (Some(iss), Some(_)) = (issuer, encoded_query_issuer.as_ref()) {
                let mut colon_free = Zeroizing::new(String::with_capacity(iss.len()));
                for ch in iss.chars() {
                    colon_free.push(if ch == ':' { ' ' } else { ch });
                }
                let label_iss_trimmed = colon_free.trim();
                let label_iss_src = if label_iss_trimmed.is_empty() {
                    "issuer"
                } else {
                    label_iss_trimmed
                };
                // Leave room for ':' plus at least 32 bytes for the account label.
                if remaining_budget > 33 {
                    let max_prefix = remaining_budget.saturating_sub(33).min(256);
                    let enc = percent_encode_bounded(label_iss_src, max_prefix);
                    if !enc.is_empty() {
                        remaining_budget = remaining_budget.saturating_sub(enc.len() + 1);
                        Some(enc)
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            };

        // Without an `<issuer>:` prefix, `parse_uri` splits any `:` in the path label into a
        // phantom `issuer`; sanitize `:` from the path account when no prefix is emitted.
        let mut sanitized_account = Zeroizing::new(String::with_capacity(cleaned_account.len()));
        if encoded_label_issuer.is_none() {
            for seg in cleaned_account
                .split(|ch: char| ch == ':' || ch.is_whitespace())
                .filter(|seg| !seg.is_empty())
            {
                if !sanitized_account.is_empty() {
                    sanitized_account.push(' ');
                }
                sanitized_account.push_str(seg);
            }
        } else {
            sanitized_account.push_str(cleaned_account.trim());
        }
        let account_src = if sanitized_account.is_empty() {
            "account"
        } else {
            sanitized_account.as_str()
        };
        let mut encoded_account = percent_encode_bounded(account_src, remaining_budget);
        if encoded_account.is_empty() && remaining_budget >= "account".len() {
            encoded_account = Zeroizing::new("account".to_owned());
        }

        // Compute exact total ASCII byte length before allocating `uri` so `Zeroizing<String>`
        // NEVER reallocates after `encoded_secret` is pushed into the buffer.
        let mut exact_total_len = fixed_len.saturating_add(encoded_account.len());
        if let Some(ref prefix) = encoded_label_issuer {
            exact_total_len = exact_total_len
                .saturating_add(prefix.len())
                .saturating_add(1);
        }
        if let Some(ref q_iss) = encoded_query_issuer {
            exact_total_len = exact_total_len
                .saturating_add(ISSUER_PARAM.len())
                .saturating_add(q_iss.len());
        }

        let mut uri = Zeroizing::new(String::with_capacity(exact_total_len));
        uri.push_str(SCHEME_PREFIX);
        if let Some(ref prefix) = encoded_label_issuer {
            uri.push_str(prefix.as_str());
            uri.push(':');
        }
        uri.push_str(encoded_account.as_str());
        uri.push_str(SECRET_PARAM);
        uri.push_str(encoded_secret.as_str());
        uri.push_str(ALG_PARAM);
        uri.push_str(alg_str);
        uri.push_str(DIGITS_PARAM);
        uri.push_str(&digits_str);
        uri.push_str(PERIOD_PARAM);
        uri.push_str(&period_str);
        if let Some(ref q_iss) = encoded_query_issuer {
            uri.push_str(ISSUER_PARAM);
            uri.push_str(q_iss.as_str());
        }
        uri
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_base32_and_to_otpauth_uri_round_trip() {
        for raw in [
            b"1".as_slice(),
            b"12".as_slice(),
            b"123".as_slice(),
            b"1234".as_slice(),
            b"12345".as_slice(),
            b"12345678901234567890".as_slice(),
        ] {
            let cfg = TotpConfig {
                secret: Zeroizing::new(raw.to_vec()),
                algorithm: TotpAlgorithm::Sha256,
                digits: 8,
                period: 60,
                issuer: Some("Acme:Corp & Co/Sec".to_owned()),
                account_name: Some("team:alice+tag@example.com".to_owned()),
            };
            let b32 = cfg.encode_base32_secret();
            assert!(!b32.contains('='));
            assert_eq!(decode_base32(&b32).unwrap().as_slice(), raw);

            let uri = cfg.to_otpauth_uri("fallback");
            assert!(uri.chars().count() <= MAX_TOTP_URI_CHARS);
            let reparsed = TotpConfig::parse(&uri).unwrap();
            assert_eq!(reparsed.secret.as_slice(), raw);
            assert_eq!(reparsed.algorithm, TotpAlgorithm::Sha256);
            assert_eq!(reparsed.digits, 8);
            assert_eq!(reparsed.period, 60);
            assert_eq!(reparsed.issuer.as_deref(), Some("Acme:Corp & Co/Sec"));
            assert_eq!(
                reparsed.account_name.as_deref(),
                Some("team:alice+tag@example.com")
            );
            assert_eq!(
                cfg.generate_at(1_750_000_000).unwrap().code.as_str(),
                reparsed.generate_at(1_750_000_000).unwrap().code.as_str()
            );
        }

        // Without an issuer, colons in account/fallback labels must never inject a phantom issuer.
        for (acct, expected) in [("AWS: Root", "AWS Root"), (":alice", "alice")] {
            let cfg = TotpConfig {
                secret: Zeroizing::new(b"12345678901234567890".to_vec()),
                algorithm: TotpAlgorithm::Sha1,
                digits: 6,
                period: 30,
                issuer: None,
                account_name: Some(acct.to_owned()),
            };
            let uri = cfg.to_otpauth_uri("fallback");
            let reparsed = TotpConfig::parse(&uri).unwrap();
            assert_eq!(reparsed.issuer, None);
            assert_eq!(reparsed.account_name.as_deref(), Some(expected));
        }

        // Long non-ASCII issuer + 4,096-char CJK account must stay strictly <= MAX_TOTP_URI_CHARS
        // and parse cleanly without dropping the TOTP secret.
        let huge_issuer = "日本語発行者".repeat(25);
        let huge_account = "利用者名".repeat(1024);
        let cfg = TotpConfig {
            secret: Zeroizing::new(vec![0x5Au8; MAX_TOTP_SECRET_BYTES]),
            algorithm: TotpAlgorithm::Sha512,
            digits: 8,
            period: 60,
            issuer: Some(huge_issuer),
            account_name: None,
        };
        let uri = cfg.to_otpauth_uri(&huge_account);
        assert!(uri.chars().count() <= MAX_TOTP_URI_CHARS);
        let reparsed = TotpConfig::parse(&uri).unwrap();
        assert_eq!(reparsed.secret.as_slice(), cfg.secret.as_slice());
        assert_eq!(reparsed.digits, 8);
        assert_eq!(reparsed.period, 60);
        assert_eq!(reparsed.algorithm, TotpAlgorithm::Sha512);
        assert!(reparsed.issuer.is_some());
    }
}
