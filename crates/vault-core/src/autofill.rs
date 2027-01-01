// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Phishing-resistant web origin and mobile package autofill matching plus unbiased CSPRNG
//! password and EFF diceware passphrase generation.
//!
//! Shared across `coyoted` (for Chrome and Firefox Native Messaging browser extensions) and
//! `coyote-uniffi` (for iOS and Android AutoFill providers) so all clients enforce one canonical,
//! `#![forbid(unsafe_code)]`, zero-I/O URL/origin security policy and secret generator.

use psl::{List, Psl};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::{
    VaultError,
    emergency::EFF_SHORT_WORDLIST_2,
    envelope::{CustomFieldKind, ItemType, RecordKind, VaultRecord},
};

/// Maximum UTF-8 byte length accepted for a candidate autofill origin or stored URL (`2,048` B).
pub const MAX_AUTOFILL_URL_BYTES: usize = 2_048;
/// Minimum generated character password length (`12` characters).
pub const MIN_GENERATED_PASSWORD_LEN: usize = 12;
/// Maximum generated character password length (`128` characters).
pub const MAX_GENERATED_PASSWORD_LEN: usize = 128;
/// Minimum generated EFF diceware passphrase word count (`4` words, ~51.7 bits).
pub const MIN_GENERATED_PASSPHRASE_WORDS: usize = 4;
/// Maximum generated EFF diceware passphrase word count (`12` words, ~155 bits).
pub const MAX_GENERATED_PASSPHRASE_WORDS: usize = 12;

const LOWER_CHARS: &[u8] = b"abcdefghijkmnopqrstuvwxyz";
const UPPER_CHARS: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
const DIGIT_CHARS: &[u8] = b"23456789";
const SYMBOL_CHARS: &[u8] = b"!@#$%^&*-_=+?";

/// Ranked strength of a match between a requesting autofill origin and a stored item URL.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutofillMatchRank {
    /// Requesting host shares the same registrable `eTLD+1` domain and compatible default port.
    RegistrableDomain = 1,
    /// Requesting host is a direct subdomain of the stored host on the same effective port.
    Subdomain = 2,
    /// Requesting scheme, host, and effective port (or Android APK package + signing digest) match exactly.
    ExactOrigin = 3,
}

/// Validated, canonicalized web or mobile application origin requesting autofill candidates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParsedAutofillOrigin {
    /// Canonical `https://` (or loopback `http://`) web origin with normalized host and effective port.
    Web {
        /// Lowercase `"https"` or loopback-only `"http"`.
        scheme: String,
        /// Lowercase validated hostname or bracketed `[::1]` loopback literal.
        host: String,
        /// Effective TCP port (`443` for `https`, `80` for `http` when omitted).
        port: u16,
        /// Whether an explicit non-default `:port` was specified.
        non_default_port: bool,
    },
    /// Verified Android application package origin (`android://<64-hex-sha256-cert>@<package>`).
    AndroidApp {
        /// Lowercase 64-character hexadecimal SHA-256 digest of the caller APK signing certificate.
        cert_sha256_hex: String,
        /// Validated Android application package identifier (e.g. `"com.example.mobile"`).
        package_name: String,
    },
}

impl ParsedAutofillOrigin {
    /// Parses and validates an untrusted autofill request origin, rejecting cleartext non-loopback
    /// `http://`, `@` userinfo tricks, BiDi/control characters, malformed ports, and unverified
    /// Android package URIs.
    ///
    /// # Arguments
    /// * `raw` - Raw origin or URL string reported by a browser tab or mobile OS AutoFill service.
    ///
    /// # Returns
    /// * `Ok(ParsedAutofillOrigin)` on valid `https://`, loopback `http://`, or signed `android://`
    ///   input, or `Err(VaultError::Serialization)` if invalid or insecure.
    pub fn parse(raw: &str) -> Result<Self, VaultError> {
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || trimmed.len() > MAX_AUTOFILL_URL_BYTES
            || contains_forbidden_url_chars(trimmed)
        {
            return Err(VaultError::Serialization);
        }
        if let Some(android_rest) = strip_ascii_case_prefix(trimmed, "android://") {
            return parse_android_request_origin(android_rest);
        }
        let (scheme, host, port, non_default_port) = parse_web_origin_components(trimmed, false)?;
        Ok(Self::Web {
            scheme,
            host,
            port,
            non_default_port,
        })
    }

    /// Formats the canonical normalized origin string suitable for display or storing on new logins.
    ///
    /// # Arguments
    /// * `&self` - Validated [`ParsedAutofillOrigin`] to format.
    ///
    /// # Returns
    /// * Canonical origin string (`https://host`, `https://host:8443`, or `android://<sha256>@<pkg>`).
    pub fn canonical_origin(&self) -> String {
        match self {
            Self::Web {
                scheme,
                host,
                port,
                non_default_port,
            } => {
                if *non_default_port {
                    format!("{scheme}://{host}:{port}")
                } else {
                    format!("{scheme}://{host}")
                }
            }
            Self::AndroidApp {
                cert_sha256_hex,
                package_name,
            } => format!("android://{cert_sha256_hex}@{package_name}"),
        }
    }

    /// Returns the normalized web hostname when `self` is [`ParsedAutofillOrigin::Web`], or `None`
    /// for Android package origins.
    ///
    /// # Arguments
    /// * `&self` - Validated [`ParsedAutofillOrigin`].
    ///
    /// # Returns
    /// * `Some(&str)` web hostname slice, or `None`.
    pub fn web_host(&self) -> Option<&str> {
        match self {
            Self::Web { host, .. } => Some(host.as_str()),
            Self::AndroidApp { .. } => None,
        }
    }

    /// Returns a concise human-readable host or package label for default new-login titles.
    ///
    /// # Arguments
    /// * `&self` - Validated [`ParsedAutofillOrigin`].
    ///
    /// # Returns
    /// * Borrowed `&str` hostname or Android package name.
    pub fn display_host(&self) -> &str {
        match self {
            Self::Web { host, .. } => host.as_str(),
            Self::AndroidApp { package_name, .. } => package_name.as_str(),
        }
    }
}

/// Evaluates whether `stored_url` on a vault login item is authorized to autofill into
/// `request_origin`, returning its [`AutofillMatchRank`] when permitted.
///
/// # Arguments
/// * `stored_url` - URL or `android://` URI saved on a `VaultRecord` or `ItemSummary`.
/// * `request_origin` - Validated [`ParsedAutofillOrigin`] of the active browser tab or mobile app.
///
/// # Returns
/// * `Some(AutofillMatchRank)` when `stored_url` safely matches `request_origin`, or `None` on
///   scheme, port, public-suffix, or APK certificate mismatch.
pub fn match_stored_url_against_origin(
    stored_url: &str,
    request_origin: &ParsedAutofillOrigin,
) -> Option<AutofillMatchRank> {
    let trimmed = stored_url.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_AUTOFILL_URL_BYTES
        || contains_forbidden_url_chars(trimmed)
    {
        return None;
    }
    match request_origin {
        ParsedAutofillOrigin::AndroidApp {
            cert_sha256_hex,
            package_name,
        } => {
            let rest = strip_ascii_case_prefix(trimmed, "android://")?;
            let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
            let (saved_cert, saved_pkg) = authority.split_once('@')?;
            let norm_pkg = normalize_android_package(saved_pkg).ok()?;
            let norm_cert = normalize_hex_64(saved_cert).ok()?;
            let cert_matches = bool::from(norm_cert.as_bytes().ct_eq(cert_sha256_hex.as_bytes()));
            if cert_matches && norm_pkg == *package_name {
                Some(AutofillMatchRank::ExactOrigin)
            } else {
                None
            }
        }
        ParsedAutofillOrigin::Web {
            scheme: req_scheme,
            host: req_host,
            port: req_port,
            non_default_port: req_non_default,
        } => {
            if strip_ascii_case_prefix(trimmed, "android://").is_some() {
                return None;
            }
            let (stored_scheme, stored_host, stored_port, stored_non_default) =
                parse_web_origin_components(trimmed, true).ok()?;
            // Never release an explicitly `https://` stored credential to an `http://` origin.
            if stored_scheme == "https" && req_scheme != "https" {
                return None;
            }
            if stored_host == *req_host && stored_port == *req_port {
                return Some(AutofillMatchRank::ExactOrigin);
            }
            // Non-default ports, localhost, and IP literals require exact host + exact port matches.
            if *req_non_default
                || stored_non_default
                || stored_port != *req_port
                || is_ip_or_local_host(req_host)
                || is_ip_or_local_host(&stored_host)
            {
                return None;
            }
            let req_reg = registrable_domain(req_host)?;
            let stored_reg = registrable_domain(&stored_host)?;
            if req_reg != stored_reg {
                return None;
            }
            if is_strict_subdomain_of(req_host, &stored_host) {
                Some(AutofillMatchRank::Subdomain)
            } else {
                Some(AutofillMatchRank::RegistrableDomain)
            }
        }
    }
}

/// Evaluates all URL fields on a decrypted [`VaultRecord`] (`record.url` and `CustomFieldKind::Url`
/// entries) against `request_origin`, returning the highest [`AutofillMatchRank`] for active logins.
///
/// # Arguments
/// * `record` - Decrypted [`VaultRecord`] candidate to verify before releasing secrets.
/// * `request_origin` - Validated [`ParsedAutofillOrigin`] requesting credential fill.
///
/// # Returns
/// * `Some(AutofillMatchRank)` when `record` is an active `RecordKind::Real` `ItemType::Login`
///   matching `request_origin`, or `None` otherwise.
pub fn record_matches_autofill_origin(
    record: &VaultRecord,
    request_origin: &ParsedAutofillOrigin,
) -> Option<AutofillMatchRank> {
    if record.kind != RecordKind::Real
        || record.item_type != ItemType::Login
        || record.trashed_at_unix.is_some()
    {
        return None;
    }
    let mut best: Option<AutofillMatchRank> = None;
    if let Some(primary) = record.url.as_deref()
        && let Some(rank) = match_stored_url_against_origin(primary, request_origin)
    {
        best = Some(rank);
    }
    for field in &record.custom_fields {
        if field.kind == CustomFieldKind::Url
            && let Some(rank) = match_stored_url_against_origin(&field.value, request_origin)
        {
            best = Some(best.map_or(rank, |prev| prev.max(rank)));
        }
    }
    best
}

/// Configuration parameters for unbiased CSPRNG character password generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasswordGeneratorSpec {
    /// Target character count (`MIN_GENERATED_PASSWORD_LEN..=MAX_GENERATED_PASSWORD_LEN`).
    pub length: usize,
    /// Include lowercase unambiguous ASCII letters.
    pub lowercase: bool,
    /// Include uppercase unambiguous ASCII letters.
    pub uppercase: bool,
    /// Include unambiguous ASCII digits (`2..=9`).
    pub digits: bool,
    /// Include punctuation symbols (`!@#$%^&*-_=+?`).
    pub symbols: bool,
}

impl Default for PasswordGeneratorSpec {
    /// Returns Coyote's default 24-character mixed-class password specification.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * Default [`PasswordGeneratorSpec`] (`length = 24`, lowercase + uppercase + digits + symbols enabled).
    fn default() -> Self {
        Self {
            length: 24,
            lowercase: true,
            uppercase: true,
            digits: true,
            symbols: true,
        }
    }
}

/// Configuration parameters for unbiased EFF Short Wordlist #2 diceware passphrase generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PassphraseGeneratorSpec {
    /// Number of EFF words (`MIN_GENERATED_PASSPHRASE_WORDS..=MAX_GENERATED_PASSPHRASE_WORDS`).
    pub words: usize,
    /// Single-ASCII-character word separator (`'-'`, `'_'`, `'.'`, or `' '`).
    pub separator: char,
    /// Capitalize the leading ASCII letter of each word.
    pub capitalize: bool,
    /// Append one unbiased digit (`2..=9`) to the final word.
    pub include_number: bool,
}

impl Default for PassphraseGeneratorSpec {
    /// Returns Coyote's default 5-word hyphenated capitalized passphrase specification.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * Default [`PassphraseGeneratorSpec`] (`5` words, `'-'`, capitalized, trailing digit).
    fn default() -> Self {
        Self {
            words: 5,
            separator: '-',
            capitalize: true,
            include_number: true,
        }
    }
}

/// Generates an unbiased CSPRNG character password satisfying `spec`, guaranteeing at least one
/// character from every enabled class and shuffling uniformly in zeroizing memory.
///
/// # Arguments
/// * `spec` - [`PasswordGeneratorSpec`] controlling length and character classes.
///
/// # Returns
/// * `Ok(Zeroizing<String>)` containing the generated password, or `Err(VaultError)` if `spec.length`
///   is outside `12..=128` or OS CSPRNG entropy fails.
pub fn generate_random_password(
    spec: &PasswordGeneratorSpec,
) -> Result<Zeroizing<String>, VaultError> {
    if !(MIN_GENERATED_PASSWORD_LEN..=MAX_GENERATED_PASSWORD_LEN).contains(&spec.length) {
        return Err(VaultError::Serialization);
    }
    if !spec.lowercase && !spec.uppercase && !spec.digits && !spec.symbols {
        return Err(VaultError::Serialization);
    }
    let mut pool = Zeroizing::new(Vec::with_capacity(96));
    let mut out = Zeroizing::new(Vec::with_capacity(spec.length));

    if spec.lowercase {
        pool.extend_from_slice(LOWER_CHARS);
        out.push(sample_byte_from_slice(LOWER_CHARS)?);
    }
    if spec.uppercase {
        pool.extend_from_slice(UPPER_CHARS);
        out.push(sample_byte_from_slice(UPPER_CHARS)?);
    }
    if spec.digits {
        pool.extend_from_slice(DIGIT_CHARS);
        out.push(sample_byte_from_slice(DIGIT_CHARS)?);
    }
    if spec.symbols {
        pool.extend_from_slice(SYMBOL_CHARS);
        out.push(sample_byte_from_slice(SYMBOL_CHARS)?);
    }
    while out.len() < spec.length {
        out.push(sample_byte_from_slice(pool.as_slice())?);
    }
    // Unbiased Fisher-Yates shuffle over `out`.
    let len = out.len();
    for idx in (1..len).rev() {
        let swap_idx = sample_uniform_index(idx.saturating_add(1))?;
        let left_val = *out.get(idx).ok_or(VaultError::Serialization)?;
        let right_val = *out.get(swap_idx).ok_or(VaultError::Serialization)?;
        if let Some(slot) = out.get_mut(idx) {
            *slot = right_val;
        }
        if let Some(slot) = out.get_mut(swap_idx) {
            *slot = left_val;
        }
    }
    let raw_bytes = core::mem::take(&mut *out);
    let text = String::from_utf8(raw_bytes).map_err(|err| {
        let mut recovered = err.into_bytes();
        zeroize::Zeroize::zeroize(&mut recovered);
        VaultError::Serialization
    })?;
    Ok(Zeroizing::new(text))
}

/// Generates an unbiased EFF Short Wordlist #2 (`1,296` words) passphrase satisfying `spec` in
/// zeroizing memory.
///
/// # Arguments
/// * `spec` - [`PassphraseGeneratorSpec`] controlling word count, separator, casing, and digit suffix.
///
/// # Returns
/// * `Ok(Zeroizing<String>)` containing the generated passphrase, or `Err(VaultError)` if `spec`
///   parameters are out of bounds or OS CSPRNG entropy fails.
pub fn generate_eff_passphrase(
    spec: &PassphraseGeneratorSpec,
) -> Result<Zeroizing<String>, VaultError> {
    if !(MIN_GENERATED_PASSPHRASE_WORDS..=MAX_GENERATED_PASSPHRASE_WORDS).contains(&spec.words) {
        return Err(VaultError::Serialization);
    }
    if !matches!(spec.separator, '-' | '_' | '.' | ' ') {
        return Err(VaultError::Serialization);
    }
    let mut out = Zeroizing::new(String::with_capacity(spec.words.saturating_mul(12)));
    for word_pos in 0..spec.words {
        if word_pos > 0 {
            out.push(spec.separator);
        }
        let idx = sample_uniform_index(EFF_SHORT_WORDLIST_2.len())?;
        let word = *EFF_SHORT_WORDLIST_2.get(idx).ok_or(VaultError::Rng)?;
        if spec.capitalize {
            let mut chars = word.chars();
            if let Some(first) = chars.next() {
                out.push(first.to_ascii_uppercase());
                out.push_str(chars.as_str());
            }
        } else {
            out.push_str(word);
        }
    }
    if spec.include_number {
        let digit = char::from(sample_byte_from_slice(DIGIT_CHARS)?);
        out.push(digit);
    }
    Ok(out)
}

/// Samples a uniformly distributed index in `0..upper_bound` using rejection sampling over CSPRNG `u32`s.
///
/// # Arguments
/// * `upper_bound` - Exclusive positive upper bound (`1..=u32::MAX as usize`).
///
/// # Returns
/// * `Ok(usize)` uniformly distributed in `0..upper_bound`, or `Err(VaultError::Rng)` on CSPRNG failure.
fn sample_uniform_index(upper_bound: usize) -> Result<usize, VaultError> {
    let bound = u32::try_from(upper_bound).map_err(|_| VaultError::Serialization)?;
    if bound == 0 {
        return Err(VaultError::Serialization);
    }
    if bound == 1 {
        return Ok(0);
    }
    let zone = u32::MAX - (u32::MAX % bound);
    let mut buf = Zeroizing::new([0u8; 4]);
    for _ in 0..256 {
        getrandom::fill(&mut *buf).map_err(|_| VaultError::Rng)?;
        let candidate = u32::from_le_bytes(*buf);
        if candidate < zone {
            return usize::try_from(candidate % bound).map_err(|_| VaultError::Serialization);
        }
    }
    Err(VaultError::Rng)
}

/// Samples a single uniformly chosen byte from a non-empty alphabet slice.
///
/// # Arguments
/// * `alphabet` - Non-empty ASCII byte slice to sample from.
///
/// # Returns
/// * `Ok(u8)` sampled without modulo bias, or `Err(VaultError)` if `alphabet` is empty or CSPRNG fails.
fn sample_byte_from_slice(alphabet: &[u8]) -> Result<u8, VaultError> {
    let idx = sample_uniform_index(alphabet.len())?;
    alphabet.get(idx).copied().ok_or(VaultError::Serialization)
}

/// Checks whether `input` contains ASCII/Unicode control, whitespace, or BiDi override characters.
///
/// # Arguments
/// * `input` - Candidate URL or origin string slice.
///
/// # Returns
/// * `true` if any forbidden character is present; `false` otherwise.
fn contains_forbidden_url_chars(input: &str) -> bool {
    input.chars().any(|ch| {
        ch.is_control()
            || ch.is_whitespace()
            || matches!(
                ch,
                '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
            )
    })
}

/// Strips `prefix` from `value` using ASCII case-insensitive comparison.
///
/// # Arguments
/// * `value` - Input string to inspect.
/// * `prefix` - Lowercase ASCII prefix to match and strip.
///
/// # Returns
/// * `Some(&str)` remainder after `prefix` when matched, or `None` otherwise.
fn strip_ascii_case_prefix<'a>(value: &'a str, prefix: &str) -> Option<&'a str> {
    let head = value.get(..prefix.len())?;
    if head.eq_ignore_ascii_case(prefix) {
        value.get(prefix.len()..)
    } else {
        None
    }
}

/// Parses and validates a signed Android request origin (`<64-hex-sha256>@<package_name>[/]`).
///
/// # Arguments
/// * `rest` - Substring following `"android://"`.
///
/// # Returns
/// * `Ok(ParsedAutofillOrigin::AndroidApp)` on valid 64-hex digest and Java/Android package name,
///   or `Err(VaultError::Serialization)` otherwise.
fn parse_android_request_origin(rest: &str) -> Result<ParsedAutofillOrigin, VaultError> {
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let (raw_cert, raw_pkg) = authority.split_once('@').ok_or(VaultError::Serialization)?;
    let cert_sha256_hex = normalize_hex_64(raw_cert)?;
    let package_name = normalize_android_package(raw_pkg)?;
    Ok(ParsedAutofillOrigin::AndroidApp {
        cert_sha256_hex,
        package_name,
    })
}

/// Validates and lowercases an exact 64-character hexadecimal SHA-256 certificate fingerprint
/// (accepting optional `:` byte separators from Android/Java certificate formatters).
///
/// # Arguments
/// * `raw` - Hexadecimal fingerprint string (`64` hex chars, optionally colon-separated).
///
/// # Returns
/// * `Ok(String)` containing 64 lowercase hex characters, or `Err(VaultError::Serialization)`.
fn normalize_hex_64(raw: &str) -> Result<String, VaultError> {
    let mut out = String::with_capacity(64);
    for ch in raw.chars() {
        if ch == ':' {
            continue;
        }
        if !ch.is_ascii_hexdigit() || out.len() >= 64 {
            return Err(VaultError::Serialization);
        }
        out.push(ch.to_ascii_lowercase());
    }
    if out.len() != 64 {
        return Err(VaultError::Serialization);
    }
    Ok(out)
}

/// Validates and normalizes an Android application package name (`>= 2` dot-separated segments).
///
/// # Arguments
/// * `raw` - Candidate Android package identifier.
///
/// # Returns
/// * `Ok(String)` trimmed package identifier, or `Err(VaultError::Serialization)` if invalid.
fn normalize_android_package(raw: &str) -> Result<String, VaultError> {
    if raw.is_empty() || raw.len() > 255 {
        return Err(VaultError::Serialization);
    }
    let mut segments = 0usize;
    for seg in raw.split('.') {
        let mut chars = seg.chars();
        let Some(first) = chars.next() else {
            return Err(VaultError::Serialization);
        };
        if !first.is_ascii_alphabetic() {
            return Err(VaultError::Serialization);
        }
        if !chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_') {
            return Err(VaultError::Serialization);
        }
        segments = segments.saturating_add(1);
    }
    if segments < 2 {
        return Err(VaultError::Serialization);
    }
    Ok(raw.to_owned())
}

/// Parses a web URL or bare stored hostname into `(scheme, host, effective_port, non_default_port)`.
///
/// # Arguments
/// * `input` - Trimmed URL string (or bare hostname when `allow_implicit_https` is `true`).
/// * `allow_implicit_https` - Permit stored vault URLs that omit `"https://"`.
///
/// # Returns
/// * `Ok((scheme, host, port, non_default_port))` or `Err(VaultError::Serialization)`.
fn parse_web_origin_components(
    input: &str,
    allow_implicit_https: bool,
) -> Result<(String, String, u16, bool), VaultError> {
    let (scheme, after_scheme) = if let Some((raw_scheme, rest)) = input.split_once("://") {
        let lower_scheme = raw_scheme.to_ascii_lowercase();
        if lower_scheme != "https" && lower_scheme != "http" {
            return Err(VaultError::Serialization);
        }
        (lower_scheme, rest)
    } else if allow_implicit_https {
        ("https".to_owned(), input)
    } else {
        return Err(VaultError::Serialization);
    };

    let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(VaultError::Serialization);
    }

    let (host, explicit_port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let (ipv6_body, tail) = bracketed.split_once(']').ok_or(VaultError::Serialization)?;
        let norm_ipv6 = validate_bracketed_ipv6(ipv6_body)?;
        let port = if tail.is_empty() {
            None
        } else if let Some(port_str) = tail.strip_prefix(':') {
            Some(parse_strict_port(port_str)?)
        } else {
            return Err(VaultError::Serialization);
        };
        (format!("[{norm_ipv6}]"), port)
    } else if let Some((raw_host, port_str)) = authority.split_once(':') {
        if port_str.contains(':') {
            return Err(VaultError::Serialization);
        }
        (
            validate_and_lowercase_host(raw_host)?,
            Some(parse_strict_port(port_str)?),
        )
    } else {
        (validate_and_lowercase_host(authority)?, None)
    };

    let default_port = if scheme == "https" { 443u16 } else { 80u16 };
    let port = explicit_port.unwrap_or(default_port);
    let non_default_port = port != default_port;

    // Non-loopback cleartext HTTP is unconditionally rejected for autofill request origins.
    if !allow_implicit_https && scheme == "http" && !is_loopback_host(&host) {
        return Err(VaultError::Serialization);
    }

    Ok((scheme, host, port, non_default_port))
}

/// Parses a non-zero decimal TCP port (`1..=65535`) rejecting leading zeroes or non-digits.
///
/// # Arguments
/// * `port_str` - Port substring following `':'`.
///
/// # Returns
/// * `Ok(u16)` validated TCP port, or `Err(VaultError::Serialization)`.
fn parse_strict_port(port_str: &str) -> Result<u16, VaultError> {
    if port_str.is_empty()
        || port_str.len() > 5
        || port_str.starts_with('0')
        || !port_str.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(VaultError::Serialization);
    }
    let parsed = port_str
        .parse::<u16>()
        .map_err(|_| VaultError::Serialization)?;
    if parsed == 0 {
        return Err(VaultError::Serialization);
    }
    Ok(parsed)
}

/// Validates and canonicalizes a bracketed IPv6 literal body using pure ASCII parsing inside
/// `vault-core`.
///
/// # Arguments
/// * `body` - Substring inside `[` and `]`.
///
/// # Returns
/// * `Ok(String)` lowercase canonical IPv6 body (`"::1"` for loopback, `"::"` for unspecified, or
///   8 lowercase hex hextets), or `Err(VaultError::Serialization)` if malformed.
fn validate_bracketed_ipv6(body: &str) -> Result<String, VaultError> {
    let hextets = parse_ipv6_hextets(body)?;
    if matches!(hextets, [0, 0, 0, 0, 0, 0xffff, _, _]) {
        return Err(VaultError::Serialization);
    }
    if hextets == [0, 0, 0, 0, 0, 0, 0, 1] {
        return Ok("::1".to_owned());
    }
    if hextets == [0; 8] {
        return Ok("::".to_owned());
    }
    let [h0, h1, h2, h3, h4, h5, h6, h7] = hextets;
    Ok(format!(
        "{h0:x}:{h1:x}:{h2:x}:{h3:x}:{h4:x}:{h5:x}:{h6:x}:{h7:x}"
    ))
}

/// Parses an RFC 4291 / RFC 5952 hexadecimal IPv6 literal into 8 16-bit hextets, rejecting
/// embedded IPv4 tails, zone identifiers (`%eth0`), multiple `::` compressions, and uncollapsed
/// leading/trailing single colons.
///
/// # Arguments
/// * `body` - Raw IPv6 address body inside `[` and `]`.
///
/// # Returns
/// * `Ok([u16; 8])` parsed network-order hextets, or `Err(VaultError::Serialization)` if invalid.
fn parse_ipv6_hextets(body: &str) -> Result<[u16; 8], VaultError> {
    if body.is_empty() || body.len() > 39 || !body.contains(':') {
        return Err(VaultError::Serialization);
    }
    if let Some((left_str, right_str)) = body.split_once("::") {
        if right_str.contains("::") {
            return Err(VaultError::Serialization);
        }
        let left = parse_ipv6_hextet_sequence(left_str)?;
        let right = parse_ipv6_hextet_sequence(right_str)?;
        if left.len().saturating_add(right.len()) > 7 {
            return Err(VaultError::Serialization);
        }
        let mut hextets = [0u16; 8];
        for (idx, val) in left.into_iter().enumerate() {
            if let Some(slot) = hextets.get_mut(idx) {
                *slot = val;
            }
        }
        let right_start = 8usize.saturating_sub(right.len());
        for (offset, val) in right.into_iter().enumerate() {
            if let Some(slot) = hextets.get_mut(right_start.saturating_add(offset)) {
                *slot = val;
            }
        }
        Ok(hextets)
    } else {
        let parts = parse_ipv6_hextet_sequence(body)?;
        if parts.len() != 8 {
            return Err(VaultError::Serialization);
        }
        let mut hextets = [0u16; 8];
        for (idx, val) in parts.into_iter().enumerate() {
            if let Some(slot) = hextets.get_mut(idx) {
                *slot = val;
            }
        }
        Ok(hextets)
    }
}

/// Parses a colon-separated sequence of 1-to-4-digit hexadecimal IPv6 hextets (`""` -> empty vec).
///
/// # Arguments
/// * `part` - Non-`::` side of an IPv6 literal.
///
/// # Returns
/// * `Ok(Vec<u16>)` of up to 8 hextets, or `Err(VaultError::Serialization)` on empty segments or non-hex digits.
fn parse_ipv6_hextet_sequence(part: &str) -> Result<Vec<u16>, VaultError> {
    if part.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::with_capacity(8);
    for seg in part.split(':') {
        if seg.is_empty() || seg.len() > 4 || !seg.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(VaultError::Serialization);
        }
        let val = u16::from_str_radix(seg, 16).map_err(|_| VaultError::Serialization)?;
        out.push(val);
        if out.len() > 8 {
            return Err(VaultError::Serialization);
        }
    }
    Ok(out)
}

/// Normalizes a candidate unbracketed web hostname into its canonical lowercase ASCII / UTS #46
/// Punycode A-label form without allocating for rejected inputs.
///
/// # Arguments
/// * `raw_host` - Raw candidate authority hostname (e.g., `"münchen.de"` or `"例え。jp"`).
///
/// # Returns
/// * `Some(String)` containing the validated lowercase ASCII / Punycode hostname, or `None` if
///   `raw_host` is empty, contains trailing dots or forbidden characters, or fails UTS #46 / DNS validation.
pub fn canonicalize_web_host(raw_host: &str) -> Option<String> {
    validate_and_lowercase_host(raw_host).ok()
}

/// Validates and normalizes an unbracketed DNS hostname or canonical dotted-quad IPv4 literal to
/// lowercase ASCII, using a zero-extra-allocation fast path for pure-ASCII non-punycode inputs and
/// strict UTS #46 (`STD3`, DNS-length, hyphen-checked) IDNA normalization whenever non-ASCII bytes
/// or `xn--` punycode labels appear.
///
/// # Arguments
/// * `raw_host` - Unbracketed authority hostname.
///
/// # Returns
/// * `Ok(String)` lowercase ASCII hostname, or `Err(VaultError::Serialization)` on trailing dots,
///   empty/overlong labels, invalid punycode, control/BiDi characters, or numeric/hex/octal IPv4 forms.
fn validate_and_lowercase_host(raw_host: &str) -> Result<String, VaultError> {
    if raw_host.is_empty()
        || raw_host.len() > MAX_AUTOFILL_URL_BYTES
        || raw_host.ends_with('.')
        || raw_host.contains('@')
        || contains_forbidden_url_chars(raw_host)
    {
        return Err(VaultError::Serialization);
    }
    let lower = if raw_host.is_ascii() && !contains_ascii_punycode_prefix(raw_host) {
        if raw_host.len() > 253 {
            return Err(VaultError::Serialization);
        }
        raw_host.to_ascii_lowercase()
    } else {
        let ascii = idna::uts46::Uts46::new()
            .to_ascii(
                raw_host.as_bytes(),
                idna::uts46::AsciiDenyList::STD3,
                idna::uts46::Hyphens::CheckFirstLast,
                idna::uts46::DnsLength::Verify,
            )
            .map_err(|_| VaultError::Serialization)?
            .into_owned();
        if ascii.bytes().any(|b| b.is_ascii_uppercase()) {
            ascii.to_ascii_lowercase()
        } else {
            ascii
        }
    };
    validate_lower_ascii_host(&lower)?;
    Ok(lower)
}

/// Checks whether an ASCII hostname contains an `xn--` punycode prefix (case-insensitively).
///
/// # Arguments
/// * `ascii_host` - Pure-ASCII candidate hostname slice.
///
/// # Returns
/// * `true` if `ascii_host` contains `"xn--"` in any ASCII letter casing; `false` otherwise.
fn contains_ascii_punycode_prefix(ascii_host: &str) -> bool {
    ascii_host
        .as_bytes()
        .windows(4)
        .any(|window| window.eq_ignore_ascii_case(b"xn--"))
}

/// Enforces RFC 1123 lowercase ASCII DNS label rules and rejects trailing dots, all-numeric TLDs,
/// and WHATWG hexadecimal, octal, or shorthand IPv4 aliases (`0x7f000001`, `127.1`, `2130706433`).
///
/// # Arguments
/// * `host` - Lowercase ASCII candidate hostname or dotted-quad IPv4 literal.
///
/// # Returns
/// * `Ok(())` when `host` is a valid RFC 1123 lowercase ASCII hostname or strict 4-octet decimal
///   IPv4 literal, or `Err(VaultError::Serialization)` otherwise.
fn validate_lower_ascii_host(host: &str) -> Result<(), VaultError> {
    if host.is_empty() || host.len() > 253 || host.ends_with('.') {
        return Err(VaultError::Serialization);
    }
    let mut label_count = 0usize;
    let mut last_label = "";
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(VaultError::Serialization);
        }
        label_count = label_count.saturating_add(1);
        last_label = label;
    }
    // Reject WHATWG hexadecimal IPv4 final-label forms (`0x7f000001`, `127.0.0.0x1`, `0x`).
    if let Some(hex_tail) = last_label.strip_prefix("0x")
        && (hex_tail.is_empty() || hex_tail.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(VaultError::Serialization);
    }
    // If the final label contains no ASCII letters (`a..=z`), the host MUST be a strict 4-octet
    // decimal IPv4 literal (rejecting single-integer/octal/shorthand IPv4 aliases like `2130706433`,
    // `127.1`, `0177.0.0.1`, or all-numeric TLDs).
    if !last_label.bytes().any(|b| b.is_ascii_lowercase())
        && (label_count != 4 || !is_strict_decimal_ipv4(host))
    {
        return Err(VaultError::Serialization);
    }
    Ok(())
}

/// Validates and normalizes an unbracketed multi-label DNS hostname to lowercase ASCII (applying
/// UTS #46 IDNA punycode normalization when needed) while rejecting IPv4/IPv6 literals,
/// `localhost`, trailing dots, and single-label intranet names.
///
/// # Arguments
/// * `raw_host` - Raw DNS hostname without scheme, port, path, or trailing dot.
///
/// # Returns
/// * `Some(String)` normalized lowercase ASCII multi-label DNS hostname, or `None` if invalid or local/IP.
pub fn normalize_dns_host(raw_host: &str) -> Option<String> {
    let normalized = validate_and_lowercase_host(raw_host).ok()?;
    if is_ip_or_local_host(&normalized) {
        return None;
    }
    Some(normalized)
}

/// Checks whether `host` is a canonical 4-octet decimal IPv4 literal (`0..=255` without leading zeroes).
///
/// # Arguments
/// * `host` - Lowercase candidate dotted-quad IPv4 address.
///
/// # Returns
/// * `true` if `host` is a canonical 4-octet decimal IPv4 literal; `false` otherwise.
fn is_strict_decimal_ipv4(host: &str) -> bool {
    let mut count = 0usize;
    for part in host.split('.') {
        if part.is_empty()
            || part.len() > 3
            || (part.len() > 1 && part.starts_with('0'))
            || !part.bytes().all(|b| b.is_ascii_digit())
            || part.parse::<u8>().is_err()
        {
            return false;
        }
        count = count.saturating_add(1);
    }
    count == 4
}

/// Checks whether `host` is a loopback target (`localhost`, `127.0.0.1`, or `[::1]`).
///
/// # Arguments
/// * `host` - Normalized lowercase host string.
///
/// # Returns
/// * `true` when `host` is loopback; `false` otherwise.
fn is_loopback_host(host: &str) -> bool {
    host == "localhost" || host == "127.0.0.1" || host == "[::1]"
}

/// Checks whether `host` is an IP literal, `localhost`, or single-label intranet host ineligible
/// for `eTLD+1` suffix matching.
///
/// # Arguments
/// * `host` - Normalized lowercase host string.
///
/// # Returns
/// * `true` when `host` requires exact host + port matching; `false` for multi-label DNS domains.
fn is_ip_or_local_host(host: &str) -> bool {
    if host == "localhost" || host.starts_with('[') || !host.contains('.') {
        return true;
    }
    let last = host.rsplit('.').next().unwrap_or("");
    !last.bytes().any(|b| b.is_ascii_alphabetic())
}

/// Checks whether `child` is a strict subdomain of `parent` (`child == "<sub...>.<parent>"`).
///
/// # Arguments
/// * `child` - Normalized candidate subdomain.
/// * `parent` - Normalized candidate parent domain.
///
/// # Returns
/// * `true` when `child` ends with `.<parent>`; `false` otherwise.
fn is_strict_subdomain_of(child: &str, parent: &str) -> bool {
    let Some(prefix) = child.strip_suffix(parent) else {
        return false;
    };
    prefix.ends_with('.') && prefix.len() > 1
}

/// Computes the registrable `eTLD+1` domain slice of a normalized lowercase ASCII DNS `host` using
/// the compiled Mozilla Public Suffix List (`ICANN` and `PRIVATE` rules), rejecting IP literals,
/// `localhost`, single-label hosts, bare public suffixes, and unknown/unlisted intranet TLDs.
///
/// # Arguments
/// * `host` - Normalized lowercase ASCII DNS hostname (including `xn--` punycode A-labels).
///
/// # Returns
/// * `Some(&str)` registrable base domain (e.g. `"example.co.uk"`, `"alice.github.io"`,
///   `"alice.s3.us-east-1.amazonaws.com"`), or `None` if `host` is an IP literal, `localhost`,
///   single-label host, unlisted TLD (`!suffix.is_known()`), or bare public suffix itself.
pub fn registrable_domain(host: &str) -> Option<&str> {
    if is_ip_or_local_host(host) || validate_lower_ascii_host(host).is_err() {
        return None;
    }
    let domain = List.domain(host.as_bytes())?;
    let suffix = domain.suffix();
    if !suffix.is_known() || domain.as_bytes() == suffix.as_bytes() {
        return None;
    }
    let dom_len = domain.as_bytes().len();
    let start = host.len().checked_sub(dom_len)?;
    let candidate = host.get(start..)?;
    if candidate.as_bytes() != domain.as_bytes() {
        return None;
    }
    if start > 0 && host.as_bytes().get(start.checked_sub(1)?) != Some(&b'.') {
        return None;
    }
    Some(candidate)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{envelope::CustomField, sync::HlcTimestamp};

    #[test]
    fn public_suffix_blocks_cross_tenant_autofill() {
        let github_io_a = ParsedAutofillOrigin::parse("https://alice.github.io/login").unwrap();
        assert_eq!(
            match_stored_url_against_origin("https://bob.github.io", &github_io_a),
            None
        );
        assert_eq!(
            match_stored_url_against_origin("https://alice.github.io", &github_io_a),
            Some(AutofillMatchRank::ExactOrigin)
        );
        assert_eq!(
            match_stored_url_against_origin("https://co.uk", &github_io_a),
            None
        );

        let uk_bank = ParsedAutofillOrigin::parse("https://login.hsbc.co.uk").unwrap();
        assert_eq!(
            match_stored_url_against_origin("https://evil.co.uk", &uk_bank),
            None
        );
        assert_eq!(
            match_stored_url_against_origin("https://hsbc.co.uk", &uk_bank),
            Some(AutofillMatchRank::Subdomain)
        );
        assert_eq!(
            match_stored_url_against_origin("https://portal.hsbc.co.uk", &uk_bank),
            Some(AutofillMatchRank::RegistrableDomain)
        );
    }

    #[test]
    fn rejects_http_non_loopback_userinfo_ports_and_numeric_ipv4_spoofs() {
        assert!(ParsedAutofillOrigin::parse("http://github.com").is_err());
        assert!(ParsedAutofillOrigin::parse("https://github.com@evil.com").is_err());
        assert!(ParsedAutofillOrigin::parse("https://2130706433").is_err());
        assert!(ParsedAutofillOrigin::parse("https://0x7f000001").is_err());

        let local_3000 = ParsedAutofillOrigin::parse("http://localhost:3000/app").unwrap();
        assert_eq!(
            match_stored_url_against_origin("http://localhost:3000", &local_3000),
            Some(AutofillMatchRank::ExactOrigin)
        );
        assert_eq!(
            match_stored_url_against_origin("http://localhost:8080", &local_3000),
            None
        );
        assert_eq!(
            match_stored_url_against_origin("https://localhost:3000", &local_3000),
            None,
            "https-stored login must never release over http loopback"
        );

        let ipv6_loop = ParsedAutofillOrigin::parse("http://[0:0:0:0:0:0:0:1]:5173").unwrap();
        assert_eq!(ipv6_loop.canonical_origin(), "http://[::1]:5173");
        assert!(ParsedAutofillOrigin::parse("https://[1:2:3:4:5:6:7:]").is_err());
        assert!(ParsedAutofillOrigin::parse("https://[:1::2]").is_err());
        assert!(ParsedAutofillOrigin::parse("https://[1:2:3:4:5:6:7::8]").is_err());

        let ipv6_canon = ParsedAutofillOrigin::parse("https://[2001:0DB8::1]:8443/login").unwrap();
        assert_eq!(
            match_stored_url_against_origin("https://[2001:db8:0:0:0:0:0:1]:8443", &ipv6_canon),
            Some(AutofillMatchRank::ExactOrigin)
        );
    }

    #[test]
    fn android_package_and_certificate_binding_plus_generators() {
        let cert_a = "a".repeat(64);
        let cert_b = "b".repeat(64);
        let req =
            ParsedAutofillOrigin::parse(&format!("android://{cert_a}@com.coyotevault.mobile/"))
                .unwrap();
        assert_eq!(
            match_stored_url_against_origin(
                &format!("android://{cert_a}@com.coyotevault.mobile"),
                &req
            ),
            Some(AutofillMatchRank::ExactOrigin)
        );
        assert_eq!(
            match_stored_url_against_origin(
                &format!("android://{cert_b}@com.coyotevault.mobile"),
                &req
            ),
            None,
            "mismatched APK signing digest must reject autofill"
        );
        assert_eq!(
            match_stored_url_against_origin("android://com.coyotevault.mobile", &req),
            None,
            "cert-less android://<package> URI must reject autofill"
        );

        let pw = generate_random_password(&PasswordGeneratorSpec::default()).unwrap();
        assert_eq!(pw.len(), 24);
        let phrase = generate_eff_passphrase(&PassphraseGeneratorSpec::default()).unwrap();
        assert_eq!(phrase.split('-').count(), 5);

        let rec = VaultRecord {
            kind: RecordKind::Real,
            revision: 1,
            title: "Multi URL".into(),
            username: "alice".into(),
            password: "pw".into(),
            item_type: ItemType::Login,
            totp: None,
            details: None,
            custom_fields: vec![CustomField {
                label: "Alt".into(),
                kind: CustomFieldKind::Url,
                value: format!("android://{cert_a}@com.coyotevault.mobile"),
            }],
            password_history: Vec::new(),
            history_cleared_hlc: HlcTimestamp::default(),
            url: Some("https://coyote.example".into()),
            notes: None,
            updated_at_unix: 1,
            folder_id: None,
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            trashed_at_unix: None,
            require_step_up: false,
            hlc: HlcTimestamp::default(),
            clocks: None,
            shared_folder: None,
            file: None,
            integration_settings: None,
            emergency_policy: None,
            guardian_pass: None,
            passkey: None,
        };
        assert_eq!(
            record_matches_autofill_origin(&rec, &req),
            Some(AutofillMatchRank::ExactOrigin)
        );
    }

    #[test]
    fn autofill_psl_and_idna_blocks_regional_cloud_and_ccsld_cross_tenant_phishing() {
        // Regional AWS S3 (`s3.us-east-1.amazonaws.com` PRIVATE suffix) isolates buckets.
        let s3_alice =
            ParsedAutofillOrigin::parse("https://alice.s3.us-east-1.amazonaws.com/key").unwrap();
        assert_eq!(
            match_stored_url_against_origin("https://bob.s3.us-east-1.amazonaws.com", &s3_alice),
            None
        );
        assert_eq!(
            match_stored_url_against_origin("https://alice.s3.us-east-1.amazonaws.com", &s3_alice),
            Some(AutofillMatchRank::ExactOrigin)
        );
        let s3_alice_sub =
            ParsedAutofillOrigin::parse("https://img.alice.s3.us-east-1.amazonaws.com").unwrap();
        assert_eq!(
            match_stored_url_against_origin(
                "https://alice.s3.us-east-1.amazonaws.com",
                &s3_alice_sub
            ),
            Some(AutofillMatchRank::Subdomain)
        );

        // Azure Blob Storage (`blob.core.windows.net` PRIVATE suffix) isolates storage accounts.
        let azure_a = ParsedAutofillOrigin::parse("https://a.blob.core.windows.net").unwrap();
        assert_eq!(
            match_stored_url_against_origin("https://b.blob.core.windows.net", &azure_a),
            None
        );

        // Cloud Run (`run.app` / `*.run.app` PRIVATE suffix) isolates services and shards.
        let run_a = ParsedAutofillOrigin::parse("https://a.run.app").unwrap();
        assert_eq!(
            match_stored_url_against_origin("https://b.run.app", &run_a),
            None
        );
        let run_svc_a = ParsedAutofillOrigin::parse("https://svc-1.a.run.app").unwrap();
        assert_eq!(
            match_stored_url_against_origin("https://svc-2.a.run.app", &run_svc_a),
            None
        );

        // Country-code second-level domain (`co.at`) isolates sibling registrants while allowing subdomains.
        let at_a = ParsedAutofillOrigin::parse("https://a.co.at").unwrap();
        assert_eq!(
            match_stored_url_against_origin("https://b.co.at", &at_a),
            None
        );
        let at_a_login = ParsedAutofillOrigin::parse("https://login.a.co.at").unwrap();
        assert_eq!(
            match_stored_url_against_origin("https://a.co.at", &at_a_login),
            Some(AutofillMatchRank::Subdomain)
        );
        assert_eq!(
            match_stored_url_against_origin("https://portal.a.co.at", &at_a_login),
            Some(AutofillMatchRank::RegistrableDomain)
        );

        // Unlisted / intranet TLDs (`!suffix.is_known()`) never match sibling domains via RegistrableDomain,
        // while exact origin matches still succeed.
        assert_eq!(registrable_domain("a.corp"), None);
        assert_eq!(registrable_domain("a.internal"), None);
        let corp_a = ParsedAutofillOrigin::parse("https://a.corp/sso").unwrap();
        assert_eq!(
            match_stored_url_against_origin("https://b.corp", &corp_a),
            None
        );
        assert_eq!(
            match_stored_url_against_origin("https://a.corp", &corp_a),
            Some(AutofillMatchRank::ExactOrigin)
        );

        // UTS #46 IDNA equivalence (`münchen.de` <-> `xn--mnchen-3ya.de`) and invalid punycode/host rejection.
        let idn_unicode = ParsedAutofillOrigin::parse("https://münchen.de/portal").unwrap();
        let idn_puny = ParsedAutofillOrigin::parse("https://XN--MNCHEN-3YA.DE/portal").unwrap();
        assert_eq!(idn_unicode.canonical_origin(), "https://xn--mnchen-3ya.de");
        assert_eq!(idn_unicode, idn_puny);
        assert_eq!(
            match_stored_url_against_origin("https://xn--mnchen-3ya.de", &idn_unicode),
            Some(AutofillMatchRank::ExactOrigin)
        );
        assert_eq!(
            match_stored_url_against_origin("https://münchen.de", &idn_puny),
            Some(AutofillMatchRank::ExactOrigin)
        );
        assert!(ParsedAutofillOrigin::parse("https://xn---.de").is_err());
        assert!(ParsedAutofillOrigin::parse("https://github.com.").is_err());
        assert!(ParsedAutofillOrigin::parse("https://127.1").is_err());
        assert!(ParsedAutofillOrigin::parse("https://evil.123").is_err());

        // Cert-less `android://<package>` stored URI fails closed (`None`).
        let cert = "c".repeat(64);
        let android_req =
            ParsedAutofillOrigin::parse(&format!("android://{cert}@com.coyotevault.mobile"))
                .unwrap();
        assert_eq!(
            match_stored_url_against_origin("android://com.coyotevault.mobile", &android_req),
            None
        );
    }
}
