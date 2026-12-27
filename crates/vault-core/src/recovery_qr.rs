// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Immutable 37-byte `CYQ1` Recovery Kit codec and pure-Rust ISO/IEC 18004 QR Version 6-M encoder.
//!
//! Wire format (`37` bytes total, zero password-derived bytes or AEAD tags on paper):
//! - `[0..1]`: `version: u8 = 1`
//! - `[1..33]`: `recovery_seed: [u8; 32]` (non-zero CSPRNG root seed)
//! - `[33..37]`: `crc32: [u8; 4]` (little-endian IEEE 802.3 CRC-32 over `[0..33]`)
//!
//! Encoded as `60` uppercase unpadded RFC 4648 Base32 characters (`A-Z`, `2-7`) with prefix
//! `CYQ1-` and 12 hyphen-separated 5-character groups (`76` characters total in
//! [`RecoveryQrBundle::grouped_code`]), alongside a `41x41` ISO/IEC 18004 QR Version 6-M matrix
//! (`4` interleaved `RS(43, 27)` Reed-Solomon blocks over `GF(2^8)`, evaluated across all `8` mask
//! patterns). Password binding lives exclusively in the blind sync pool's two-layer Setup Capsule
//! so Master Password rotation preserves the printed kit, and all format, version, CRC-32, and
//! non-zero seed checks run pre-KDF before touching disk or allocating Argon2id memory.

use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{VaultError, memory::LockedKey};

/// Total binary byte length (`37` bytes: `1B version || 32B seed || 4B CRC-32`) of a `CYQ1` packet.
pub const RECOVERY_QR_PACKET_BYTES: usize = 37;
/// Exact Base32 character count (`60` uppercase characters, excluding the `"CYQ1"` prefix) encoding `37` bytes.
pub const RECOVERY_QR_CODE_CHARS: usize = 60;
/// Dimension (`41` modules per side) of an ISO/IEC 18004 QR Version 6 symbol.
pub const QR_V6_MODULES: usize = 41;
const QR_V6_M_MAX_ALPHANUMERIC_CHARS: usize = 154;
const MAX_RAW_RECOVERY_CODE_BYTES: usize = 1024;
const QR_DATA_CODEWORDS: usize = 108;
const QR_BLOCK_DATA: usize = 27;
const QR_BLOCK_ECC: usize = 16;
const QR_BLOCKS: usize = 4;
const QR_TOTAL_CODEWORDS: usize = 172;
const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const QR_ALPHANUMERIC: &[u8; 45] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";

/// Zeroizing `CYQ1` Recovery Kit representation pairing compact and hyphen-grouped Base32 strings
/// with the rendered `41x41` QR Version 6-M boolean module grid.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct RecoveryQrBundle {
    pub compact_code: String,
    pub grouped_code: String,
    #[zeroize(skip)]
    pub qr_size: usize,
    pub qr_modules: Vec<bool>,
}

/// Wraps a human-readable pre-KDF `CYQ1` validation failure reason in
/// [`VaultError::InvalidKeyfile`].
///
/// # Arguments
///
/// * `reason` - Static diagnostic message describing why the `CYQ1` recovery code was rejected.
///
/// # Returns
///
/// Returns `VaultError::InvalidKeyfile(reason.to_owned())`.
fn invalid_recovery_code(reason: &str) -> VaultError {
    VaultError::InvalidKeyfile(reason.to_owned())
}

/// Copies `source` into `target` after verifying exact slice length equality without panicking.
///
/// # Arguments
///
/// * `target` - Mutable destination byte slice.
/// * `source` - Source byte slice that must have the exact length of `target`.
///
/// # Returns
///
/// Returns `Ok(())` after copying, or [`VaultError::Serialization`] if `target.len() != source.len()`.
fn copy_bytes(target: &mut [u8], source: &[u8]) -> Result<(), VaultError> {
    if target.len() != source.len() {
        return Err(VaultError::Serialization);
    }
    target.copy_from_slice(source);
    Ok(())
}

/// Computes the reflected IEEE 802.3 `CRC-32` checksum (polynomial `0xedb8_8320`) over `bytes`
/// using branchless bit masking to detect paper transcription or QR mis-scan errors pre-KDF.
///
/// # Arguments
///
/// * `bytes` - Byte slice (`[0..33]` of the `CYQ1` packet) to checksum.
///
/// # Returns
///
/// Returns the 32-bit unsigned IEEE `CRC-32` value.
fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

/// Encodes `bytes` into an unpadded uppercase RFC 4648 Base32 string (`A-Z`, `2-7`) inside a
/// `Zeroizing<String>`.
///
/// # Arguments
///
/// * `bytes` - Raw binary packet slice (`37` bytes for `CYQ1`, producing `60` characters).
///
/// # Returns
///
/// Returns `Ok(Zeroizing<String>)` containing the Base32 characters, or
/// [`VaultError::Serialization`] if an alphabet lookup index is out of bounds.
fn base32_encode(bytes: &[u8]) -> Result<Zeroizing<String>, VaultError> {
    let mut encoded = Zeroizing::new(String::with_capacity(RECOVERY_QR_CODE_CHARS));
    let mut accumulator = 0u32;
    let mut bits = 0usize;
    for byte in bytes {
        accumulator = (accumulator << 8) | u32::from(*byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let index = ((accumulator >> bits) & 31) as usize;
            let character = BASE32_ALPHABET
                .get(index)
                .copied()
                .ok_or(VaultError::Serialization)?;
            encoded.push(char::from(character));
        }
    }
    if bits > 0 {
        let index = ((accumulator << (5 - bits)) & 31) as usize;
        let character = BASE32_ALPHABET
            .get(index)
            .copied()
            .ok_or(VaultError::Serialization)?;
        encoded.push(char::from(character));
    }
    Ok(encoded)
}

/// Enforces `MAX_RAW_RECOVERY_CODE_BYTES` (`1024`), uppercases `raw_code` into a zeroizing buffer,
/// strips the mandatory `"CYQ1"` prefix and formatting separators (whitespace, `'-'`, `':'`), and
/// verifies that exactly [`RECOVERY_QR_CODE_CHARS`] (`60`) valid Base32 characters remain.
///
/// # Arguments
///
/// * `raw_code` - User-typed or QR-scanned `CYQ1` recovery string.
///
/// # Returns
///
/// Returns a `Zeroizing<String>` containing the normalized 60-character Base32 body, or
/// [`VaultError::InvalidKeyfile`] if oversized, missing `"CYQ1"`, wrong length, or invalid Base32.
fn normalize_code(raw_code: &str) -> Result<Zeroizing<String>, VaultError> {
    if raw_code.len() > MAX_RAW_RECOVERY_CODE_BYTES {
        return Err(invalid_recovery_code("invalid Recovery QR code length"));
    }
    let upper = Zeroizing::new(raw_code.trim().to_ascii_uppercase());
    let without_prefix = upper
        .strip_prefix("CYQ1")
        .ok_or_else(|| invalid_recovery_code("missing CYQ1 Recovery Kit prefix"))?;
    let mut normalized = Zeroizing::new(String::with_capacity(RECOVERY_QR_CODE_CHARS));
    for character in without_prefix.chars() {
        if !character.is_ascii_whitespace() && character != '-' && character != ':' {
            normalized.push(character);
        }
    }
    if normalized.len() != RECOVERY_QR_CODE_CHARS
        || !normalized
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || (b'2'..=b'7').contains(&byte))
    {
        return Err(invalid_recovery_code(
            "invalid Recovery QR code length or Base32 characters",
        ));
    }
    Ok(normalized)
}

/// Decodes a normalized 60-character uppercase Base32 string into exactly
/// [`RECOVERY_QR_PACKET_BYTES`] (`37` bytes) while rejecting non-canonical non-zero trailing pad
/// bits (`4` trailing bits in `60 * 5 = 300` bits vs `37 * 8 = 296` bits).
///
/// # Arguments
///
/// * `code` - Normalized 60-character uppercase Base32 `CYQ1` payload string.
///
/// # Returns
///
/// Returns a `Zeroizing<Vec<u8>>` of length `37`, or [`VaultError::InvalidKeyfile`] if any
/// character is outside `A-Z` / `2-7` or trailing unused bits are non-zero.
fn base32_decode(code: &str) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let mut decoded = Zeroizing::new(Vec::with_capacity(RECOVERY_QR_PACKET_BYTES));
    let mut accumulator = 0u32;
    let mut bits = 0usize;
    for character in code.bytes() {
        let value = match character {
            b'A'..=b'Z' => character - b'A',
            b'2'..=b'7' => character - b'2' + 26,
            _ => {
                return Err(invalid_recovery_code(
                    "invalid Recovery QR Base32 character",
                ));
            }
        };
        accumulator = (accumulator << 5) | u32::from(value);
        bits += 5;
        while bits >= 8 {
            bits -= 8;
            let byte = ((accumulator >> bits) & 0xff) as u8;
            if decoded.len() >= RECOVERY_QR_PACKET_BYTES {
                return Err(invalid_recovery_code("Recovery QR payload is too large"));
            }
            decoded.push(byte);
        }
    }
    let unused_bits_mask = (1u32 << bits).saturating_sub(1);
    if decoded.len() != RECOVERY_QR_PACKET_BYTES || bits >= 5 || accumulator & unused_bits_mask != 0
    {
        return Err(invalid_recovery_code("invalid Recovery QR decoded length"));
    }
    Ok(decoded)
}

/// Normalizes and Base32-decodes `raw_code`, verifies `version == 1`, checks the little-endian
/// IEEE `CRC-32` over `[0..33]`, rejects an all-zero `[0u8; 32]` recovery seed in constant time,
/// and pins the 32-byte `recovery_seed` into a 64 KiB [`LockedKey`].
///
/// # Arguments
///
/// * `raw_code` - Raw user-supplied `CYQ1` Recovery Kit string.
///
/// # Returns
///
/// Returns the 32-byte page-locked [`LockedKey`] `recovery_seed`, or
/// [`VaultError::InvalidKeyfile`] / [`VaultError::MemoryLock`] if malformed, wrong version,
/// checksum-mismatched, all-zero, or unable to lock RAM.
fn parse_recovery_packet(raw_code: &str) -> Result<LockedKey, VaultError> {
    let normalized = normalize_code(raw_code)?;
    let bytes = base32_decode(&normalized)?;
    if bytes.first() != Some(&1) {
        return Err(invalid_recovery_code("unsupported Recovery Kit version"));
    }
    let checksum = u32::from_le_bytes(
        bytes
            .get(33..37)
            .and_then(|value| <[u8; 4]>::try_from(value).ok())
            .ok_or(VaultError::Serialization)?,
    );
    if crc32_ieee(bytes.get(..33).ok_or(VaultError::Serialization)?) != checksum {
        return Err(VaultError::InvalidKeyfile(
            "invalid or mis-scanned Recovery Kit code (checksum mismatch)".into(),
        ));
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    copy_bytes(
        seed.as_mut_slice(),
        bytes.get(1..33).ok_or(VaultError::Serialization)?,
    )?;
    if bool::from(seed.as_slice().ct_eq(&[0u8; 32])) {
        return Err(invalid_recovery_code("invalid all-zero Recovery Kit seed"));
    }
    LockedKey::from_mut_array(&mut seed)
}

/// Encodes a non-zero 32-byte page-locked `recovery_seed` into the immutable 37-byte `CYQ1`
/// packet (`1 || seed || crc32_le`), formats both compact (`64`-char) and hyphen-grouped (`76`-char)
/// Base32 strings, and renders the optimal-mask `41x41` QR Version 6-M matrix.
///
/// # Arguments
///
/// * `recovery_seed` - Non-zero 32-byte page-locked [`LockedKey`] recovery root seed.
///
/// # Returns
///
/// Returns a zeroizing [`RecoveryQrBundle`] containing text codes and `41x41` QR modules, or
/// [`VaultError::Crypto`] if `recovery_seed` is all-zero, or [`VaultError::Serialization`] on
/// encoding failure.
pub fn seal_recovery_seed(recovery_seed: &LockedKey) -> Result<RecoveryQrBundle, VaultError> {
    if bool::from(recovery_seed.expose().as_slice().ct_eq(&[0u8; 32])) {
        return Err(VaultError::Crypto("invalid all-zero recovery seed"));
    }
    let mut packet = Zeroizing::new([0u8; RECOVERY_QR_PACKET_BYTES]);
    copy_bytes(packet.get_mut(..1).ok_or(VaultError::Serialization)?, &[1])?;
    copy_bytes(
        packet.get_mut(1..33).ok_or(VaultError::Serialization)?,
        recovery_seed.expose(),
    )?;
    let checksum = crc32_ieee(packet.get(..33).ok_or(VaultError::Serialization)?);
    copy_bytes(
        packet.get_mut(33..37).ok_or(VaultError::Serialization)?,
        &checksum.to_le_bytes(),
    )?;
    let encoded = base32_encode(packet.as_slice())?;
    let mut compact_code = String::with_capacity(4 + RECOVERY_QR_CODE_CHARS);
    compact_code.push_str("CYQ1");
    compact_code.push_str(encoded.as_str());
    let mut grouped_code = String::with_capacity(5 + RECOVERY_QR_CODE_CHARS + 12);
    grouped_code.push_str("CYQ1-");
    for (index, character) in encoded.chars().enumerate() {
        if index > 0 && index.is_multiple_of(5) {
            grouped_code.push('-');
        }
        grouped_code.push(character);
    }
    let qr_modules = match encode_qr_v6_m(&compact_code) {
        Ok(modules) => modules,
        Err(error) => {
            compact_code.zeroize();
            grouped_code.zeroize();
            return Err(error);
        }
    };
    Ok(RecoveryQrBundle {
        compact_code,
        grouped_code,
        qr_size: QR_V6_MODULES,
        qr_modules,
    })
}

/// Validates a `CYQ1` Recovery Kit string pre-KDF (prefix, Base32 syntax, version `1`, IEEE
/// `CRC-32`, and non-zero seed) without retaining the decoded `recovery_seed` in memory.
///
/// # Arguments
///
/// * `raw_code` - Candidate `CYQ1` Recovery Kit text to inspect.
///
/// # Returns
///
/// Returns `Ok(1)` representing verified `CYQ1` format version `1`, or
/// [`VaultError::InvalidKeyfile`] / [`VaultError::MemoryLock`] if validation fails.
pub fn inspect_recovery_qr(raw_code: &str) -> Result<u8, VaultError> {
    let _ = parse_recovery_packet(raw_code)?;
    Ok(1)
}

/// Decodes and validates a `CYQ1` Recovery Kit string pre-KDF and returns its 32-byte
/// `recovery_seed` inside a 64 KiB page-pinned [`LockedKey`].
///
/// # Arguments
///
/// * `raw_code` - User-entered or QR-scanned `CYQ1` Recovery Kit string.
///
/// # Returns
///
/// Returns the 32-byte page-locked [`LockedKey`] `recovery_seed`, or
/// [`VaultError::InvalidKeyfile`] / [`VaultError::MemoryLock`] if invalid.
pub fn open_recovery_qr(raw_code: &str) -> Result<LockedKey, VaultError> {
    parse_recovery_packet(raw_code)
}

/// Appends the `count` least-significant bits of `value` in most-significant-bit-first order onto
/// `bits`.
///
/// # Arguments
///
/// * `bits` - Destination bit vector being assembled for QR codeword packing.
/// * `value` - Unsigned integer holding the bits to append.
/// * `count` - Number of low-order bits (`0..=32`) to emit MSB-first.
///
/// # Returns
///
/// Returns `()` after extending `bits`.
fn append_bits(bits: &mut Vec<bool>, value: u32, count: usize) {
    for shift in (0..count).rev() {
        bits.push((value >> shift) & 1 != 0);
    }
}

/// Maps an ASCII byte to its ISO/IEC 18004 Table 5 Alphanumeric mode index (`0..=44`).
///
/// # Arguments
///
/// * `character` - Single ASCII byte from the payload string.
///
/// # Returns
///
/// Returns `Some(0..=44)` if `character` belongs to the 45-character QR alphanumeric alphabet, or
/// `None` otherwise.
fn alphanumeric_value(character: u8) -> Option<u32> {
    QR_ALPHANUMERIC
        .iter()
        .position(|candidate| *candidate == character)
        .and_then(|value| u32::try_from(value).ok())
}

/// Encodes `code` (`1..=154` QR alphanumeric characters) into `108` ISO/IEC 18004 Version 6-M data
/// codewords using mode indicator `0010`, a 9-bit character count, 11-bit character pairs (6-bit
/// trailing singleton), terminator zeros, byte alignment, and alternating `0xec`/`0x11` pad bytes.
///
/// # Arguments
///
/// * `code` - Uppercase alphanumeric string (such as `"CYQ1..."`) to pack into QR data codewords.
///
/// # Returns
///
/// Returns a `Zeroizing<Vec<u8>>` of `108` data codewords, or [`VaultError::InvalidKeyfile`] /
/// [`VaultError::Serialization`] if `code` is empty, exceeds `154` chars, or contains unsupported
/// characters.
fn alphanumeric_data(code: &str) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    if code.is_empty() || code.len() > QR_V6_M_MAX_ALPHANUMERIC_CHARS {
        return Err(invalid_recovery_code("QR alphanumeric payload is too long"));
    }
    let mut bits = Zeroizing::new(Vec::with_capacity(QR_DATA_CODEWORDS * 8));
    append_bits(&mut bits, 0b0010, 4);
    append_bits(
        &mut bits,
        u32::try_from(code.len()).map_err(|_| VaultError::Serialization)?,
        9,
    );
    let mut characters = code.bytes().peekable();
    while characters.peek().is_some() {
        let first = characters.next().ok_or(VaultError::Serialization)?;
        let first = alphanumeric_value(first)
            .ok_or_else(|| invalid_recovery_code("invalid QR alphanumeric character"))?;
        if let Some(second) = characters.next() {
            let second = alphanumeric_value(second)
                .ok_or_else(|| invalid_recovery_code("invalid QR alphanumeric character"))?;
            append_bits(&mut bits, first * 45 + second, 11);
        } else {
            append_bits(&mut bits, first, 6);
        }
    }
    let remaining_bits = (QR_DATA_CODEWORDS * 8)
        .checked_sub(bits.len())
        .ok_or_else(|| invalid_recovery_code("QR alphanumeric payload exceeds capacity"))?;
    let terminator = 4.min(remaining_bits);
    append_bits(&mut bits, 0, terminator);
    while !bits.len().is_multiple_of(8) {
        bits.push(false);
    }
    let mut data = Zeroizing::new(Vec::with_capacity(QR_DATA_CODEWORDS));
    for chunk in bits.chunks(8) {
        let mut byte = 0u8;
        for bit in chunk {
            byte = (byte << 1) | u8::from(*bit);
        }
        data.push(byte);
    }
    let mut pad = true;
    while data.len() < QR_DATA_CODEWORDS {
        data.push(if pad { 0xec } else { 0x11 });
        pad = !pad;
    }
    if data.len() != QR_DATA_CODEWORDS {
        return Err(VaultError::Serialization);
    }
    Ok(data)
}

/// Multiplies two elements in the QR Galois field `GF(2^8)` modulo irreducible polynomial
/// `x^8 + x^4 + x^3 + x^2 + 1` (`0x11d`).
///
/// # Arguments
///
/// * `left` - First `GF(2^8)` field element.
/// * `right` - Second `GF(2^8)` field element.
///
/// # Returns
///
/// Returns the `GF(2^8)` product byte `u8`.
fn gf_multiply(mut left: u8, mut right: u8) -> u8 {
    let mut product = 0u8;
    for _ in 0..8 {
        if right & 1 != 0 {
            product ^= left;
        }
        let high = left & 0x80;
        left <<= 1;
        if high != 0 {
            left ^= 0x1d;
        }
        right >>= 1;
    }
    product
}

/// Builds the degree-16 Reed-Solomon generator polynomial `prod_{i=0..15} (x - 2^i)` over
/// `GF(2^8)` required for QR Version 6-M (`16` ECC codewords per 27-byte data block).
///
/// # Arguments
///
/// * None.
///
/// # Returns
///
/// Returns a `Zeroizing<Vec<u8>>` containing the `17` generator polynomial coefficients in
/// descending degree order.
fn rs_generator() -> Zeroizing<Vec<u8>> {
    let mut generator = Zeroizing::new(vec![1u8]);
    let mut root = 1u8;
    for _ in 0..QR_BLOCK_ECC {
        let mut next = Zeroizing::new(vec![0u8; generator.len() + 1]);
        for (index, coefficient) in generator.iter().enumerate() {
            if let Some(slot) = next.get_mut(index) {
                *slot ^= *coefficient;
            }
            if let Some(slot) = next.get_mut(index + 1) {
                *slot ^= gf_multiply(*coefficient, root);
            }
        }
        generator = next;
        root = gf_multiply(root, 2);
    }
    generator
}

/// Computes the 16-byte Reed-Solomon polynomial division remainder (`ECC` codewords) for a single
/// 27-byte QR Version 6-M data block over `GF(2^8)`.
///
/// # Arguments
///
/// * `data` - Single 27-byte QR data block slice.
/// * `generator` - Degree-16 Reed-Solomon generator coefficients from `rs_generator`.
///
/// # Returns
///
/// Returns a `Zeroizing<Vec<u8>>` of `16` error-correction bytes, or
/// [`VaultError::Serialization`] on bounds error.
fn rs_remainder(data: &[u8], generator: &[u8]) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let mut remainder = Zeroizing::new(vec![0u8; QR_BLOCK_ECC]);
    for byte in data {
        let factor = *byte ^ remainder.first().copied().unwrap_or_default();
        for index in 0..QR_BLOCK_ECC {
            let next = remainder.get(index + 1).copied().unwrap_or_default();
            let slot = remainder.get_mut(index).ok_or(VaultError::Serialization)?;
            *slot = next;
        }
        if factor != 0 {
            for (index, coefficient) in generator.iter().skip(1).enumerate() {
                let slot = remainder.get_mut(index).ok_or(VaultError::Serialization)?;
                *slot ^= gf_multiply(*coefficient, factor);
            }
        }
    }
    Ok(remainder)
}

/// Splits `108` data codewords into `4` blocks of `27` bytes, computes `16` Reed-Solomon ECC bytes
/// per block, and interleaves data codewords followed by ECC codewords into the final `172`-byte
/// QR Version 6-M codeword stream.
///
/// # Arguments
///
/// * `data` - Exact `108`-byte packed alphanumeric data codeword slice.
///
/// # Returns
///
/// Returns a `Zeroizing<Vec<u8>>` of `172` interleaved data + ECC codewords, or
/// [`VaultError::Serialization`] if `data.len() != 108`.
fn rs_codewords(data: &[u8]) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    if data.len() != QR_DATA_CODEWORDS {
        return Err(VaultError::Serialization);
    }
    let generator = rs_generator();
    let mut blocks = Vec::with_capacity(QR_BLOCKS);
    let mut corrections = Vec::with_capacity(QR_BLOCKS);
    for block in data.chunks(QR_BLOCK_DATA) {
        corrections.push(rs_remainder(block, &generator)?);
        blocks.push(block);
    }
    let mut result = Zeroizing::new(Vec::with_capacity(QR_TOTAL_CODEWORDS * 2));
    for index in 0..QR_BLOCK_DATA {
        for block in &blocks {
            result.push(*block.get(index).ok_or(VaultError::Serialization)?);
        }
    }
    for index in 0..QR_BLOCK_ECC {
        for correction in &corrections {
            result.push(*correction.get(index).ok_or(VaultError::Serialization)?);
        }
    }
    Ok(result)
}

/// Zeroizing `41x41` QR Version 6 grid tracking module darkness alongside a parallel boolean map
/// marking non-maskable function patterns (finders, separators, timing, alignment, and format).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
struct QrMatrix {
    modules: Vec<bool>,
    function: Vec<bool>,
}

impl QrMatrix {
    /// Allocates a blank `41x41` (`1,681`-module) `QrMatrix` initialized to light non-function
    /// cells.
    ///
    /// # Arguments
    ///
    /// * None.
    ///
    /// # Returns
    ///
    /// Returns a zero-initialized `41x41` `QrMatrix`.
    fn new() -> Self {
        Self {
            modules: vec![false; QR_V6_MODULES * QR_V6_MODULES],
            function: vec![false; QR_V6_MODULES * QR_V6_MODULES],
        }
    }

    /// Sets module `(row, column)` to `dark` and optionally marks it as a protected QR function
    /// module immune to data masking. Out-of-range coordinates are ignored safely.
    ///
    /// # Arguments
    ///
    /// * `&mut self` - Target `QrMatrix` being populated.
    /// * `row` - Zero-based row coordinate (`0..41`).
    /// * `column` - Zero-based column coordinate (`0..41`).
    /// * `dark` - `true` for a dark module, `false` for a light module.
    /// * `function` - `true` to mark `(row, column)` as a reserved function-pattern cell.
    ///
    /// # Returns
    ///
    /// Returns `()`.
    fn set(&mut self, row: usize, column: usize, dark: bool, function: bool) {
        let Some(index) = row
            .checked_mul(QR_V6_MODULES)
            .and_then(|value| value.checked_add(column))
        else {
            return;
        };
        if row >= QR_V6_MODULES || column >= QR_V6_MODULES {
            return;
        }
        if let Some(slot) = self.modules.get_mut(index) {
            *slot = dark;
        }
        if function && let Some(slot) = self.function.get_mut(index) {
            *slot = true;
        }
    }

    /// Reports whether `(row, column)` is reserved by a QR function pattern (returning `true` for
    /// out-of-bounds coordinates so callers skip them).
    ///
    /// # Arguments
    ///
    /// * `&self` - `QrMatrix` to query.
    /// * `row` - Zero-based row coordinate.
    /// * `column` - Zero-based column coordinate.
    ///
    /// # Returns
    ///
    /// Returns `true` if `(row, column)` is a function module or out of range, else `false`.
    fn is_function(&self, row: usize, column: usize) -> bool {
        row.checked_mul(QR_V6_MODULES)
            .and_then(|value| value.checked_add(column))
            .and_then(|index| self.function.get(index))
            .copied()
            .unwrap_or(true)
    }

    /// Reads the dark/light boolean state of module `(row, column)`.
    ///
    /// # Arguments
    ///
    /// * `&self` - `QrMatrix` to query.
    /// * `row` - Zero-based row coordinate (`0..41`).
    /// * `column` - Zero-based column coordinate (`0..41`).
    ///
    /// # Returns
    ///
    /// Returns `true` if `(row, column)` is dark, or `false` if light or out of bounds.
    fn module(&self, row: usize, column: usize) -> bool {
        row.checked_mul(QR_V6_MODULES)
            .and_then(|value| value.checked_add(column))
            .and_then(|index| self.modules.get(index))
            .copied()
            .unwrap_or(false)
    }
}

/// Stamps a `7x7` ISO/IEC 18004 finder pattern plus its surrounding 1-module light separator at
/// top-left anchor `(row, column)` (clipping separator cells that fall outside the `41x41` border).
///
/// # Arguments
///
/// * `matrix` - Target `QrMatrix` receiving the finder pattern and separator.
/// * `row` - Top-left signed row anchor (`0` or `34`).
/// * `column` - Top-left signed column anchor (`0` or `34`).
///
/// # Returns
///
/// Returns `()`.
fn place_finder(matrix: &mut QrMatrix, row: isize, column: isize) {
    for row_offset in -1isize..=7 {
        for column_offset in -1isize..=7 {
            let target_row = row + row_offset;
            let target_column = column + column_offset;
            if target_row < 0
                || target_column < 0
                || target_row >= QR_V6_MODULES as isize
                || target_column >= QR_V6_MODULES as isize
            {
                continue;
            }
            let inner = (0..=6).contains(&row_offset) && (0..=6).contains(&column_offset);
            let border = inner
                && (row_offset == 0 || row_offset == 6 || column_offset == 0 || column_offset == 6);
            let center = (2..=4).contains(&row_offset) && (2..=4).contains(&column_offset);
            matrix.set(
                target_row as usize,
                target_column as usize,
                border || center,
                true,
            );
        }
    }
}

/// Marks both 15-bit format-information strips around the three finder patterns as reserved
/// function modules prior to zigzag codeword placement.
///
/// # Arguments
///
/// * `matrix` - Target `QrMatrix` in which format-information coordinates are reserved.
///
/// # Returns
///
/// Returns `()`.
fn reserve_format(matrix: &mut QrMatrix) {
    for index in 0..=8 {
        if index != 6 {
            matrix.set(index, 8, false, true);
            matrix.set(8, index, false, true);
        }
    }
    for column in 33..QR_V6_MODULES {
        matrix.set(8, column, false, true);
    }
    for row in 33..QR_V6_MODULES {
        matrix.set(row, 8, false, true);
    }
}

/// Constructs the unmasked QR Version 6-M `41x41` matrix containing all three finder patterns,
/// timing lines, the `(34, 34)` `5x5` alignment pattern, the fixed dark module `(33, 8)`, reserved
/// format cells, and all `172 * 8` interleaved data/ECC bits plus `7` remainder zero bits placed in
/// upward/downward two-column zigzags skipping timing column `6`.
///
/// # Arguments
///
/// * `data` - `108`-byte packed alphanumeric data codeword slice.
///
/// # Returns
///
/// Returns the populated unmasked `QrMatrix`, or [`VaultError::Serialization`] if codeword or bit
/// counts fail the exact `1,383`-module data capacity invariant.
fn base_qr_matrix(data: &[u8]) -> Result<QrMatrix, VaultError> {
    let codewords = rs_codewords(data)?;
    let mut matrix = QrMatrix::new();
    place_finder(&mut matrix, 0, 0);
    place_finder(&mut matrix, 0, 34);
    place_finder(&mut matrix, 34, 0);
    for index in 0..QR_V6_MODULES {
        if !matrix.is_function(6, index) {
            matrix.set(6, index, index.is_multiple_of(2), true);
        }
        if !matrix.is_function(index, 6) {
            matrix.set(index, 6, index.is_multiple_of(2), true);
        }
    }
    for row_offset in 0..5 {
        for column_offset in 0..5 {
            let border =
                row_offset == 0 || row_offset == 4 || column_offset == 0 || column_offset == 4;
            let center = row_offset == 2 && column_offset == 2;
            matrix.set(32 + row_offset, 32 + column_offset, border || center, true);
        }
    }
    reserve_format(&mut matrix);
    matrix.set(33, 8, true, true);
    let bits = Zeroizing::new(
        codewords
            .iter()
            .flat_map(|byte| (0..8).rev().map(move |shift| (byte >> shift) & 1 != 0))
            .collect::<Vec<_>>(),
    );
    let mut bit_index = 0usize;
    let mut right = QR_V6_MODULES - 1;
    let mut upward = true;
    while right > 0 {
        if right == 6 {
            right -= 1;
        }
        for step in 0..QR_V6_MODULES {
            let row = if upward {
                QR_V6_MODULES - 1 - step
            } else {
                step
            };
            for offset in 0..2 {
                let Some(column) = right.checked_sub(offset) else {
                    continue;
                };
                if matrix.is_function(row, column) {
                    continue;
                }
                let dark = bits.get(bit_index).copied().unwrap_or(false);
                matrix.set(row, column, dark, false);
                bit_index += 1;
            }
        }
        upward = !upward;
        if right < 2 {
            break;
        }
        right -= 2;
    }
    if bit_index != QR_TOTAL_CODEWORDS * 8 + 7 {
        return Err(VaultError::Serialization);
    }
    Ok(matrix)
}

/// Evaluates ISO/IEC 18004 Table 10 data-masking predicate `mask` (`0..=7`) at coordinate
/// `(row, column)`.
///
/// # Arguments
///
/// * `mask` - QR mask pattern index (`0..=7`).
/// * `row` - Zero-based module row coordinate.
/// * `column` - Zero-based module column coordinate.
///
/// # Returns
///
/// Returns `true` when non-function module `(row, column)` must be inverted under `mask`, or
/// `false` otherwise.
fn mask_bit(mask: u8, row: usize, column: usize) -> bool {
    let product = row.saturating_mul(column);
    let sum = row.saturating_add(column);
    match mask {
        0 => sum.is_multiple_of(2),
        1 => row.is_multiple_of(2),
        2 => column.is_multiple_of(3),
        3 => sum.is_multiple_of(3),
        4 => (row / 2 + column / 3).is_multiple_of(2),
        5 => (product % 2) + (product % 3) == 0,
        6 => ((product % 2) + (product % 3)).is_multiple_of(2),
        7 => ((sum % 2) + (product % 3)).is_multiple_of(2),
        _ => false,
    }
}

/// Computes the 15-bit `BCH(15, 5)` format-information codeword for Error Correction Level `M`
/// (`0b00`) and `mask` (`0..=7`) XORed with ISO/IEC 18004 format mask `0x5412`.
///
/// # Arguments
///
/// * `mask` - Selected QR mask pattern index (`0..=7`).
///
/// # Returns
///
/// Returns the masked 15-bit format codeword in the low 15 bits of a `u16`.
fn format_bits(mask: u8) -> u16 {
    let data = u16::from(mask);
    let mut remainder = data << 10;
    for bit in (10..=14).rev() {
        if remainder & (1 << bit) != 0 {
            remainder ^= 0x537 << (bit - 10);
        }
    }
    ((data << 10) | (remainder & 0x3ff)) ^ 0x5412
}

/// Extracts bit `index` (`0..15`) from a 15-bit QR format-information codeword.
///
/// # Arguments
///
/// * `format` - 15-bit masked BCH format word returned by `format_bits`.
/// * `index` - Bit position (`0..15`, LSB-indexed) to extract.
///
/// # Returns
///
/// Returns `true` if bit `index` of `format` is `1`, or `false` if `0`.
fn format_bit(format: u16, index: usize) -> bool {
    (format >> index) & 1 != 0
}

/// Writes both redundant copies of the 15-bit Level-M format codeword for `mask` (plus the fixed
/// dark module at `(QR_V6_MODULES - 8, 8)`) into `matrix`.
///
/// # Arguments
///
/// * `matrix` - Masked `QrMatrix` receiving format-information bits.
/// * `mask` - Mask index (`0..=7`) encoded into the format strips.
///
/// # Returns
///
/// Returns `()`.
fn place_format(matrix: &mut QrMatrix, mask: u8) {
    let format = format_bits(mask);
    for index in 0..=5 {
        matrix.set(index, 8, format_bit(format, index), true);
    }
    matrix.set(7, 8, format_bit(format, 6), true);
    matrix.set(8, 8, format_bit(format, 7), true);
    matrix.set(8, 7, format_bit(format, 8), true);
    for index in 9..15 {
        matrix.set(8, 14 - index, format_bit(format, index), true);
    }
    for index in 0..8 {
        matrix.set(
            8,
            QR_V6_MODULES - 1 - index,
            format_bit(format, index),
            true,
        );
    }
    for index in 8..15 {
        matrix.set(
            QR_V6_MODULES - 15 + index,
            8,
            format_bit(format, index),
            true,
        );
    }
    matrix.set(QR_V6_MODULES - 8, 8, true, true);
}

/// Evaluates ISO/IEC 18004 mask-penalty rules N1 (`>= 5` consecutive same-color modules) and N3
/// (`1:1:3:1:1` finder-like patterns adjacent to 4 light modules) along a single row or column.
///
/// # Arguments
///
/// * `line` - 41-element boolean slice representing one QR row or column.
///
/// # Returns
///
/// Returns the combined N1 + N3 penalty score for `line`.
fn line_penalty(line: &[bool]) -> usize {
    let mut penalty = 0usize;
    let mut index = 0usize;
    while index < line.len() {
        let color = line.get(index).copied().unwrap_or(false);
        let mut end = index + 1;
        while line.get(end).copied().is_some_and(|next| next == color) {
            end += 1;
        }
        let run = end - index;
        if run >= 5 {
            penalty += 3 + run - 5;
        }
        index = end;
    }
    let first = [
        false, false, false, false, true, false, true, true, true, false, true,
    ];
    let second = [
        true, false, true, true, true, false, true, false, false, false, false,
    ];
    for window in line.windows(11) {
        if window.iter().copied().eq(first) || window.iter().copied().eq(second) {
            penalty += 40;
        }
    }
    penalty
}

/// Computes the total ISO/IEC 18004 mask-selection penalty score across all four rules: N1
/// (run-length), N2 (`2x2` solid blocks), N3 (`1:1:3:1:1` false finders), and N4 (deviation from
/// 50% dark-module balance).
///
/// # Arguments
///
/// * `matrix` - Fully formatted candidate `QrMatrix` to score.
///
/// # Returns
///
/// Returns the aggregate `usize` penalty score (lower is better).
fn penalty(matrix: &QrMatrix) -> usize {
    let mut result = 0usize;
    for index in 0..QR_V6_MODULES {
        let row = (0..QR_V6_MODULES)
            .map(|column| matrix.module(index, column))
            .collect::<Vec<_>>();
        let column = (0..QR_V6_MODULES)
            .map(|row| matrix.module(row, index))
            .collect::<Vec<_>>();
        result += line_penalty(&row) + line_penalty(&column);
    }
    for row in 0..QR_V6_MODULES - 1 {
        for column in 0..QR_V6_MODULES - 1 {
            let color = matrix.module(row, column);
            if matrix.module(row + 1, column) == color
                && matrix.module(row, column + 1) == color
                && matrix.module(row + 1, column + 1) == color
            {
                result += 3;
            }
        }
    }
    let dark = matrix.modules.iter().filter(|module| **module).count();
    let total = QR_V6_MODULES * QR_V6_MODULES;
    let deviation = (dark * 20).abs_diff(total * 10) / total;
    result + deviation * 10
}

/// Encodes an uppercase alphanumeric payload (`1..=154` chars, such as `"CYQ1..."`) into an
/// ISO/IEC 18004 QR Version 6-M (`41x41`) row-major boolean module vector by evaluating all 8 data
/// masks, zeroizing superseded candidates, and returning the lowest-penalty symbol.
///
/// # Arguments
///
/// * `compact_code` - Compact uppercase alphanumeric `CYQ1` string (`64` chars) to QR-encode.
///
/// # Returns
///
/// Returns a `1,681`-element (`41 * 41`) row-major `Vec<bool>` (`true` = dark module), or
/// [`VaultError::InvalidKeyfile`] / [`VaultError::Serialization`] if `compact_code` is invalid.
pub fn encode_qr_v6_m(compact_code: &str) -> Result<Vec<bool>, VaultError> {
    let data = alphanumeric_data(compact_code)?;
    let base = base_qr_matrix(&data)?;
    let mut best: Option<Vec<bool>> = None;
    let mut best_penalty = usize::MAX;
    for mask in 0..=7 {
        let mut candidate = base.clone();
        for row in 0..QR_V6_MODULES {
            for column in 0..QR_V6_MODULES {
                if !candidate.is_function(row, column) && mask_bit(mask, row, column) {
                    let dark = !candidate.module(row, column);
                    candidate.set(row, column, dark, false);
                }
            }
        }
        place_format(&mut candidate, mask);
        let score = penalty(&candidate);
        if score < best_penalty {
            best_penalty = score;
            if let Some(mut previous) = best.take() {
                previous.zeroize();
            }
            best = Some(std::mem::take(&mut candidate.modules));
        }
    }
    best.ok_or(VaultError::Serialization)
}

/// Samples module `(row, column)` from a `size x size` row-major QR grid while treating negative
/// or `>= size` quiet-zone coordinates as light (`false`).
///
/// # Arguments
///
/// * `modules` - Row-major QR boolean grid of length `size * size`.
/// * `size` - Side dimension of the square QR grid (`41` for Version 6).
/// * `row` - Signed row coordinate (including negative/overflow quiet-zone margin).
/// * `column` - Signed column coordinate (including negative/overflow quiet-zone margin).
///
/// # Returns
///
/// Returns `true` if `(row, column)` lies inside `0..size` and is dark, or `false` otherwise.
fn unicode_module(modules: &[bool], size: usize, row: isize, column: isize) -> bool {
    if row < 0 || column < 0 || row >= size as isize || column >= size as isize {
        return false;
    }
    (row as usize)
        .checked_mul(size)
        .and_then(|value| value.checked_add(column as usize))
        .and_then(|index| modules.get(index))
        .copied()
        .unwrap_or(false)
}

/// Renders a `size x size` row-major QR module grid with a 2-module light quiet zone on all four
/// sides using vertically packed Unicode half-block characters (`'█'`, `'▀'`, `'▄'`, `' '`) for
/// scannable TTY output.
///
/// # Arguments
///
/// * `modules` - Row-major boolean QR grid of length `size * size` (`true` = dark).
/// * `size` - Non-zero side dimension of the square QR grid (`41` for [`QR_V6_MODULES`]).
///
/// # Returns
///
/// Returns a newline-terminated multi-line Unicode `String`, or [`VaultError::Serialization`] if
/// `size == 0` or `modules.len() != size * size`.
pub fn render_qr_unicode(modules: &[bool], size: usize) -> Result<String, VaultError> {
    let expected = size.checked_mul(size).ok_or(VaultError::Serialization)?;
    if size == 0 || modules.len() != expected {
        return Err(VaultError::Serialization);
    }
    let mut output = String::new();
    let start = -2isize;
    let end = size as isize + 2;
    let mut row = start;
    while row < end {
        for column in start..end {
            let top = unicode_module(modules, size, row, column);
            let bottom = unicode_module(modules, size, row + 1, column);
            output.push(match (top, bottom) {
                (true, true) => '█',
                (true, false) => '▀',
                (false, true) => '▄',
                (false, false) => ' ',
            });
        }
        output.push('\n');
        row += 2;
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::{
        QR_TOTAL_CODEWORDS, QR_V6_MODULES, alphanumeric_data, base_qr_matrix, mask_bit, penalty,
        place_format, rs_codewords,
    };

    #[test]
    fn alphanumeric_payload_has_standard_mode_count_and_pair_packing() {
        let data = alphanumeric_data(&"A".repeat(152));
        assert!(data.is_ok());
        let data = data.unwrap_or_default();
        assert_eq!(
            data.get(..8),
            Some(&[0x24, 0xc1, 0xcc, 0x39, 0x87, 0x30, 0xe6, 0x1c][..])
        );
    }

    #[test]
    fn independent_function_map_matches_the_encoder() {
        let data = alphanumeric_data(&"A".repeat(152)).unwrap_or_default();
        let base = base_qr_matrix(&data).unwrap_or_else(|_| super::QrMatrix::new());
        let mut independent = vec![false; QR_V6_MODULES * QR_V6_MODULES];
        let mut mark = |row: isize, column: isize| {
            if row >= 0 && column >= 0 && row < 41 && column < 41 {
                independent[row as usize * 41 + column as usize] = true;
            }
        };
        for (row, column) in [(0, 0), (0, 34), (34, 0)] {
            for row_offset in -1..=7 {
                for column_offset in -1..=7 {
                    mark(row + row_offset, column + column_offset);
                }
            }
        }
        for index in 0..41 {
            mark(6, index);
            mark(index, 6);
        }
        for row in 32..=36 {
            for column in 32..=36 {
                mark(row, column);
            }
        }
        for index in 0..=8 {
            if index != 6 {
                mark(index, 8);
                mark(8, index);
            }
        }
        for column in 33..41 {
            mark(8, column);
        }
        for row in 33..41 {
            mark(row, 8);
        }
        let differences = (0..QR_V6_MODULES)
            .flat_map(|row| (0..QR_V6_MODULES).map(move |column| (row, column)))
            .filter(|(row, column)| {
                base.is_function(*row, *column) != independent[row * 41 + column]
            })
            .collect::<Vec<_>>();
        assert_eq!(differences, Vec::new());
    }

    #[test]
    fn repeated_payload_selected_mask_matches_the_integration_expectation() {
        let data = alphanumeric_data(&"A".repeat(152)).unwrap_or_default();
        let base = base_qr_matrix(&data).unwrap_or_else(|_| super::QrMatrix::new());
        let mut best = None;
        let mut best_modules = None;
        let mut best_score = usize::MAX;
        for mask in 0..=7 {
            let mut candidate = base.clone();
            for row in 0..QR_V6_MODULES {
                for column in 0..QR_V6_MODULES {
                    if !candidate.is_function(row, column) && mask_bit(mask, row, column) {
                        let dark = !candidate.module(row, column);
                        candidate.set(row, column, dark, false);
                    }
                }
            }
            place_format(&mut candidate, mask);
            let score = penalty(&candidate);
            if score < best_score {
                best_score = score;
                best = Some(mask);
                best_modules = Some(std::mem::take(&mut candidate.modules));
            }
        }
        assert_eq!(best, Some(2));
        let encoded = super::encode_qr_v6_m(&"A".repeat(152)).unwrap_or_default();
        assert_eq!(best_modules, Some(encoded));
    }

    #[test]
    fn every_mask_reverses_to_the_original_interleaved_codewords() {
        let data = alphanumeric_data(&"A".repeat(152)).unwrap_or_default();
        let expected = rs_codewords(&data).unwrap_or_default();
        let base = base_qr_matrix(&data);
        assert!(base.is_ok());
        let base = base.unwrap_or_else(|_| super::QrMatrix::new());
        for mask in 0..=7 {
            let mut candidate = base.clone();
            for row in 0..QR_V6_MODULES {
                for column in 0..QR_V6_MODULES {
                    if !candidate.is_function(row, column) && mask_bit(mask, row, column) {
                        let dark = !candidate.module(row, column);
                        candidate.set(row, column, dark, false);
                    }
                }
            }
            place_format(&mut candidate, mask);
            let mut bits = Vec::new();
            let mut right = QR_V6_MODULES - 1;
            let mut upward = true;
            while right > 0 {
                if right == 6 {
                    right -= 1;
                }
                for step in 0..QR_V6_MODULES {
                    let row = if upward {
                        QR_V6_MODULES - 1 - step
                    } else {
                        step
                    };
                    for offset in 0..2 {
                        let column = right - offset;
                        if candidate.is_function(row, column) {
                            continue;
                        }
                        bits.push(candidate.module(row, column) ^ mask_bit(mask, row, column));
                    }
                }
                upward = !upward;
                if right < 2 {
                    break;
                }
                right -= 2;
            }
            let actual = bits
                .chunks(8)
                .take(QR_TOTAL_CODEWORDS)
                .map(|chunk| {
                    chunk
                        .iter()
                        .fold(0u8, |byte, bit| (byte << 1) | u8::from(*bit))
                })
                .collect::<Vec<_>>();
            assert_eq!(actual.as_slice(), expected.as_slice(), "mask {mask}");
        }
    }
}
