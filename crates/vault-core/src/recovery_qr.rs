// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

use std::path::Path;

use argon2::{Algorithm, Argon2, Params, Version};
use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use hkdf::Hkdf;
use secrecy::{ExposeSecret, SecretString};
use sha2::Sha384;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    VaultError,
    crypto::{KdfParams, argon2_hash_into_zeroized},
    keyfile::{derive_keyfile_slices_factor, derive_keyfiles_factor_with_candidate},
    memory::LockedKey,
};

pub const RECOVERY_QR_PACKET_BYTES: usize = 95;
pub const RECOVERY_QR_CODE_CHARS: usize = 152;
pub const QR_V6_MODULES: usize = 41;
const QR_V6_M_MAX_ALPHANUMERIC_CHARS: usize = 154;
const MAX_RAW_RECOVERY_CODE_BYTES: usize = 1024;
const MAGIC: [u8; 4] = *b"CYQ1";
const KIND_GENERATED_KEYFILE_SEED: u8 = 0x01;
const KIND_DERIVED_FACTOR_KEY: u8 = 0x02;
const FLAG_SEPARATE_PASSPHRASE: u8 = 0x04;
const MASK_HKDF_PREFIX: &[u8] = b"coyote:v1:cnsa2:recovery-qr-mask:";
const QR_DATA_CODEWORDS: usize = 108;
const QR_BLOCK_DATA: usize = 27;
const QR_BLOCK_ECC: usize = 16;
const QR_BLOCKS: usize = 4;
const QR_TOTAL_CODEWORDS: usize = 172;
const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const QR_ALPHANUMERIC: &[u8; 45] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryPassphraseMode {
    MasterPassword,
    SeparatePassphrase,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryQrHeader {
    pub passphrase_mode: RecoveryPassphraseMode,
    pub can_restore_keyfile: bool,
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct RecoveryQrBundle {
    pub compact_code: String,
    pub grouped_code: String,
    #[zeroize(skip)]
    pub header: RecoveryQrHeader,
    #[zeroize(skip)]
    pub qr_size: usize,
    pub qr_modules: Vec<bool>,
}

pub struct UnmaskedRecoveryKey {
    pub factor: LockedKey,
    pub restorable_keyfile_bytes: Option<Zeroizing<String>>,
    pub header: RecoveryQrHeader,
}

struct ParsedRecoveryPacket {
    bytes: Zeroizing<[u8; RECOVERY_QR_PACKET_BYTES]>,
    header: RecoveryQrHeader,
    kind: u8,
}

fn invalid_recovery_code(reason: &str) -> VaultError {
    VaultError::InvalidKeyfile(reason.to_owned())
}

fn copy_bytes(target: &mut [u8], source: &[u8]) -> Result<(), VaultError> {
    if target.len() != source.len() {
        return Err(VaultError::Serialization);
    }
    target.copy_from_slice(source);
    Ok(())
}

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

fn base32_encode(bytes: &[u8]) -> Result<String, VaultError> {
    let mut encoded = String::with_capacity(RECOVERY_QR_CODE_CHARS);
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

fn normalize_code(raw_code: &str) -> Result<Zeroizing<String>, VaultError> {
    if raw_code.len() > MAX_RAW_RECOVERY_CODE_BYTES {
        return Err(invalid_recovery_code(
            "invalid Recovery QR code length or Base32 characters",
        ));
    }
    let upper = Zeroizing::new(raw_code.trim().to_ascii_uppercase());
    let without_prefix = if upper.len() > RECOVERY_QR_CODE_CHARS && upper.starts_with("CYQ1") {
        upper.get(4..).unwrap_or_default()
    } else {
        upper.as_str()
    };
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

fn base32_decode(code: &str) -> Result<Zeroizing<[u8; RECOVERY_QR_PACKET_BYTES]>, VaultError> {
    let mut decoded = Zeroizing::new([0u8; RECOVERY_QR_PACKET_BYTES]);
    let mut output_len = 0usize;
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
            let slot = decoded
                .get_mut(output_len)
                .ok_or_else(|| invalid_recovery_code("Recovery QR payload is too large"))?;
            *slot = byte;
            output_len += 1;
        }
    }
    if output_len != RECOVERY_QR_PACKET_BYTES || bits != 0 {
        return Err(invalid_recovery_code("invalid Recovery QR decoded length"));
    }
    Ok(decoded)
}

fn parse_recovery_packet(raw_code: &str) -> Result<ParsedRecoveryPacket, VaultError> {
    let normalized = normalize_code(raw_code)?;
    let bytes = base32_decode(&normalized)?;
    if bytes.get(..4) != Some(MAGIC.as_slice()) {
        return Err(invalid_recovery_code("invalid Recovery QR magic"));
    }
    let checksum = u32::from_le_bytes(
        bytes
            .get(91..95)
            .and_then(|value| <[u8; 4]>::try_from(value).ok())
            .ok_or(VaultError::Serialization)?,
    );
    let covered = bytes.get(..91).ok_or(VaultError::Serialization)?;
    if crc32_ieee(covered) != checksum {
        return Err(VaultError::InvalidKeyfile(
            "invalid or mis-scanned Recovery QR code (checksum mismatch)".into(),
        ));
    }
    let flags = bytes
        .first()
        .and_then(|_| bytes.get(4))
        .copied()
        .ok_or(VaultError::Serialization)?;
    let kind = flags & 0x03;
    if flags & 0xf8 != 0 || !matches!(kind, KIND_GENERATED_KEYFILE_SEED | KIND_DERIVED_FACTOR_KEY) {
        return Err(invalid_recovery_code("invalid Recovery QR flags"));
    }
    let m_cost_kib = u32::from_le_bytes(
        bytes
            .get(5..9)
            .and_then(|value| <[u8; 4]>::try_from(value).ok())
            .ok_or(VaultError::Serialization)?,
    );
    let t_cost = u32::from(*bytes.get(9).ok_or(VaultError::Serialization)?);
    let p_cost = u32::from(*bytes.get(10).ok_or(VaultError::Serialization)?);
    let salt = bytes
        .get(11..27)
        .and_then(|value| <[u8; 16]>::try_from(value).ok())
        .ok_or(VaultError::Serialization)?;
    let params = KdfParams {
        m_cost_kib,
        t_cost,
        p_cost,
        salt,
    };
    params
        .validate()
        .map_err(|_| invalid_recovery_code("Recovery QR contains invalid KDF parameters"))?;
    let passphrase_mode = if flags & FLAG_SEPARATE_PASSPHRASE == 0 {
        RecoveryPassphraseMode::MasterPassword
    } else {
        RecoveryPassphraseMode::SeparatePassphrase
    };
    Ok(ParsedRecoveryPacket {
        bytes,
        header: RecoveryQrHeader {
            passphrase_mode,
            can_restore_keyfile: kind == KIND_GENERATED_KEYFILE_SEED,
            m_cost_kib,
            t_cost,
            p_cost,
        },
        kind,
    })
}

fn derive_mask(
    passphrase: &SecretString,
    params: &KdfParams,
    header: &[u8],
) -> Result<Zeroizing<[u8; 64]>, VaultError> {
    params.validate()?;
    let argon = Argon2::new(
        Algorithm::Argon2id,
        Version::V0x13,
        Params::new(params.m_cost_kib, params.t_cost, params.p_cost, Some(48))
            .map_err(|_| VaultError::Crypto("invalid recovery QR Argon2id parameters"))?,
    );
    let mut muk = Zeroizing::new([0u8; 48]);
    argon2_hash_into_zeroized(
        &argon,
        passphrase.expose_secret().as_bytes(),
        &params.salt,
        muk.as_mut_slice(),
    )?;
    let mut info = Zeroizing::new(Vec::with_capacity(MASK_HKDF_PREFIX.len() + header.len()));
    info.extend_from_slice(MASK_HKDF_PREFIX);
    info.extend_from_slice(header);
    let hkdf = Hkdf::<Sha384>::new(Some(&params.salt), muk.as_slice());
    let mut mask = Zeroizing::new([0u8; 64]);
    hkdf.expand(info.as_slice(), mask.as_mut_slice())
        .map_err(|_| VaultError::Crypto("recovery QR HKDF-SHA384 expansion failed"))?;
    Ok(mask)
}

fn seal_material(
    expected_factor: &LockedKey,
    candidate: Option<&[u8]>,
    passphrase: &SecretString,
    mode: RecoveryPassphraseMode,
    kdf_params: &KdfParams,
) -> Result<RecoveryQrBundle, VaultError> {
    let passphrase_bytes = passphrase.expose_secret().as_bytes();
    if passphrase_bytes.is_empty()
        || passphrase_bytes.len() > crate::crypto::MAX_MASTER_PASSWORD_BYTES
    {
        return Err(VaultError::Crypto("recovery QR passphrase cannot be empty"));
    }
    kdf_params.validate()?;
    let fresh_params =
        KdfParams::with_costs(kdf_params.m_cost_kib, kdf_params.t_cost, kdf_params.p_cost)?;
    let mut material = Zeroizing::new([0u8; 64]);
    let mut kind = KIND_DERIVED_FACTOR_KEY;
    if let Some(bytes) = candidate
        && let Ok(text) = std::str::from_utf8(bytes)
        && let Ok(decoded) = crate::pqc::decode_base64_bounded(text.trim(), 64)
        && decoded.len() == 64
    {
        let reconstructed =
            Zeroizing::new(format!("{}\n", STANDARD_NO_PAD.encode(decoded.as_slice())));
        let reconstructed_factor = derive_keyfile_slices_factor(&[reconstructed.as_bytes()])?;
        if bool::from(reconstructed.as_bytes().ct_eq(bytes))
            && bool::from(
                reconstructed_factor
                    .expose()
                    .ct_eq(expected_factor.expose()),
            )
        {
            copy_bytes(material.as_mut_slice(), decoded.as_slice())?;
            kind = KIND_GENERATED_KEYFILE_SEED;
        }
    }
    if kind == KIND_DERIVED_FACTOR_KEY {
        copy_bytes(
            material.get_mut(..32).ok_or(VaultError::Serialization)?,
            expected_factor.expose(),
        )?;
        getrandom::fill(material.get_mut(32..64).ok_or(VaultError::Serialization)?)
            .map_err(|_| VaultError::Rng)?;
    }
    let flags = kind
        | if mode == RecoveryPassphraseMode::SeparatePassphrase {
            FLAG_SEPARATE_PASSPHRASE
        } else {
            0
        };
    let mut header = Zeroizing::new(Vec::with_capacity(27));
    header.extend_from_slice(&MAGIC);
    header.push(flags);
    header.extend_from_slice(&fresh_params.m_cost_kib.to_le_bytes());
    header.push(
        u8::try_from(fresh_params.t_cost)
            .map_err(|_| VaultError::Crypto("invalid recovery QR time cost"))?,
    );
    header.push(
        u8::try_from(fresh_params.p_cost)
            .map_err(|_| VaultError::Crypto("invalid recovery QR parallelism"))?,
    );
    header.extend_from_slice(&fresh_params.salt);
    let mask = derive_mask(passphrase, &fresh_params, header.as_slice())?;
    let mut packet = Zeroizing::new([0u8; RECOVERY_QR_PACKET_BYTES]);
    copy_bytes(
        packet.get_mut(..27).ok_or(VaultError::Serialization)?,
        header.as_slice(),
    )?;
    for (target, (plaintext, mask)) in packet
        .get_mut(27..91)
        .ok_or(VaultError::Serialization)?
        .iter_mut()
        .zip(material.iter().zip(mask.iter()))
    {
        *target = plaintext ^ mask;
    }
    let checksum = crc32_ieee(packet.get(..91).ok_or(VaultError::Serialization)?);
    copy_bytes(
        packet.get_mut(91..95).ok_or(VaultError::Serialization)?,
        &checksum.to_le_bytes(),
    )?;
    let compact_code = base32_encode(packet.as_slice())?;
    let mut grouped_code = String::with_capacity(RECOVERY_QR_CODE_CHARS + 38);
    for (index, character) in compact_code.chars().enumerate() {
        if index > 0 && index.is_multiple_of(4) {
            grouped_code.push('-');
        }
        grouped_code.push(character);
    }
    let qr_modules = encode_qr_v6_m(&compact_code)?;
    Ok(RecoveryQrBundle {
        compact_code,
        grouped_code,
        header: RecoveryQrHeader {
            passphrase_mode: mode,
            can_restore_keyfile: kind == KIND_GENERATED_KEYFILE_SEED,
            m_cost_kib: fresh_params.m_cost_kib,
            t_cost: fresh_params.t_cost,
            p_cost: fresh_params.p_cost,
        },
        qr_size: QR_V6_MODULES,
        qr_modules,
    })
}

pub fn seal_keyfiles_to_recovery_qr(
    paths: &[&Path],
    passphrase: &SecretString,
    mode: RecoveryPassphraseMode,
    kdf_params: &KdfParams,
) -> Result<RecoveryQrBundle, VaultError> {
    if passphrase.expose_secret().is_empty() {
        return Err(VaultError::Crypto("recovery QR passphrase cannot be empty"));
    }
    kdf_params.validate()?;
    let (expected_factor, candidate) = derive_keyfiles_factor_with_candidate(paths, true)?;
    seal_material(
        &expected_factor,
        candidate.as_ref().map(|bytes| bytes.as_slice()),
        passphrase,
        mode,
        kdf_params,
    )
}

pub fn seal_keyfile_bytes_to_recovery_qr(
    blobs: &[&[u8]],
    passphrase: &SecretString,
    mode: RecoveryPassphraseMode,
    kdf_params: &KdfParams,
) -> Result<RecoveryQrBundle, VaultError> {
    if passphrase.expose_secret().is_empty() {
        return Err(VaultError::Crypto("recovery QR passphrase cannot be empty"));
    }
    kdf_params.validate()?;
    let expected_factor = derive_keyfile_slices_factor(blobs)?;
    let candidate = if blobs.len() == 1 {
        blobs.first().copied().filter(|bytes| bytes.len() <= 128)
    } else {
        None
    };
    seal_material(&expected_factor, candidate, passphrase, mode, kdf_params)
}

pub fn inspect_recovery_qr(raw_code: &str) -> Result<RecoveryQrHeader, VaultError> {
    Ok(parse_recovery_packet(raw_code)?.header)
}

pub fn open_recovery_qr(
    raw_code: &str,
    passphrase: &SecretString,
) -> Result<UnmaskedRecoveryKey, VaultError> {
    if passphrase.expose_secret().is_empty() {
        return Err(VaultError::Crypto("recovery QR passphrase cannot be empty"));
    }
    let parsed = parse_recovery_packet(raw_code)?;
    let salt = parsed
        .bytes
        .get(11..27)
        .and_then(|value| <[u8; 16]>::try_from(value).ok())
        .ok_or(VaultError::Serialization)?;
    let params = KdfParams {
        m_cost_kib: parsed.header.m_cost_kib,
        t_cost: parsed.header.t_cost,
        p_cost: parsed.header.p_cost,
        salt,
    };
    let header = parsed.bytes.get(..27).ok_or(VaultError::Serialization)?;
    let mask = derive_mask(passphrase, &params, header)?;
    let mut unmasked = Zeroizing::new([0u8; 64]);
    for (target, (masked, mask)) in unmasked.iter_mut().zip(
        parsed
            .bytes
            .get(27..91)
            .ok_or(VaultError::Serialization)?
            .iter()
            .zip(mask.iter()),
    ) {
        *target = masked ^ mask;
    }
    if parsed.kind == KIND_GENERATED_KEYFILE_SEED {
        let mut keyfile_text = Zeroizing::new(STANDARD_NO_PAD.encode(unmasked.as_slice()));
        keyfile_text.push('\n');
        let factor = derive_keyfile_slices_factor(&[keyfile_text.as_bytes()])?;
        Ok(UnmaskedRecoveryKey {
            factor,
            restorable_keyfile_bytes: Some(keyfile_text),
            header: parsed.header,
        })
    } else {
        let mut raw_factor = Zeroizing::new([0u8; 32]);
        copy_bytes(
            raw_factor.as_mut_slice(),
            unmasked.get(..32).ok_or(VaultError::Serialization)?,
        )?;
        Ok(UnmaskedRecoveryKey {
            factor: LockedKey::from_mut_array(&mut raw_factor)?,
            restorable_keyfile_bytes: None,
            header: parsed.header,
        })
    }
}

fn append_bits(bits: &mut Vec<bool>, value: u32, count: usize) {
    for shift in (0..count).rev() {
        bits.push((value >> shift) & 1 != 0);
    }
}

fn alphanumeric_value(character: u8) -> Option<u32> {
    QR_ALPHANUMERIC
        .iter()
        .position(|candidate| *candidate == character)
        .and_then(|value| u32::try_from(value).ok())
}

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

fn rs_generator() -> Vec<u8> {
    let mut generator = vec![1u8];
    let mut root = 1u8;
    for _ in 0..QR_BLOCK_ECC {
        let mut next = vec![0u8; generator.len() + 1];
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

fn rs_remainder(data: &[u8], generator: &[u8]) -> Result<Vec<u8>, VaultError> {
    let mut remainder = vec![0u8; QR_BLOCK_ECC];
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

fn rs_codewords(data: &[u8]) -> Result<Vec<u8>, VaultError> {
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
    let mut result = Vec::with_capacity(QR_TOTAL_CODEWORDS * 2);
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

#[derive(Clone)]
struct QrMatrix {
    modules: Vec<bool>,
    function: Vec<bool>,
}

impl QrMatrix {
    fn new() -> Self {
        Self {
            modules: vec![false; QR_V6_MODULES * QR_V6_MODULES],
            function: vec![false; QR_V6_MODULES * QR_V6_MODULES],
        }
    }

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

    fn is_function(&self, row: usize, column: usize) -> bool {
        row.checked_mul(QR_V6_MODULES)
            .and_then(|value| value.checked_add(column))
            .and_then(|index| self.function.get(index))
            .copied()
            .unwrap_or(true)
    }

    fn module(&self, row: usize, column: usize) -> bool {
        row.checked_mul(QR_V6_MODULES)
            .and_then(|value| value.checked_add(column))
            .and_then(|index| self.modules.get(index))
            .copied()
            .unwrap_or(false)
    }
}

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
    let bits = codewords
        .iter()
        .flat_map(|byte| (0..8).rev().map(move |shift| (byte >> shift) & 1 != 0))
        .collect::<Vec<_>>();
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

fn format_bit(format: u16, index: usize) -> bool {
    (format >> index) & 1 != 0
}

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

pub fn encode_qr_v6_m(compact_code: &str) -> Result<Vec<bool>, VaultError> {
    let data = alphanumeric_data(compact_code)?;
    let base = base_qr_matrix(&data)?;
    let mut best = None;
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
            best = Some(candidate.modules);
        }
    }
    best.ok_or(VaultError::Serialization)
}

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
                best_modules = Some(candidate.modules);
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
            assert_eq!(actual, expected, "mask {mask}");
        }
    }
}
