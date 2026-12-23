// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Mandatory 512-bit (`64`-byte) `.key` Device Key generation, validation, and HKDF derivation.
//!
//! Every human and YubiKey unlock slot on a device's local SQLite cache permanently binds a
//! non-zero 64-byte Device Key (`.key`) stored either in the OS Keychain or in a `0600` file
//! outside `data_dir`. All-zero `[0u8; 64]` keys are rejected at enrollment and unlock, and Unix
//! `dev`/`ino` checks guard against TOCTOU file replacement while streaming keyfiles.

use std::{
    collections::BTreeSet,
    fs::File,
    io::{Cursor, Read},
    path::Path,
};

use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use hkdf::Hkdf;
use sha2::{Digest, Sha384};
use zeroize::Zeroizing;

use crate::{VaultError, memory::LockedKey};

pub const MAX_KEYFILE_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_KEYFILES_PER_SLOT: usize = 8;
pub const GENERATED_KEYFILE_RANDOM_BYTES: usize = 64;
pub const DEVICE_KEY_BYTES: usize = 64;

const STREAM_DOMAIN: &[u8] = b"coyote:v1:cnsa2:keyfile-stream-v1:";
const COMBINER_SALT: &[u8] = b"coyote:v1:cnsa2:keyfile-combiner-salt";
const COMBINER_INFO: &[u8] = b"coyote:v1:cnsa2:keyfile-factor-v1";
const READ_BUFFER_BYTES: usize = 65_536;

pub fn generate_keyfile_bytes() -> Result<Zeroizing<String>, VaultError> {
    let mut random = Zeroizing::new([0u8; GENERATED_KEYFILE_RANDOM_BYTES]);
    getrandom::fill(random.as_mut_slice()).map_err(|_| VaultError::Rng)?;
    let capacity = GENERATED_KEYFILE_RANDOM_BYTES.div_ceil(3) * 4 + 1;
    let mut encoded = Zeroizing::new(String::with_capacity(capacity));
    STANDARD_NO_PAD.encode_string(random.as_slice(), &mut encoded);
    encoded.push('\n');
    Ok(encoded)
}

fn validate_device_key_bytes(bytes: &[u8]) -> Result<(), VaultError> {
    let decoded = if bytes.len() == DEVICE_KEY_BYTES {
        None
    } else {
        let encoded = std::str::from_utf8(bytes)
            .map_err(|_| VaultError::Crypto("device key must contain exactly 64 bytes"))?;
        let decoded = STANDARD_NO_PAD
            .decode(encoded.trim_ascii())
            .map_err(|_| VaultError::Crypto("device key must contain exactly 64 bytes"))?;
        Some(Zeroizing::new(decoded))
    };
    let material = decoded.as_ref().map_or(bytes, |bytes| bytes.as_slice());
    if material.len() != DEVICE_KEY_BYTES {
        return Err(VaultError::Crypto(
            "device key must contain exactly 64 bytes",
        ));
    }
    if material.iter().all(|byte| *byte == 0) {
        return Err(VaultError::Crypto("invalid all-zero device key"));
    }
    Ok(())
}

pub fn check_keyfile_permissions(path: &Path) -> Result<bool, VaultError> {
    let metadata = std::fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() {
        return Err(VaultError::InvalidKeyfile(
            "keyfile cannot be a symbolic link".into(),
        ));
    }
    if !metadata.is_file() {
        return Err(VaultError::InvalidKeyfile(
            "keyfile must be a regular file".into(),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        Ok(metadata.permissions().mode() & 0o077 == 0)
    }
    #[cfg(not(unix))]
    {
        Ok(true)
    }
}

pub fn derive_keyfiles_factor(paths: &[&Path]) -> Result<LockedKey, VaultError> {
    let (factor, _) = derive_keyfiles_factor_with_candidate(paths, false)?;
    Ok(factor)
}

pub(crate) type CandidateKeyfileBytes = Option<Zeroizing<Vec<u8>>>;

pub(crate) fn derive_keyfiles_factor_with_candidate(
    paths: &[&Path],
    capture_single_small_candidate: bool,
) -> Result<(LockedKey, CandidateKeyfileBytes), VaultError> {
    validate_keyfile_count(paths.len())?;
    #[cfg(unix)]
    let mut file_identities = BTreeSet::new();
    #[cfg(not(unix))]
    let mut canonical_paths = BTreeSet::new();

    let capture = capture_single_small_candidate && paths.len() == 1;
    let mut candidate = None;
    let mut digests = Vec::with_capacity(paths.len());
    for path in paths {
        let pre_metadata = match std::fs::symlink_metadata(path) {
            Ok(metadata) => metadata,
            Err(error) => return Err(VaultError::Io(error)),
        };
        if pre_metadata.file_type().is_symlink() {
            return Err(VaultError::InvalidKeyfile(
                "keyfile cannot be a symbolic link".into(),
            ));
        }
        if !pre_metadata.is_file() {
            return Err(VaultError::InvalidKeyfile(
                "keyfile must be a regular file".into(),
            ));
        }
        let file = File::open(path)?;
        let metadata = file.metadata()?;
        if !metadata.is_file() {
            return Err(VaultError::InvalidKeyfile(
                "keyfile must be a regular file".into(),
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if (metadata.dev(), metadata.ino()) != (pre_metadata.dev(), pre_metadata.ino()) {
                return Err(VaultError::InvalidKeyfile(
                    "keyfile changed while opening".into(),
                ));
            }
            if !file_identities.insert((metadata.dev(), metadata.ino())) {
                return Err(VaultError::InvalidKeyfile(
                    "duplicate keyfile paths supplied".into(),
                ));
            }
        }
        if metadata.len() == 0 {
            return Err(VaultError::InvalidKeyfile("keyfile cannot be empty".into()));
        }
        if metadata.len() > MAX_KEYFILE_BYTES {
            return Err(VaultError::InvalidKeyfile(
                "keyfile exceeds 64 MiB limit".into(),
            ));
        }
        #[cfg(not(unix))]
        if !canonical_paths.insert(std::fs::canonicalize(path)?) {
            return Err(VaultError::InvalidKeyfile(
                "duplicate keyfile paths supplied".into(),
            ));
        }
        let (digest, captured) = digest_reader_with_candidate(file, capture)?;
        if captured.is_some() {
            candidate = captured;
        }
        digests.push(digest);
    }
    Ok((combine_digests(&digests)?, candidate))
}

pub fn derive_keyfile_slices_factor(blobs: &[&[u8]]) -> Result<LockedKey, VaultError> {
    validate_keyfile_count(blobs.len())?;
    let mut digests = Vec::with_capacity(blobs.len());
    for blob in blobs {
        if blob.is_empty() {
            return Err(VaultError::InvalidKeyfile("keyfile cannot be empty".into()));
        }
        validate_device_key_bytes(blob)?;
        if blob.len() as u64 > MAX_KEYFILE_BYTES {
            return Err(VaultError::InvalidKeyfile(
                "keyfile exceeds 64 MiB limit".into(),
            ));
        }
        digests.push(digest_reader(Cursor::new(*blob))?);
    }
    combine_digests(&digests)
}

fn validate_keyfile_count(count: usize) -> Result<(), VaultError> {
    if count == 0 || count > MAX_KEYFILES_PER_SLOT {
        return Err(VaultError::InvalidKeyfile(
            "a slot requires between 1 and 8 keyfiles".into(),
        ));
    }
    Ok(())
}

fn digest_reader(reader: impl Read) -> Result<Zeroizing<[u8; 48]>, VaultError> {
    let (digest, _) = digest_reader_with_candidate(reader, false)?;
    Ok(digest)
}

fn digest_reader_with_candidate(
    reader: impl Read,
    capture_small: bool,
) -> Result<(Zeroizing<[u8; 48]>, CandidateKeyfileBytes), VaultError> {
    let mut reader = reader.take(MAX_KEYFILE_BYTES + 1);
    let mut hasher = Sha384::new();
    hasher.update(STREAM_DOMAIN);
    let mut buffer = Zeroizing::new([0u8; READ_BUFFER_BYTES]);
    let mut small_candidate = Some(Zeroizing::new(Vec::with_capacity(128)));
    let mut total_read = 0u64;
    loop {
        let count = reader.read(buffer.as_mut_slice())?;
        if count == 0 {
            break;
        }
        total_read = total_read
            .checked_add(count as u64)
            .ok_or_else(|| VaultError::InvalidKeyfile("keyfile length overflow".into()))?;
        let chunk = buffer
            .get(..count)
            .ok_or_else(|| VaultError::InvalidKeyfile("invalid keyfile read length".into()))?;
        hasher.update(chunk);
        if let Some(candidate_buf) = &mut small_candidate {
            if candidate_buf.len().saturating_add(chunk.len()) <= 128 {
                candidate_buf.extend_from_slice(chunk);
            } else {
                small_candidate = None;
            }
        }
    }
    if total_read == 0 {
        return Err(VaultError::InvalidKeyfile("keyfile cannot be empty".into()));
    }
    if total_read > MAX_KEYFILE_BYTES {
        return Err(VaultError::InvalidKeyfile(
            "keyfile exceeds 64 MiB limit".into(),
        ));
    }
    let candidate = small_candidate.as_ref().ok_or(VaultError::Crypto(
        "device key must contain exactly 64 bytes",
    ))?;
    validate_device_key_bytes(candidate.as_slice())?;
    if !capture_small {
        small_candidate = None;
    }
    hasher.update(total_read.to_le_bytes());
    let mut digest = Zeroizing::new([0u8; 48]);
    digest.copy_from_slice(&hasher.finalize());
    Ok((digest, small_candidate))
}

fn combine_digests(digests: &[Zeroizing<[u8; 48]>]) -> Result<LockedKey, VaultError> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(4 + 48 * digests.len()));
    ikm.extend_from_slice(&(digests.len() as u32).to_le_bytes());
    for digest in digests {
        ikm.extend_from_slice(digest.as_slice());
    }
    let hkdf = Hkdf::<Sha384>::new(Some(COMBINER_SALT), &ikm);
    let mut output = Zeroizing::new([0u8; 32]);
    hkdf.expand(COMBINER_INFO, output.as_mut_slice())
        .map_err(|_| VaultError::Crypto("HKDF-SHA384 expansion failed"))?;
    LockedKey::from_mut_array(&mut output)
}
