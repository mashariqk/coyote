// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust OpenSSH (`ssh-ed25519`, `ecdsa-sha2-nistp256`, and `ecdsa-sha2-nistp384`) keypair
//! generation, `openssh-key-v1` PEM parsing, and `SHA256` fingerprinting.
//!
//! Generates standard `openssh-key-v1` unencrypted private keys ([`GeneratedSshKeyPair`]) for
//! immediate storage inside Coyote's `XChaCha20-Poly1305`-encrypted [`crate::envelope::VaultRecord`]
//! items, enforcing RFC 4251 length-prefixed `string` and minimal two's-complement positive
//! `mpint` scalar encoding, 70-column PEM line wrapping, and BiDi/control-free comment strings.
//!
//! Also validates imported OpenSSH public lines and `openssh-key-v1` private PEM blocks
//! ([`inspect_openssh_key`], [`SshKeyMetadata`]) using constant-time `checkint` comparisons,
//! SEC1 uncompressed curve-point verification (`secp256r1` / `secp384r1`), private-to-public key
//! consistency checks, sequential `1..=pad` block-padding verification, and zeroized secret
//! staging buffers.

use base64::{
    Engine,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
};
use ed25519_dalek::{Signer, SigningKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::VaultError;

const OPENSSH_MAGIC: &[u8] = b"openssh-key-v1\0";
const ED25519_KEY_TYPE: &str = "ssh-ed25519";
const ECDSA_P256_KEY_TYPE: &str = "ecdsa-sha2-nistp256";
const ECDSA_P256_CURVE: &str = "nistp256";
const ECDSA_P384_KEY_TYPE: &str = "ecdsa-sha2-nistp384";
const ECDSA_P384_CURVE: &str = "nistp384";
const MAX_SCALAR_RETRIES: usize = 16;

/// Supported OpenSSH key generation algorithms.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SshKeyAlgorithm {
    /// 256-bit Edwards-curve Digital Signature Algorithm (`ssh-ed25519`).
    #[default]
    Ed25519,
    /// NIST P-256 / `secp256r1` ECDSA (`ecdsa-sha2-nistp256`).
    EcdsaP256,
    /// NIST P-384 / `secp384r1` ECDSA (`ecdsa-sha2-nistp384`).
    EcdsaP384,
}

impl SshKeyAlgorithm {
    /// Maps an [`SshKeyAlgorithm`] variant to its canonical OpenSSH wire key-type identifier.
    ///
    /// # Arguments
    ///
    /// * `self` - The [`SshKeyAlgorithm`] variant to inspect.
    ///
    /// # Returns
    ///
    /// Returns `"ssh-ed25519"`, `"ecdsa-sha2-nistp256"`, or `"ecdsa-sha2-nistp384"`.
    #[must_use]
    pub const fn openssh_key_type(self) -> &'static str {
        match self {
            Self::Ed25519 => ED25519_KEY_TYPE,
            Self::EcdsaP256 => ECDSA_P256_KEY_TYPE,
            Self::EcdsaP384 => ECDSA_P384_KEY_TYPE,
        }
    }
}

/// Newly generated OpenSSH keypair pairing `authorized_keys` public text and `SHA256:<base64>`
/// fingerprint with a `Zeroizing<String>` `openssh-key-v1` PEM private key.
pub struct GeneratedSshKeyPair {
    pub key_type: String,
    pub public_key: String,
    pub private_key: Zeroizing<String>,
    pub fingerprint: String,
}

/// Non-secret OpenSSH key metadata extracted by inspecting a public key line or private PEM block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshKeyMetadata {
    pub key_type: String,
    pub public_key: String,
    pub fingerprint: String,
}

/// Constructs the canonical [`VaultError::Crypto`] error returned for malformed OpenSSH keys.
///
/// # Arguments
///
/// * None.
///
/// # Returns
///
/// Returns `VaultError::Crypto("invalid OpenSSH key")`.
fn invalid_ssh_key() -> VaultError {
    VaultError::Crypto("invalid OpenSSH key")
}

/// Normalizes an optional OpenSSH key comment by replacing control and BiDi-override characters
/// with spaces, collapsing runs of whitespace to single ASCII spaces, and returning `None` when
/// empty.
///
/// # Arguments
///
/// * `comment` - Optional raw user-supplied or key-embedded comment slice.
///
/// # Returns
///
/// Returns `Some(String)` containing the single-line sanitized comment, or `None` if absent or
/// whitespace-only.
fn sanitized_comment(comment: Option<&str>) -> Option<String> {
    let cleaned = comment?
        .chars()
        .map(|character| {
            if character.is_control() || crate::envelope::is_bidi_control(character) {
                ' '
            } else {
                character
            }
        })
        .collect::<String>();
    let cleaned = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

/// Appends a 32-bit unsigned integer in network (big-endian) byte order as required by RFC 4251.
///
/// # Arguments
///
/// * `output` - Mutable OpenSSH wire buffer receiving the 4 big-endian bytes.
/// * `value` - Unsigned 32-bit integer to encode.
///
/// # Returns
///
/// Returns `()` after extending `output`.
fn append_u32(output: &mut Vec<u8>, value: u32) {
    output.extend_from_slice(&value.to_be_bytes());
}

/// Encodes `value` as an RFC 4251 `string` (`u32` big-endian byte length followed by raw bytes).
///
/// # Arguments
///
/// * `output` - Mutable OpenSSH wire buffer receiving the length-prefixed field.
/// * `value` - Byte slice to encode.
///
/// # Returns
///
/// Returns `Ok(())` after appending the string, or [`VaultError::Serialization`] if `value.len()`
/// overflows `u32`.
fn append_ssh_string(output: &mut Vec<u8>, value: &[u8]) -> Result<(), VaultError> {
    let length = u32::try_from(value.len()).map_err(|_| VaultError::Serialization)?;
    append_u32(output, length);
    output.extend_from_slice(value);
    Ok(())
}

/// Encodes a non-zero positive big-endian unsigned integer as an RFC 4251 §5 minimal
/// two's-complement `mpint`, stripping leading zero bytes and prepending a single `0x00` sign pad
/// iff the most significant bit (`0x80`) of the leading non-zero byte is set.
///
/// # Arguments
///
/// * `output` - Mutable OpenSSH private-key wire buffer receiving the encoded `mpint`.
/// * `big_endian` - Big-endian positive scalar bytes (must contain at least one non-zero byte).
///
/// # Returns
///
/// Returns `Ok(())` on success, or [`VaultError::Serialization`] if `big_endian` is all-zero or
/// overflows `u32` length framing.
fn append_ssh_mpint_positive(output: &mut Vec<u8>, big_endian: &[u8]) -> Result<(), VaultError> {
    let first_nonzero = big_endian
        .iter()
        .position(|&byte| byte != 0)
        .ok_or(VaultError::Serialization)?;
    let trimmed = big_endian
        .get(first_nonzero..)
        .ok_or(VaultError::Serialization)?;
    if trimmed.first().is_some_and(|byte| byte & 0x80 != 0) {
        let total = trimmed
            .len()
            .checked_add(1)
            .ok_or(VaultError::Serialization)?;
        let length = u32::try_from(total).map_err(|_| VaultError::Serialization)?;
        append_u32(output, length);
        output.push(0x00);
        output.extend_from_slice(trimmed);
        Ok(())
    } else {
        append_ssh_string(output, trimmed)
    }
}

/// Consumes `length` leading bytes from `*input` and advances the slice cursor across them.
///
/// # Arguments
///
/// * `input` - Mutable slice cursor over the remaining OpenSSH wire bytes.
/// * `length` - Exact number of bytes to read.
///
/// # Returns
///
/// Returns the borrowed `&[u8]` prefix of length `length`, or [`VaultError::Crypto`] if fewer than
/// `length` bytes remain.
fn take_bytes<'a>(input: &mut &'a [u8], length: usize) -> Result<&'a [u8], VaultError> {
    if length > input.len() {
        return Err(invalid_ssh_key());
    }
    let (prefix, remaining) = input.split_at(length);
    *input = remaining;
    Ok(prefix)
}

/// Reads a big-endian `u32` from `*input` and advances the cursor by 4 bytes.
///
/// # Arguments
///
/// * `input` - Mutable slice cursor over OpenSSH wire bytes.
///
/// # Returns
///
/// Returns the decoded `u32`, or [`VaultError::Crypto`] if fewer than 4 bytes remain.
fn read_u32(input: &mut &[u8]) -> Result<u32, VaultError> {
    let bytes = take_bytes(input, 4)?;
    let mut raw = [0u8; 4];
    raw.copy_from_slice(bytes);
    Ok(u32::from_be_bytes(raw))
}

/// Reads an RFC 4251 `u32`-length-prefixed byte string from `*input`.
///
/// # Arguments
///
/// * `input` - Mutable slice cursor over OpenSSH wire bytes.
///
/// # Returns
///
/// Returns the borrowed `&[u8]` string payload, or [`VaultError::Crypto`] if truncated.
fn read_ssh_string<'a>(input: &mut &'a [u8]) -> Result<&'a [u8], VaultError> {
    let length = usize::try_from(read_u32(input)?).map_err(|_| invalid_ssh_key())?;
    take_bytes(input, length)
}

/// Checks whether `key_type` is a recognized OpenSSH key algorithm identifier (`ssh-ed25519`,
/// `ecdsa-sha2-*`, `sk-ssh-ed25519@openssh.com`, `sk-ecdsa-*`, `ssh-rsa`, or `ssh-dss`).
///
/// # Arguments
///
/// * `key_type` - Wire or `authorized_keys` algorithm identifier string.
///
/// # Returns
///
/// Returns `true` when `key_type` is recognized for inspection, or `false` otherwise.
fn supported_key_type(key_type: &str) -> bool {
    matches!(
        key_type,
        "ssh-ed25519" | "ssh-rsa" | "ssh-dss" | "sk-ssh-ed25519@openssh.com"
    ) || key_type.starts_with("ecdsa-sha2-")
        || key_type.starts_with("sk-ecdsa-")
}

/// Parses an OpenSSH binary public-key `blob`, validates curve/point geometry for `ssh-ed25519`,
/// `ecdsa-sha2-nistp256`, and `ecdsa-sha2-nistp384`, computes its `SHA256:<base64>` fingerprint,
/// and formats canonical single-line `authorized_keys` text with an optional sanitized comment.
///
/// # Arguments
///
/// * `blob` - Raw OpenSSH binary public-key wire payload.
/// * `comment` - Optional comment string appended after the Base64 public blob.
///
/// # Returns
///
/// Returns [`SshKeyMetadata`] containing `key_type`, canonical `public_key`, and `fingerprint`, or
/// [`VaultError::Crypto`] if the wire structure, curve name, or SEC1 point is invalid.
fn metadata_from_blob(blob: &[u8], comment: Option<&str>) -> Result<SshKeyMetadata, VaultError> {
    let mut input = blob;
    let key_type = std::str::from_utf8(read_ssh_string(&mut input)?)
        .map_err(|_| invalid_ssh_key())?
        .to_owned();
    if !supported_key_type(&key_type) {
        return Err(invalid_ssh_key());
    }
    match key_type.as_str() {
        ED25519_KEY_TYPE => {
            if read_ssh_string(&mut input)?.len() != 32 || !input.is_empty() {
                return Err(invalid_ssh_key());
            }
        }
        ECDSA_P256_KEY_TYPE => {
            let curve = read_ssh_string(&mut input)?;
            let point = read_ssh_string(&mut input)?;
            if curve != ECDSA_P256_CURVE.as_bytes()
                || point.len() != 65
                || !input.is_empty()
                || p256::ecdsa::VerifyingKey::from_sec1_bytes(point).is_err()
            {
                return Err(invalid_ssh_key());
            }
        }
        ECDSA_P384_KEY_TYPE => {
            let curve = read_ssh_string(&mut input)?;
            let point = read_ssh_string(&mut input)?;
            if curve != ECDSA_P384_CURVE.as_bytes()
                || point.len() != 97
                || !input.is_empty()
                || p384::ecdsa::VerifyingKey::from_sec1_bytes(point).is_err()
            {
                return Err(invalid_ssh_key());
            }
        }
        _ => {}
    }
    let fingerprint = format!(
        "SHA256:{}",
        STANDARD_NO_PAD.encode(Sha256::digest(blob).as_slice())
    );
    let mut public_key = format!("{key_type} {}", STANDARD.encode(blob));
    if let Some(comment) = sanitized_comment(comment) {
        public_key.push(' ');
        public_key.push_str(&comment);
    }
    Ok(SshKeyMetadata {
        key_type,
        public_key,
        fingerprint,
    })
}

/// Decodes a standard padded or unpadded Base64 OpenSSH payload into a `Zeroizing<Vec<u8>>`.
///
/// # Arguments
///
/// * `value` - Base64-encoded public-key or PEM body string.
///
/// # Returns
///
/// Returns `Ok(Zeroizing<Vec<u8>>)` on valid Base64, or [`VaultError::Crypto`] on decode failure.
fn decode_base64(value: &str) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    crate::pqc::decode_base64_flexible(value).map_err(|_| invalid_ssh_key())
}

/// Parses an OpenSSH `authorized_keys`-formatted `<key-type> <base64-blob> [comment]` line and
/// verifies that the outer declared key type matches the inner wire key type inside the blob.
///
/// # Arguments
///
/// * `public_key` - Whitespace-delimited OpenSSH public-key line.
///
/// # Returns
///
/// Returns validated [`SshKeyMetadata`], or [`VaultError::Crypto`] if fields are missing, key
/// types mismatch, or public-blob validation fails.
fn inspect_public_line(public_key: &str) -> Result<SshKeyMetadata, VaultError> {
    let mut parts = public_key.split_whitespace();
    let declared_type = parts.next().ok_or_else(invalid_ssh_key)?;
    let encoded = parts.next().ok_or_else(invalid_ssh_key)?;
    if !supported_key_type(declared_type) {
        return Err(invalid_ssh_key());
    }
    let blob = decode_base64(encoded)?;
    let metadata = metadata_from_blob(blob.as_slice(), Some(&parts.collect::<Vec<_>>().join(" ")))?;
    if metadata.key_type != declared_type {
        return Err(invalid_ssh_key());
    }
    Ok(metadata)
}

/// Decodes an RFC 4251 minimal positive two's-complement `mpint` into a fixed-width big-endian
/// `Zeroizing<[u8; N]>` scalar, rejecting negative values, redundant leading zero bytes, and
/// oversized scalars (`> N` bytes).
///
/// # Arguments
///
/// * `mpint` - Raw `mpint` payload slice (without its outer `u32` length prefix).
///
/// # Returns
///
/// Returns left-zero-padded big-endian scalar bytes in `Zeroizing<[u8; N]>`, or
/// [`VaultError::Crypto`] if `mpint` is zero, negative, non-minimally padded, or wider than `N`.
fn decode_positive_mpint_fixed<const N: usize>(
    mpint: &[u8],
) -> Result<Zeroizing<[u8; N]>, VaultError> {
    if mpint.is_empty() || mpint.first().is_some_and(|byte| byte & 0x80 != 0) {
        return Err(invalid_ssh_key());
    }
    let stripped = if mpint.first() == Some(&0x00) {
        let rest = mpint.get(1..).ok_or_else(invalid_ssh_key)?;
        if rest.first().is_none_or(|byte| byte & 0x80 == 0) {
            return Err(invalid_ssh_key());
        }
        rest
    } else {
        mpint
    };
    if stripped.is_empty() || stripped.len() > N {
        return Err(invalid_ssh_key());
    }
    let mut out = Zeroizing::new([0u8; N]);
    let start = N.checked_sub(stripped.len()).ok_or_else(invalid_ssh_key)?;
    if let Some(dest) = out.get_mut(start..) {
        dest.copy_from_slice(stripped);
    }
    Ok(out)
}

/// Verifies that the trailing `1..=8` block-alignment bytes of an `openssh-key-v1` private section
/// equal the deterministic sequence `[1, 2, ..., remaining.len()]`.
///
/// # Arguments
///
/// * `remaining` - Unconsumed trailing bytes at the end of the private key section.
///
/// # Returns
///
/// Returns `Ok(())` when `1 <= remaining.len() <= 8` and every byte matches its 1-based index, or
/// [`VaultError::Crypto`] otherwise.
fn verify_openssh_padding(remaining: &[u8]) -> Result<(), VaultError> {
    if remaining.is_empty() || remaining.len() > 8 {
        return Err(invalid_ssh_key());
    }
    for (idx, &byte) in remaining.iter().enumerate() {
        let expected = u8::try_from(idx.saturating_add(1)).map_err(|_| invalid_ssh_key())?;
        if byte != expected {
            return Err(invalid_ssh_key());
        }
    }
    Ok(())
}

/// Parses and validates an unencrypted `-----BEGIN OPENSSH PRIVATE KEY-----` (`openssh-key-v1`)
/// PEM block: enforces single-key `cipher = "none"` / `kdf = "none"` framing, constant-time
/// `checkint` equality, outer-vs-inner key-type consistency, sequential padding, and constant-time
/// derivation of the public key from the private scalar for Ed25519, P-256, and P-384.
///
/// # Arguments
///
/// * `private_key` - PEM-encoded `openssh-key-v1` private key text.
///
/// # Returns
///
/// Returns [`SshKeyMetadata`] containing the verified public key, key type, sanitized comment, and
/// `SHA256` fingerprint, or [`VaultError::Crypto`] if encrypted, malformed, or cryptographically
/// inconsistent.
fn inspect_private_pem(private_key: &str) -> Result<SshKeyMetadata, VaultError> {
    let mut encoded = Zeroizing::new(String::new());
    let mut inside = false;
    let mut complete = false;
    for line in private_key.lines().map(str::trim) {
        if line == "-----BEGIN OPENSSH PRIVATE KEY-----" {
            if inside || complete {
                return Err(invalid_ssh_key());
            }
            inside = true;
        } else if line == "-----END OPENSSH PRIVATE KEY-----" {
            if !inside {
                return Err(invalid_ssh_key());
            }
            inside = false;
            complete = true;
        } else if inside {
            if line.is_empty() {
                continue;
            }
            encoded.push_str(line);
        } else if !line.is_empty() {
            return Err(invalid_ssh_key());
        }
    }
    if !complete || inside || encoded.is_empty() {
        return Err(invalid_ssh_key());
    }
    let decoded = decode_base64(encoded.as_str())?;
    let mut input = decoded.as_slice();
    if take_bytes(&mut input, OPENSSH_MAGIC.len())? != OPENSSH_MAGIC {
        return Err(invalid_ssh_key());
    }
    if read_ssh_string(&mut input)? != b"none"
        || read_ssh_string(&mut input)? != b"none"
        || !read_ssh_string(&mut input)?.is_empty()
        || read_u32(&mut input)? != 1
    {
        return Err(invalid_ssh_key());
    }
    let public_blob = read_ssh_string(&mut input)?.to_vec();
    let private_blob = read_ssh_string(&mut input)?;
    if !input.is_empty() || private_blob.len() < 8 || private_blob.len() % 8 != 0 {
        return Err(invalid_ssh_key());
    }
    let outer_meta = metadata_from_blob(&public_blob, None)?;
    let mut private_input = private_blob;
    let first_check = read_u32(&mut private_input)?.to_be_bytes();
    let second_check = read_u32(&mut private_input)?.to_be_bytes();
    if !bool::from(first_check.ct_eq(&second_check)) {
        return Err(invalid_ssh_key());
    }
    let inner_type = read_ssh_string(&mut private_input)?;
    if inner_type != outer_meta.key_type.as_bytes() {
        return Err(invalid_ssh_key());
    }
    let extracted_comment = match outer_meta.key_type.as_str() {
        ED25519_KEY_TYPE => {
            let pub_bytes = read_ssh_string(&mut private_input)?;
            let priv_bytes = read_ssh_string(&mut private_input)?;
            let comment_bytes = read_ssh_string(&mut private_input)?;
            verify_openssh_padding(private_input)?;
            if pub_bytes.len() != 32 || priv_bytes.len() != 64 {
                return Err(invalid_ssh_key());
            }
            let mut seed = Zeroizing::new([0u8; 32]);
            let seed_slice = priv_bytes.get(..32).ok_or_else(invalid_ssh_key)?;
            let suffix_pub = priv_bytes.get(32..).ok_or_else(invalid_ssh_key)?;
            seed.copy_from_slice(seed_slice);
            let derived_pub = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
            if !bool::from(derived_pub.ct_eq(pub_bytes))
                || !bool::from(derived_pub.ct_eq(suffix_pub))
            {
                return Err(invalid_ssh_key());
            }
            std::str::from_utf8(comment_bytes).ok()
        }
        ECDSA_P256_KEY_TYPE => {
            let curve = read_ssh_string(&mut private_input)?;
            let point = read_ssh_string(&mut private_input)?;
            let scalar_mpint = read_ssh_string(&mut private_input)?;
            let comment_bytes = read_ssh_string(&mut private_input)?;
            verify_openssh_padding(private_input)?;
            if curve != ECDSA_P256_CURVE.as_bytes() || point.len() != 65 {
                return Err(invalid_ssh_key());
            }
            let scalar = decode_positive_mpint_fixed::<32>(scalar_mpint)?;
            let signing = p256::ecdsa::SigningKey::from_slice(scalar.as_slice())
                .map_err(|_| invalid_ssh_key())?;
            let derived = signing.verifying_key().to_sec1_point(false);
            if !bool::from(derived.as_bytes().ct_eq(point)) {
                return Err(invalid_ssh_key());
            }
            std::str::from_utf8(comment_bytes).ok()
        }
        ECDSA_P384_KEY_TYPE => {
            let curve = read_ssh_string(&mut private_input)?;
            let point = read_ssh_string(&mut private_input)?;
            let scalar_mpint = read_ssh_string(&mut private_input)?;
            let comment_bytes = read_ssh_string(&mut private_input)?;
            verify_openssh_padding(private_input)?;
            if curve != ECDSA_P384_CURVE.as_bytes() || point.len() != 97 {
                return Err(invalid_ssh_key());
            }
            let scalar = decode_positive_mpint_fixed::<48>(scalar_mpint)?;
            let signing = p384::ecdsa::SigningKey::from_slice(scalar.as_slice())
                .map_err(|_| invalid_ssh_key())?;
            let derived = signing.verifying_key().to_sec1_point(false);
            if !bool::from(derived.as_bytes().ct_eq(point)) {
                return Err(invalid_ssh_key());
            }
            std::str::from_utf8(comment_bytes).ok()
        }
        _ => None,
    };
    metadata_from_blob(&public_blob, extracted_comment)
}

/// Appends deterministic `[1..=pad]` 8-byte block padding to `private_blob`, assembles the binary
/// `openssh-key-v1\0` container (`cipher = "none"`, `kdf = "none"`, `nkeys = 1`), and formats it
/// as a 70-column PEM string inside `Zeroizing<String>`.
///
/// # Arguments
///
/// * `public_blob` - Serialized OpenSSH public-key wire blob.
/// * `private_blob` - Zeroizing private section starting with the repeated 32-bit `checkint`.
///
/// # Returns
///
/// Returns the `-----BEGIN OPENSSH PRIVATE KEY-----` PEM document in `Zeroizing<String>`, or
/// [`VaultError::Serialization`] if length framing overflows.
fn wrap_openssh_private_pem(
    public_blob: &[u8],
    mut private_blob: Zeroizing<Vec<u8>>,
) -> Result<Zeroizing<String>, VaultError> {
    let padding = 8 - (private_blob.len() % 8);
    for index in 1..=padding {
        let byte = u8::try_from(index).map_err(|_| VaultError::Serialization)?;
        private_blob.push(byte);
    }

    let mut binary = Zeroizing::new(Vec::new());
    binary.extend_from_slice(OPENSSH_MAGIC);
    append_ssh_string(&mut binary, b"none")?;
    append_ssh_string(&mut binary, b"none")?;
    append_ssh_string(&mut binary, b"")?;
    append_u32(&mut binary, 1);
    append_ssh_string(&mut binary, public_blob)?;
    append_ssh_string(&mut binary, private_blob.as_slice())?;
    let encoded = Zeroizing::new(STANDARD.encode(binary.as_slice()));
    let mut pem = Zeroizing::new(String::from("-----BEGIN OPENSSH PRIVATE KEY-----\n"));
    for chunk in encoded.as_bytes().chunks(70) {
        let line = std::str::from_utf8(chunk).map_err(|_| VaultError::Serialization)?;
        pem.push_str(line);
        pem.push('\n');
    }
    pem.push_str("-----END OPENSSH PRIVATE KEY-----\n");
    Ok(pem)
}

/// Allocates a new zeroizing private-key section buffer seeded with a fresh 32-bit OS-CSPRNG
/// `checkint` written twice consecutively as required by the `openssh-key-v1` specification.
///
/// # Arguments
///
/// * None.
///
/// # Returns
///
/// Returns a `Zeroizing<Vec<u8>>` initialized with `checkint || checkint`, or
/// [`VaultError::Rng`] if OS CSPRNG generation fails.
fn new_check_int_private_blob() -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let mut private_blob = Zeroizing::new(Vec::new());
    let mut random_check = [0u8; 4];
    getrandom::fill(&mut random_check).map_err(|_| VaultError::Rng)?;
    let check = u32::from_be_bytes(random_check);
    append_u32(&mut private_blob, check);
    append_u32(&mut private_blob, check);
    Ok(private_blob)
}

/// Generates an OpenSSH (`openssh-key-v1`) keypair for the requested [`SshKeyAlgorithm`] using OS
/// CSPRNG entropy (with bounded rejection sampling for NIST P-256 / P-384 curve-order scalars),
/// sanitizes `comment`, and computes the canonical `authorized_keys` line and `SHA256` fingerprint.
///
/// # Arguments
///
/// * `algorithm` - Target [`SshKeyAlgorithm`] (`Ed25519`, `EcdsaP256`, or `EcdsaP384`).
/// * `comment` - Optional human-readable key comment sanitized of control/BiDi characters.
///
/// # Returns
///
/// Returns [`GeneratedSshKeyPair`] with `private_key` wrapped in `Zeroizing<String>`, or
/// [`VaultError::Rng`] / [`VaultError::Serialization`] / [`VaultError::Crypto`] on failure.
pub fn generate_openssh_keypair(
    algorithm: SshKeyAlgorithm,
    comment: Option<&str>,
) -> Result<GeneratedSshKeyPair, VaultError> {
    let comment = sanitized_comment(comment).unwrap_or_default();
    match algorithm {
        SshKeyAlgorithm::Ed25519 => {
            let mut seed = Zeroizing::new([0u8; 32]);
            getrandom::fill(seed.as_mut_slice()).map_err(|_| VaultError::Rng)?;
            let signing_key = SigningKey::from_bytes(&seed);
            let verifying_key = signing_key.verifying_key().to_bytes();

            let mut public_blob = Vec::with_capacity(51);
            append_ssh_string(&mut public_blob, ED25519_KEY_TYPE.as_bytes())?;
            append_ssh_string(&mut public_blob, &verifying_key)?;
            let metadata = metadata_from_blob(&public_blob, Some(&comment))?;

            let mut private_blob = new_check_int_private_blob()?;
            append_ssh_string(&mut private_blob, ED25519_KEY_TYPE.as_bytes())?;
            append_ssh_string(&mut private_blob, &verifying_key)?;
            let mut private_key = Zeroizing::new(Vec::with_capacity(64));
            private_key.extend_from_slice(seed.as_slice());
            private_key.extend_from_slice(&verifying_key);
            append_ssh_string(&mut private_blob, private_key.as_slice())?;
            append_ssh_string(&mut private_blob, comment.as_bytes())?;

            let pem = wrap_openssh_private_pem(&public_blob, private_blob)?;
            Ok(GeneratedSshKeyPair {
                key_type: metadata.key_type,
                public_key: metadata.public_key,
                private_key: pem,
                fingerprint: metadata.fingerprint,
            })
        }
        SshKeyAlgorithm::EcdsaP256 => {
            let mut seed = Zeroizing::new([0u8; 32]);
            let mut signing_opt = None;
            for _ in 0..MAX_SCALAR_RETRIES {
                getrandom::fill(seed.as_mut_slice()).map_err(|_| VaultError::Rng)?;
                if let Ok(key) = p256::ecdsa::SigningKey::from_slice(seed.as_slice()) {
                    signing_opt = Some(key);
                    break;
                }
            }
            let signing_key = signing_opt.ok_or(VaultError::Rng)?;
            let point = signing_key.verifying_key().to_sec1_point(false);
            let scalar = Zeroizing::new(signing_key.to_bytes());

            let mut public_blob = Vec::with_capacity(104);
            append_ssh_string(&mut public_blob, ECDSA_P256_KEY_TYPE.as_bytes())?;
            append_ssh_string(&mut public_blob, ECDSA_P256_CURVE.as_bytes())?;
            append_ssh_string(&mut public_blob, point.as_bytes())?;
            let metadata = metadata_from_blob(&public_blob, Some(&comment))?;

            let mut private_blob = new_check_int_private_blob()?;
            append_ssh_string(&mut private_blob, ECDSA_P256_KEY_TYPE.as_bytes())?;
            append_ssh_string(&mut private_blob, ECDSA_P256_CURVE.as_bytes())?;
            append_ssh_string(&mut private_blob, point.as_bytes())?;
            append_ssh_mpint_positive(&mut private_blob, scalar.as_slice())?;
            append_ssh_string(&mut private_blob, comment.as_bytes())?;

            let pem = wrap_openssh_private_pem(&public_blob, private_blob)?;
            Ok(GeneratedSshKeyPair {
                key_type: metadata.key_type,
                public_key: metadata.public_key,
                private_key: pem,
                fingerprint: metadata.fingerprint,
            })
        }
        SshKeyAlgorithm::EcdsaP384 => {
            let mut seed = Zeroizing::new([0u8; 48]);
            let mut signing_opt = None;
            for _ in 0..MAX_SCALAR_RETRIES {
                getrandom::fill(seed.as_mut_slice()).map_err(|_| VaultError::Rng)?;
                if let Ok(key) = p384::ecdsa::SigningKey::from_slice(seed.as_slice()) {
                    signing_opt = Some(key);
                    break;
                }
            }
            let signing_key = signing_opt.ok_or(VaultError::Rng)?;
            let point = signing_key.verifying_key().to_sec1_point(false);
            let scalar = Zeroizing::new(signing_key.to_bytes());

            let mut public_blob = Vec::with_capacity(136);
            append_ssh_string(&mut public_blob, ECDSA_P384_KEY_TYPE.as_bytes())?;
            append_ssh_string(&mut public_blob, ECDSA_P384_CURVE.as_bytes())?;
            append_ssh_string(&mut public_blob, point.as_bytes())?;
            let metadata = metadata_from_blob(&public_blob, Some(&comment))?;

            let mut private_blob = new_check_int_private_blob()?;
            append_ssh_string(&mut private_blob, ECDSA_P384_KEY_TYPE.as_bytes())?;
            append_ssh_string(&mut private_blob, ECDSA_P384_CURVE.as_bytes())?;
            append_ssh_string(&mut private_blob, point.as_bytes())?;
            append_ssh_mpint_positive(&mut private_blob, scalar.as_slice())?;
            append_ssh_string(&mut private_blob, comment.as_bytes())?;

            let pem = wrap_openssh_private_pem(&public_blob, private_blob)?;
            Ok(GeneratedSshKeyPair {
                key_type: metadata.key_type,
                public_key: metadata.public_key,
                private_key: pem,
                fingerprint: metadata.fingerprint,
            })
        }
    }
}

/// Convenience wrapper generating an OpenSSH `ssh-ed25519` keypair via
/// [`generate_openssh_keypair`].
///
/// # Arguments
///
/// * `comment` - Optional human-readable key comment sanitized of control/BiDi characters.
///
/// # Returns
///
/// Returns [`GeneratedSshKeyPair`] for [`SshKeyAlgorithm::Ed25519`], or a [`VaultError`] if entropy
/// generation or wire encoding fails.
pub fn generate_ed25519_openssh_keypair(
    comment: Option<&str>,
) -> Result<GeneratedSshKeyPair, VaultError> {
    generate_openssh_keypair(SshKeyAlgorithm::Ed25519, comment)
}

/// Extracts and validates [`SshKeyMetadata`] (`key_type`, canonical `public_key`, and
/// `SHA256:<base64>` `fingerprint`), preferring `private_key` PEM inspection when non-empty and
/// falling back to `public_key` `authorized_keys` line parsing.
///
/// # Arguments
///
/// * `public_key` - Optional `authorized_keys` public-key line.
/// * `private_key` - Optional `openssh-key-v1` PEM private-key string.
///
/// # Returns
///
/// Returns validated [`SshKeyMetadata`], or [`VaultError::Crypto`] if both inputs are blank or the
/// selected key fails structural or cryptographic validation.
pub fn inspect_openssh_key(
    public_key: Option<&str>,
    private_key: Option<&str>,
) -> Result<SshKeyMetadata, VaultError> {
    if let Some(private_key) = private_key.filter(|value| !value.trim().is_empty()) {
        return inspect_private_pem(private_key);
    }
    if let Some(public_key) = public_key.filter(|value| !value.trim().is_empty()) {
        return inspect_public_line(public_key);
    }
    Err(invalid_ssh_key())
}

pub const SSH_AGENT_MAX_MESSAGE_BYTES: usize = 256 * 1024;
pub const SSH_AGENT_FAILURE: u8 = 5;
pub const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
pub const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;
pub const SSH_AGENTC_SIGN_REQUEST: u8 = 13;
pub const SSH_AGENT_SIGN_RESPONSE: u8 = 14;

/// Non-secret identity advertised in `SSH_AGENT_IDENTITIES_ANSWER (12)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshAgentIdentity {
    pub key_blob: Vec<u8>,
    pub comment: String,
}

/// Parsed inbound `draft-miller-ssh-agent` client message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SshAgentRequest {
    RequestIdentities,
    SignRequest {
        key_blob: Vec<u8>,
        data: Vec<u8>,
        flags: u32,
    },
    Unsupported(u8),
}

/// Extracts the raw OpenSSH binary public-key wire blob and `SHA256:<base64>` fingerprint,
/// preferring `public_key` (`O(1)` wire validation with zero private-key curve math) and falling
/// back to `private_key` PEM only when `public_key` is absent or blank.
///
/// # Arguments
/// * `public_key` - Optional `authorized_keys` public-key line.
/// * `private_key` - Optional `openssh-key-v1` PEM private-key string.
///
/// # Returns
/// `Ok((blob_bytes, fingerprint))` or [`VaultError::Crypto`].
pub fn extract_ssh_public_key_blob(
    public_key: Option<&str>,
    private_key: Option<&str>,
) -> Result<(Vec<u8>, String), VaultError> {
    if let Some(line) = public_key.filter(|value| !value.trim().is_empty()) {
        let mut parts = line.split_whitespace();
        let declared_type = parts.next().ok_or_else(invalid_ssh_key)?;
        let encoded = parts.next().ok_or_else(invalid_ssh_key)?;
        if !supported_key_type(declared_type) {
            return Err(invalid_ssh_key());
        }
        let blob = decode_base64(encoded)?;
        let meta = metadata_from_blob(blob.as_slice(), None)?;
        if meta.key_type != declared_type {
            return Err(invalid_ssh_key());
        }
        return Ok((blob.as_slice().to_vec(), meta.fingerprint));
    }
    if let Some(pem) = private_key.filter(|value| !value.trim().is_empty()) {
        let meta = inspect_private_pem(pem)?;
        let mut parts = meta.public_key.split_whitespace();
        let _ = parts.next().ok_or_else(invalid_ssh_key)?;
        let encoded = parts.next().ok_or_else(invalid_ssh_key)?;
        let blob = decode_base64(encoded)?;
        return Ok((blob.as_slice().to_vec(), meta.fingerprint));
    }
    Err(invalid_ssh_key())
}

/// Parses an unframed `ssh-agent` request message payload (`type || fields`) enforcing
/// [`SSH_AGENT_MAX_MESSAGE_BYTES`] (`256 KiB`).
///
/// # Arguments
/// * `payload` - Raw message bytes after the 4-byte big-endian length prefix.
///
/// # Returns
/// Parsed [`SshAgentRequest`], or [`VaultError::Crypto`] if empty, oversized, or malformed.
pub fn parse_ssh_agent_request(payload: &[u8]) -> Result<SshAgentRequest, VaultError> {
    if payload.is_empty() || payload.len() > SSH_AGENT_MAX_MESSAGE_BYTES {
        return Err(invalid_ssh_key());
    }
    let (&msg_type, mut input) = payload.split_first().ok_or_else(invalid_ssh_key)?;
    match msg_type {
        SSH_AGENTC_REQUEST_IDENTITIES => {
            if !input.is_empty() {
                return Err(invalid_ssh_key());
            }
            Ok(SshAgentRequest::RequestIdentities)
        }
        SSH_AGENTC_SIGN_REQUEST => {
            let key_blob = read_ssh_string(&mut input)?.to_vec();
            let data = read_ssh_string(&mut input)?.to_vec();
            let flags = read_u32(&mut input)?;
            if !input.is_empty() || key_blob.is_empty() {
                return Err(invalid_ssh_key());
            }
            Ok(SshAgentRequest::SignRequest {
                key_blob,
                data,
                flags,
            })
        }
        other => Ok(SshAgentRequest::Unsupported(other)),
    }
}

/// Frames an `ssh-agent` response payload with its 4-byte big-endian length prefix.
///
/// # Arguments
/// * `payload` - Unframed response bytes starting with the message type octet.
///
/// # Returns
/// Length-prefixed wire packet bytes, or [`VaultError::Serialization`] if oversized.
fn frame_ssh_agent_message(payload: &[u8]) -> Result<Vec<u8>, VaultError> {
    if payload.is_empty() || payload.len() > SSH_AGENT_MAX_MESSAGE_BYTES {
        return Err(VaultError::Serialization);
    }
    let len = u32::try_from(payload.len()).map_err(|_| VaultError::Serialization)?;
    let mut out = Vec::with_capacity(4usize.saturating_add(payload.len()));
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Encodes a framed `SSH_AGENT_FAILURE (5)` packet (`[0, 0, 0, 1, 5]`).
///
/// # Arguments
/// * None.
///
/// # Returns
/// Framed 5-byte `SSH_AGENT_FAILURE` packet.
#[must_use]
pub fn encode_ssh_agent_failure() -> Vec<u8> {
    vec![0, 0, 0, 1, SSH_AGENT_FAILURE]
}

/// Encodes a framed `SSH_AGENT_IDENTITIES_ANSWER (12)` packet listing zero or more non-secret
/// public identities.
///
/// # Arguments
/// * `identities` - Slice of [`SshAgentIdentity`] entries to advertise.
///
/// # Returns
/// Framed wire bytes, or [`VaultError::Serialization`] if the answer exceeds `256 KiB`.
pub fn encode_ssh_agent_identities_answer(
    identities: &[SshAgentIdentity],
) -> Result<Vec<u8>, VaultError> {
    let count = u32::try_from(identities.len()).map_err(|_| VaultError::Serialization)?;
    let mut payload = Vec::with_capacity(5);
    payload.push(SSH_AGENT_IDENTITIES_ANSWER);
    append_u32(&mut payload, count);
    for id in identities {
        append_ssh_string(&mut payload, &id.key_blob)?;
        append_ssh_string(&mut payload, id.comment.as_bytes())?;
        if payload.len() > SSH_AGENT_MAX_MESSAGE_BYTES {
            return Err(VaultError::Serialization);
        }
    }
    frame_ssh_agent_message(&payload)
}

/// Encodes a framed `SSH_AGENT_SIGN_RESPONSE (14)` packet carrying an RFC 4253 signature blob.
///
/// # Arguments
/// * `signature_blob` - Serialized OpenSSH signature blob (`string algo || string sig`).
///
/// # Returns
/// Framed wire bytes, or [`VaultError::Serialization`] if oversized.
pub fn encode_ssh_agent_sign_response(signature_blob: &[u8]) -> Result<Vec<u8>, VaultError> {
    let mut payload = Vec::with_capacity(5usize.saturating_add(signature_blob.len()));
    payload.push(SSH_AGENT_SIGN_RESPONSE);
    append_ssh_string(&mut payload, signature_blob)?;
    frame_ssh_agent_message(&payload)
}

/// Signs an `SSH_AGENTC_SIGN_REQUEST (13)` challenge using an unencrypted `openssh-key-v1`
/// private key PEM (`ssh-ed25519`, `ecdsa-sha2-nistp256`, or `ecdsa-sha2-nistp384`), verifying
/// `flags == 0` and constant-time equality between the PEM's embedded public blob and
/// `expected_key_blob` before producing the RFC 4253 / RFC 5656 signature blob.
///
/// # Arguments
/// * `private_key_pem` - Unencrypted `openssh-key-v1` PEM text.
/// * `expected_key_blob` - OpenSSH binary public-key blob requested by the SSH client.
/// * `data` - Raw challenge bytes to sign.
/// * `flags` - Request signature flags (must be `0` for Ed25519/ECDSA).
///
/// # Returns
/// Serialized OpenSSH signature blob (`string algo || string raw_or_mpint_pair`), or [`VaultError::Crypto`].
pub fn sign_ssh_agent_request(
    private_key_pem: &str,
    expected_key_blob: &[u8],
    data: &[u8],
    flags: u32,
) -> Result<Vec<u8>, VaultError> {
    if flags != 0 || data.len() > SSH_AGENT_MAX_MESSAGE_BYTES {
        return Err(invalid_ssh_key());
    }
    let mut encoded = Zeroizing::new(String::new());
    let mut inside = false;
    let mut complete = false;
    for line in private_key_pem.lines().map(str::trim) {
        if line == "-----BEGIN OPENSSH PRIVATE KEY-----" {
            if inside || complete {
                return Err(invalid_ssh_key());
            }
            inside = true;
        } else if line == "-----END OPENSSH PRIVATE KEY-----" {
            if !inside {
                return Err(invalid_ssh_key());
            }
            inside = false;
            complete = true;
        } else if inside {
            if !line.is_empty() {
                encoded.push_str(line);
            }
        } else if !line.is_empty() {
            return Err(invalid_ssh_key());
        }
    }
    if !complete || inside || encoded.is_empty() {
        return Err(invalid_ssh_key());
    }
    let decoded = decode_base64(encoded.as_str())?;
    let mut input = decoded.as_slice();
    if take_bytes(&mut input, OPENSSH_MAGIC.len())? != OPENSSH_MAGIC
        || read_ssh_string(&mut input)? != b"none"
        || read_ssh_string(&mut input)? != b"none"
        || !read_ssh_string(&mut input)?.is_empty()
        || read_u32(&mut input)? != 1
    {
        return Err(invalid_ssh_key());
    }
    let public_blob = read_ssh_string(&mut input)?;
    let private_blob = read_ssh_string(&mut input)?;
    if !input.is_empty()
        || private_blob.len() < 8
        || private_blob.len() % 8 != 0
        || public_blob.len() != expected_key_blob.len()
        || !bool::from(public_blob.ct_eq(expected_key_blob))
    {
        return Err(invalid_ssh_key());
    }
    let outer_meta = metadata_from_blob(public_blob, None)?;
    let mut private_input = private_blob;
    let first_check = read_u32(&mut private_input)?.to_be_bytes();
    let second_check = read_u32(&mut private_input)?.to_be_bytes();
    if !bool::from(first_check.ct_eq(&second_check))
        || read_ssh_string(&mut private_input)? != outer_meta.key_type.as_bytes()
    {
        return Err(invalid_ssh_key());
    }
    let mut sig_blob = Vec::new();
    match outer_meta.key_type.as_str() {
        ED25519_KEY_TYPE => {
            let pub_bytes = read_ssh_string(&mut private_input)?;
            let priv_bytes = read_ssh_string(&mut private_input)?;
            let _comment = read_ssh_string(&mut private_input)?;
            verify_openssh_padding(private_input)?;
            if pub_bytes.len() != 32 || priv_bytes.len() != 64 {
                return Err(invalid_ssh_key());
            }
            let mut seed = Zeroizing::new([0u8; 32]);
            seed.copy_from_slice(priv_bytes.get(..32).ok_or_else(invalid_ssh_key)?);
            let signing_key = SigningKey::from_bytes(&seed);
            let derived_pub = signing_key.verifying_key().to_bytes();
            if !bool::from(derived_pub.ct_eq(pub_bytes))
                || !bool::from(derived_pub.ct_eq(priv_bytes.get(32..).ok_or_else(invalid_ssh_key)?))
            {
                return Err(invalid_ssh_key());
            }
            let signature = signing_key.sign(data);
            append_ssh_string(&mut sig_blob, ED25519_KEY_TYPE.as_bytes())?;
            append_ssh_string(&mut sig_blob, &signature.to_bytes())?;
        }
        ECDSA_P256_KEY_TYPE => {
            let curve = read_ssh_string(&mut private_input)?;
            let point = read_ssh_string(&mut private_input)?;
            let scalar_mpint = read_ssh_string(&mut private_input)?;
            let _comment = read_ssh_string(&mut private_input)?;
            verify_openssh_padding(private_input)?;
            if curve != ECDSA_P256_CURVE.as_bytes() || point.len() != 65 {
                return Err(invalid_ssh_key());
            }
            let scalar = decode_positive_mpint_fixed::<32>(scalar_mpint)?;
            let signing = p256::ecdsa::SigningKey::from_slice(scalar.as_slice())
                .map_err(|_| invalid_ssh_key())?;
            if !bool::from(
                signing
                    .verifying_key()
                    .to_sec1_point(false)
                    .as_bytes()
                    .ct_eq(point),
            ) {
                return Err(invalid_ssh_key());
            }
            let sig: p256::ecdsa::Signature = signing.sign(data);
            let (r, s) = sig.split_bytes();
            let mut rs = Vec::with_capacity(74);
            append_ssh_mpint_positive(&mut rs, r.as_slice())?;
            append_ssh_mpint_positive(&mut rs, s.as_slice())?;
            append_ssh_string(&mut sig_blob, ECDSA_P256_KEY_TYPE.as_bytes())?;
            append_ssh_string(&mut sig_blob, &rs)?;
        }
        ECDSA_P384_KEY_TYPE => {
            let curve = read_ssh_string(&mut private_input)?;
            let point = read_ssh_string(&mut private_input)?;
            let scalar_mpint = read_ssh_string(&mut private_input)?;
            let _comment = read_ssh_string(&mut private_input)?;
            verify_openssh_padding(private_input)?;
            if curve != ECDSA_P384_CURVE.as_bytes() || point.len() != 97 {
                return Err(invalid_ssh_key());
            }
            let scalar = decode_positive_mpint_fixed::<48>(scalar_mpint)?;
            let signing = p384::ecdsa::SigningKey::from_slice(scalar.as_slice())
                .map_err(|_| invalid_ssh_key())?;
            if !bool::from(
                signing
                    .verifying_key()
                    .to_sec1_point(false)
                    .as_bytes()
                    .ct_eq(point),
            ) {
                return Err(invalid_ssh_key());
            }
            let sig: p384::ecdsa::Signature = signing.sign(data);
            let (r, s) = sig.split_bytes();
            let mut rs = Vec::with_capacity(106);
            append_ssh_mpint_positive(&mut rs, r.as_slice())?;
            append_ssh_mpint_positive(&mut rs, s.as_slice())?;
            append_ssh_string(&mut sig_blob, ECDSA_P384_KEY_TYPE.as_bytes())?;
            append_ssh_string(&mut sig_blob, &rs)?;
        }
        _ => return Err(invalid_ssh_key()),
    }
    Ok(sig_blob)
}

#[cfg(test)]
mod tests {
    use super::{
        SshKeyAlgorithm, append_ssh_mpint_positive, decode_positive_mpint_fixed,
        generate_openssh_keypair, inspect_openssh_key,
    };

    #[test]
    fn all_openssh_key_algorithms_roundtrip_public_and_private_inspection() {
        for (algorithm, expected_type) in [
            (SshKeyAlgorithm::Ed25519, "ssh-ed25519"),
            (SshKeyAlgorithm::EcdsaP256, "ecdsa-sha2-nistp256"),
            (SshKeyAlgorithm::EcdsaP384, "ecdsa-sha2-nistp384"),
        ] {
            let generated = generate_openssh_keypair(algorithm, Some("prod-deploy\nkey"))
                .ok()
                .unwrap_or_else(|| unreachable!());
            assert_eq!(generated.key_type, expected_type);
            assert!(generated.public_key.starts_with(expected_type));
            assert!(generated.public_key.ends_with(" prod-deploy key"));
            assert!(generated.fingerprint.starts_with("SHA256:"));

            let from_priv = inspect_openssh_key(None, Some(generated.private_key.as_str()))
                .ok()
                .unwrap_or_else(|| unreachable!());
            let from_pub = inspect_openssh_key(Some(&generated.public_key), None)
                .ok()
                .unwrap_or_else(|| unreachable!());
            assert_eq!(from_priv.key_type, expected_type);
            assert_eq!(from_priv.fingerprint, generated.fingerprint);
            assert_eq!(from_priv.public_key, generated.public_key);
            assert_eq!(from_pub, from_priv);
        }
    }

    #[test]
    fn ssh_mpint_encoding_enforces_rfc4251_sign_bit_and_minimal_padding() {
        let mut high_bit = [0u8; 32];
        if let Some(first) = high_bit.first_mut() {
            *first = 0x80;
        }
        if let Some(last) = high_bit.last_mut() {
            *last = 0x01;
        }
        let mut wire = Vec::new();
        assert!(append_ssh_mpint_positive(&mut wire, &high_bit).is_ok());
        // 4-byte length prefix (33) + 0x00 sign pad + 32 bytes = 37 bytes
        assert_eq!(wire.len(), 37);
        let payload = wire.get(4..).unwrap_or(&[]);
        assert_eq!(payload.first(), Some(&0x00));
        let decoded = decode_positive_mpint_fixed::<32>(payload)
            .ok()
            .unwrap_or_else(|| unreachable!());
        assert_eq!(*decoded, high_bit);

        // Non-minimal leading zero when MSB is NOT set must be rejected
        assert!(decode_positive_mpint_fixed::<32>(&[0x00, 0x7f]).is_err());
        // Negative two's-complement mpint must be rejected
        assert!(decode_positive_mpint_fixed::<32>(&[0x80, 0x01]).is_err());
    }

    #[test]
    fn ssh_agent_sign_and_verify_ed25519_p256_and_p384() {
        use super::{
            SshAgentIdentity, SshAgentRequest, append_ssh_string, encode_ssh_agent_failure,
            encode_ssh_agent_identities_answer, encode_ssh_agent_sign_response,
            extract_ssh_public_key_blob, parse_ssh_agent_request, read_ssh_string,
            sign_ssh_agent_request,
        };
        use ed25519_dalek::Verifier as _;

        let challenge = b"coyote-ssh-agent-test-challenge";
        for alg in [
            SshKeyAlgorithm::Ed25519,
            SshKeyAlgorithm::EcdsaP256,
            SshKeyAlgorithm::EcdsaP384,
        ] {
            let pair = generate_openssh_keypair(alg, Some("agent@host"))
                .ok()
                .unwrap_or_else(|| unreachable!());
            let (blob, fp) = extract_ssh_public_key_blob(Some(&pair.public_key), None)
                .ok()
                .unwrap_or_else(|| unreachable!());
            assert_eq!(fp, pair.fingerprint);

            let mut req_payload = vec![super::SSH_AGENTC_SIGN_REQUEST];
            assert!(append_ssh_string(&mut req_payload, &blob).is_ok());
            assert!(append_ssh_string(&mut req_payload, challenge).is_ok());
            req_payload.extend_from_slice(&0u32.to_be_bytes());
            match parse_ssh_agent_request(&req_payload)
                .ok()
                .unwrap_or_else(|| unreachable!())
            {
                SshAgentRequest::SignRequest {
                    key_blob,
                    data,
                    flags,
                } => {
                    assert_eq!(key_blob, blob);
                    assert_eq!(data, challenge);
                    assert_eq!(flags, 0);
                }
                other => unreachable!("unexpected request: {other:?}"),
            }

            // Reject non-zero flags and mismatched public blobs
            assert!(
                sign_ssh_agent_request(pair.private_key.as_str(), &blob, challenge, 2).is_err()
            );
            let mut wrong_blob = blob.clone();
            if let Some(last) = wrong_blob.last_mut() {
                *last ^= 0x01;
            }
            assert!(
                sign_ssh_agent_request(pair.private_key.as_str(), &wrong_blob, challenge, 0)
                    .is_err()
            );

            let sig_blob = sign_ssh_agent_request(pair.private_key.as_str(), &blob, challenge, 0)
                .ok()
                .unwrap_or_else(|| unreachable!());
            let framed_sig = encode_ssh_agent_sign_response(&sig_blob)
                .ok()
                .unwrap_or_else(|| unreachable!());
            assert_eq!(framed_sig.get(4), Some(&super::SSH_AGENT_SIGN_RESPONSE));

            let mut cursor = sig_blob.as_slice();
            let sig_alg = read_ssh_string(&mut cursor)
                .ok()
                .unwrap_or_else(|| unreachable!());
            let sig_data = read_ssh_string(&mut cursor)
                .ok()
                .unwrap_or_else(|| unreachable!());
            assert!(cursor.is_empty());
            assert_eq!(sig_alg, alg.openssh_key_type().as_bytes());

            match alg {
                SshKeyAlgorithm::Ed25519 => {
                    let mut pub_c = blob.as_slice();
                    let _ = read_ssh_string(&mut pub_c).ok();
                    let pk_bytes = read_ssh_string(&mut pub_c)
                        .ok()
                        .unwrap_or_else(|| unreachable!());
                    let vk = ed25519_dalek::VerifyingKey::from_bytes(
                        pk_bytes.try_into().ok().unwrap_or_else(|| unreachable!()),
                    )
                    .ok()
                    .unwrap_or_else(|| unreachable!());
                    let sig = ed25519_dalek::Signature::from_bytes(
                        sig_data.try_into().ok().unwrap_or_else(|| unreachable!()),
                    );
                    assert!(vk.verify(challenge, &sig).is_ok());
                }
                SshKeyAlgorithm::EcdsaP256 => {
                    use p256::ecdsa::signature::Verifier as _;
                    let mut pub_c = blob.as_slice();
                    let _ = read_ssh_string(&mut pub_c).ok();
                    let _ = read_ssh_string(&mut pub_c).ok();
                    let pt = read_ssh_string(&mut pub_c)
                        .ok()
                        .unwrap_or_else(|| unreachable!());
                    let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(pt)
                        .ok()
                        .unwrap_or_else(|| unreachable!());
                    let mut rs = sig_data;
                    let r = decode_positive_mpint_fixed::<32>(
                        read_ssh_string(&mut rs)
                            .ok()
                            .unwrap_or_else(|| unreachable!()),
                    )
                    .ok()
                    .unwrap_or_else(|| unreachable!());
                    let s = decode_positive_mpint_fixed::<32>(
                        read_ssh_string(&mut rs)
                            .ok()
                            .unwrap_or_else(|| unreachable!()),
                    )
                    .ok()
                    .unwrap_or_else(|| unreachable!());
                    assert!(rs.is_empty());
                    let mut raw_sig = [0u8; 64];
                    raw_sig[..32].copy_from_slice(r.as_slice());
                    raw_sig[32..].copy_from_slice(s.as_slice());
                    let sig = p256::ecdsa::Signature::from_slice(&raw_sig)
                        .ok()
                        .unwrap_or_else(|| unreachable!());
                    assert!(vk.verify(challenge, &sig).is_ok());
                }
                SshKeyAlgorithm::EcdsaP384 => {
                    use p384::ecdsa::signature::Verifier as _;
                    let mut pub_c = blob.as_slice();
                    let _ = read_ssh_string(&mut pub_c).ok();
                    let _ = read_ssh_string(&mut pub_c).ok();
                    let pt = read_ssh_string(&mut pub_c)
                        .ok()
                        .unwrap_or_else(|| unreachable!());
                    let vk = p384::ecdsa::VerifyingKey::from_sec1_bytes(pt)
                        .ok()
                        .unwrap_or_else(|| unreachable!());
                    let mut rs = sig_data;
                    let r = decode_positive_mpint_fixed::<48>(
                        read_ssh_string(&mut rs)
                            .ok()
                            .unwrap_or_else(|| unreachable!()),
                    )
                    .ok()
                    .unwrap_or_else(|| unreachable!());
                    let s = decode_positive_mpint_fixed::<48>(
                        read_ssh_string(&mut rs)
                            .ok()
                            .unwrap_or_else(|| unreachable!()),
                    )
                    .ok()
                    .unwrap_or_else(|| unreachable!());
                    assert!(rs.is_empty());
                    let mut raw_sig = [0u8; 96];
                    raw_sig[..48].copy_from_slice(r.as_slice());
                    raw_sig[48..].copy_from_slice(s.as_slice());
                    let sig = p384::ecdsa::Signature::from_slice(&raw_sig)
                        .ok()
                        .unwrap_or_else(|| unreachable!());
                    assert!(vk.verify(challenge, &sig).is_ok());
                }
            }

            let answer = encode_ssh_agent_identities_answer(&[SshAgentIdentity {
                key_blob: blob,
                comment: "agent@host".to_owned(),
            }])
            .ok()
            .unwrap_or_else(|| unreachable!());
            assert_eq!(answer.get(4), Some(&super::SSH_AGENT_IDENTITIES_ANSWER));
        }

        assert_eq!(encode_ssh_agent_failure(), vec![0, 0, 0, 1, 5]);
        assert!(matches!(
            parse_ssh_agent_request(&[17]),
            Ok(SshAgentRequest::Unsupported(17))
        ));
    }
}
