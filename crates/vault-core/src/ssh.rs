// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust OpenSSH (`ssh-ed25519`, `ecdsa-sha2-nistp256`, and `ecdsa-sha2-nistp384`) keypair
//! generation, PEM parsing, and `SHA256` fingerprinting.
//!
//! Generates standard `openssh-key-v1` unencrypted private keys (for immediate storage inside
//! Coyote's `XChaCha20-Poly1305` item records) and validates imported OpenSSH public/private keys
//! using constant-time check-int comparisons, on-curve SEC1 verification, and zeroized buffers.

use base64::{
    Engine,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
};
use ed25519_dalek::SigningKey;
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
    /// Returns the OpenSSH wire key-type identifier for this algorithm.
    #[must_use]
    pub const fn openssh_key_type(self) -> &'static str {
        match self {
            Self::Ed25519 => ED25519_KEY_TYPE,
            Self::EcdsaP256 => ECDSA_P256_KEY_TYPE,
            Self::EcdsaP384 => ECDSA_P384_KEY_TYPE,
        }
    }
}

pub struct GeneratedSshKeyPair {
    pub key_type: String,
    pub public_key: String,
    pub private_key: Zeroizing<String>,
    pub fingerprint: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshKeyMetadata {
    pub key_type: String,
    pub public_key: String,
    pub fingerprint: String,
}

fn invalid_ssh_key() -> VaultError {
    VaultError::Crypto("invalid OpenSSH key")
}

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

fn append_u32(output: &mut Vec<u8>, value: u32) {
    output.extend_from_slice(&value.to_be_bytes());
}

fn append_ssh_string(output: &mut Vec<u8>, value: &[u8]) -> Result<(), VaultError> {
    let length = u32::try_from(value.len()).map_err(|_| VaultError::Serialization)?;
    append_u32(output, length);
    output.extend_from_slice(value);
    Ok(())
}

/// Encodes a positive big-endian unsigned integer as an RFC 4251 §5 two's-complement `mpint`.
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

fn take_bytes<'a>(input: &mut &'a [u8], length: usize) -> Result<&'a [u8], VaultError> {
    if length > input.len() {
        return Err(invalid_ssh_key());
    }
    let (prefix, remaining) = input.split_at(length);
    *input = remaining;
    Ok(prefix)
}

fn read_u32(input: &mut &[u8]) -> Result<u32, VaultError> {
    let bytes = take_bytes(input, 4)?;
    let mut raw = [0u8; 4];
    raw.copy_from_slice(bytes);
    Ok(u32::from_be_bytes(raw))
}

fn read_ssh_string<'a>(input: &mut &'a [u8]) -> Result<&'a [u8], VaultError> {
    let length = usize::try_from(read_u32(input)?).map_err(|_| invalid_ssh_key())?;
    take_bytes(input, length)
}

fn supported_key_type(key_type: &str) -> bool {
    matches!(
        key_type,
        "ssh-ed25519" | "ssh-rsa" | "ssh-dss" | "sk-ssh-ed25519@openssh.com"
    ) || key_type.starts_with("ecdsa-sha2-")
        || key_type.starts_with("sk-ecdsa-")
}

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

fn decode_base64(value: &str) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    STANDARD
        .decode(value)
        .or_else(|_| STANDARD_NO_PAD.decode(value))
        .map(Zeroizing::new)
        .map_err(|_| invalid_ssh_key())
}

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
        if mpint.first() == Some(&0x00) {
            return Err(invalid_ssh_key());
        }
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
        } else if !line.is_empty() && !complete {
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

fn new_check_int_private_blob() -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let mut private_blob = Zeroizing::new(Vec::new());
    let mut random_check = [0u8; 4];
    getrandom::fill(&mut random_check).map_err(|_| VaultError::Rng)?;
    let check = u32::from_be_bytes(random_check);
    append_u32(&mut private_blob, check);
    append_u32(&mut private_blob, check);
    Ok(private_blob)
}

/// Generates an OpenSSH (`openssh-key-v1`) keypair for the requested [`SshKeyAlgorithm`].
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

/// Generates an OpenSSH `ssh-ed25519` keypair.
pub fn generate_ed25519_openssh_keypair(
    comment: Option<&str>,
) -> Result<GeneratedSshKeyPair, VaultError> {
    generate_openssh_keypair(SshKeyAlgorithm::Ed25519, comment)
}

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
}
