// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust OpenSSH `ssh-ed25519` keypair generation, PEM parsing, and `SHA256` fingerprinting.
//!
//! Generates standard `openssh-key-v1` unencrypted private keys (for immediate storage inside
//! Coyote's `XChaCha20-Poly1305` item records) and validates imported OpenSSH public/private keys
//! using constant-time check-int comparisons and zeroized intermediate buffers.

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
    if key_type == ED25519_KEY_TYPE && read_ssh_string(&mut input)?.len() != 32 {
        return Err(invalid_ssh_key());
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
    if !input.is_empty() || private_blob.len() < 8 {
        return Err(invalid_ssh_key());
    }
    let mut private_input = private_blob;
    let first_check = read_u32(&mut private_input)?.to_be_bytes();
    let second_check = read_u32(&mut private_input)?.to_be_bytes();
    if !bool::from(first_check.ct_eq(&second_check)) {
        return Err(invalid_ssh_key());
    }
    metadata_from_blob(&public_blob, None)
}

pub fn generate_ed25519_openssh_keypair(
    comment: Option<&str>,
) -> Result<GeneratedSshKeyPair, VaultError> {
    let mut seed = Zeroizing::new([0u8; 32]);
    getrandom::fill(seed.as_mut_slice()).map_err(|_| VaultError::Rng)?;
    let signing_key = SigningKey::from_bytes(&seed);
    let verifying_key = signing_key.verifying_key().to_bytes();
    let comment = sanitized_comment(comment).unwrap_or_default();

    let mut public_blob = Vec::with_capacity(51);
    append_ssh_string(&mut public_blob, ED25519_KEY_TYPE.as_bytes())?;
    append_ssh_string(&mut public_blob, &verifying_key)?;
    let metadata = metadata_from_blob(&public_blob, Some(&comment))?;

    let mut private_blob = Zeroizing::new(Vec::new());
    let mut random_check = [0u8; 4];
    getrandom::fill(&mut random_check).map_err(|_| VaultError::Rng)?;
    let check = u32::from_be_bytes(random_check);
    append_u32(&mut private_blob, check);
    append_u32(&mut private_blob, check);
    append_ssh_string(&mut private_blob, ED25519_KEY_TYPE.as_bytes())?;
    append_ssh_string(&mut private_blob, &verifying_key)?;
    let mut private_key = Zeroizing::new(Vec::with_capacity(64));
    private_key.extend_from_slice(seed.as_slice());
    private_key.extend_from_slice(&verifying_key);
    append_ssh_string(&mut private_blob, private_key.as_slice())?;
    append_ssh_string(&mut private_blob, comment.as_bytes())?;
    let padding = 8 - private_blob.len() % 8;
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
    append_ssh_string(&mut binary, &public_blob)?;
    append_ssh_string(&mut binary, private_blob.as_slice())?;
    let encoded = Zeroizing::new(STANDARD.encode(binary.as_slice()));
    let mut pem = Zeroizing::new(String::from("-----BEGIN OPENSSH PRIVATE KEY-----\n"));
    for chunk in encoded.as_bytes().chunks(70) {
        let line = std::str::from_utf8(chunk).map_err(|_| VaultError::Serialization)?;
        pem.push_str(line);
        pem.push('\n');
    }
    pem.push_str("-----END OPENSSH PRIVATE KEY-----\n");
    Ok(GeneratedSshKeyPair {
        key_type: metadata.key_type,
        public_key: metadata.public_key,
        private_key: pem,
        fingerprint: metadata.fingerprint,
    })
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
