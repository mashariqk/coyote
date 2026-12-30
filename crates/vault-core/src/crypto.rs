// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Symmetric `XChaCha20-Poly1305` & `AES-256-GCM` AEAD envelopes, `BLAKE3` session domain subkey
//! derivation and key commitment, Argon2id + HKDF-SHA384 KDFs, and slot wrapping.
//!
//! Security invariants enforced by this module:
//! 1. **Pre-KDF parameter bounds**: [`KdfParams::validate`] enforces memory, iteration,
//!    parallelism, and total work-factor ceilings before allocating Argon2id memory blocks,
//!    defeating pre-authentication OOM/CPU denial-of-service attacks.
//! 2. **Mandatory 512-bit Device Key factor**: Every unlock slot permanently binds
//!    [`FACTOR_KEYFILE`] into Argon2id's RFC 9106 secret slot (`composite_pepper`) and into
//!    `AES-256-GCM` associated data ([`slot_dek_aad`]). Optional YubiKey challenge-response
//!    output ([`FACTOR_YUBIKEY`]) is layered additively and never replaces `.key`.
//! 3. **Unlock-time `BLAKE3` subkeys & `XChaCha20-Poly1305` records/chunks**: [`SessionSubkeys`]
//!    derives domain-separated 256-bit keys once on unlock into 64 KiB page-pinned [`LockedKey`]
//!    regions (`coyote.v2.record-xchacha20`, `coyote.v2.attachment-xchacha20`,
//!    `coyote.v2.watchtower-hmac`) alongside 32-byte `coyote.v2.key-commit` header commitments.
//! 4. **Single-use AEAD subkeys**: [`aead_seal_with_subkey`] samples a fresh 32-byte HKDF salt
//!    and 12-byte nonce per encryption, derives a single-use 256-bit AES key via `HKDF-SHA384`,
//!    and binds `caller_aad || salt || nonce` into AES-256-GCM Associated Data.

use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, AeadInOut, Payload},
};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384};
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    VaultError,
    envelope::{
        MAX_SLOTS_MANIFEST_CIPHERTEXT_BYTES, MAX_SLOTS_MANIFEST_PLAINTEXT_BYTES, PAD_BLOCK_SIZE,
        pad_vec_in_place_bounded, unpad_payload,
    },
    hardware::YubiKeyConfig,
    memory::{LockedHybridSeed, LockedKey},
};

/// Production Argon2id memory cost floor (`256 MiB`).
pub const DEFAULT_M_COST_KIB: u32 = 262_144;
/// Production Argon2id iteration count (`3` passes).
pub const DEFAULT_T_COST: u32 = 3;
/// Production Argon2id parallelism degree (`4` lanes).
pub const DEFAULT_P_COST: u32 = 4;
/// Minimum Argon2id memory cost permitted in fast integration tests (`19 MiB`, OWASP floor).
pub const MIN_TEST_M_COST_KIB: u32 = 19_456;
/// Maximum Argon2id memory cost accepted from untrusted headers (`1 GiB`).
pub const MAX_M_COST_KIB: u32 = 1_048_576;
/// Maximum Argon2id time cost accepted from untrusted headers.
pub const MAX_T_COST: u32 = 16;
/// Maximum Argon2id parallelism accepted from untrusted headers.
pub const MAX_P_COST: u32 = 16;
/// Upper bound on `m_cost_kib * t_cost` to prevent CPU/RAM exhaustion from crafted headers.
pub const MAX_KDF_WORK_FACTOR_KIB: u64 = 8 * 1_048_576;
/// Maximum UTF-8 byte length accepted for a Master Password or Distress PIN (`1 MiB`).
pub const MAX_MASTER_PASSWORD_BYTES: usize = 1024 * 1024;
/// Slot factor bitmask flag indicating the mandatory 512-bit `.key` Device Key factor.
pub const FACTOR_KEYFILE: u8 = 0b0000_0001;
/// Slot factor bitmask flag indicating an additive YubiKey hardware challenge-response factor.
pub const FACTOR_YUBIKEY: u8 = 0b0000_0010;

/// Vault header cipher-agility identifier for `XChaCha20-Poly1305` (`24`-byte `XNonce`, `16`-byte tag).
pub const CIPHER_SUITE_XCHACHA20_POLY1305: u8 = 0x01;
/// Extended 192-bit (`24`-byte) CSPRNG nonce length for `XChaCha20-Poly1305`.
pub const XCHACHA_NONCE_BYTES: usize = 24;
/// `Poly1305` authentication tag byte length (`16` bytes).
pub const POLY1305_TAG_BYTES: usize = 16;

/// `BLAKE3` KDF context deriving the session `XChaCha20-Poly1305` key for `vault_items` rows.
pub const DOMAIN_RECORD_XCHACHA20: &str = "coyote.v2.record-xchacha20";
/// `BLAKE3` KDF context deriving the session `XChaCha20-Poly1305` key for `vault_blocks` file chunks.
pub const DOMAIN_ATTACHMENT_XCHACHA20: &str = "coyote.v2.attachment-xchacha20";
/// `BLAKE3` KDF context deriving the session keyed-digest key for Lookout reuse and breach-cache tags.
pub const DOMAIN_WATCHTOWER_HMAC: &str = "coyote.v2.watchtower-hmac";
/// `BLAKE3` KDF context deriving 32-byte key-commitment tags for personal and shared vault headers.
pub const DOMAIN_KEY_COMMIT: &str = "coyote.v2.key-commit";

const IDENTITY_WRAP_INFO: &[u8] = b"coyote:v1:cnsa2:identity-wrap-subkey";
const IDENTITY_SEED_AAD_PREFIX: &[u8] = b"coyote:v1:cnsa2:identity-seed-aad:";

/// Unlock-time domain-separated 256-bit subkeys derived once from `DEK` via `blake3::derive_key`
/// and pinned inside 64 KiB page-locked [`LockedKey`] allocations until the vault locks.
pub struct SessionSubkeys {
    pub record_key: LockedKey,
    pub attachment_key: LockedKey,
    pub watchtower_hmac_key: LockedKey,
}

impl SessionSubkeys {
    /// Derives the three domain-separated session subkeys (`coyote.v2.record-xchacha20`,
    /// `coyote.v2.attachment-xchacha20`, and `coyote.v2.watchtower-hmac`) once on unlock from `dek`
    /// into isolated 64 KiB `mlock`/`VirtualLock` pages.
    ///
    /// # Arguments
    ///
    /// * `dek` - Unlocked 256-bit vault Data Encryption Key ([`LockedKey`]).
    ///
    /// # Returns
    ///
    /// Returns [`SessionSubkeys`] holding all three pinned [`LockedKey`] allocations, or
    /// [`VaultError::MemoryLock`] if any 64 KiB page cannot be pinned in physical RAM.
    pub fn derive(dek: &LockedKey) -> Result<Self, VaultError> {
        Ok(Self {
            record_key: derive_blake3_locked_subkey(DOMAIN_RECORD_XCHACHA20, dek)?,
            attachment_key: derive_blake3_locked_subkey(DOMAIN_ATTACHMENT_XCHACHA20, dek)?,
            watchtower_hmac_key: derive_blake3_locked_subkey(DOMAIN_WATCHTOWER_HMAC, dek)?,
        })
    }
}

/// Derives one 32-byte domain-separated subkey via `blake3::derive_key(context, parent)` through a
/// zeroizing staging array directly into a 64 KiB page-locked [`LockedKey`].
///
/// # Arguments
///
/// * `context` - Globally unique `BLAKE3` KDF context string (such as `coyote.v2.*`).
/// * `parent` - Parent 256-bit [`LockedKey`] (`DEK` or `FEK`) supplying input key material.
///
/// # Returns
///
/// Returns the derived 32-byte page-pinned [`LockedKey`], or [`VaultError::MemoryLock`] if
/// `region::lock` fails.
pub fn derive_blake3_locked_subkey(
    context: &str,
    parent: &LockedKey,
) -> Result<LockedKey, VaultError> {
    let mut staged = Zeroizing::new(blake3::derive_key(context, parent.expose()));
    LockedKey::from_mut_array(&mut staged)
}

/// Computes the 32-byte `BLAKE3` key-commitment tag (`"coyote.v2.key-commit"`) over a 256-bit
/// symmetric key (`DEK` or `FEK`) to prevent multi-key AEAD ambiguity ("invisible salamanders").
///
/// # Arguments
///
/// * `key` - 32-byte symmetric key `[u8; 32]` to commit to.
///
/// # Returns
///
/// Returns the deterministic 32-byte key-commitment tag `[u8; 32]`.
pub fn derive_key_commitment(key: &[u8; 32]) -> [u8; 32] {
    blake3::derive_key(DOMAIN_KEY_COMMIT, key)
}

/// Recomputes the 32-byte `BLAKE3` `"coyote.v2.key-commit"` tag for `key` inside a zeroizing
/// buffer and verifies it in constant time against `expected`, collapsing mismatches into
/// [`VaultError::AuthenticationFailed`].
///
/// # Arguments
///
/// * `key` - Candidate 32-byte symmetric key (`DEK` or `FEK`).
/// * `expected` - Expected 32-byte key-commitment tag from `vault_header` or a sync bundle.
///
/// # Returns
///
/// Returns `Ok(())` when the commitment matches in constant time, or
/// [`VaultError::AuthenticationFailed`] otherwise.
pub fn verify_key_commitment(key: &[u8; 32], expected: &[u8; 32]) -> Result<(), VaultError> {
    let actual = Zeroizing::new(derive_key_commitment(key));
    if !bool::from(actual.as_slice().ct_eq(expected)) {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(())
}

/// Computes a 32-byte keyed `BLAKE3` MAC digest under `mac_key` sequentially over every slice in
/// `parts` (used for Lookout password-reuse grouping and breach-cache invalidation tags).
///
/// # Arguments
///
/// * `mac_key` - Page-locked 256-bit `BLAKE3` MAC key (such as `watchtower_hmac_key`).
/// * `parts` - Ordered slice of byte slices fed sequentially into `blake3::Hasher::new_keyed`.
///
/// # Returns
///
/// Returns the 32-byte keyed `BLAKE3` digest `[u8; 32]`.
pub fn blake3_keyed_tag(mac_key: &LockedKey, parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_keyed(mac_key.expose());
    for part in parts {
        hasher.update(part);
    }
    *hasher.finalize().as_bytes()
}

/// Authenticated `XChaCha20-Poly1305` ciphertext paired with its fresh 24-byte `XNonce`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XChaChaEnvelope {
    #[serde(with = "array_base64")]
    pub nonce: [u8; XCHACHA_NONCE_BYTES],
    #[serde(with = "bounded_vec_base64")]
    pub ciphertext: Vec<u8>,
}

impl std::fmt::Debug for XChaChaEnvelope {
    /// Formats [`XChaChaEnvelope`] with `nonce` redacted as `"[REDACTED]"` and only
    /// `ciphertext_len` exposed.
    ///
    /// # Arguments
    ///
    /// * `&self` - The [`XChaChaEnvelope`] being formatted.
    /// * `formatter` - Destination [`std::fmt::Formatter`].
    ///
    /// # Returns
    ///
    /// Returns [`std::fmt::Result`] indicating whether formatting succeeded.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("XChaChaEnvelope")
            .field("nonce", &"[REDACTED]")
            .field("ciphertext_len", &self.ciphertext.len())
            .finish()
    }
}

/// Samples a fresh 24-byte OS-CSPRNG `XNonce` and encrypts `buffer` in-place with
/// `XChaCha20-Poly1305` under `subkey` and `aad`, explicitly zeroizing `buffer` on any RNG or
/// cipher failure path before returning.
///
/// # Arguments
///
/// * `subkey` - 256-bit page-pinned [`LockedKey`] (`record_key`, `attachment_key`, or `FEK` subkey).
/// * `buffer` - Owned plaintext byte vector encrypted in-place and extended with the 16-byte
///   `Poly1305` tag.
/// * `aad` - Domain-separated Associated Data authenticated alongside `buffer`.
///
/// # Returns
///
/// Returns [`XChaChaEnvelope`] containing the 24-byte `nonce` and in-place `ciphertext`, or
/// [`VaultError::Rng`] / [`VaultError::Crypto`] (after zeroizing `buffer`) on failure.
pub fn xchacha_seal_in_place(
    subkey: &LockedKey,
    mut buffer: Vec<u8>,
    aad: &[u8],
) -> Result<XChaChaEnvelope, VaultError> {
    let mut nonce = [0u8; XCHACHA_NONCE_BYTES];
    if getrandom::fill(&mut nonce).is_err() {
        buffer.zeroize();
        return Err(VaultError::Rng);
    }
    let cipher = match XChaCha20Poly1305::new_from_slice(subkey.expose()) {
        Ok(cipher) => cipher,
        Err(_) => {
            buffer.zeroize();
            return Err(VaultError::Crypto("invalid XChaCha20-Poly1305 key length"));
        }
    };
    if cipher
        .encrypt_in_place(&XNonce::from(nonce), aad, &mut buffer)
        .is_err()
    {
        buffer.zeroize();
        return Err(VaultError::Crypto("XChaCha20-Poly1305 encryption failed"));
    }
    Ok(XChaChaEnvelope {
        nonce,
        ciphertext: buffer,
    })
}

/// Verifies `Poly1305` authentication and decrypts an [`XChaChaEnvelope`] in-place inside a newly
/// allocated `Zeroizing<Vec<u8>>`, collapsing truncated ciphertexts or tag mismatches into
/// [`VaultError::AuthenticationFailed`].
///
/// # Arguments
///
/// * `subkey` - 256-bit page-pinned [`LockedKey`] expected to open `envelope`.
/// * `envelope` - [`XChaChaEnvelope`] supplying the 24-byte `nonce` and tagged `ciphertext`.
/// * `aad` - Expected Associated Data slice.
///
/// # Returns
///
/// Returns the authenticated plaintext in `Zeroizing<Vec<u8>>`, or
/// [`VaultError::AuthenticationFailed`] if `ciphertext.len() < 16` or `Poly1305` verification fails.
pub fn xchacha_open_in_place(
    subkey: &LockedKey,
    envelope: &XChaChaEnvelope,
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    if envelope.ciphertext.len() < POLY1305_TAG_BYTES {
        return Err(VaultError::AuthenticationFailed);
    }
    let cipher = XChaCha20Poly1305::new_from_slice(subkey.expose())
        .map_err(|_| VaultError::AuthenticationFailed)?;
    let mut buffer = Zeroizing::new(envelope.ciphertext.clone());
    cipher
        .decrypt_in_place(&XNonce::from(envelope.nonce), aad, &mut *buffer)
        .map_err(|_| VaultError::AuthenticationFailed)?;
    Ok(buffer)
}

/// Zeroizes and reuses a caller-owned `Zeroizing<Vec<u8>>` `scratch` buffer to decrypt and
/// authenticate raw `XChaCha20-Poly1305` `ciphertext` in-place, scrubbing and clearing `scratch` on
/// any failure so bulk vault scans avoid per-row heap allocations.
///
/// # Arguments
///
/// * `subkey` - 256-bit page-pinned [`LockedKey`] used for decryption.
/// * `nonce` - 24-byte `XNonce` paired with `ciphertext`.
/// * `ciphertext` - Raw `XChaCha20-Poly1305` ciphertext including its 16-byte `Poly1305` tag.
/// * `aad` - Expected Associated Data slice.
/// * `scratch` - Reusable zeroizing buffer populated with authenticated plaintext on `Ok(())`.
///
/// # Returns
///
/// Returns `Ok(())` with decrypted bytes stored in `scratch`, or
/// [`VaultError::AuthenticationFailed`] (with `scratch` zeroized and cleared) on tag failure.
pub fn xchacha_open_into_scratch(
    subkey: &LockedKey,
    nonce: &[u8; XCHACHA_NONCE_BYTES],
    ciphertext: &[u8],
    aad: &[u8],
    scratch: &mut Zeroizing<Vec<u8>>,
) -> Result<(), VaultError> {
    scratch.as_mut_slice().zeroize();
    scratch.clear();
    if ciphertext.len() < POLY1305_TAG_BYTES {
        return Err(VaultError::AuthenticationFailed);
    }
    let cipher = XChaCha20Poly1305::new_from_slice(subkey.expose())
        .map_err(|_| VaultError::AuthenticationFailed)?;
    scratch.extend_from_slice(ciphertext);
    if cipher
        .decrypt_in_place(&XNonce::from(*nonce), aad, &mut **scratch)
        .is_err()
    {
        scratch.as_mut_slice().zeroize();
        scratch.clear();
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(())
}

/// Argon2id (`V0x13`) cost parameters and 128-bit per-slot random salt.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KdfParams {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
    pub salt: [u8; 16],
}

impl std::fmt::Debug for KdfParams {
    /// Formats [`KdfParams`] displaying memory, time, and parallelism costs while redacting `salt`
    /// as `"[REDACTED]"`.
    ///
    /// # Arguments
    ///
    /// * `&self` - The [`KdfParams`] being formatted.
    /// * `formatter` - Destination [`std::fmt::Formatter`].
    ///
    /// # Returns
    ///
    /// Returns [`std::fmt::Result`] indicating whether formatting succeeded.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("KdfParams")
            .field("m_cost_kib", &self.m_cost_kib)
            .field("t_cost", &self.t_cost)
            .field("p_cost", &self.p_cost)
            .field("salt", &"[REDACTED]")
            .finish()
    }
}

impl KdfParams {
    /// Generates production Argon2id parameters (`256 MiB`, `t = 3`, `p = 4`) paired with a fresh
    /// 128-bit OS-CSPRNG salt.
    ///
    /// # Arguments
    ///
    /// * None.
    ///
    /// # Returns
    ///
    /// Returns validated production [`KdfParams`], or [`VaultError::Rng`] if CSPRNG generation
    /// fails.
    pub fn new_default() -> Result<Self, VaultError> {
        Self::with_costs(DEFAULT_M_COST_KIB, DEFAULT_T_COST, DEFAULT_P_COST)
    }

    /// Generates OWASP-floor test Argon2id parameters (`19 MiB`, `t = 1`, `p = 1`) paired with a
    /// fresh 128-bit OS-CSPRNG salt for fast integration tests.
    ///
    /// # Arguments
    ///
    /// * None.
    ///
    /// # Returns
    ///
    /// Returns validated test-floor [`KdfParams`], or [`VaultError::Rng`] if CSPRNG generation
    /// fails.
    pub fn new_for_testing() -> Result<Self, VaultError> {
        Self::with_costs(MIN_TEST_M_COST_KIB, 1, 1)
    }

    /// Samples a fresh 16-byte CSPRNG salt and constructs [`KdfParams`] with explicit cost
    /// parameters after verifying [`KdfParams::validate`] bounds.
    ///
    /// # Arguments
    ///
    /// * `m_cost_kib` - Argon2id memory cost in KiB (`19,456..=1,048,576`).
    /// * `t_cost` - Argon2id pass count (`1..=16`).
    /// * `p_cost` - Argon2id lane parallelism (`1..=16`).
    ///
    /// # Returns
    ///
    /// Returns validated [`KdfParams`], [`VaultError::Rng`] on CSPRNG failure, or
    /// [`VaultError::Crypto`] if costs fall outside permitted bounds.
    pub fn with_costs(m_cost_kib: u32, t_cost: u32, p_cost: u32) -> Result<Self, VaultError> {
        let mut salt = [0u8; 16];
        getrandom::fill(&mut salt).map_err(|_| VaultError::Rng)?;
        let params = Self {
            m_cost_kib,
            t_cost,
            p_cost,
            salt,
        };
        params.validate()?;
        Ok(params)
    }

    /// Enforces pre-KDF floor, ceiling, aggregate `m_cost_kib * t_cost <= MAX_KDF_WORK_FACTOR_KIB`,
    /// and RFC 9106 `Params::new(..., Some(48))` structural bounds before allocating Argon2id RAM.
    ///
    /// # Arguments
    ///
    /// * `&self` - Candidate [`KdfParams`] to validate prior to KDF execution.
    ///
    /// # Returns
    ///
    /// Returns `Ok(())` when all bounds hold, or [`VaultError::Crypto`] if any cost parameter or
    /// aggregate work factor is out of range.
    pub fn validate(&self) -> Result<(), VaultError> {
        let work_factor = u64::from(self.m_cost_kib).saturating_mul(u64::from(self.t_cost));
        if !(MIN_TEST_M_COST_KIB..=MAX_M_COST_KIB).contains(&self.m_cost_kib)
            || !(1..=MAX_T_COST).contains(&self.t_cost)
            || !(1..=MAX_P_COST).contains(&self.p_cost)
            || work_factor > MAX_KDF_WORK_FACTOR_KIB
            || Params::new(self.m_cost_kib, self.t_cost, self.p_cost, Some(48)).is_err()
        {
            return Err(VaultError::Crypto("invalid Argon2id cost parameters"));
        }
        Ok(())
    }

    /// Encodes `m_cost_kib_le || t_cost_le || p_cost_le || salt` into a fixed 28-byte binary header
    /// stored in `vault_key_slots.kdf_params` and bound into slot Associated Data (with zero JSON
    /// metadata on disk).
    ///
    /// # Arguments
    ///
    /// * `&self` - The [`KdfParams`] to serialize into canonical binary form.
    ///
    /// # Returns
    ///
    /// Returns a 28-byte `Vec<u8>`.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(28);
        bytes.extend_from_slice(&self.m_cost_kib.to_le_bytes());
        bytes.extend_from_slice(&self.t_cost.to_le_bytes());
        bytes.extend_from_slice(&self.p_cost.to_le_bytes());
        bytes.extend_from_slice(&self.salt);
        bytes
    }

    /// Parses a 28-byte canonical binary KDF header and runs [`KdfParams::validate`] pre-KDF,
    /// collapsing malformed lengths or out-of-range cost parameters into
    /// [`VaultError::AuthenticationFailed`].
    ///
    /// # Arguments
    ///
    /// * `bytes` - Raw binary slice read from `vault_key_slots.kdf_params` or a Setup Capsule.
    ///
    /// # Returns
    ///
    /// Returns validated [`KdfParams`], or [`VaultError::AuthenticationFailed`] if `bytes.len() != 28`
    /// or cost bounds fail.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, VaultError> {
        if bytes.len() != 28 {
            return Err(VaultError::AuthenticationFailed);
        }
        let params = Self {
            m_cost_kib: u32::from_le_bytes(bytes_to_array(
                bytes.get(0..4).ok_or(VaultError::AuthenticationFailed)?,
            )?),
            t_cost: u32::from_le_bytes(bytes_to_array(
                bytes.get(4..8).ok_or(VaultError::AuthenticationFailed)?,
            )?),
            p_cost: u32::from_le_bytes(bytes_to_array(
                bytes.get(8..12).ok_or(VaultError::AuthenticationFailed)?,
            )?),
            salt: bytes_to_array(bytes.get(12..28).ok_or(VaultError::AuthenticationFailed)?)?,
        };
        params
            .validate()
            .map_err(|_| VaultError::AuthenticationFailed)?;
        Ok(params)
    }
}

/// Authenticated `AES-256-GCM` ciphertext paired with its per-message HKDF salt and nonce.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DerivedAeadEnvelope {
    #[serde(with = "array_base64")]
    pub salt: [u8; 32],
    #[serde(with = "array_base64")]
    pub nonce: [u8; 12],
    #[serde(with = "bounded_vec_base64")]
    pub ciphertext: Vec<u8>,
}

impl std::fmt::Debug for DerivedAeadEnvelope {
    /// Formats [`DerivedAeadEnvelope`] redacting `salt` and `nonce` as `"[REDACTED]"` while
    /// reporting `ciphertext_len`.
    ///
    /// # Arguments
    ///
    /// * `&self` - The [`DerivedAeadEnvelope`] being formatted.
    /// * `formatter` - Destination [`std::fmt::Formatter`].
    ///
    /// # Returns
    ///
    /// Returns [`std::fmt::Result`] indicating whether formatting succeeded.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DerivedAeadEnvelope")
            .field("salt", &"[REDACTED]")
            .field("nonce", &"[REDACTED]")
            .field("ciphertext_len", &self.ciphertext.len())
            .finish()
    }
}

/// Size-bounded Base64 serde adapter restricting record envelopes to `MAX_RECORD_CIPHERTEXT_BYTES`.
pub(crate) mod record_envelope_serde {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    use super::{DerivedAeadEnvelope, array_base64};

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct RawRecordEnvelope {
        #[serde(with = "array_base64")]
        salt: [u8; 32],
        #[serde(with = "array_base64")]
        nonce: [u8; 12],
        #[serde(with = "record_vec_base64")]
        ciphertext: Vec<u8>,
    }

    mod record_vec_base64 {
        use serde::Deserializer;

        /// Deserializes a Base64 ciphertext string capped at
        /// [`crate::envelope::MAX_RECORD_CIPHERTEXT_BYTES`] prior to heap allocation.
        ///
        /// # Arguments
        ///
        /// * `deserializer` - Active serde [`Deserializer`].
        ///
        /// # Returns
        ///
        /// Returns `Ok(Vec<u8>)` containing the decoded ciphertext, or `D::Error` if oversized or
        /// malformed Base64.
        pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
        where
            D: Deserializer<'de>,
        {
            let encoded = crate::pqc::deserialize_bounded_base64_str(
                deserializer,
                crate::envelope::MAX_RECORD_CIPHERTEXT_BYTES,
            )?;
            let mut decoded = crate::pqc::decode_base64_bounded(
                &encoded,
                crate::envelope::MAX_RECORD_CIPHERTEXT_BYTES,
            )
            .map_err(|_| serde::de::Error::custom("invalid or oversized Base64 ciphertext"))?;
            Ok(std::mem::take(&mut *decoded))
        }
    }

    /// Serializes a [`DerivedAeadEnvelope`] using its standard Base64 field representation.
    ///
    /// # Arguments
    ///
    /// * `envelope` - [`DerivedAeadEnvelope`] to serialize.
    /// * `serializer` - Active serde [`Serializer`].
    ///
    /// # Returns
    ///
    /// Returns `Ok(S::Ok)` on success, or `S::Error` on serializer failure.
    pub fn serialize<S>(envelope: &DerivedAeadEnvelope, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        envelope.serialize(serializer)
    }

    /// Deserializes a [`DerivedAeadEnvelope`] enforcing `MAX_RECORD_CIPHERTEXT_BYTES` on its
    /// `ciphertext` field.
    ///
    /// # Arguments
    ///
    /// * `deserializer` - Active serde [`Deserializer`].
    ///
    /// # Returns
    ///
    /// Returns `Ok(DerivedAeadEnvelope)` when valid and within record bounds, or `D::Error`
    /// otherwise.
    pub fn deserialize<'de, D>(deserializer: D) -> Result<DerivedAeadEnvelope, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = RawRecordEnvelope::deserialize(deserializer)?;
        Ok(DerivedAeadEnvelope {
            salt: raw.salt,
            nonce: raw.nonce,
            ciphertext: raw.ciphertext,
        })
    }
}

mod array_base64 {
    use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
    use serde::{Deserializer, Serializer};

    /// Serializes a fixed-size `[u8; N]` byte array (salt or nonce) as an unpadded Base64 string.
    ///
    /// # Arguments
    ///
    /// * `bytes` - Fixed-length `[u8; N]` array to encode.
    /// * `serializer` - Active serde [`Serializer`].
    ///
    /// # Returns
    ///
    /// Returns `Ok(S::Ok)` on success, or `S::Error` on serializer failure.
    pub fn serialize<S, const N: usize>(bytes: &[u8; N], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&STANDARD_NO_PAD.encode(bytes))
    }

    /// Deserializes a size-bounded Base64 string into an exact `[u8; N]` byte array.
    ///
    /// # Arguments
    ///
    /// * `deserializer` - Active serde [`Deserializer`].
    ///
    /// # Returns
    ///
    /// Returns `Ok([u8; N])` when Base64 decoding produces `N` bytes, or `D::Error` otherwise.
    pub fn deserialize<'de, D, const N: usize>(deserializer: D) -> Result<[u8; N], D::Error>
    where
        D: Deserializer<'de>,
    {
        let encoded = crate::pqc::deserialize_bounded_base64_str(deserializer, N)?;
        let decoded = crate::pqc::decode_base64_bounded(&encoded, N)
            .map_err(|_| serde::de::Error::custom("invalid Base64 value"))?;
        <[u8; N]>::try_from(decoded.as_slice()).map_err(serde::de::Error::custom)
    }
}

mod bounded_vec_base64 {
    use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
    use serde::{Deserializer, Serializer};

    /// Serializes a `Vec<u8>` ciphertext buffer as an unpadded Base64 string.
    ///
    /// # Arguments
    ///
    /// * `bytes` - Ciphertext byte vector to encode.
    /// * `serializer` - Active serde [`Serializer`].
    ///
    /// # Returns
    ///
    /// Returns `Ok(S::Ok)` on success, or `S::Error` on serializer failure.
    pub fn serialize<S>(bytes: &Vec<u8>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&STANDARD_NO_PAD.encode(bytes))
    }

    /// Deserializes a Base64 ciphertext string capped at
    /// [`crate::sync::MAX_SYNC_BUNDLE_CIPHERTEXT_BYTES`] prior to allocation.
    ///
    /// # Arguments
    ///
    /// * `deserializer` - Active serde [`Deserializer`].
    ///
    /// # Returns
    ///
    /// Returns `Ok(Vec<u8>)` when valid and within sync-bundle bounds, or `D::Error` otherwise.
    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let encoded = crate::pqc::deserialize_bounded_base64_str(
            deserializer,
            crate::sync::MAX_SYNC_BUNDLE_CIPHERTEXT_BYTES,
        )?;
        let mut decoded = crate::pqc::decode_base64_bounded(
            &encoded,
            crate::sync::MAX_SYNC_BUNDLE_CIPHERTEXT_BYTES,
        )
        .map_err(|_| serde::de::Error::custom("invalid or oversized Base64 value"))?;
        Ok(std::mem::take(&mut *decoded))
    }
}

/// Derives a single-use 256-bit `AES-256-GCM` key from `parent_key` and per-message `salt` via
/// `HKDF-SHA384` under `domain_info` inside a `Zeroizing<[u8; 32]>`.
///
/// # Arguments
///
/// * `parent_key` - 32-byte parent key (`DEK`, `KEK`, or hybrid shared key).
/// * `salt` - Per-envelope 32-byte random HKDF salt.
/// * `domain_info` - `coyote:v1:cnsa2:*` HKDF `info` label isolating subkey usage.
///
/// # Returns
///
/// Returns `Ok(Zeroizing<[u8; 32]>)` containing the derived 256-bit AES key, or
/// [`VaultError::Crypto`] if HKDF expansion fails.
fn derive_aead_subkey(
    parent_key: &[u8; 32],
    salt: &[u8; 32],
    domain_info: &[u8],
) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    let hkdf = Hkdf::<Sha384>::new(Some(salt), parent_key);
    let mut subkey = Zeroizing::new([0u8; 32]);
    hkdf.expand(domain_info, subkey.as_mut_slice())
        .map_err(|_| VaultError::Crypto("HKDF-SHA384 expansion failed"))?;
    Ok(subkey)
}

/// Concatenates `caller_aad || salt || nonce` so `AES-256-GCM` authenticates the envelope's HKDF
/// salt and GCM nonce alongside the caller's contextual Associated Data.
///
/// # Arguments
///
/// * `caller_aad` - Domain-separated caller Associated Data slice.
/// * `salt` - 32-byte HKDF salt stored in [`DerivedAeadEnvelope::salt`].
/// * `nonce` - 12-byte GCM nonce stored in [`DerivedAeadEnvelope::nonce`].
///
/// # Returns
///
/// Returns the combined `Vec<u8>` Associated Data buffer (`caller_aad.len() + 44` bytes).
fn authenticated_data(caller_aad: &[u8], salt: &[u8; 32], nonce: &[u8; 12]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(caller_aad.len().saturating_add(44));
    aad.extend_from_slice(caller_aad);
    aad.extend_from_slice(salt);
    aad.extend_from_slice(nonce);
    aad
}

/// Encrypts `plaintext` under a fresh single-use `HKDF-SHA384` subkey derived from `parent_key`
/// with a fresh 32-byte CSPRNG salt and 12-byte nonce, binding `caller_aad || salt || nonce` into
/// `AES-256-GCM` Associated Data.
///
/// # Arguments
///
/// * `parent_key` - 32-byte parent symmetric key (`[u8; 32]`).
/// * `domain_info` - `coyote:v1:cnsa2:*` HKDF `info` domain-separation label.
/// * `plaintext` - Secret payload bytes to encrypt.
/// * `caller_aad` - Contextual Associated Data bound to the ciphertext.
///
/// # Returns
///
/// Returns [`DerivedAeadEnvelope`] containing `salt`, `nonce`, and authenticated `ciphertext`, or
/// [`VaultError::Rng`] / [`VaultError::Crypto`] on entropy or encryption failure.
pub fn aead_seal_with_subkey(
    parent_key: &[u8; 32],
    domain_info: &[u8],
    plaintext: &[u8],
    caller_aad: &[u8],
) -> Result<DerivedAeadEnvelope, VaultError> {
    aead_seal_with_subkey_internal(parent_key, domain_info, plaintext, caller_aad)
}

/// Internal implementation backing [`aead_seal_with_subkey`]: samples CSPRNG `salt` and `nonce`,
/// derives the single-use `HKDF-SHA384` subkey, and seals `plaintext` with `AES-256-GCM`.
///
/// # Arguments
///
/// * `parent_key` - 32-byte parent symmetric key (`[u8; 32]`).
/// * `domain_info` - `coyote:v1:cnsa2:*` HKDF `info` domain-separation label.
/// * `plaintext` - Secret payload bytes to encrypt.
/// * `caller_aad` - Contextual Associated Data bound to the ciphertext.
///
/// # Returns
///
/// Returns [`DerivedAeadEnvelope`], or [`VaultError::Rng`] / [`VaultError::Crypto`] on failure.
fn aead_seal_with_subkey_internal(
    parent_key: &[u8; 32],
    domain_info: &[u8],
    plaintext: &[u8],
    caller_aad: &[u8],
) -> Result<DerivedAeadEnvelope, VaultError> {
    let mut salt = [0u8; 32];
    getrandom::fill(&mut salt).map_err(|_| VaultError::Rng)?;
    let mut nonce = [0u8; 12];
    getrandom::fill(&mut nonce).map_err(|_| VaultError::Rng)?;

    let subkey = derive_aead_subkey(parent_key, &salt, domain_info)?;
    let cipher = Aes256Gcm::new_from_slice(subkey.as_slice())
        .map_err(|_| VaultError::Crypto("invalid AES-256-GCM key length"))?;
    let aad = authenticated_data(caller_aad, &salt, &nonce);
    let ciphertext = cipher
        .encrypt(
            &Nonce::from(nonce),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| VaultError::Crypto("AES-256-GCM encryption failed"))?;

    Ok(DerivedAeadEnvelope {
        salt,
        nonce,
        ciphertext,
    })
}

/// Re-derives the single-use `HKDF-SHA384` subkey from `parent_key` and `envelope.salt`,
/// authenticates `caller_aad || envelope.salt || envelope.nonce` under `AES-256-GCM`, and decrypts
/// `envelope.ciphertext` into a `Zeroizing<Vec<u8>>`.
///
/// # Arguments
///
/// * `parent_key` - 32-byte parent symmetric key (`[u8; 32]`).
/// * `domain_info` - Expected `coyote:v1:cnsa2:*` HKDF `info` label.
/// * `envelope` - [`DerivedAeadEnvelope`] to authenticate and decrypt.
/// * `caller_aad` - Expected contextual Associated Data slice.
///
/// # Returns
///
/// Returns the authenticated plaintext in `Zeroizing<Vec<u8>>`, or
/// [`VaultError::AuthenticationFailed`] on any key, AAD, or GCM tag mismatch.
pub fn aead_open_with_subkey(
    parent_key: &[u8; 32],
    domain_info: &[u8],
    envelope: &DerivedAeadEnvelope,
    caller_aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let subkey = derive_aead_subkey(parent_key, &envelope.salt, domain_info)
        .map_err(|_| VaultError::AuthenticationFailed)?;
    let cipher = Aes256Gcm::new_from_slice(subkey.as_slice())
        .map_err(|_| VaultError::AuthenticationFailed)?;
    let aad = authenticated_data(caller_aad, &envelope.salt, &envelope.nonce);
    let plaintext = cipher
        .decrypt(
            &Nonce::from(envelope.nonce),
            Payload {
                msg: &envelope.ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| VaultError::AuthenticationFailed)?;
    Ok(Zeroizing::new(plaintext))
}

/// Encrypts caller-owned `buffer` in place under a fresh single-use `HKDF-SHA384` subkey derived
/// from `parent_key` with a fresh 32-byte CSPRNG salt and 12-byte GCM nonce, binding
/// `caller_aad || salt || nonce` into `AES-256-GCM` Associated Data and scrubbing `buffer` on error.
///
/// # Arguments
///
/// * `parent_key` - 32-byte parent symmetric key (`[u8; 32]`).
/// * `domain_info` - `coyote:v1:cnsa2:*` HKDF `info` domain-separation label.
/// * `buffer` - Owned plaintext `Vec<u8>` encrypted in place (`+16`-byte GCM tag appended).
/// * `caller_aad` - Contextual Associated Data bound to the ciphertext.
///
/// # Returns
///
/// Returns [`DerivedAeadEnvelope`] owning the in-place sealed `ciphertext`, or
/// [`VaultError::Rng`] / [`VaultError::Crypto`] after zeroizing `buffer` on failure.
pub fn aead_seal_owned_with_subkey(
    parent_key: &[u8; 32],
    domain_info: &[u8],
    mut buffer: Vec<u8>,
    caller_aad: &[u8],
) -> Result<DerivedAeadEnvelope, VaultError> {
    let mut salt = [0u8; 32];
    if getrandom::fill(&mut salt).is_err() {
        buffer.as_mut_slice().zeroize();
        buffer.clear();
        return Err(VaultError::Rng);
    }
    let mut nonce = [0u8; 12];
    if getrandom::fill(&mut nonce).is_err() {
        buffer.as_mut_slice().zeroize();
        buffer.clear();
        return Err(VaultError::Rng);
    }
    let subkey = match derive_aead_subkey(parent_key, &salt, domain_info) {
        Ok(subkey) => subkey,
        Err(err) => {
            buffer.as_mut_slice().zeroize();
            buffer.clear();
            return Err(err);
        }
    };
    let Ok(cipher) = Aes256Gcm::new_from_slice(subkey.as_slice()) else {
        buffer.as_mut_slice().zeroize();
        buffer.clear();
        return Err(VaultError::Crypto("invalid AES-256-GCM key length"));
    };
    if buffer.try_reserve(16).is_err() {
        buffer.as_mut_slice().zeroize();
        buffer.clear();
        return Err(VaultError::Crypto("AES-256-GCM buffer allocation failed"));
    }
    let aad = authenticated_data(caller_aad, &salt, &nonce);
    if cipher
        .encrypt_in_place(&Nonce::from(nonce), &aad, &mut buffer)
        .is_err()
    {
        buffer.as_mut_slice().zeroize();
        buffer.clear();
        return Err(VaultError::Crypto("AES-256-GCM encryption failed"));
    }
    Ok(DerivedAeadEnvelope {
        salt,
        nonce,
        ciphertext: buffer,
    })
}

/// Re-derives the single-use `HKDF-SHA384` subkey from `parent_key` and `envelope.salt`, copies
/// `envelope.ciphertext` into a single `Zeroizing<Vec<u8>>`, and authenticates + decrypts it in
/// place under `AES-256-GCM` without allocating a second multi-megabyte plaintext buffer.
///
/// # Arguments
///
/// * `parent_key` - 32-byte parent symmetric key (`[u8; 32]`).
/// * `domain_info` - Expected `coyote:v1:cnsa2:*` HKDF `info` label.
/// * `envelope` - [`DerivedAeadEnvelope`] to authenticate and decrypt in place.
/// * `caller_aad` - Expected contextual Associated Data slice.
///
/// # Returns
///
/// Returns the authenticated plaintext in `Zeroizing<Vec<u8>>`, or
/// [`VaultError::AuthenticationFailed`] (automatically scrubbing the buffer) on any mismatch.
pub fn aead_open_in_place_with_subkey(
    parent_key: &[u8; 32],
    domain_info: &[u8],
    envelope: &DerivedAeadEnvelope,
    caller_aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let subkey = derive_aead_subkey(parent_key, &envelope.salt, domain_info)
        .map_err(|_| VaultError::AuthenticationFailed)?;
    let cipher = Aes256Gcm::new_from_slice(subkey.as_slice())
        .map_err(|_| VaultError::AuthenticationFailed)?;
    let aad = authenticated_data(caller_aad, &envelope.salt, &envelope.nonce);
    let mut buffer = Zeroizing::new(envelope.ciphertext.clone());
    cipher
        .decrypt_in_place(&Nonce::from(envelope.nonce), &aad, &mut *buffer)
        .map_err(|_| VaultError::AuthenticationFailed)?;
    Ok(buffer)
}

/// Builds the domain-separated AAD (`coyote:v1:cnsa2:identity-seed-aad:`) for wrapping the 96-byte
/// hybrid identity seed in `vault_header`, binding `version`, `cipher_suite`, and the 32-byte
/// `BLAKE3` `dek_commitment`.
///
/// # Arguments
///
/// * `version` - Vault SQLite schema format version.
/// * `cipher_suite` - Header cipher-suite identifier ([`CIPHER_SUITE_XCHACHA20_POLY1305`]).
/// * `dek_commitment` - 32-byte `BLAKE3` `"coyote.v2.key-commit"` commitment to `DEK`.
///
/// # Returns
///
/// Returns the assembled `Vec<u8>` Associated Data buffer.
pub fn identity_seed_aad(version: u32, cipher_suite: u8, dek_commitment: &[u8; 32]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(IDENTITY_SEED_AAD_PREFIX.len() + 4 + 1 + 32);
    aad.extend_from_slice(IDENTITY_SEED_AAD_PREFIX);
    aad.extend_from_slice(&version.to_le_bytes());
    aad.push(cipher_suite);
    aad.extend_from_slice(dek_commitment);
    aad
}

/// Computes the 48-byte `SHA-384` commitment (`coyote:v1:cnsa2:identity-envelope:`) over
/// `vault_header`'s format version, cipher suite, `dek_commitment`, and `wrapped_identity`
/// envelope.
///
/// Every unlock slot, manifest, and local distress verifier binds this commitment into its AAD or
/// HKDF context so cross-vault row swaps or header cipher downgrades fail deterministically.
///
/// # Arguments
///
/// * `version` - Vault SQLite schema format version.
/// * `cipher_suite` - Header cipher-suite identifier byte.
/// * `dek_commitment` - 32-byte `BLAKE3` key commitment to `DEK`.
/// * `wrapped_identity` - [`DerivedAeadEnvelope`] holding the encrypted 96-byte hybrid seed.
///
/// # Returns
///
/// Returns the 48-byte `SHA-384` identity commitment `[u8; 48]`.
pub fn identity_envelope_commitment(
    version: u32,
    cipher_suite: u8,
    dek_commitment: &[u8; 32],
    wrapped_identity: &DerivedAeadEnvelope,
) -> [u8; 48] {
    let mut hasher = Sha384::new();
    hasher.update(b"coyote:v1:cnsa2:identity-envelope:");
    hasher.update(version.to_le_bytes());
    hasher.update([cipher_suite]);
    hasher.update(dek_commitment);
    hasher.update(wrapped_identity.salt);
    hasher.update(wrapped_identity.nonce);
    hasher.update((wrapped_identity.ciphertext.len() as u64).to_le_bytes());
    hasher.update(&wrapped_identity.ciphertext);
    let mut output = [0u8; 48];
    output.copy_from_slice(&hasher.finalize());
    output
}

/// Encrypts the 96-byte `X25519 + ML-KEM-1024` [`LockedHybridSeed`] under the local `DEK` using a
/// single-use `HKDF-SHA384` + `AES-256-GCM` subkey (`coyote:v1:cnsa2:identity-wrap-subkey`) and
/// [`identity_seed_aad`].
///
/// # Arguments
///
/// * `dek` - Vault Data Encryption Key ([`LockedKey`]).
/// * `hybrid_seed` - 96-byte page-pinned [`LockedHybridSeed`] to wrap for `vault_header`.
/// * `version` - Vault schema format version bound into AAD.
/// * `cipher_suite` - Vault record cipher-suite byte bound into AAD.
/// * `dek_commitment` - 32-byte `BLAKE3` commitment to `dek` bound into AAD.
///
/// # Returns
///
/// Returns [`DerivedAeadEnvelope`] containing the 112-byte (`96 + 16`) ciphertext, or
/// [`VaultError::Rng`] / [`VaultError::Crypto`] on failure.
pub fn wrap_hybrid_seed(
    dek: &LockedKey,
    hybrid_seed: &LockedHybridSeed,
    version: u32,
    cipher_suite: u8,
    dek_commitment: &[u8; 32],
) -> Result<DerivedAeadEnvelope, VaultError> {
    aead_seal_with_subkey(
        dek.expose(),
        IDENTITY_WRAP_INFO,
        hybrid_seed.expose(),
        &identity_seed_aad(version, cipher_suite, dek_commitment),
    )
}

/// Enforces exact `112`-byte (`96 + 16`) ciphertext length pre-AEAD, authenticates and decrypts
/// `vault_header`'s wrapped hybrid seed under `dek` and [`identity_seed_aad`], and pins the
/// 96-byte seed directly into a 64 KiB [`LockedHybridSeed`].
///
/// # Arguments
///
/// * `dek` - Unlocked vault Data Encryption Key ([`LockedKey`]).
/// * `envelope` - Wrapped hybrid identity [`DerivedAeadEnvelope`] from `vault_header`.
/// * `version` - Vault schema format version bound into AAD.
/// * `cipher_suite` - Vault record cipher-suite byte bound into AAD.
/// * `dek_commitment` - 32-byte `BLAKE3` commitment to `dek` bound into AAD.
///
/// # Returns
///
/// Returns the pinned [`LockedHybridSeed`], or [`VaultError::AuthenticationFailed`] /
/// [`VaultError::MemoryLock`] on length, tag, or page-lock failure.
pub fn unwrap_hybrid_seed(
    dek: &LockedKey,
    envelope: &DerivedAeadEnvelope,
    version: u32,
    cipher_suite: u8,
    dek_commitment: &[u8; 32],
) -> Result<LockedHybridSeed, VaultError> {
    if envelope.ciphertext.len() != 96 + 16 {
        return Err(VaultError::AuthenticationFailed);
    }
    let plaintext = aead_open_with_subkey(
        dek.expose(),
        IDENTITY_WRAP_INFO,
        envelope,
        &identity_seed_aad(version, cipher_suite, dek_commitment),
    )?;
    if plaintext.len() != 96 {
        return Err(VaultError::AuthenticationFailed);
    }
    let mut seed = Zeroizing::new([0u8; 96]);
    seed.as_mut_slice().copy_from_slice(&plaintext);
    LockedHybridSeed::from_mut_array(&mut seed)
}

/// Converts a borrowed byte slice into a fixed-length `[u8; N]` array, mapping length mismatches
/// to [`VaultError::AuthenticationFailed`].
///
/// # Arguments
///
/// * `bytes` - Borrowed byte slice expected to have exact length `N`.
///
/// # Returns
///
/// Returns `Ok([u8; N])` when `bytes.len() == N`, or [`VaultError::AuthenticationFailed`]
/// otherwise.
pub(crate) fn bytes_to_array<const N: usize>(bytes: &[u8]) -> Result<[u8; N], VaultError> {
    <[u8; N]>::try_from(bytes).map_err(|_| VaultError::AuthenticationFailed)
}

/// Combines `factor_mask`, the mandatory 32-byte `.key` factor (`FACTOR_KEYFILE`), and an optional
/// 32-byte additive YubiKey factor (`FACTOR_YUBIKEY`) via `HKDF-SHA384` salted with `salt`
/// (`coyote:v1:cnsa2:composite-pepper`) into a 32-byte page-locked Argon2id secret pepper.
///
/// # Arguments
///
/// * `salt` - 16-byte per-slot Argon2id salt from [`KdfParams::salt`].
/// * `keyfile_factor` - Mandatory 32-byte page-locked Device Key factor ([`LockedKey`]).
/// * `yubikey_factor` - Optional additive 32-byte page-locked hardware factor ([`LockedKey`]).
///
/// # Returns
///
/// Returns `(factor_mask, composite_pepper)` with `factor_mask` always setting [`FACTOR_KEYFILE`],
/// or [`VaultError::Crypto`] / [`VaultError::MemoryLock`] on failure.
pub fn derive_composite_pepper(
    salt: &[u8; 16],
    keyfile_factor: &LockedKey,
    yubikey_factor: Option<&LockedKey>,
) -> Result<(u8, LockedKey), VaultError> {
    let mut factor_mask = FACTOR_KEYFILE;
    let mut ikm = Zeroizing::new(Vec::with_capacity(65));
    ikm.push(factor_mask);
    ikm.extend_from_slice(keyfile_factor.expose());
    if let Some(yubikey) = yubikey_factor {
        factor_mask |= FACTOR_YUBIKEY;
        if let Some(first) = ikm.first_mut() {
            *first = factor_mask;
        }
        ikm.extend_from_slice(yubikey.expose());
    }
    let hkdf = Hkdf::<Sha384>::new(Some(salt), &ikm);
    let mut pepper = Zeroizing::new([0u8; 32]);
    hkdf.expand(b"coyote:v1:cnsa2:composite-pepper", pepper.as_mut_slice())
        .map_err(|_| VaultError::Crypto("HKDF-SHA384 expansion failed"))?;
    Ok((factor_mask, LockedKey::from_mut_array(&mut pepper)?))
}

/// Records an Argon2id evaluation for test telemetry and runs `argon2` over `(password, salt)`
/// inside a caller-managed `Zeroizing<Vec<argon2::Block>>` arena so all `1 KiB` working memory
/// blocks are deterministically zeroed before returning to the heap allocator.
///
/// # Arguments
///
/// * `argon2` - Configured `Argon2` (`V0x13`, `Argon2id`) instance (optionally secret-keyed).
/// * `password` - Raw UTF-8 Master Password or Distress PIN bytes.
/// * `salt` - 16-byte KDF salt.
/// * `out` - Mutable destination slice (such as a 48-byte `Zeroizing` MUK buffer) receiving the
///   derived output.
///
/// # Returns
///
/// Returns `Ok(())` after filling `out` and scrubbing all Argon2id memory blocks, or
/// [`VaultError::Crypto`] if Argon2id derivation fails.
pub(crate) fn argon2_hash_into_zeroized(
    argon2: &Argon2<'_>,
    password: &[u8],
    salt: &[u8; 16],
    out: &mut [u8],
) -> Result<(), VaultError> {
    crate::failpoints::record_argon2_evaluation();
    let block_count = argon2.params().block_count();
    let mut blocks = Zeroizing::new(vec![argon2::Block::default(); block_count]);
    argon2
        .hash_password_into_with_memory(password, salt, out, blocks.as_mut_slice())
        .map_err(|_| VaultError::Crypto("Argon2id derivation failed"))
}

/// Validates password length (`1..=1 MiB`) and `params`, runs `Argon2id` (`V0x13`, 48-byte MUK)
/// keyed with `composite_pepper` in RFC 9106's secret slot using zeroized working memory, and
/// expands a 32-byte slot `KEK` via `HKDF-SHA384` (`coyote:v1:cnsa2:slot-kek`) into a [`LockedKey`].
///
/// # Arguments
///
/// * `master_password` - User Master Password wrapped in [`SecretString`].
/// * `composite_pepper` - 32-byte page-locked [`LockedKey`] from [`derive_composite_pepper`].
/// * `params` - Pre-validated [`KdfParams`] governing memory, time, parallelism, and salt.
///
/// # Returns
///
/// Returns the 32-byte page-pinned slot `KEK` ([`LockedKey`]), or [`VaultError::Crypto`] /
/// [`VaultError::MemoryLock`] on validation, KDF, or page-lock failure.
pub fn derive_slot_kek(
    master_password: &SecretString,
    composite_pepper: &LockedKey,
    params: &KdfParams,
) -> Result<LockedKey, VaultError> {
    let password_bytes = master_password.expose_secret().as_bytes();
    if password_bytes.is_empty() || password_bytes.len() > MAX_MASTER_PASSWORD_BYTES {
        return Err(VaultError::Crypto("invalid master password length"));
    }
    params.validate()?;
    let argon_params = Params::new(params.m_cost_kib, params.t_cost, params.p_cost, Some(48))
        .map_err(|_| VaultError::Crypto("invalid Argon2id parameters"))?;
    let argon2 = Argon2::new_with_secret(
        composite_pepper.expose(),
        Algorithm::Argon2id,
        Version::V0x13,
        argon_params,
    )
    .map_err(|_| VaultError::Crypto("invalid Argon2id secret configuration"))?;
    let mut muk = Zeroizing::new([0u8; 48]);
    argon2_hash_into_zeroized(&argon2, password_bytes, &params.salt, muk.as_mut_slice())?;
    let hkdf = Hkdf::<Sha384>::new(Some(&params.salt), muk.as_slice());
    let mut kek = Zeroizing::new([0u8; 32]);
    hkdf.expand(b"coyote:v1:cnsa2:slot-kek", kek.as_mut_slice())
        .map_err(|_| VaultError::Crypto("HKDF-SHA384 expansion failed"))?;
    LockedKey::from_mut_array(&mut kek)
}

/// Metadata bound into a key slot's `AES-256-GCM` Associated Data when wrapping the local `DEK`.
pub struct SlotBinding<'a> {
    pub version: u32,
    pub slot_id: &'a Uuid,
    pub factor_mask: u8,
    pub params: &'a KdfParams,
    pub yubikey: Option<(&'a YubiKeyConfig, &'a [u8; 32])>,
    pub identity_commitment: &'a [u8; 48],
}

/// Constructs canonical Associated Data (`coyote:v1:cnsa2:slot-dek-aad:`) for a `vault_key_slots`
/// row, binding `version`, `slot_id`, `factor_mask`, canonical 28-byte `params`, optional YubiKey
/// challenge/config, and `identity_commitment` while rejecting any slot lacking [`FACTOR_KEYFILE`].
///
/// # Arguments
///
/// * `binding` - [`SlotBinding`] referencing all public/header columns bound to this unlock slot.
///
/// # Returns
///
/// Returns the canonical Associated Data `Vec<u8>`, or [`VaultError::AuthenticationFailed`] /
/// [`VaultError::HardwareKey`] if [`FACTOR_KEYFILE`] is missing, unknown bits are set, or YubiKey
/// presence mismatches [`FACTOR_YUBIKEY`].
pub fn slot_dek_aad(binding: &SlotBinding<'_>) -> Result<Vec<u8>, VaultError> {
    if binding.factor_mask & FACTOR_KEYFILE == 0
        || binding.factor_mask & !(FACTOR_KEYFILE | FACTOR_YUBIKEY) != 0
    {
        return Err(VaultError::AuthenticationFailed);
    }
    if (binding.factor_mask & FACTOR_YUBIKEY != 0) != binding.yubikey.is_some() {
        return Err(VaultError::AuthenticationFailed);
    }
    let mut aad = Vec::new();
    aad.extend_from_slice(b"coyote:v1:cnsa2:slot-dek-aad:");
    aad.extend_from_slice(&binding.version.to_le_bytes());
    aad.extend_from_slice(binding.slot_id.as_bytes());
    aad.push(binding.factor_mask);
    aad.extend_from_slice(&binding.params.canonical_bytes());
    if let Some((config, challenge)) = binding.yubikey {
        config.validate()?;
        aad.push(1);
        aad.extend_from_slice(challenge);
        let canonical = config.canonical_bytes();
        aad.extend_from_slice(&(canonical.len() as u32).to_le_bytes());
        aad.extend_from_slice(&canonical);
    } else {
        aad.push(0);
    }
    aad.extend_from_slice(binding.identity_commitment);
    Ok(aad)
}

/// Wraps the 32-byte local `DEK` under a slot's `KEK` using a single-use `HKDF-SHA384` +
/// `AES-256-GCM` subkey (`coyote:v1:cnsa2:slot-dek-wrap-subkey`) and full [`SlotBinding`] AAD.
///
/// # Arguments
///
/// * `kek` - Derived 32-byte slot Key Encryption Key ([`LockedKey`]).
/// * `dek` - 32-byte vault Data Encryption Key ([`LockedKey`]) to wrap.
/// * `binding` - [`SlotBinding`] columns authenticated in `AES-256-GCM` Associated Data.
///
/// # Returns
///
/// Returns [`DerivedAeadEnvelope`] containing the 48-byte (`32 + 16`) wrapped `DEK`, or a
/// [`VaultError`] if [`slot_dek_aad`], CSPRNG generation, or AEAD sealing fails.
pub fn wrap_slot_dek(
    kek: &LockedKey,
    dek: &LockedKey,
    binding: &SlotBinding<'_>,
) -> Result<DerivedAeadEnvelope, VaultError> {
    let aad = slot_dek_aad(binding)?;
    aead_seal_with_subkey(
        kek.expose(),
        b"coyote:v1:cnsa2:slot-dek-wrap-subkey",
        dek.expose(),
        &aad,
    )
}

/// Enforces exact `48`-byte (`32 + 16`) ciphertext length pre-AEAD, authenticates [`SlotBinding`]
/// AAD under `kek`, and unwraps the 32-byte local `DEK` directly into a page-pinned [`LockedKey`].
///
/// # Arguments
///
/// * `kek` - Candidate 32-byte slot Key Encryption Key ([`LockedKey`]).
/// * `envelope` - Wrapped `DEK` [`DerivedAeadEnvelope`] from `vault_key_slots`.
/// * `binding` - [`SlotBinding`] columns expected by this unlock slot.
///
/// # Returns
///
/// Returns the unlocked 32-byte page-pinned `DEK` ([`LockedKey`]), or
/// [`VaultError::AuthenticationFailed`] / [`VaultError::MemoryLock`] on wrong password/factors,
/// tampered slot columns, or page-lock failure.
pub fn unwrap_slot_dek(
    kek: &LockedKey,
    envelope: &DerivedAeadEnvelope,
    binding: &SlotBinding<'_>,
) -> Result<LockedKey, VaultError> {
    if envelope.ciphertext.len() != 32 + 16 {
        return Err(VaultError::AuthenticationFailed);
    }
    let aad = slot_dek_aad(binding)?;
    let plaintext = aead_open_with_subkey(
        kek.expose(),
        b"coyote:v1:cnsa2:slot-dek-wrap-subkey",
        envelope,
        &aad,
    )?;
    if plaintext.len() != 32 {
        return Err(VaultError::AuthenticationFailed);
    }
    let mut dek = Zeroizing::new([0u8; 32]);
    dek.copy_from_slice(&plaintext);
    LockedKey::from_mut_array(&mut dek)
}

/// Encrypted per-slot human label and creation timestamp stored exclusively inside [`SlotsManifest`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct SlotMetadata {
    #[zeroize(skip)]
    pub slot_id: Uuid,
    pub label: String,
    pub created_at_unix: i64,
}

impl std::fmt::Debug for SlotMetadata {
    /// Formats [`SlotMetadata`] preserving `slot_id` while redacting `label` and `created_at_unix`
    /// as `"[REDACTED]"`.
    ///
    /// # Arguments
    ///
    /// * `&self` - The [`SlotMetadata`] being formatted.
    /// * `formatter` - Destination [`std::fmt::Formatter`].
    ///
    /// # Returns
    ///
    /// Returns [`std::fmt::Result`] indicating whether formatting succeeded.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SlotMetadata")
            .field("slot_id", &self.slot_id)
            .field("label", &"[REDACTED]")
            .field("created_at_unix", &"[REDACTED]")
            .finish()
    }
}

/// `DEK`-encrypted `O(1)` structural and count index persisted inside [`SlotsManifest`].
///
/// Tracks aggregate item counts, HLC floors, decoy chaff rows, and folder/file topology without
/// storing per-item entries for personal `RecordKind::Real` items (`~1.7 KiB` at 50,000+ items).
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultRuntimeIndex {
    pub non_chaff_rows: u32,
    pub total_real_items: u32,
    pub active_real_items: u32,
    pub max_personal_hlc: crate::sync::HlcTimestamp,
    #[serde(default)]
    pub folder_hlc_floors: std::collections::BTreeMap<Uuid, crate::sync::HlcTimestamp>,
    pub chaff_entries_base64: String,
    #[serde(default)]
    pub shared_folder_ids_base64: String,
    #[serde(default)]
    pub personal_folder_ids_base64: String,
    #[serde(default)]
    pub file_parents_base64: String,
    #[serde(default)]
    pub shared_folder_members_base64: std::collections::BTreeMap<Uuid, String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub personal_folder_members_base64: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub unresolved_personal_folder_members_base64: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub trashed_record_ids_base64: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub guardian_pass_ids_base64: String,
}

impl Zeroize for VaultRuntimeIndex {
    /// Scrubs all item counts, HLC watermarks, `BTreeMap` folder HLC floors, and packed Base64
    /// chaff/folder/attachment/trash topology strings in [`VaultRuntimeIndex`].
    ///
    /// # Arguments
    ///
    /// * `&mut self` - Mutable [`VaultRuntimeIndex`] to zeroize in place.
    ///
    /// # Returns
    ///
    /// Returns `()` after overwriting all scalar, string, and map values.
    fn zeroize(&mut self) {
        self.non_chaff_rows.zeroize();
        self.total_real_items.zeroize();
        self.active_real_items.zeroize();
        self.max_personal_hlc.zeroize();
        for (_, mut floor) in std::mem::take(&mut self.folder_hlc_floors) {
            floor.zeroize();
        }
        self.chaff_entries_base64.zeroize();
        self.shared_folder_ids_base64.zeroize();
        self.personal_folder_ids_base64.zeroize();
        self.file_parents_base64.zeroize();
        for (_, mut members) in std::mem::take(&mut self.shared_folder_members_base64) {
            members.zeroize();
        }
        self.personal_folder_members_base64.zeroize();
        self.unresolved_personal_folder_members_base64.zeroize();
        self.trashed_record_ids_base64.zeroize();
        self.guardian_pass_ids_base64.zeroize();
    }
}

impl ZeroizeOnDrop for VaultRuntimeIndex {}

impl Drop for VaultRuntimeIndex {
    /// Automatically invokes [`Zeroize::zeroize`] when a [`VaultRuntimeIndex`] is dropped so
    /// decrypted vault topology and item counts do not linger on the heap after locking.
    ///
    /// # Arguments
    ///
    /// * `&mut self` - The [`VaultRuntimeIndex`] being dropped.
    ///
    /// # Returns
    ///
    /// Returns `()`.
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// `DEK`-encrypted manifest stored in `vault_header.wrapped_slots_manifest` (512-byte padded).
///
/// Binds every active `vault_key_slots` row via `all_slots_sha384`, holds the immutable 32-byte
/// `CYQ1` `recovery_seed`, and persists the vault's mandatory [`crate::sync::CloudSyncState`].
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct SlotsManifest {
    pub version: u32,
    pub recovery_seed: [u8; 32],
    pub slots: Vec<SlotMetadata>,
    pub sync_state: Box<crate::sync::CloudSyncState>,
    pub security_state: crate::lookout::VaultSecurityState,
    pub runtime_index: VaultRuntimeIndex,
}

impl std::fmt::Debug for SlotsManifest {
    /// Formats [`SlotsManifest`] exposing only `version` and `slot_count` while omitting
    /// `recovery_seed`, slot labels, sync keys, security posture, and runtime topology.
    ///
    /// # Arguments
    ///
    /// * `&self` - The [`SlotsManifest`] being formatted.
    /// * `formatter` - Destination [`std::fmt::Formatter`].
    ///
    /// # Returns
    ///
    /// Returns [`std::fmt::Result`] indicating whether formatting succeeded.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SlotsManifest")
            .field("version", &self.version)
            .field("slot_count", &self.slots.len())
            .finish()
    }
}

/// Builds the `AES-256-GCM` Associated Data (`coyote:v1:cnsa2:slots-manifest-aad:`) binding
/// [`SlotsManifest`] to `version`, the 48-byte `identity_commitment`, and the 48-byte `SHA-384`
/// digest over every row in `vault_key_slots` (`all_slots_sha384`).
///
/// # Arguments
///
/// * `version` - Vault schema format version.
/// * `identity_commitment` - 48-byte `vault_header` identity commitment.
/// * `all_slots_sha384` - 48-byte `SHA-384` digest over all `vault_key_slots` rows.
///
/// # Returns
///
/// Returns the canonical Associated Data `Vec<u8>`.
pub fn slots_manifest_aad(
    version: u32,
    identity_commitment: &[u8; 48],
    all_slots_sha384: &[u8; 48],
) -> Vec<u8> {
    let mut aad = Vec::new();
    aad.extend_from_slice(b"coyote:v1:cnsa2:slots-manifest-aad:");
    aad.extend_from_slice(&version.to_le_bytes());
    aad.extend_from_slice(identity_commitment);
    aad.extend_from_slice(all_slots_sha384);
    aad
}

/// Serializes [`SlotsManifest`] to JSON in a zeroizing buffer, applies ISO/IEC 7816-4 `512`-byte
/// block padding capped at [`MAX_SLOTS_MANIFEST_PLAINTEXT_BYTES`] (`96 MiB`), and encrypts it under
/// `dek` (`coyote:v1:cnsa2:slots-manifest-subkey`) and [`slots_manifest_aad`].
///
/// # Arguments
///
/// * `dek` - Vault Data Encryption Key ([`LockedKey`]).
/// * `version` - Vault schema format version bound into AAD.
/// * `manifest` - [`SlotsManifest`] to serialize, pad, and seal.
/// * `identity_commitment` - 48-byte `vault_header` identity commitment.
/// * `all_slots_sha384` - 48-byte `SHA-384` digest over all `vault_key_slots` rows.
///
/// # Returns
///
/// Returns [`DerivedAeadEnvelope`] for `vault_header.wrapped_slots_manifest`, or a [`VaultError`]
/// on serialization, size-ceiling, CSPRNG, or AEAD failure.
pub fn wrap_slots_manifest(
    dek: &LockedKey,
    version: u32,
    manifest: &SlotsManifest,
    identity_commitment: &[u8; 48],
    all_slots_sha384: &[u8; 48],
) -> Result<DerivedAeadEnvelope, VaultError> {
    let mut buffer =
        Zeroizing::new(serde_json::to_vec(manifest).map_err(|_| VaultError::Serialization)?);
    pad_vec_in_place_bounded(&mut buffer, MAX_SLOTS_MANIFEST_PLAINTEXT_BYTES)?;
    let raw = std::mem::take(&mut *buffer);
    let envelope = aead_seal_owned_with_subkey(
        dek.expose(),
        b"coyote:v1:cnsa2:slots-manifest-subkey",
        raw,
        &slots_manifest_aad(version, identity_commitment, all_slots_sha384),
    )?;
    if envelope.ciphertext.len() > MAX_SLOTS_MANIFEST_CIPHERTEXT_BYTES {
        return Err(VaultError::Crypto(
            "slots manifest ciphertext exceeds size ceiling",
        ));
    }
    Ok(envelope)
}

/// Verifies pre-AEAD 512-byte padding and [`MAX_SLOTS_MANIFEST_CIPHERTEXT_BYTES`] bounds,
/// authenticates `all_slots_sha384` and `identity_commitment` via `AES-256-GCM` under `dek`, strips
/// block padding, and deserializes [`SlotsManifest`].
///
/// # Arguments
///
/// * `dek` - Unlocked vault Data Encryption Key ([`LockedKey`]).
/// * `envelope` - Wrapped [`SlotsManifest`] [`DerivedAeadEnvelope`] from `vault_header`.
/// * `version` - Expected vault schema format version.
/// * `identity_commitment` - 48-byte `vault_header` identity commitment.
/// * `all_slots_sha384` - 48-byte `SHA-384` digest computed over `vault_key_slots` (detecting
///   unauthorized slot insertion or deletion).
///
/// # Returns
///
/// Returns the authenticated [`SlotsManifest`], or [`VaultError::AuthenticationFailed`] if bounds,
/// `AES-256-GCM` authentication, unpadding, or JSON deserialization fail.
pub fn unwrap_slots_manifest(
    dek: &LockedKey,
    envelope: &DerivedAeadEnvelope,
    version: u32,
    identity_commitment: &[u8; 48],
    all_slots_sha384: &[u8; 48],
) -> Result<SlotsManifest, VaultError> {
    let valid_len = envelope.ciphertext.len() <= MAX_SLOTS_MANIFEST_CIPHERTEXT_BYTES
        && envelope
            .ciphertext
            .len()
            .checked_sub(16)
            .is_some_and(|len| len >= PAD_BLOCK_SIZE && len.is_multiple_of(PAD_BLOCK_SIZE));
    if !valid_len {
        return Err(VaultError::AuthenticationFailed);
    }
    let plaintext = aead_open_in_place_with_subkey(
        dek.expose(),
        b"coyote:v1:cnsa2:slots-manifest-subkey",
        envelope,
        &slots_manifest_aad(version, identity_commitment, all_slots_sha384),
    )?;
    let serialized = unpad_payload(&plaintext)?;
    serde_json::from_slice(serialized).map_err(|_| VaultError::AuthenticationFailed)
}
