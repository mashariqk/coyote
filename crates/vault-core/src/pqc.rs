// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Hybrid post-quantum key encapsulation (`X25519` + FIPS 203 `ML-KEM-1024`), bounded Base64
//! decoders, and shared-folder owner grant MACs.
//!
//! Combines classical `X25519` Diffie-Hellman (rejecting RFC 7748 all-zero and non-contributory
//! low-order shared secrets in constant time) with FIPS 203 `ML-KEM-1024` (validating recipient
//! public-key polynomial modulus bounds prior to encapsulation and explicitly zeroizing `3,168`-byte
//! expanded decapsulation keys immediately after use). Both shared secrets, ephemeral/recipient
//! `X25519` public keys, and the `SHA-384` `ML-KEM-1024` transcript digest are combined through
//! `HKDF-SHA384` (`coyote:v1:cnsa2:hybrid-kem:x25519-mlkem1024:`) into a 64 KiB page-pinned
//! [`LockedKey`] used to seal [`SealedShareEnvelope`] payloads under `AES-256-GCM`.
//!
//! Also derives shared-folder reverse hash-chain epoch anchors ([`folder_epoch_root`],
//! [`advance_epoch_token`]), authenticates owner-to-member grants ([`compute_owner_grant_tag`],
//! [`verify_owner_grant_tag`]), advertises each member's `max_supported_object_bytes` capability in
//! [`RecipientKeyBundle`], and provides pre-allocation-bounded Base64 deserializers used across
//! `vault-core` to reject oversized untrusted inputs before heap decoding.

use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use hkdf::Hkdf;
use libcrux_ml_kem::mlkem1024::{self, MlKem1024KeyPair, MlKem1024PublicKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    VaultError,
    crypto::{DerivedAeadEnvelope, aead_open_with_subkey, aead_seal_with_subkey, bytes_to_array},
    memory::{LockedHybridSeed, LockedKey},
};

/// Byte length (`32` bytes) of an `X25519` Montgomery public key.
pub const X25519_PK_LEN: usize = 32;
/// Byte length (`1,568` bytes) of a FIPS 203 `ML-KEM-1024` encapsulation public key.
pub const MLKEM1024_PK_LEN: usize = 1568;
/// Byte length (`1,568` bytes) of a FIPS 203 `ML-KEM-1024` KEM ciphertext.
pub const MLKEM1024_CT_LEN: usize = 1568;
const MLKEM1024_SK_LEN: usize = 3168;
const HYBRID_SUITE: &str = "X25519-ML-KEM-1024-HKDF-SHA384-AES-256-GCM";
const KEM_INFO_PREFIX: &[u8] = b"coyote:v1:cnsa2:hybrid-kem:x25519-mlkem1024:";
const SHARE_SUBKEY_INFO: &[u8] = b"coyote:v1:cnsa2:share-payload-subkey";
const SHARE_AAD_PREFIX: &[u8] = b"coyote:v1:cnsa2:share-payload-aad:";
const PUBKEY_FINGERPRINT_DOMAIN: &[u8] = b"coyote:v1:cnsa2:pubkey-fingerprint:";

/// Validated hybrid post-quantum recipient public key pairing a 32-byte `X25519` public key with a
/// heap-boxed 1,568-byte `ML-KEM-1024` encapsulation key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HybridPublicKey {
    pub x25519_pk: [u8; X25519_PK_LEN],
    pub mlkem1024_pk: Box<[u8; MLKEM1024_PK_LEN]>,
}

impl HybridPublicKey {
    /// Computes the raw 128-bit (`16`-byte) domain-separated `SHA-384` fingerprint prefix over
    /// `coyote:v1:cnsa2:pubkey-fingerprint: || x25519_pk || mlkem1024_pk`.
    ///
    /// # Arguments
    ///
    /// * `&self` - The [`HybridPublicKey`] to fingerprint.
    ///
    /// # Returns
    ///
    /// Returns the leading 16 bytes (`[u8; 16]`) of the `SHA-384` public-key digest.
    pub fn fingerprint_bytes(&self) -> [u8; 16] {
        let mut hasher = Sha384::new();
        hasher.update(PUBKEY_FINGERPRINT_DOMAIN);
        hasher.update(self.x25519_pk);
        hasher.update(self.mlkem1024_pk.as_slice());
        let digest = hasher.finalize();
        let mut out = [0u8; 16];
        if let Some(prefix) = digest.get(..16) {
            out.copy_from_slice(prefix);
        }
        out
    }

    /// Computes the 128-bit (`32`-hex-character) domain-separated `SHA-384` fingerprint over
    /// `coyote:v1:cnsa2:pubkey-fingerprint: || x25519_pk || mlkem1024_pk`.
    ///
    /// # Arguments
    ///
    /// * `&self` - The [`HybridPublicKey`] to fingerprint.
    ///
    /// # Returns
    ///
    /// Returns a 32-character lowercase hexadecimal `String` encoding the leading 16 bytes of the
    /// `SHA-384` digest.
    pub fn short_fingerprint(&self) -> String {
        crate::sync::hex_lower(&self.fingerprint_bytes())
    }
}

/// Ephemeral hybrid KEM ciphertext pairing a fresh 32-byte `X25519` public key with a 1,568-byte
/// `ML-KEM-1024` ciphertext.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HybridEncapsulation {
    #[serde(with = "ephemeral_x25519_base64")]
    pub ephemeral_x25519_pk: [u8; X25519_PK_LEN],
    #[serde(with = "mlkem_ciphertext_base64")]
    pub mlkem1024_ciphertext: Box<[u8; MLKEM1024_CT_LEN]>,
}

impl std::fmt::Debug for HybridEncapsulation {
    /// Formats [`HybridEncapsulation`] with both KEM public/ciphertext components redacted as
    /// `"[REDACTED]"`.
    ///
    /// # Arguments
    ///
    /// * `&self` - The [`HybridEncapsulation`] being formatted.
    /// * `formatter` - Destination [`std::fmt::Formatter`].
    ///
    /// # Returns
    ///
    /// Returns [`std::fmt::Result`] indicating whether formatting succeeded.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("HybridEncapsulation")
            .field("ephemeral_x25519_pk", &"[REDACTED]")
            .field("mlkem1024_ciphertext", &"[REDACTED]")
            .finish()
    }
}

mod ephemeral_x25519_base64 {
    use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
    use serde::{Deserializer, Serializer};

    /// Serializes a 32-byte ephemeral `X25519` public key as an unpadded Base64 string.
    ///
    /// # Arguments
    ///
    /// * `bytes` - 32-byte ephemeral `X25519` public key `[u8; 32]`.
    /// * `serializer` - Active serde [`Serializer`].
    ///
    /// # Returns
    ///
    /// Returns `Ok(S::Ok)` on success, or `S::Error` on serializer failure.
    pub fn serialize<S>(bytes: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&STANDARD_NO_PAD.encode(bytes))
    }

    /// Deserializes a size-bounded Base64 string into a 32-byte ephemeral `X25519` public key.
    ///
    /// # Arguments
    ///
    /// * `deserializer` - Active serde [`Deserializer`].
    ///
    /// # Returns
    ///
    /// Returns `Ok([u8; 32])` when decoding yields 32 bytes, or `D::Error` otherwise.
    pub fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 32], D::Error>
    where
        D: Deserializer<'de>,
    {
        let encoded = super::deserialize_bounded_base64_str(deserializer, 32)?;
        let decoded = super::decode_base64_bounded(&encoded, 32)
            .map_err(|_| serde::de::Error::custom("invalid Base64 public key"))?;
        <[u8; 32]>::try_from(decoded.as_slice()).map_err(serde::de::Error::custom)
    }
}

mod mlkem_ciphertext_base64 {
    use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
    use serde::{Deserializer, Serializer};

    use super::MLKEM1024_CT_LEN;

    /// Serializes a 1,568-byte `ML-KEM-1024` ciphertext array as an unpadded Base64 string.
    ///
    /// # Arguments
    ///
    /// * `bytes` - 1,568-byte `ML-KEM-1024` ciphertext `[u8; 1568]`.
    /// * `serializer` - Active serde [`Serializer`].
    ///
    /// # Returns
    ///
    /// Returns `Ok(S::Ok)` on success, or `S::Error` on serializer failure.
    pub fn serialize<S>(bytes: &[u8; MLKEM1024_CT_LEN], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&STANDARD_NO_PAD.encode(bytes.as_slice()))
    }

    /// Deserializes a size-bounded Base64 string into a heap-boxed 1,568-byte `ML-KEM-1024`
    /// ciphertext.
    ///
    /// # Arguments
    ///
    /// * `deserializer` - Active serde [`Deserializer`].
    ///
    /// # Returns
    ///
    /// Returns `Ok(Box<[u8; 1568]>)` when decoding yields `1,568` bytes, or `D::Error` otherwise.
    pub fn deserialize<'de, D>(deserializer: D) -> Result<Box<[u8; MLKEM1024_CT_LEN]>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let encoded = super::deserialize_bounded_base64_str(deserializer, MLKEM1024_CT_LEN)?;
        let decoded = super::decode_base64_bounded(&encoded, MLKEM1024_CT_LEN)
            .map_err(|_| serde::de::Error::custom("invalid Base64 ciphertext"))?;
        let bytes = <[u8; MLKEM1024_CT_LEN]>::try_from(decoded.as_slice())
            .map_err(serde::de::Error::custom)?;
        Ok(Box::new(bytes))
    }
}

/// Complete hybrid-encrypted recipient share envelope pairing a [`HybridEncapsulation`] with a
/// record-size-bounded `AES-256-GCM` [`DerivedAeadEnvelope`] payload.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealedShareEnvelope {
    pub encapsulation: HybridEncapsulation,
    #[serde(with = "crate::crypto::record_envelope_serde")]
    pub payload: DerivedAeadEnvelope,
}

impl std::fmt::Debug for SealedShareEnvelope {
    /// Formats [`SealedShareEnvelope`] delegating to the redacted debug formatters of
    /// [`HybridEncapsulation`] and [`DerivedAeadEnvelope`].
    ///
    /// # Arguments
    ///
    /// * `&self` - The [`SealedShareEnvelope`] being formatted.
    /// * `formatter` - Destination [`std::fmt::Formatter`].
    ///
    /// # Returns
    ///
    /// Returns [`std::fmt::Result`] indicating whether formatting succeeded.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SealedShareEnvelope")
            .field("encapsulation", &self.encapsulation)
            .field("payload", &self.payload)
            .finish()
    }
}

/// Exportable recipient public-key bundle advertising hybrid KEM keys and sync block-size support.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
#[serde(deny_unknown_fields)]
pub struct RecipientKeyBundle {
    pub version: u32,
    pub suite: String,
    pub x25519_public_key: String,
    pub mlkem1024_public_key: String,
    #[serde(default = "default_recipient_max_object_bytes")]
    pub max_supported_object_bytes: u32,
}

/// Serde default helper returning [`crate::sync::SYNC_OBJECT_BYTES_V1`] (`524,288` bytes) when
/// `max_supported_object_bytes` is omitted in JSON.
///
/// # Arguments
///
/// * None.
///
/// # Returns
///
/// Returns [`crate::sync::SYNC_OBJECT_BYTES_V1`] (`524,288`).
const fn default_recipient_max_object_bytes() -> u32 {
    crate::sync::SYNC_OBJECT_BYTES_V1
}

impl RecipientKeyBundle {
    /// Encodes a [`HybridPublicKey`] into a version-1 JSON-ready [`RecipientKeyBundle`] stamped
    /// with suite `"X25519-ML-KEM-1024-HKDF-SHA384-AES-256-GCM"` and this build's
    /// [`crate::sync::MAX_SUPPORTED_OBJECT_BYTES`].
    ///
    /// # Arguments
    ///
    /// * `public_key` - Local or member [`HybridPublicKey`] to serialize as unpadded Base64 fields.
    ///
    /// # Returns
    ///
    /// Returns the populated [`RecipientKeyBundle`].
    pub fn from_public_key(public_key: &HybridPublicKey) -> Self {
        Self {
            version: 1,
            suite: HYBRID_SUITE.to_owned(),
            x25519_public_key: STANDARD_NO_PAD.encode(public_key.x25519_pk),
            mlkem1024_public_key: STANDARD_NO_PAD.encode(public_key.mlkem1024_pk.as_slice()),
            max_supported_object_bytes: crate::sync::MAX_SUPPORTED_OBJECT_BYTES,
        }
    }

    /// Validates `version == 1`, `suite`, power-of-two `max_supported_object_bytes >= 524,288`,
    /// bounded Base64 key lengths, `X25519` non-zero and contributory Diffie-Hellman behavior, and
    /// FIPS 203 `ML-KEM-1024` polynomial coefficient modulus bounds before constructing a
    /// [`HybridPublicKey`].
    ///
    /// # Arguments
    ///
    /// * `&self` - Untrusted [`RecipientKeyBundle`] received from an invitation or folder roster.
    ///
    /// # Returns
    ///
    /// Returns the validated [`HybridPublicKey`], or [`VaultError::InvalidPublicKey`] if any suite,
    /// capability, curve-order, or FIPS 203 modulus check fails.
    pub fn to_public_key(&self) -> Result<HybridPublicKey, VaultError> {
        if self.version != 1
            || self.suite != HYBRID_SUITE
            || self.max_supported_object_bytes < crate::sync::SYNC_OBJECT_BYTES_V1
            || !self.max_supported_object_bytes.is_power_of_two()
        {
            return Err(VaultError::InvalidPublicKey);
        }
        let x25519_bytes = decode_base64_bounded(&self.x25519_public_key, X25519_PK_LEN)
            .map_err(|_| VaultError::InvalidPublicKey)?;
        let mlkem_bytes = decode_base64_bounded(&self.mlkem1024_public_key, MLKEM1024_PK_LEN)
            .map_err(|_| VaultError::InvalidPublicKey)?;
        let public_key = HybridPublicKey {
            x25519_pk: bytes_to_array(&x25519_bytes).map_err(|_| VaultError::InvalidPublicKey)?,
            mlkem1024_pk: Box::new(
                bytes_to_array(&mlkem_bytes).map_err(|_| VaultError::InvalidPublicKey)?,
            ),
        };
        let mlkem_pk = MlKem1024PublicKey::from(public_key.mlkem1024_pk.as_ref());
        let probe_secret = StaticSecret::from([9u8; X25519_PK_LEN]);
        let probe_shared = probe_secret.diffie_hellman(&PublicKey::from(public_key.x25519_pk));
        if bool::from(public_key.x25519_pk.ct_eq(&[0u8; X25519_PK_LEN]))
            || !probe_shared.was_contributory()
            || !mlkem1024::validate_public_key(&mlkem_pk)
        {
            return Err(VaultError::InvalidPublicKey);
        }
        Ok(public_key)
    }
}

/// Extracts the leading 32 bytes (`[0..32]`) of `seed` through a zeroizing stack buffer into an
/// `X25519` [`StaticSecret`] (which itself zeroizes on drop).
///
/// # Arguments
///
/// * `seed` - 96-byte page-locked [`LockedHybridSeed`] (`32B X25519 || 64B ML-KEM-1024`).
///
/// # Returns
///
/// Returns the deterministic `X25519` [`StaticSecret`].
fn x25519_static_secret(seed: &LockedHybridSeed) -> StaticSecret {
    let mut x_seed = Zeroizing::new([0u8; X25519_PK_LEN]);
    let (x_bytes, _) = seed.expose().split_at(X25519_PK_LEN);
    x_seed.copy_from_slice(x_bytes);
    StaticSecret::from(*x_seed)
}

/// Expands the trailing 64 bytes (`[32..96]`, FIPS 203 `d || z`) of `seed` through a zeroizing
/// buffer into a deterministic `ML-KEM-1024` keypair.
///
/// # Arguments
///
/// * `seed` - 96-byte page-locked [`LockedHybridSeed`].
///
/// # Returns
///
/// Returns the expanded [`MlKem1024KeyPair`] (callers must pass it to `wipe_mlkem_private_key`
/// immediately after use).
fn mlkem_key_pair(seed: &LockedHybridSeed) -> MlKem1024KeyPair {
    let mut pq_seed = Zeroizing::new([0u8; 64]);
    let (_, pq_bytes) = seed.expose().split_at(X25519_PK_LEN);
    pq_seed.copy_from_slice(pq_bytes);
    mlkem1024::generate_key_pair(*pq_seed)
}

/// Explicitly decomposes `key_pair` and overwrites all `3,168` bytes of the expanded
/// `ML-KEM-1024` decapsulation key with zeros via `Zeroize::zeroize`.
///
/// # Arguments
///
/// * `key_pair` - Owned [`MlKem1024KeyPair`] to consume and scrub.
///
/// # Returns
///
/// Returns `()` after zeroizing the expanded private key material.
#[inline(always)]
fn wipe_mlkem_private_key(key_pair: MlKem1024KeyPair) {
    let (mut private_key, _) = key_pair.into_parts();
    core::ops::IndexMut::index_mut(&mut private_key, 0..MLKEM1024_SK_LEN).zeroize();
}

/// Deterministically derives both the 32-byte `X25519` public key and the 1,568-byte
/// `ML-KEM-1024` encapsulation key from a 96-byte [`LockedHybridSeed`], immediately scrubbing the
/// temporary expanded `ML-KEM-1024` private key before returning.
///
/// # Arguments
///
/// * `seed` - 96-byte page-locked [`LockedHybridSeed`].
///
/// # Returns
///
/// Returns the derived [`HybridPublicKey`].
pub fn derive_public_key_from_seed(seed: &LockedHybridSeed) -> HybridPublicKey {
    let static_secret = x25519_static_secret(seed);
    let x25519_pk = PublicKey::from(&static_secret).to_bytes();
    let key_pair = mlkem_key_pair(seed);
    let mlkem1024_pk = Box::new(*key_pair.public_key().as_slice());
    wipe_mlkem_private_key(key_pair);
    HybridPublicKey {
        x25519_pk,
        mlkem1024_pk,
    }
}

/// Concatenates `x25519_shared || mlkem_shared` as 64-byte zeroizing IKM and derives a 32-byte
/// page-locked hybrid shared secret via `HKDF-SHA384` bound to
/// `coyote:v1:cnsa2:hybrid-kem:x25519-mlkem1024: || ephemeral_x25519_pk || recipient_x25519_pk || SHA384(mlkem_ct || mlkem_pk)`.
///
/// # Arguments
///
/// * `x25519_shared` - 32-byte Diffie-Hellman shared secret.
/// * `mlkem_shared` - 32-byte `ML-KEM-1024` shared secret.
/// * `encapsulation` - [`HybridEncapsulation`] whose ciphertexts are bound into the HKDF transcript.
/// * `recipient` - Target [`HybridPublicKey`] bound into the HKDF transcript.
///
/// # Returns
///
/// Returns the combined 32-byte page-pinned [`LockedKey`], or [`VaultError::Crypto`] /
/// [`VaultError::MemoryLock`] if HKDF expansion or page pinning fails.
fn combine_shared_secrets(
    x25519_shared: &[u8; 32],
    mlkem_shared: &[u8; 32],
    encapsulation: &HybridEncapsulation,
    recipient: &HybridPublicKey,
) -> Result<LockedKey, VaultError> {
    let mut ikm = Zeroizing::new([0u8; 64]);
    let (x_destination, pq_destination) = ikm.split_at_mut(32);
    x_destination.copy_from_slice(x25519_shared);
    pq_destination.copy_from_slice(mlkem_shared);

    let mut transcript_hasher = Sha384::new();
    transcript_hasher.update(encapsulation.mlkem1024_ciphertext.as_slice());
    transcript_hasher.update(recipient.mlkem1024_pk.as_slice());
    let pq_transcript_hash = transcript_hasher.finalize();

    let mut info = Vec::with_capacity(KEM_INFO_PREFIX.len() + 64 + pq_transcript_hash.len());
    info.extend_from_slice(KEM_INFO_PREFIX);
    info.extend_from_slice(&encapsulation.ephemeral_x25519_pk);
    info.extend_from_slice(&recipient.x25519_pk);
    info.extend_from_slice(&pq_transcript_hash);

    let hkdf = Hkdf::<Sha384>::new(None, ikm.as_slice());
    let mut combined = Zeroizing::new([0u8; 32]);
    hkdf.expand(&info, combined.as_mut_slice())
        .map_err(|_| VaultError::Crypto("HKDF-SHA384 expansion failed"))?;
    LockedKey::from_mut_array(&mut combined)
}

/// Validates `recipient`'s `ML-KEM-1024` modulus bounds, performs fresh OS-CSPRNG ephemeral
/// `X25519` key agreement (rejecting all-zero shared secrets in constant time) and `ML-KEM-1024`
/// encapsulation, and combines both shared secrets via `HKDF-SHA384` into a page-pinned
/// [`LockedKey`].
///
/// # Arguments
///
/// * `recipient` - Recipient's [`HybridPublicKey`].
///
/// # Returns
///
/// Returns `(HybridEncapsulation, LockedKey)` on success, or [`VaultError::InvalidPublicKey`] if
/// `recipient` fails FIPS 203 or RFC 7748 validation, [`VaultError::Rng`] on CSPRNG failure, or
/// [`VaultError::MemoryLock`] on page-lock failure.
pub fn encapsulate_hybrid_shared_key(
    recipient: &HybridPublicKey,
) -> Result<(HybridEncapsulation, LockedKey), VaultError> {
    let mlkem_pk = MlKem1024PublicKey::from(recipient.mlkem1024_pk.as_ref());
    if !mlkem1024::validate_public_key(&mlkem_pk) {
        return Err(VaultError::InvalidPublicKey);
    }

    let mut ephemeral_scalar = Zeroizing::new([0u8; 32]);
    getrandom::fill(ephemeral_scalar.as_mut_slice()).map_err(|_| VaultError::Rng)?;
    let ephemeral_secret = StaticSecret::from(*ephemeral_scalar);
    let ephemeral_x25519_pk = PublicKey::from(&ephemeral_secret).to_bytes();
    let recipient_x25519_pk = PublicKey::from(recipient.x25519_pk);
    let x25519_shared = ephemeral_secret.diffie_hellman(&recipient_x25519_pk);
    if bool::from(x25519_shared.as_bytes().ct_eq(&[0u8; 32])) {
        return Err(VaultError::InvalidPublicKey);
    }

    let mut randomness = Zeroizing::new([0u8; 32]);
    getrandom::fill(randomness.as_mut_slice()).map_err(|_| VaultError::Rng)?;
    let (mlkem_ciphertext, mlkem_shared) = mlkem1024::encapsulate(&mlkem_pk, *randomness);
    let mlkem_shared = Zeroizing::new(mlkem_shared);
    let encapsulation = HybridEncapsulation {
        ephemeral_x25519_pk,
        mlkem1024_ciphertext: Box::new(*mlkem_ciphertext.as_slice()),
    };
    let combined = combine_shared_secrets(
        x25519_shared.as_bytes(),
        &mlkem_shared,
        &encapsulation,
        recipient,
    )?;
    Ok((encapsulation, combined))
}

/// Verifies in constant time that `recipient_seed` derives `recipient_pk`, performs `X25519`
/// Diffie-Hellman (rejecting low-order all-zero outputs) and `ML-KEM-1024` decapsulation, scrubs
/// the expanded `ML-KEM-1024` private key on every exit path, and derives the 32-byte page-pinned
/// [`LockedKey`].
///
/// # Arguments
///
/// * `recipient_seed` - Recipient's 96-byte page-locked [`LockedHybridSeed`].
/// * `recipient_pk` - Expected [`HybridPublicKey`] bound into the KEM transcript.
/// * `encapsulation` - Incoming [`HybridEncapsulation`] containing ephemeral `X25519` and
///   `ML-KEM-1024` ciphertexts.
///
/// # Returns
///
/// Returns the decapsulated 32-byte page-pinned [`LockedKey`], or
/// [`VaultError::AuthenticationFailed`] if `recipient_seed` mismatches `recipient_pk`, `X25519` is
/// non-contributory, or key derivation fails.
pub fn decapsulate_hybrid_shared_key(
    recipient_seed: &LockedHybridSeed,
    recipient_pk: &HybridPublicKey,
    encapsulation: &HybridEncapsulation,
) -> Result<LockedKey, VaultError> {
    let static_secret = x25519_static_secret(recipient_seed);
    let key_pair = mlkem_key_pair(recipient_seed);
    let expected_x25519 = PublicKey::from(&static_secret).to_bytes();
    let x25519_equal = bool::from(expected_x25519.ct_eq(&recipient_pk.x25519_pk));
    let mlkem_equal = bool::from(
        key_pair
            .public_key()
            .as_slice()
            .ct_eq(recipient_pk.mlkem1024_pk.as_slice()),
    );
    if !(x25519_equal & mlkem_equal) {
        wipe_mlkem_private_key(key_pair);
        return Err(VaultError::AuthenticationFailed);
    }

    let ephemeral_pk = PublicKey::from(encapsulation.ephemeral_x25519_pk);
    let x25519_shared = static_secret.diffie_hellman(&ephemeral_pk);
    if bool::from(x25519_shared.as_bytes().ct_eq(&[0u8; 32])) {
        wipe_mlkem_private_key(key_pair);
        return Err(VaultError::AuthenticationFailed);
    }

    let mlkem_ciphertext = libcrux_ml_kem::mlkem1024::MlKem1024Ciphertext::from(
        encapsulation.mlkem1024_ciphertext.as_ref(),
    );
    let mlkem_shared = Zeroizing::new(mlkem1024::decapsulate(
        key_pair.private_key(),
        &mlkem_ciphertext,
    ));
    wipe_mlkem_private_key(key_pair);
    combine_shared_secrets(
        x25519_shared.as_bytes(),
        &mlkem_shared,
        encapsulation,
        recipient_pk,
    )
    .map_err(|_| VaultError::AuthenticationFailed)
}

/// Builds the domain-separated `AES-256-GCM` Associated Data for [`SealedShareEnvelope::payload`]:
/// `coyote:v1:cnsa2:share-payload-aad: || context_len_u64_le || context_aad || ephemeral_x25519_pk || mlkem1024_ciphertext`.
///
/// # Arguments
///
/// * `context_aad` - Caller-supplied protocol context AAD slice.
/// * `encapsulation` - [`HybridEncapsulation`] bound to the AEAD ciphertext.
///
/// # Returns
///
/// Returns the assembled Associated Data `Vec<u8>`.
fn share_aad(context_aad: &[u8], encapsulation: &HybridEncapsulation) -> Vec<u8> {
    let mut aad = Vec::with_capacity(
        SHARE_AAD_PREFIX.len() + 8 + context_aad.len() + X25519_PK_LEN + MLKEM1024_CT_LEN,
    );
    aad.extend_from_slice(SHARE_AAD_PREFIX);
    aad.extend_from_slice(&(context_aad.len() as u64).to_le_bytes());
    aad.extend_from_slice(context_aad);
    aad.extend_from_slice(&encapsulation.ephemeral_x25519_pk);
    aad.extend_from_slice(encapsulation.mlkem1024_ciphertext.as_slice());
    aad
}

/// Encapsulates a fresh hybrid `X25519` + `ML-KEM-1024` shared key to `recipient` and encrypts
/// `plaintext` under a single-use `HKDF-SHA384` + `AES-256-GCM` subkey
/// (`coyote:v1:cnsa2:share-payload-subkey`) bound to `context_aad` and the KEM ciphertexts.
///
/// # Arguments
///
/// * `recipient` - Recipient's validated [`HybridPublicKey`].
/// * `plaintext` - Padded payload bytes (`<= MAX_RECORD_PLAINTEXT_BYTES + PAD_BLOCK_SIZE`).
/// * `context_aad` - Domain-separated context bytes bound into AEAD Associated Data.
///
/// # Returns
///
/// Returns the [`SealedShareEnvelope`], or [`VaultError::Serialization`] if `plaintext` exceeds
/// record bounds, or [`VaultError::InvalidPublicKey`] / [`VaultError::Rng`] / [`VaultError::Crypto`]
/// on KEM or AEAD failure.
pub fn seal_share_payload(
    recipient: &HybridPublicKey,
    plaintext: &[u8],
    context_aad: &[u8],
) -> Result<SealedShareEnvelope, VaultError> {
    if plaintext.len()
        > crate::envelope::MAX_RECORD_PLAINTEXT_BYTES + crate::envelope::PAD_BLOCK_SIZE
    {
        return Err(VaultError::Serialization);
    }
    let (encapsulation, shared_key) = encapsulate_hybrid_shared_key(recipient)?;
    let aad = share_aad(context_aad, &encapsulation);
    let payload = aead_seal_with_subkey(shared_key.expose(), SHARE_SUBKEY_INFO, plaintext, &aad)?;
    Ok(SealedShareEnvelope {
        encapsulation,
        payload,
    })
}

/// Enforces pre-decapsulation ciphertext length bounds (`16..=MAX_RECORD_CIPHERTEXT_BYTES`),
/// decapsulates the hybrid shared key under `recipient_seed`, and authenticates/decrypts
/// `envelope.payload` under `context_aad` into a `Zeroizing<Vec<u8>>`.
///
/// # Arguments
///
/// * `recipient_seed` - Recipient's 96-byte page-locked [`LockedHybridSeed`].
/// * `recipient_pk` - Recipient's [`HybridPublicKey`].
/// * `envelope` - Incoming [`SealedShareEnvelope`] to decapsulate and decrypt.
/// * `context_aad` - Expected caller context AAD slice.
///
/// # Returns
///
/// Returns the authenticated plaintext inside `Zeroizing<Vec<u8>>`, or
/// [`VaultError::AuthenticationFailed`] if bounds, KEM decapsulation, or `AES-256-GCM` tag
/// verification fail.
pub fn open_share_payload(
    recipient_seed: &LockedHybridSeed,
    recipient_pk: &HybridPublicKey,
    envelope: &SealedShareEnvelope,
    context_aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    if !(16..=crate::envelope::MAX_RECORD_CIPHERTEXT_BYTES)
        .contains(&envelope.payload.ciphertext.len())
    {
        return Err(VaultError::AuthenticationFailed);
    }
    let shared_key =
        decapsulate_hybrid_shared_key(recipient_seed, recipient_pk, &envelope.encapsulation)?;
    let aad = share_aad(context_aad, &envelope.encapsulation);
    aead_open_with_subkey(
        shared_key.expose(),
        SHARE_SUBKEY_INFO,
        &envelope.payload,
        &aad,
    )
}

/// Computes a conservative saturating character ceiling (including a 64-byte ASCII whitespace
/// margin) for a Base64 string encoding at most `max_decoded_bytes` raw bytes.
///
/// # Arguments
///
/// * `max_decoded_bytes` - Maximum decoded binary byte length permitted by the caller.
///
/// # Returns
///
/// Returns the maximum UTF-8 byte/character length accepted before rejecting an untrusted Base64
/// string.
pub(crate) fn max_base64_encoded_chars(max_decoded_bytes: usize) -> usize {
    max_decoded_bytes
        .saturating_div(3)
        .saturating_add(1)
        .saturating_mul(4)
        .saturating_add(64)
}

/// Deserializes a JSON string through a streaming serde `Visitor` that enforces
/// `max_base64_encoded_chars(max_decoded_bytes)` *before* cloning borrowed `&str` slices onto the
/// heap, wrapping the accepted string in `Zeroizing<String>`.
///
/// # Arguments
///
/// * `deserializer` - Active serde [`serde::Deserializer`].
/// * `max_decoded_bytes` - Maximum decoded binary byte ceiling for this field.
///
/// # Returns
///
/// Returns `Ok(Zeroizing<String>)` when within bounds, or `D::Error` if the serialized Base64
/// string exceeds the pre-computed character ceiling.
pub(crate) fn deserialize_bounded_base64_str<'de, D>(
    deserializer: D,
    max_decoded_bytes: usize,
) -> Result<Zeroizing<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct BoundedStrVisitor {
        max_len: usize,
    }

    impl serde::de::Visitor<'_> for BoundedStrVisitor {
        type Value = Zeroizing<String>;

        /// Formats the serde expectation description for `BoundedStrVisitor`.
        ///
        /// # Arguments
        ///
        /// * `&self` - Visitor instance holding `max_len`.
        /// * `formatter` - Destination [`std::fmt::Formatter`].
        ///
        /// # Returns
        ///
        /// Returns [`std::fmt::Result`] indicating whether writing the description succeeded.
        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a bounded Base64 string")
        }

        /// Checks `value.len() <= self.max_len` on a borrowed `&str` before allocating a
        /// `Zeroizing<String>`.
        ///
        /// # Arguments
        ///
        /// * `self` - Visitor instance holding `max_len`.
        /// * `value` - Borrowed string slice from the serde input stream.
        ///
        /// # Returns
        ///
        /// Returns `Ok(Zeroizing<String>)` if within `self.max_len`, or `E` if oversized.
        fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            if value.len() > self.max_len {
                return Err(E::custom("Base64 string exceeds size bound"));
            }
            Ok(Zeroizing::new(value.to_owned()))
        }

        /// Wraps an owned `String` from the serde deserializer immediately in [`Zeroizing`] so it
        /// is scrubbed even when rejected for exceeding `self.max_len`.
        ///
        /// # Arguments
        ///
        /// * `self` - Visitor instance holding `max_len`.
        /// * `value` - Owned `String` produced by the deserializer (e.g., after JSON unescaping).
        ///
        /// # Returns
        ///
        /// Returns `Ok(Zeroizing<String>)` if within `self.max_len`, or `E` (after zeroizing
        /// `value`) if oversized.
        fn visit_string<E>(self, value: String) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            let wrapped = Zeroizing::new(value);
            if wrapped.len() > self.max_len {
                return Err(E::custom("Base64 string exceeds size bound"));
            }
            Ok(wrapped)
        }
    }

    deserializer.deserialize_string(BoundedStrVisitor {
        max_len: max_base64_encoded_chars(max_decoded_bytes),
    })
}

/// Trims ASCII whitespace, rejects empty or oversized Base64 inputs prior to allocation, decodes
/// padded or unpadded standard Base64 via `decode_base64_flexible`, and enforces
/// `decoded.len() <= max_decoded_bytes`.
///
/// # Arguments
///
/// * `encoded` - Candidate Base64 text slice.
/// * `max_decoded_bytes` - Hard upper bound on decoded byte length.
///
/// # Returns
///
/// Returns `Ok(Zeroizing<Vec<u8>>)` containing the decoded bytes, or `Err(())` if empty,
/// oversized, or malformed Base64.
pub(crate) fn decode_base64_bounded(
    encoded: &str,
    max_decoded_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, ()> {
    let trimmed = encoded.trim_ascii();
    if trimmed.is_empty() || trimmed.len() > max_base64_encoded_chars(max_decoded_bytes) {
        return Err(());
    }
    let decoded = decode_base64_flexible(trimmed)?;
    if decoded.len() > max_decoded_bytes {
        return Err(());
    }
    Ok(decoded)
}

/// Decodes standard Base64 accepting either canonical `=` padding (`1..=2` trailing `=` aligned to
/// a 4-character quantum) or unpadded RFC 4648 strings while rejecting impossible `len % 4 == 1`
/// remainders.
///
/// # Arguments
///
/// * `encoded` - ASCII-trimmed Base64 string slice.
///
/// # Returns
///
/// Returns `Ok(Zeroizing<Vec<u8>>)` on valid Base64, or `Err(())` if empty, mis-padded, or
/// containing non-Base64 characters.
pub(crate) fn decode_base64_flexible(encoded: &str) -> Result<Zeroizing<Vec<u8>>, ()> {
    let trimmed = encoded.trim_ascii();
    if trimmed.is_empty() {
        return Err(());
    }
    let trailing_padding = trimmed
        .bytes()
        .rev()
        .take_while(|byte| *byte == b'=')
        .count();
    if trailing_padding > 2 || (trailing_padding > 0 && !trimmed.len().is_multiple_of(4)) {
        return Err(());
    }
    let unpadded_len = trimmed.len().checked_sub(trailing_padding).ok_or(())?;
    let unpadded = trimmed.get(..unpadded_len).ok_or(())?;
    if unpadded.is_empty() || unpadded.len() % 4 == 1 {
        return Err(());
    }
    let mut out = Zeroizing::new(Vec::with_capacity(unpadded.len().div_ceil(4) * 3));
    STANDARD_NO_PAD
        .decode_vec(unpadded, &mut out)
        .map_err(|_| ())?;
    Ok(out)
}

/// Serde adapter encoding `Vec<u8>` as unpadded Base64 and decoding padded or unpadded Base64 with
/// a 1,024-byte decoded ceiling (used for FIDO2 credential IDs).
pub mod vec_base64_flexible {
    use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
    use serde::{Deserializer, Serializer};

    /// Serializes a byte vector as an unpadded standard Base64 string.
    ///
    /// # Arguments
    ///
    /// * `bytes` - Byte vector to Base64-encode.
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

    /// Deserializes a padded or unpadded Base64 string of at most `1,024` decoded bytes into a
    /// `Vec<u8>`.
    ///
    /// # Arguments
    ///
    /// * `deserializer` - Active serde [`Deserializer`].
    ///
    /// # Returns
    ///
    /// Returns `Ok(Vec<u8>)` when valid and `<= 1,024` bytes, or `D::Error` otherwise.
    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let encoded = super::deserialize_bounded_base64_str(deserializer, 1024)?;
        let mut decoded = super::decode_base64_bounded(&encoded, 1024)
            .map_err(|_| serde::de::Error::custom("invalid or oversized Base64 value"))?;
        Ok(std::mem::take(&mut *decoded))
    }
}

/// Derives a shared folder's 48-byte reverse hash-chain root secret from the owner's 96-byte
/// [`LockedHybridSeed`] and `folder_id` via `HKDF-SHA384`
/// (`coyote:v1:cnsa2:folder-epoch-root`).
///
/// # Arguments
///
/// * `owner_seed` - Folder owner's 96-byte page-locked [`LockedHybridSeed`].
/// * `folder_id` - Shared folder [`uuid::Uuid`] used as the `HKDF-SHA384` salt.
///
/// # Returns
///
/// Returns a `Zeroizing<[u8; 48]>` epoch chain root secret, or [`VaultError::Crypto`] if HKDF
/// expansion fails.
pub fn folder_epoch_root(
    owner_seed: &LockedHybridSeed,
    folder_id: &uuid::Uuid,
) -> Result<Zeroizing<[u8; 48]>, VaultError> {
    let hkdf = Hkdf::<Sha384>::new(Some(folder_id.as_bytes()), owner_seed.expose());
    let mut root = Zeroizing::new([0u8; 48]);
    hkdf.expand(b"coyote:v1:cnsa2:folder-epoch-root", root.as_mut_slice())
        .map_err(|_| VaultError::Crypto("HKDF-SHA384 expansion failed"))?;
    Ok(root)
}

/// Advances a 48-byte shared-folder epoch hash-chain token forward by `steps` iterations of
/// `SHA-384("coyote:v1:cnsa2:folder-epoch-step:" || current)` so members holding epoch `e` can
/// verify later owner rotations (`e' > e`) by hashing `e' - e` times toward the known anchor.
///
/// # Arguments
///
/// * `token` - Starting 48-byte epoch token (`[u8; 48]`).
/// * `steps` - Number of `SHA-384` hash-chain steps to apply.
///
/// # Returns
///
/// Returns the resulting 48-byte `[u8; 48]` epoch token after `steps` iterations.
pub fn advance_epoch_token(token: &[u8; 48], steps: u64) -> [u8; 48] {
    let mut current = Zeroizing::new(*token);
    for _ in 0..steps {
        let mut hasher = Sha384::new();
        hasher.update(b"coyote:v1:cnsa2:folder-epoch-step:");
        hasher.update(current.as_slice());
        current.copy_from_slice(&hasher.finalize());
    }
    *current
}

/// Re-derives the [`HybridPublicKey`] from `seed` and compares both the `X25519` and
/// `ML-KEM-1024` public keys against `public_key` in constant time.
///
/// # Arguments
///
/// * `seed` - Local 96-byte [`LockedHybridSeed`].
/// * `public_key` - Claimed [`HybridPublicKey`] to verify against `seed`.
///
/// # Returns
///
/// Returns `true` iff both `x25519_pk` and `mlkem1024_pk` match in constant time, or `false`
/// otherwise.
fn seed_matches_public_key(seed: &LockedHybridSeed, public_key: &HybridPublicKey) -> bool {
    let derived = derive_public_key_from_seed(seed);
    bool::from(derived.x25519_pk.ct_eq(&public_key.x25519_pk))
        & bool::from(
            derived
                .mlkem1024_pk
                .as_slice()
                .ct_eq(public_key.mlkem1024_pk.as_slice()),
        )
}

/// Computes the 48-byte static `X25519` Diffie-Hellman + `ML-KEM-1024`-transcript-bound
/// `HKDF-SHA384` grant authentication tag (`coyote:v1:cnsa2:folder-owner-grant-mac:`) from either
/// the folder owner's or recipient's perspective.
///
/// # Arguments
///
/// * `my_seed` - Caller's 96-byte [`LockedHybridSeed`] (verified against `my_pk`).
/// * `my_pk` - Caller's [`HybridPublicKey`].
/// * `owner_pk` - Folder owner's [`HybridPublicKey`].
/// * `recipient_pk` - Grant recipient's [`HybridPublicKey`].
/// * `grant_transcript` - Length-prefixed [`crate::sharing::folder_grant_transcript`] bytes.
/// * `is_owner_role` - `true` when `my_seed` is the owner computing `DH(owner, recipient)`, or
///   `false` when `my_seed` is the recipient computing `DH(recipient, owner)`.
///
/// # Returns
///
/// Returns the 48-byte grant authentication tag `[u8; 48]`, or
/// [`VaultError::AuthenticationFailed`] if `my_seed` mismatches `my_pk` or `X25519` yields an
/// all-zero shared secret.
fn owner_grant_tag(
    my_seed: &LockedHybridSeed,
    my_pk: &HybridPublicKey,
    owner_pk: &HybridPublicKey,
    recipient_pk: &HybridPublicKey,
    grant_transcript: &[u8],
    is_owner_role: bool,
) -> Result<[u8; 48], VaultError> {
    if !seed_matches_public_key(my_seed, my_pk) {
        return Err(VaultError::AuthenticationFailed);
    }
    let my_static = x25519_static_secret(my_seed);
    let owner_x25519 = PublicKey::from(owner_pk.x25519_pk);
    let recipient_x25519 = PublicKey::from(recipient_pk.x25519_pk);
    let dh = if is_owner_role {
        my_static.diffie_hellman(&recipient_x25519)
    } else {
        my_static.diffie_hellman(&owner_x25519)
    };
    if bool::from(dh.as_bytes().ct_eq(&[0u8; 32])) {
        return Err(VaultError::AuthenticationFailed);
    }
    let mut transcript_hasher = Sha384::new();
    transcript_hasher.update(owner_pk.mlkem1024_pk.as_slice());
    transcript_hasher.update(recipient_pk.mlkem1024_pk.as_slice());
    transcript_hasher.update(grant_transcript);
    let transcript_hash = transcript_hasher.finalize();
    let mut info = Zeroizing::new(Vec::with_capacity(
        40 + X25519_PK_LEN + transcript_hash.len(),
    ));
    info.extend_from_slice(b"coyote:v1:cnsa2:folder-owner-grant-mac:");
    info.extend_from_slice(&recipient_pk.x25519_pk);
    info.extend_from_slice(&transcript_hash);
    let hkdf = Hkdf::<Sha384>::new(Some(&owner_pk.x25519_pk), dh.as_bytes());
    let mut tag = Zeroizing::new([0u8; 48]);
    hkdf.expand(&info, tag.as_mut_slice())
        .map_err(|_| VaultError::Crypto("HKDF-SHA384 expansion failed"))?;
    Ok(*tag)
}

/// Computes the folder owner's 48-byte `owner_auth_tag` over `grant_transcript` bound to both
/// `owner_pk` and `recipient_pk` so non-owner members cannot forge folder grants to third parties.
///
/// # Arguments
///
/// * `owner_seed` - Folder owner's 96-byte page-locked [`LockedHybridSeed`].
/// * `owner_pk` - Folder owner's [`HybridPublicKey`].
/// * `recipient_pk` - Target member's [`HybridPublicKey`].
/// * `grant_transcript` - Canonical length-prefixed grant transcript bytes.
///
/// # Returns
///
/// Returns the 48-byte `owner_auth_tag` `[u8; 48]`, or [`VaultError::AuthenticationFailed`] /
/// [`VaultError::Crypto`] on key mismatch, low-order DH output, or HKDF failure.
pub fn compute_owner_grant_tag(
    owner_seed: &LockedHybridSeed,
    owner_pk: &HybridPublicKey,
    recipient_pk: &HybridPublicKey,
    grant_transcript: &[u8],
) -> Result<[u8; 48], VaultError> {
    owner_grant_tag(
        owner_seed,
        owner_pk,
        owner_pk,
        recipient_pk,
        grant_transcript,
        true,
    )
}

/// Recomputes the 48-byte owner grant MAC from the recipient's hybrid identity and `owner_pk` and
/// verifies it in constant time against `expected_tag`.
///
/// # Arguments
///
/// * `recipient_seed` - Recipient's 96-byte page-locked [`LockedHybridSeed`].
/// * `recipient_pk` - Recipient's [`HybridPublicKey`].
/// * `owner_pk` - Folder owner's validated [`HybridPublicKey`] from the grant roster.
/// * `grant_transcript` - Canonical length-prefixed grant transcript bytes.
/// * `expected_tag` - 48-byte `owner_auth_tag` carried inside the decrypted grant.
///
/// # Returns
///
/// Returns `Ok(())` when `expected_tag` matches in constant time, or
/// [`VaultError::AuthenticationFailed`] otherwise.
pub fn verify_owner_grant_tag(
    recipient_seed: &LockedHybridSeed,
    recipient_pk: &HybridPublicKey,
    owner_pk: &HybridPublicKey,
    grant_transcript: &[u8],
    expected_tag: &[u8; 48],
) -> Result<(), VaultError> {
    let actual = Zeroizing::new(owner_grant_tag(
        recipient_seed,
        recipient_pk,
        owner_pk,
        recipient_pk,
        grant_transcript,
        false,
    )?);
    if !bool::from(actual.ct_eq(expected_tag)) {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(())
}
