// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Hybrid post-quantum key encapsulation (`X25519` + FIPS 203 `ML-KEM-1024`) and folder owner MACs.
//!
//! Combines classical `X25519` Diffie-Hellman (rejecting RFC 7748 low-order shared secrets in
//! constant time) with `ML-KEM-1024` (validating recipient modulus bounds prior to encapsulation)
//! and binds both ciphertexts and public keys into `HKDF-SHA384`. Also carries each member's
//! `max_supported_object_bytes` capability inside [`RecipientKeyBundle`] so future releases can
//! verify shared-folder roster readiness before upgrading sync block sizes.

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

pub const X25519_PK_LEN: usize = 32;
pub const MLKEM1024_PK_LEN: usize = 1568;
pub const MLKEM1024_CT_LEN: usize = 1568;
const MLKEM1024_SK_LEN: usize = 3168;
const HYBRID_SUITE: &str = "X25519-ML-KEM-1024-HKDF-SHA384-AES-256-GCM";
const KEM_INFO_PREFIX: &[u8] = b"coyote:v1:cnsa2:hybrid-kem:x25519-mlkem1024:";
const SHARE_SUBKEY_INFO: &[u8] = b"coyote:v1:cnsa2:share-payload-subkey";
const SHARE_AAD_PREFIX: &[u8] = b"coyote:v1:cnsa2:share-payload-aad:";
const PUBKEY_FINGERPRINT_DOMAIN: &[u8] = b"coyote:v1:cnsa2:pubkey-fingerprint:";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HybridPublicKey {
    pub x25519_pk: [u8; X25519_PK_LEN],
    pub mlkem1024_pk: Box<[u8; MLKEM1024_PK_LEN]>,
}

impl HybridPublicKey {
    pub fn short_fingerprint(&self) -> String {
        let mut hasher = Sha384::new();
        hasher.update(PUBKEY_FINGERPRINT_DOMAIN);
        hasher.update(self.x25519_pk);
        hasher.update(self.mlkem1024_pk.as_slice());
        hasher
            .finalize()
            .iter()
            .take(16)
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HybridEncapsulation {
    #[serde(with = "ephemeral_x25519_base64")]
    pub ephemeral_x25519_pk: [u8; X25519_PK_LEN],
    #[serde(with = "mlkem_ciphertext_base64")]
    pub mlkem1024_ciphertext: Box<[u8; MLKEM1024_CT_LEN]>,
}

impl std::fmt::Debug for HybridEncapsulation {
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

    pub fn serialize<S>(bytes: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&STANDARD_NO_PAD.encode(bytes))
    }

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

    pub fn serialize<S>(bytes: &[u8; MLKEM1024_CT_LEN], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&STANDARD_NO_PAD.encode(bytes.as_slice()))
    }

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

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealedShareEnvelope {
    pub encapsulation: HybridEncapsulation,
    #[serde(with = "crate::crypto::record_envelope_serde")]
    pub payload: DerivedAeadEnvelope,
}

impl std::fmt::Debug for SealedShareEnvelope {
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

const fn default_recipient_max_object_bytes() -> u32 {
    crate::sync::SYNC_OBJECT_BYTES_V1
}

impl RecipientKeyBundle {
    /// Encodes a [`HybridPublicKey`] with this build's [`crate::sync::MAX_SUPPORTED_OBJECT_BYTES`].
    pub fn from_public_key(public_key: &HybridPublicKey) -> Self {
        Self {
            version: 1,
            suite: HYBRID_SUITE.to_owned(),
            x25519_public_key: STANDARD_NO_PAD.encode(public_key.x25519_pk),
            mlkem1024_public_key: STANDARD_NO_PAD.encode(public_key.mlkem1024_pk.as_slice()),
            max_supported_object_bytes: crate::sync::MAX_SUPPORTED_OBJECT_BYTES,
        }
    }

    /// Validates version, suite, `max_supported_object_bytes` capability, X25519 contributory
    /// behavior, and FIPS 203 `ML-KEM-1024` public-key coefficient bounds.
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

fn x25519_static_secret(seed: &LockedHybridSeed) -> StaticSecret {
    let mut x_seed = Zeroizing::new([0u8; X25519_PK_LEN]);
    let (x_bytes, _) = seed.expose().split_at(X25519_PK_LEN);
    x_seed.copy_from_slice(x_bytes);
    StaticSecret::from(*x_seed)
}

fn mlkem_key_pair(seed: &LockedHybridSeed) -> MlKem1024KeyPair {
    let mut pq_seed = Zeroizing::new([0u8; 64]);
    let (_, pq_bytes) = seed.expose().split_at(X25519_PK_LEN);
    pq_seed.copy_from_slice(pq_bytes);
    mlkem1024::generate_key_pair(*pq_seed)
}

#[inline(always)]
fn wipe_mlkem_private_key(key_pair: MlKem1024KeyPair) {
    let (mut private_key, _) = key_pair.into_parts();
    core::ops::IndexMut::index_mut(&mut private_key, 0..MLKEM1024_SK_LEN).zeroize();
}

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

pub(crate) fn max_base64_encoded_chars(max_decoded_bytes: usize) -> usize {
    max_decoded_bytes
        .saturating_div(3)
        .saturating_add(1)
        .saturating_mul(4)
        .saturating_add(64)
}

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

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a bounded Base64 string")
        }

        fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            if value.len() > self.max_len {
                return Err(E::custom("Base64 string exceeds size bound"));
            }
            Ok(Zeroizing::new(value.to_owned()))
        }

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
    STANDARD_NO_PAD
        .decode(unpadded)
        .map(Zeroizing::new)
        .map_err(|_| ())
}

pub mod vec_base64_flexible {
    use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
    use serde::{Deserializer, Serializer};

    pub fn serialize<S>(bytes: &Vec<u8>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&STANDARD_NO_PAD.encode(bytes))
    }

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
