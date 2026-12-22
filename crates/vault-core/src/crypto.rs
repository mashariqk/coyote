// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    VaultError,
    envelope::{MAX_RECORD_CIPHERTEXT_BYTES, PAD_BLOCK_SIZE, pad_payload, unpad_payload},
    hardware::YubiKeyConfig,
    memory::{LockedHybridSeed, LockedKey},
};

pub const DEFAULT_M_COST_KIB: u32 = 262_144;
pub const DEFAULT_T_COST: u32 = 3;
pub const DEFAULT_P_COST: u32 = 4;
pub const MIN_TEST_M_COST_KIB: u32 = 19_456;
pub const MAX_M_COST_KIB: u32 = 1_048_576;
pub const MAX_T_COST: u32 = 16;
pub const MAX_P_COST: u32 = 16;
pub const MAX_KDF_WORK_FACTOR_KIB: u64 = 8 * 1_048_576;
pub const MAX_MASTER_PASSWORD_BYTES: usize = 1024 * 1024;
pub const FACTOR_KEYFILE: u8 = 0b0000_0001;
pub const FACTOR_YUBIKEY: u8 = 0b0000_0010;

const IDENTITY_WRAP_INFO: &[u8] = b"coyote:v1:cnsa2:identity-wrap-subkey";
const IDENTITY_SEED_AAD_PREFIX: &[u8] = b"coyote:v1:cnsa2:identity-seed-aad:";

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KdfParams {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
    pub salt: [u8; 16],
}

impl std::fmt::Debug for KdfParams {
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
    pub fn new_default() -> Result<Self, VaultError> {
        Self::with_costs(DEFAULT_M_COST_KIB, DEFAULT_T_COST, DEFAULT_P_COST)
    }

    pub fn new_for_testing() -> Result<Self, VaultError> {
        Self::with_costs(MIN_TEST_M_COST_KIB, 1, 1)
    }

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

    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(28);
        bytes.extend_from_slice(&self.m_cost_kib.to_le_bytes());
        bytes.extend_from_slice(&self.t_cost.to_le_bytes());
        bytes.extend_from_slice(&self.p_cost.to_le_bytes());
        bytes.extend_from_slice(&self.salt);
        bytes
    }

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
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DerivedAeadEnvelope")
            .field("salt", &"[REDACTED]")
            .field("nonce", &"[REDACTED]")
            .field("ciphertext_len", &self.ciphertext.len())
            .finish()
    }
}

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

    pub fn serialize<S>(envelope: &DerivedAeadEnvelope, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        envelope.serialize(serializer)
    }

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

    pub fn serialize<S, const N: usize>(bytes: &[u8; N], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&STANDARD_NO_PAD.encode(bytes))
    }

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

fn authenticated_data(caller_aad: &[u8], salt: &[u8; 32], nonce: &[u8; 12]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(caller_aad.len().saturating_add(44));
    aad.extend_from_slice(caller_aad);
    aad.extend_from_slice(salt);
    aad.extend_from_slice(nonce);
    aad
}

pub fn aead_seal_with_subkey(
    parent_key: &[u8; 32],
    domain_info: &[u8],
    plaintext: &[u8],
    caller_aad: &[u8],
) -> Result<DerivedAeadEnvelope, VaultError> {
    aead_seal_with_subkey_internal(parent_key, domain_info, plaintext, caller_aad)
}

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

pub fn identity_seed_aad(version: u32) -> Vec<u8> {
    let mut aad = Vec::with_capacity(IDENTITY_SEED_AAD_PREFIX.len() + 4);
    aad.extend_from_slice(IDENTITY_SEED_AAD_PREFIX);
    aad.extend_from_slice(&version.to_le_bytes());
    aad
}

pub fn derive_local_recovery_secret(
    recovery_seed: &LockedKey,
) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    let hkdf = Hkdf::<Sha384>::new(None, recovery_seed.expose());
    let mut secret = Zeroizing::new([0u8; 32]);
    hkdf.expand(
        b"coyote:v1:cnsa2:recovery-local-secret",
        secret.as_mut_slice(),
    )
    .map_err(|_| VaultError::Crypto("local recovery secret expansion failed"))?;
    Ok(secret)
}

pub fn derive_local_recovery_kek(
    recovery_seed: &LockedKey,
    master_password: &SecretString,
    params: &KdfParams,
) -> Result<LockedKey, VaultError> {
    params.validate()?;
    let secret = derive_local_recovery_secret(recovery_seed)?;
    let argon2 = Argon2::new_with_secret(
        secret.as_slice(),
        Algorithm::Argon2id,
        Version::V0x13,
        Params::new(params.m_cost_kib, params.t_cost, params.p_cost, Some(48))
            .map_err(|_| VaultError::Crypto("invalid local recovery Argon2id parameters"))?,
    )
    .map_err(|_| VaultError::Crypto("invalid local recovery secret configuration"))?;
    let mut muk = Zeroizing::new([0u8; 48]);
    argon2_hash_into_zeroized(
        &argon2,
        master_password.expose_secret().as_bytes(),
        &params.salt,
        muk.as_mut_slice(),
    )?;
    let hkdf = Hkdf::<Sha384>::new(Some(&params.salt), muk.as_slice());
    let mut key = Zeroizing::new([0u8; 32]);
    hkdf.expand(b"coyote:v1:cnsa2:recovery-local-kek", key.as_mut_slice())
        .map_err(|_| VaultError::Crypto("local recovery key expansion failed"))?;
    LockedKey::from_mut_array(&mut key)
}

fn local_recovery_aad(identity_commitment: &[u8; 48]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(48 + 48);
    aad.extend_from_slice(b"coyote:v1:cnsa2:recovery-local-wrap");
    aad.extend_from_slice(identity_commitment);
    aad
}

pub fn wrap_recovery_dek(
    recovery_seed: &LockedKey,
    master_password: &SecretString,
    dek: &LockedKey,
    params: &KdfParams,
    identity_commitment: &[u8; 48],
) -> Result<DerivedAeadEnvelope, VaultError> {
    let key = derive_local_recovery_kek(recovery_seed, master_password, params)?;
    aead_seal_with_subkey(
        key.expose(),
        b"coyote:v1:cnsa2:recovery-local-dek-subkey",
        dek.expose(),
        &local_recovery_aad(identity_commitment),
    )
}

pub fn unwrap_recovery_dek(
    recovery_seed: &LockedKey,
    master_password: &SecretString,
    envelope: &DerivedAeadEnvelope,
    params: &KdfParams,
    identity_commitment: &[u8; 48],
) -> Result<LockedKey, VaultError> {
    if envelope.ciphertext.len() != 48 {
        return Err(VaultError::AuthenticationFailed);
    }
    let key = derive_local_recovery_kek(recovery_seed, master_password, params)
        .map_err(|_| VaultError::AuthenticationFailed)?;
    let plaintext = aead_open_with_subkey(
        key.expose(),
        b"coyote:v1:cnsa2:recovery-local-dek-subkey",
        envelope,
        &local_recovery_aad(identity_commitment),
    )?;
    let mut dek = Zeroizing::new(bytes_to_array::<32>(&plaintext)?);
    LockedKey::from_mut_array(&mut dek).map_err(|_| VaultError::AuthenticationFailed)
}

pub fn identity_envelope_commitment(
    version: u32,
    wrapped_identity: &DerivedAeadEnvelope,
) -> [u8; 48] {
    let mut hasher = Sha384::new();
    hasher.update(b"coyote:v1:cnsa2:identity-envelope:");
    hasher.update(version.to_le_bytes());
    hasher.update(wrapped_identity.salt);
    hasher.update(wrapped_identity.nonce);
    hasher.update((wrapped_identity.ciphertext.len() as u64).to_le_bytes());
    hasher.update(&wrapped_identity.ciphertext);
    let mut output = [0u8; 48];
    output.copy_from_slice(&hasher.finalize());
    output
}

pub fn wrap_hybrid_seed(
    dek: &LockedKey,
    hybrid_seed: &LockedHybridSeed,
    version: u32,
) -> Result<DerivedAeadEnvelope, VaultError> {
    aead_seal_with_subkey(
        dek.expose(),
        IDENTITY_WRAP_INFO,
        hybrid_seed.expose(),
        &identity_seed_aad(version),
    )
}

pub fn unwrap_hybrid_seed(
    dek: &LockedKey,
    envelope: &DerivedAeadEnvelope,
    version: u32,
) -> Result<LockedHybridSeed, VaultError> {
    if envelope.ciphertext.len() != 96 + 16 {
        return Err(VaultError::AuthenticationFailed);
    }
    let plaintext = aead_open_with_subkey(
        dek.expose(),
        IDENTITY_WRAP_INFO,
        envelope,
        &identity_seed_aad(version),
    )?;
    if plaintext.len() != 96 {
        return Err(VaultError::AuthenticationFailed);
    }
    let mut seed = Zeroizing::new([0u8; 96]);
    seed.as_mut_slice().copy_from_slice(&plaintext);
    LockedHybridSeed::from_mut_array(&mut seed)
}

pub(crate) fn bytes_to_array<const N: usize>(bytes: &[u8]) -> Result<[u8; N], VaultError> {
    <[u8; N]>::try_from(bytes).map_err(|_| VaultError::AuthenticationFailed)
}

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

pub(crate) fn argon2_hash_into_zeroized(
    argon2: &Argon2<'_>,
    password: &[u8],
    salt: &[u8; 16],
    out: &mut [u8],
) -> Result<(), VaultError> {
    let block_count = argon2.params().block_count();
    let mut blocks = Zeroizing::new(vec![argon2::Block::default(); block_count]);
    argon2
        .hash_password_into_with_memory(password, salt, out, blocks.as_mut_slice())
        .map_err(|_| VaultError::Crypto("Argon2id derivation failed"))
}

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

pub struct SlotBinding<'a> {
    pub version: u32,
    pub slot_id: &'a Uuid,
    pub factor_mask: u8,
    pub params: &'a KdfParams,
    pub yubikey: Option<(&'a YubiKeyConfig, &'a [u8; 32])>,
    pub identity_commitment: &'a [u8; 48],
}

pub fn slot_dek_aad(binding: &SlotBinding<'_>) -> Result<Vec<u8>, VaultError> {
    if binding.factor_mask == 0 || binding.factor_mask & !(FACTOR_KEYFILE | FACTOR_YUBIKEY) != 0 {
        return Err(VaultError::Crypto("invalid slot factor mask"));
    }
    if (binding.factor_mask & FACTOR_YUBIKEY != 0) != binding.yubikey.is_some() {
        return Err(VaultError::Crypto(
            "slot factor mask does not match YubiKey binding presence",
        ));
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

pub fn unwrap_slot_dek(
    kek: &LockedKey,
    envelope: &DerivedAeadEnvelope,
    binding: &SlotBinding<'_>,
) -> Result<LockedKey, VaultError> {
    if envelope.ciphertext.len() != 32 + 16 {
        return Err(VaultError::AuthenticationFailed);
    }
    let aad = slot_dek_aad(binding).map_err(|_| VaultError::AuthenticationFailed)?;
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

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct SlotMetadata {
    #[zeroize(skip)]
    pub slot_id: Uuid,
    pub label: String,
    pub created_at_unix: i64,
}

impl std::fmt::Debug for SlotMetadata {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SlotMetadata")
            .field("slot_id", &self.slot_id)
            .field("label", &"[REDACTED]")
            .field("created_at_unix", &"[REDACTED]")
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct SlotsManifest {
    pub version: u32,
    pub recovery_seed: [u8; 32],
    pub slots: Vec<SlotMetadata>,
    #[zeroize(skip)]
    pub sync_state: Option<Box<crate::sync::CloudSyncState>>,
}

impl std::fmt::Debug for SlotsManifest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SlotsManifest")
            .field("version", &self.version)
            .field("slot_count", &self.slots.len())
            .finish()
    }
}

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

pub fn wrap_slots_manifest(
    dek: &LockedKey,
    version: u32,
    manifest: &SlotsManifest,
    identity_commitment: &[u8; 48],
    all_slots_sha384: &[u8; 48],
) -> Result<DerivedAeadEnvelope, VaultError> {
    let serialized =
        Zeroizing::new(serde_json::to_vec(manifest).map_err(|_| VaultError::Serialization)?);
    let padded = pad_payload(&serialized)?;
    aead_seal_with_subkey(
        dek.expose(),
        b"coyote:v1:cnsa2:slots-manifest-subkey",
        &padded,
        &slots_manifest_aad(version, identity_commitment, all_slots_sha384),
    )
}

pub fn unwrap_slots_manifest(
    dek: &LockedKey,
    envelope: &DerivedAeadEnvelope,
    version: u32,
    identity_commitment: &[u8; 48],
    all_slots_sha384: &[u8; 48],
) -> Result<SlotsManifest, VaultError> {
    let valid_len = envelope.ciphertext.len() <= MAX_RECORD_CIPHERTEXT_BYTES
        && envelope
            .ciphertext
            .len()
            .checked_sub(16)
            .is_some_and(|len| len >= PAD_BLOCK_SIZE && len.is_multiple_of(PAD_BLOCK_SIZE));
    if !valid_len {
        return Err(VaultError::AuthenticationFailed);
    }
    let plaintext = aead_open_with_subkey(
        dek.expose(),
        b"coyote:v1:cnsa2:slots-manifest-subkey",
        envelope,
        &slots_manifest_aad(version, identity_commitment, all_slots_sha384),
    )?;
    let serialized = unpad_payload(&plaintext)?;
    serde_json::from_slice(serialized).map_err(|_| VaultError::AuthenticationFailed)
}
