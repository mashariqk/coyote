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
use sha2::Sha384;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    VaultError,
    hardware::YubiKeyConfig,
    memory::{LockedHybridSeed, LockedKey},
    pqc::{MLKEM1024_PK_LEN, X25519_PK_LEN},
};

pub const DEFAULT_M_COST_KIB: u32 = 262_144;
pub const DEFAULT_T_COST: u32 = 3;
pub const DEFAULT_P_COST: u32 = 4;
pub const MIN_TEST_M_COST_KIB: u32 = 19_456;
pub const MAX_M_COST_KIB: u32 = 1_048_576;
pub const MAX_T_COST: u32 = 16;
pub const MAX_P_COST: u32 = 16;
pub const FACTOR_KEYFILE: u8 = 0b0000_0001;
pub const FACTOR_YUBIKEY: u8 = 0b0000_0010;

const KEK_INFO: &[u8] = b"coyote:v3:cnsa2:kek";
const DEK_WRAP_INFO: &[u8] = b"coyote:v3:cnsa2:dek-wrap-subkey";
const IDENTITY_WRAP_INFO: &[u8] = b"coyote:v3:cnsa2:identity-wrap-subkey";
const HEADER_DEK_AAD_PREFIX: &[u8] = b"coyote:v3:cnsa2:header-dek-aad:";
const IDENTITY_SEED_AAD_PREFIX: &[u8] = b"coyote:v3:cnsa2:identity-seed-aad:";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KdfParams {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
    pub salt: [u8; 16],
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
        if !(MIN_TEST_M_COST_KIB..=MAX_M_COST_KIB).contains(&self.m_cost_kib)
            || !(1..=MAX_T_COST).contains(&self.t_cost)
            || !(1..=MAX_P_COST).contains(&self.p_cost)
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
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DerivedAeadEnvelope {
    pub salt: [u8; 32],
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
}

pub fn derive_kek(
    master_password: &SecretString,
    secret_key: &LockedKey,
    params: &KdfParams,
) -> Result<LockedKey, VaultError> {
    params.validate()?;
    let argon_params = Params::new(params.m_cost_kib, params.t_cost, params.p_cost, Some(48))
        .map_err(|_| VaultError::Crypto("invalid Argon2id parameters"))?;
    let argon2 = Argon2::new_with_secret(
        secret_key.expose(),
        Algorithm::Argon2id,
        Version::V0x13,
        argon_params,
    )
    .map_err(|_| VaultError::Crypto("invalid Argon2id secret configuration"))?;

    let mut muk = Zeroizing::new([0u8; 48]);
    argon2
        .hash_password_into(
            master_password.expose_secret().as_bytes(),
            &params.salt,
            muk.as_mut_slice(),
        )
        .map_err(|_| VaultError::Crypto("Argon2id derivation failed"))?;

    let hkdf = Hkdf::<Sha384>::new(Some(&params.salt), muk.as_slice());
    let mut kek = Zeroizing::new([0u8; 32]);
    hkdf.expand(KEK_INFO, kek.as_mut_slice())
        .map_err(|_| VaultError::Crypto("HKDF-SHA384 expansion failed"))?;
    LockedKey::from_mut_array(&mut kek)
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
    let mut salt = [0u8; 32];
    let mut nonce = [0u8; 12];
    getrandom::fill(&mut salt).map_err(|_| VaultError::Rng)?;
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

pub fn header_dek_aad(
    version: u32,
    params: &KdfParams,
    x25519_pk: &[u8; X25519_PK_LEN],
    mlkem_pk: &[u8; MLKEM1024_PK_LEN],
) -> Vec<u8> {
    let canonical = params.canonical_bytes();
    let mut aad = Vec::with_capacity(
        HEADER_DEK_AAD_PREFIX.len() + 4 + canonical.len() + X25519_PK_LEN + MLKEM1024_PK_LEN,
    );
    aad.extend_from_slice(HEADER_DEK_AAD_PREFIX);
    aad.extend_from_slice(&version.to_le_bytes());
    aad.extend_from_slice(&canonical);
    aad.extend_from_slice(x25519_pk);
    aad.extend_from_slice(mlkem_pk);
    aad
}

pub fn wrap_dek(
    kek: &LockedKey,
    dek: &LockedKey,
    version: u32,
    params: &KdfParams,
    x25519_pk: &[u8; X25519_PK_LEN],
    mlkem_pk: &[u8; MLKEM1024_PK_LEN],
) -> Result<DerivedAeadEnvelope, VaultError> {
    let aad = header_dek_aad(version, params, x25519_pk, mlkem_pk);
    aead_seal_with_subkey(kek.expose(), DEK_WRAP_INFO, dek.expose(), &aad)
}

pub fn unwrap_dek(
    kek: &LockedKey,
    envelope: &DerivedAeadEnvelope,
    version: u32,
    params: &KdfParams,
    x25519_pk: &[u8; X25519_PK_LEN],
    mlkem_pk: &[u8; MLKEM1024_PK_LEN],
) -> Result<LockedKey, VaultError> {
    let aad = header_dek_aad(version, params, x25519_pk, mlkem_pk);
    let plaintext = aead_open_with_subkey(kek.expose(), DEK_WRAP_INFO, envelope, &aad)?;
    if plaintext.len() != 32 {
        return Err(VaultError::AuthenticationFailed);
    }
    let mut dek = Zeroizing::new([0u8; 32]);
    dek.as_mut_slice().copy_from_slice(&plaintext);
    LockedKey::from_mut_array(&mut dek)
}

pub fn identity_seed_aad(
    version: u32,
    x25519_pk: &[u8; X25519_PK_LEN],
    mlkem_pk: &[u8; MLKEM1024_PK_LEN],
) -> Vec<u8> {
    let mut aad =
        Vec::with_capacity(IDENTITY_SEED_AAD_PREFIX.len() + 4 + X25519_PK_LEN + MLKEM1024_PK_LEN);
    aad.extend_from_slice(IDENTITY_SEED_AAD_PREFIX);
    aad.extend_from_slice(&version.to_le_bytes());
    aad.extend_from_slice(x25519_pk);
    aad.extend_from_slice(mlkem_pk);
    aad
}

pub fn wrap_hybrid_seed(
    dek: &LockedKey,
    hybrid_seed: &LockedHybridSeed,
    version: u32,
    x25519_pk: &[u8; X25519_PK_LEN],
    mlkem_pk: &[u8; MLKEM1024_PK_LEN],
) -> Result<DerivedAeadEnvelope, VaultError> {
    let aad = identity_seed_aad(version, x25519_pk, mlkem_pk);
    aead_seal_with_subkey(dek.expose(), IDENTITY_WRAP_INFO, hybrid_seed.expose(), &aad)
}

pub fn unwrap_hybrid_seed(
    dek: &LockedKey,
    envelope: &DerivedAeadEnvelope,
    version: u32,
    x25519_pk: &[u8; X25519_PK_LEN],
    mlkem_pk: &[u8; MLKEM1024_PK_LEN],
) -> Result<LockedHybridSeed, VaultError> {
    let aad = identity_seed_aad(version, x25519_pk, mlkem_pk);
    let plaintext = aead_open_with_subkey(dek.expose(), IDENTITY_WRAP_INFO, envelope, &aad)?;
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

pub(crate) fn zeroizing_array<const N: usize>(
    bytes: &[u8],
) -> Result<Zeroizing<[u8; N]>, VaultError> {
    if bytes.len() != N {
        return Err(VaultError::AuthenticationFailed);
    }
    let mut output = Zeroizing::new([0u8; N]);
    output.copy_from_slice(bytes);
    Ok(output)
}

pub fn derive_composite_pepper(
    salt: &[u8; 16],
    keyfile_factor: Option<&LockedKey>,
    yubikey_factor: Option<&LockedKey>,
) -> Result<(u8, LockedKey), VaultError> {
    let mut factor_mask = 0u8;
    let mut ikm = Zeroizing::new(Vec::with_capacity(65));
    if let Some(keyfile) = keyfile_factor {
        factor_mask |= FACTOR_KEYFILE;
        ikm.push(factor_mask);
        ikm.extend_from_slice(keyfile.expose());
    }
    if let Some(yubikey) = yubikey_factor {
        factor_mask |= FACTOR_YUBIKEY;
        if factor_mask == FACTOR_YUBIKEY {
            ikm.push(factor_mask);
        } else if let Some(first) = ikm.first_mut() {
            *first = factor_mask;
        }
        ikm.extend_from_slice(yubikey.expose());
    }
    if factor_mask == 0 {
        return Err(VaultError::Crypto(
            "at least one keyfile or YubiKey possession factor is required",
        ));
    }
    let hkdf = Hkdf::<Sha384>::new(Some(salt), &ikm);
    let mut pepper = Zeroizing::new([0u8; 32]);
    hkdf.expand(b"coyote:v3:cnsa2:composite-pepper", pepper.as_mut_slice())
        .map_err(|_| VaultError::Crypto("HKDF-SHA384 expansion failed"))?;
    Ok((factor_mask, LockedKey::from_mut_array(&mut pepper)?))
}

pub fn derive_slot_kek(
    master_password: &SecretString,
    composite_pepper: &LockedKey,
    params: &KdfParams,
) -> Result<LockedKey, VaultError> {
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
    argon2
        .hash_password_into(
            master_password.expose_secret().as_bytes(),
            &params.salt,
            muk.as_mut_slice(),
        )
        .map_err(|_| VaultError::Crypto("Argon2id derivation failed"))?;
    let hkdf = Hkdf::<Sha384>::new(Some(&params.salt), muk.as_slice());
    let mut kek = Zeroizing::new([0u8; 32]);
    hkdf.expand(b"coyote:v3:cnsa2:slot-kek", kek.as_mut_slice())
        .map_err(|_| VaultError::Crypto("HKDF-SHA384 expansion failed"))?;
    LockedKey::from_mut_array(&mut kek)
}

#[allow(clippy::too_many_arguments)]
pub fn slot_dek_aad(
    version: u32,
    slot_id: &Uuid,
    label: &str,
    factor_mask: u8,
    params: &KdfParams,
    yubikey: Option<(&YubiKeyConfig, &[u8; 32])>,
    x25519_pk: &[u8; X25519_PK_LEN],
    mlkem_pk: &[u8; MLKEM1024_PK_LEN],
) -> Result<Vec<u8>, VaultError> {
    if factor_mask == 0 || factor_mask & !(FACTOR_KEYFILE | FACTOR_YUBIKEY) != 0 {
        return Err(VaultError::Crypto("invalid slot factor mask"));
    }
    let mut aad = Vec::new();
    aad.extend_from_slice(b"coyote:v3:cnsa2:slot-dek-aad:");
    aad.extend_from_slice(&version.to_le_bytes());
    aad.extend_from_slice(slot_id.as_bytes());
    aad.extend_from_slice(&(label.len() as u32).to_le_bytes());
    aad.extend_from_slice(label.as_bytes());
    aad.push(factor_mask);
    aad.extend_from_slice(&params.canonical_bytes());
    if let Some((config, challenge)) = yubikey {
        config.validate()?;
        aad.push(1);
        aad.extend_from_slice(challenge);
        let canonical = config.canonical_bytes();
        aad.extend_from_slice(&(canonical.len() as u32).to_le_bytes());
        aad.extend_from_slice(&canonical);
    } else {
        aad.push(0);
    }
    aad.extend_from_slice(x25519_pk);
    aad.extend_from_slice(mlkem_pk);
    Ok(aad)
}

#[allow(clippy::too_many_arguments)]
pub fn wrap_slot_dek(
    kek: &LockedKey,
    dek: &LockedKey,
    version: u32,
    slot_id: &Uuid,
    label: &str,
    factor_mask: u8,
    params: &KdfParams,
    yubikey: Option<(&YubiKeyConfig, &[u8; 32])>,
    x25519_pk: &[u8; X25519_PK_LEN],
    mlkem_pk: &[u8; MLKEM1024_PK_LEN],
) -> Result<DerivedAeadEnvelope, VaultError> {
    let aad = slot_dek_aad(
        version,
        slot_id,
        label,
        factor_mask,
        params,
        yubikey,
        x25519_pk,
        mlkem_pk,
    )?;
    aead_seal_with_subkey(
        kek.expose(),
        b"coyote:v3:cnsa2:slot-dek-wrap-subkey",
        dek.expose(),
        &aad,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn unwrap_slot_dek(
    kek: &LockedKey,
    envelope: &DerivedAeadEnvelope,
    version: u32,
    slot_id: &Uuid,
    label: &str,
    factor_mask: u8,
    params: &KdfParams,
    yubikey: Option<(&YubiKeyConfig, &[u8; 32])>,
    x25519_pk: &[u8; X25519_PK_LEN],
    mlkem_pk: &[u8; MLKEM1024_PK_LEN],
) -> Result<LockedKey, VaultError> {
    let aad = slot_dek_aad(
        version,
        slot_id,
        label,
        factor_mask,
        params,
        yubikey,
        x25519_pk,
        mlkem_pk,
    )
    .map_err(|_| VaultError::AuthenticationFailed)?;
    let plaintext = aead_open_with_subkey(
        kek.expose(),
        b"coyote:v3:cnsa2:slot-dek-wrap-subkey",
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

pub fn slots_manifest_aad(
    version: u32,
    x25519_pk: &[u8; X25519_PK_LEN],
    mlkem_pk: &[u8; MLKEM1024_PK_LEN],
    all_slots_sha384: &[u8; 48],
) -> Vec<u8> {
    let mut aad = Vec::new();
    aad.extend_from_slice(b"coyote:v3:cnsa2:slots-manifest-aad:");
    aad.extend_from_slice(&version.to_le_bytes());
    aad.extend_from_slice(x25519_pk);
    aad.extend_from_slice(mlkem_pk);
    aad.extend_from_slice(all_slots_sha384);
    aad
}

pub fn wrap_slots_manifest(
    dek: &LockedKey,
    version: u32,
    slot_count: u32,
    x25519_pk: &[u8; X25519_PK_LEN],
    mlkem_pk: &[u8; MLKEM1024_PK_LEN],
    all_slots_sha384: &[u8; 48],
) -> Result<DerivedAeadEnvelope, VaultError> {
    let aad = slots_manifest_aad(version, x25519_pk, mlkem_pk, all_slots_sha384);
    aead_seal_with_subkey(
        dek.expose(),
        b"coyote:v3:cnsa2:slots-manifest-subkey",
        &slot_count.to_le_bytes(),
        &aad,
    )
}

pub fn unwrap_slots_manifest(
    dek: &LockedKey,
    envelope: &DerivedAeadEnvelope,
    version: u32,
    x25519_pk: &[u8; X25519_PK_LEN],
    mlkem_pk: &[u8; MLKEM1024_PK_LEN],
    all_slots_sha384: &[u8; 48],
) -> Result<u32, VaultError> {
    let aad = slots_manifest_aad(version, x25519_pk, mlkem_pk, all_slots_sha384);
    let plaintext = aead_open_with_subkey(
        dek.expose(),
        b"coyote:v3:cnsa2:slots-manifest-subkey",
        envelope,
        &aad,
    )?;
    let count = bytes_to_array::<4>(&plaintext)?;
    Ok(u32::from_le_bytes(count))
}
