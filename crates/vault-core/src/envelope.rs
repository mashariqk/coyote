// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    VaultError,
    crypto::{DerivedAeadEnvelope, aead_open_with_subkey, aead_seal_with_subkey},
    memory::LockedKey,
};

pub const PAD_BLOCK_SIZE: usize = 512;
pub const MAX_RECORD_PLAINTEXT_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_RECORD_CIPHERTEXT_BYTES: usize = MAX_RECORD_PLAINTEXT_BYTES + PAD_BLOCK_SIZE + 16;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
#[serde(rename_all = "snake_case")]
pub enum RecordKind {
    #[default]
    Real,
    Chaff,
}

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct VaultRecord {
    #[serde(default)]
    pub kind: RecordKind,
    pub title: String,
    pub username: String,
    pub password: String,
    pub url: Option<String>,
    pub notes: Option<String>,
    pub updated_at_unix: i64,
}

pub fn generate_chaff_record() -> Result<VaultRecord, VaultError> {
    let mut selector = Zeroizing::new([0u8; 1]);
    getrandom::fill(selector.as_mut_slice()).map_err(|_| VaultError::Rng)?;
    let long_notes = selector.first().is_some_and(|byte| *byte < 32);
    Ok(VaultRecord {
        kind: RecordKind::Chaff,
        title: random_base64::<24>()?,
        username: random_base64::<18>()?,
        password: random_base64::<36>()?,
        url: None,
        notes: if long_notes {
            Some(random_base64::<336>()?)
        } else {
            None
        },
        updated_at_unix: 0,
    })
}

fn random_base64<const N: usize>() -> Result<String, VaultError> {
    let mut bytes = Zeroizing::new([0u8; N]);
    getrandom::fill(bytes.as_mut_slice()).map_err(|_| VaultError::Rng)?;
    Ok(STANDARD_NO_PAD.encode(bytes.as_slice()))
}

pub fn pad_payload(plaintext: &[u8]) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    if plaintext.len() > MAX_RECORD_PLAINTEXT_BYTES {
        return Err(VaultError::Serialization);
    }
    let padded_len = plaintext
        .len()
        .checked_add(1)
        .ok_or(VaultError::Serialization)?
        .div_ceil(PAD_BLOCK_SIZE)
        .checked_mul(PAD_BLOCK_SIZE)
        .ok_or(VaultError::Serialization)?;
    let mut padded = Zeroizing::new(vec![0u8; padded_len]);
    if let Some(destination) = padded.get_mut(..plaintext.len()) {
        destination.copy_from_slice(plaintext);
    }
    if let Some(marker) = padded.get_mut(plaintext.len()) {
        *marker = 0x80;
    }
    Ok(padded)
}

pub fn unpad_payload(padded: &[u8]) -> Result<&[u8], VaultError> {
    if padded.is_empty() || !padded.len().is_multiple_of(PAD_BLOCK_SIZE) {
        return Err(VaultError::AuthenticationFailed);
    }
    let marker_index = padded
        .iter()
        .rposition(|byte| *byte != 0)
        .ok_or(VaultError::AuthenticationFailed)?;
    if padded.get(marker_index) != Some(&0x80) {
        return Err(VaultError::AuthenticationFailed);
    }
    padded
        .get(..marker_index)
        .ok_or(VaultError::AuthenticationFailed)
}

fn item_domain_info(id: &Uuid, revision: u64) -> Vec<u8> {
    format!("coyote:v1:cnsa2:item-subkey:{id}:rev:{revision}").into_bytes()
}

fn item_aad(id: &Uuid, revision: u64) -> Vec<u8> {
    format!("coyote:v1:cnsa2:item-aad:{id}:rev:{revision}").into_bytes()
}

pub fn encrypt_record(
    dek: &LockedKey,
    id: &Uuid,
    revision: u64,
    record: &VaultRecord,
) -> Result<DerivedAeadEnvelope, VaultError> {
    let serialized =
        Zeroizing::new(serde_json::to_vec(record).map_err(|_| VaultError::Serialization)?);
    let padded = pad_payload(&serialized)?;
    aead_seal_with_subkey(
        dek.expose(),
        &item_domain_info(id, revision),
        &padded,
        &item_aad(id, revision),
    )
}

pub fn decrypt_record(
    dek: &LockedKey,
    id: &Uuid,
    revision: u64,
    envelope: &DerivedAeadEnvelope,
) -> Result<VaultRecord, VaultError> {
    if envelope.ciphertext.len() < PAD_BLOCK_SIZE + 16
        || envelope.ciphertext.len() > MAX_RECORD_CIPHERTEXT_BYTES
    {
        return Err(VaultError::AuthenticationFailed);
    }
    let padded = aead_open_with_subkey(
        dek.expose(),
        &item_domain_info(id, revision),
        envelope,
        &item_aad(id, revision),
    )?;
    let plaintext = unpad_payload(&padded)?;
    serde_json::from_slice(plaintext).map_err(|_| VaultError::Serialization)
}
