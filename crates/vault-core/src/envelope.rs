// Copyright 2026 Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    VaultError,
    crypto::{DerivedAeadEnvelope, aead_open_with_subkey, aead_seal_with_subkey},
    memory::LockedKey,
};

pub const PAD_BLOCK_SIZE: usize = 512;

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct VaultRecord {
    pub title: String,
    pub username: String,
    pub password: String,
    pub url: Option<String>,
    pub notes: Option<String>,
    pub updated_at_unix: i64,
}

pub fn pad_payload(plaintext: &[u8]) -> Zeroizing<Vec<u8>> {
    let padded_len = plaintext
        .len()
        .saturating_add(1)
        .saturating_add(PAD_BLOCK_SIZE - 1)
        / PAD_BLOCK_SIZE
        * PAD_BLOCK_SIZE;
    let mut padded = Zeroizing::new(vec![0u8; padded_len]);
    if let Some(destination) = padded.get_mut(..plaintext.len()) {
        destination.copy_from_slice(plaintext);
    }
    if let Some(marker) = padded.get_mut(plaintext.len()) {
        *marker = 0x80;
    }
    padded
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
    format!("coyote:v2:cnsa2:item-subkey:{id}:rev:{revision}").into_bytes()
}

fn item_aad(id: &Uuid, revision: u64) -> Vec<u8> {
    format!("coyote:v2:cnsa2:item-aad:{id}:rev:{revision}").into_bytes()
}

pub fn encrypt_record(
    dek: &LockedKey,
    id: &Uuid,
    revision: u64,
    record: &VaultRecord,
) -> Result<DerivedAeadEnvelope, VaultError> {
    let serialized =
        Zeroizing::new(serde_json::to_vec(record).map_err(|_| VaultError::Serialization)?);
    let padded = pad_payload(&serialized);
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
    let padded = aead_open_with_subkey(
        dek.expose(),
        &item_domain_info(id, revision),
        envelope,
        &item_aad(id, revision),
    )?;
    let plaintext = unpad_payload(&padded)?;
    serde_json::from_slice(plaintext).map_err(|_| VaultError::Serialization)
}
