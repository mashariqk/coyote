// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

use std::fmt;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::{
    VaultError,
    crypto::{DerivedAeadEnvelope, bytes_to_array},
    envelope::pad_payload,
    memory::LockedKey,
    pqc::{HybridPublicKey, RecipientKeyBundle, SealedShareEnvelope, seal_share_payload},
};

pub const MAX_FOLDER_MEMBERS: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
#[serde(deny_unknown_fields)]
pub struct FolderMember {
    pub label: String,
    pub fingerprint: String,
    pub bundle: RecipientKeyBundle,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
#[serde(deny_unknown_fields)]
pub struct SharedFolderMeta {
    pub key_epoch: u64,
    pub owner_fingerprint: String,
    pub fek_base64: String,
    pub members: Vec<FolderMember>,
}

impl fmt::Debug for SharedFolderMeta {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SharedFolderMeta")
            .field("key_epoch", &self.key_epoch)
            .field("owner_fingerprint", &self.owner_fingerprint)
            .field("fek_base64", &"[REDACTED]")
            .field("members", &self.members)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
#[serde(deny_unknown_fields)]
pub struct FolderKeyGrant {
    #[zeroize(skip)]
    pub folder_id: Uuid,
    pub name: String,
    pub key_epoch: u64,
    pub owner_fingerprint: String,
    pub fek_base64: String,
    pub members: Vec<FolderMember>,
}

impl fmt::Debug for FolderKeyGrant {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("FolderKeyGrant")
            .field("folder_id", &self.folder_id)
            .field("name", &self.name)
            .field("key_epoch", &self.key_epoch)
            .field("fek_base64", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FolderInviteEnvelope {
    pub version: u32,
    pub sealed_grant: SealedShareEnvelope,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SharedFolderSyncBundle {
    pub version: u32,
    pub folder_id: Uuid,
    pub key_epoch: u64,
    pub recipient_grants: Vec<SealedShareEnvelope>,
    pub encrypted_items: DerivedAeadEnvelope,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedFolderSummary {
    pub folder_id: Uuid,
    pub name: String,
    pub key_epoch: u64,
    pub member_count: usize,
    pub is_owner: bool,
}

pub fn folder_grant(folder_id: Uuid, name: &str, meta: &SharedFolderMeta) -> FolderKeyGrant {
    FolderKeyGrant {
        folder_id,
        name: name.to_owned(),
        key_epoch: meta.key_epoch,
        owner_fingerprint: meta.owner_fingerprint.clone(),
        fek_base64: meta.fek_base64.clone(),
        members: meta.members.clone(),
    }
}

pub fn sealed_folder_grant(
    recipient: &HybridPublicKey,
    grant: &FolderKeyGrant,
    context_aad: &[u8],
) -> Result<SealedShareEnvelope, VaultError> {
    let serialized =
        Zeroizing::new(serde_json::to_vec(grant).map_err(|_| VaultError::Serialization)?);
    let padded = pad_payload(&serialized)?;
    seal_share_payload(recipient, &padded, context_aad)
}

pub fn grant_from_meta(folder_id: Uuid, name: &str, meta: &SharedFolderMeta) -> FolderKeyGrant {
    folder_grant(folder_id, name, meta)
}

pub fn locked_fek(meta: &SharedFolderMeta) -> Result<LockedKey, VaultError> {
    locked_fek_base64(&meta.fek_base64)
}

pub fn locked_fek_base64(encoded: &str) -> Result<LockedKey, VaultError> {
    let decoded = crate::pqc::decode_base64_flexible(encoded)
        .map_err(|_| VaultError::AuthenticationFailed)?;
    let mut bytes = Zeroizing::new(bytes_to_array::<32>(&decoded)?);
    LockedKey::from_mut_array(&mut bytes)
}

pub fn grants_sha384(grants: &[SealedShareEnvelope]) -> Result<[u8; 48], VaultError> {
    let mut hasher = Sha384::new();
    for grant in grants {
        let encoded =
            Zeroizing::new(serde_json::to_vec(grant).map_err(|_| VaultError::Serialization)?);
        hasher.update((encoded.len() as u64).to_le_bytes());
        hasher.update(encoded.as_slice());
    }
    let mut output = [0u8; 48];
    output.copy_from_slice(&hasher.finalize());
    Ok(output)
}

pub fn shared_sync_aad(
    version: u32,
    folder_id: &Uuid,
    key_epoch: u64,
    grant_hash: &[u8; 48],
) -> Vec<u8> {
    let mut aad = Vec::new();
    aad.extend_from_slice(b"coyote:v1:cnsa2:shared-folder-sync-aad:");
    aad.extend_from_slice(&version.to_le_bytes());
    aad.extend_from_slice(folder_id.as_bytes());
    aad.extend_from_slice(&key_epoch.to_le_bytes());
    aad.extend_from_slice(grant_hash);
    aad
}

pub fn validate_folder_grant(
    grant: &FolderKeyGrant,
    folder_id: &Uuid,
    key_epoch: u64,
) -> Result<(), VaultError> {
    if grant.folder_id != *folder_id
        || grant.key_epoch != key_epoch
        || grant.name.is_empty()
        || grant.name.chars().count() > 256
        || grant.name.chars().any(char::is_control)
        || grant.members.is_empty()
        || grant.members.len() > MAX_FOLDER_MEMBERS
    {
        return Err(VaultError::AuthenticationFailed);
    }
    locked_fek_base64(&grant.fek_base64)?;
    Ok(())
}
