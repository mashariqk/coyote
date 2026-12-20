// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

use std::fmt;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    VaultError,
    crypto::{DerivedAeadEnvelope, bytes_to_array},
    envelope::pad_payload,
    memory::LockedKey,
    pqc::{HybridPublicKey, RecipientKeyBundle, SealedShareEnvelope, seal_share_payload},
};

pub const MAX_FOLDER_MEMBERS: usize = 32;
pub const MAX_FOLDER_EPOCHS: u64 = 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
#[serde(deny_unknown_fields)]
pub struct FolderMember {
    pub label: String,
    pub fingerprint: String,
    pub bundle: RecipientKeyBundle,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct SharedFolderMeta {
    pub key_epoch: u64,
    pub owner_fingerprint: String,
    pub fek_base64: String,
    #[serde(with = "crate::files::sha384_base64")]
    pub epoch_anchor: [u8; 48],
    pub members: Vec<FolderMember>,
}

impl fmt::Debug for SharedFolderMeta {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SharedFolderMeta")
            .field("key_epoch", &self.key_epoch)
            .field("owner_fingerprint", &self.owner_fingerprint)
            .field("fek_base64", &"[REDACTED]")
            .field("epoch_anchor", &"[REDACTED]")
            .field("members", &self.members)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct FolderKeyGrant {
    #[zeroize(skip)]
    pub folder_id: Uuid,
    pub name: String,
    pub key_epoch: u64,
    pub owner_fingerprint: String,
    pub fek_base64: String,
    #[serde(with = "crate::files::sha384_base64")]
    pub epoch_token: [u8; 48],
    #[serde(with = "crate::files::sha384_base64")]
    pub owner_auth_tag: [u8; 48],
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
    #[serde(deserialize_with = "deserialize_bounded_grants")]
    pub recipient_grants: Vec<SealedShareEnvelope>,
    pub encrypted_items: DerivedAeadEnvelope,
}

fn deserialize_bounded_grants<'de, D>(deserializer: D) -> Result<Vec<SealedShareEnvelope>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct BoundedGrantsVisitor;

    impl<'de> serde::de::Visitor<'de> for BoundedGrantsVisitor {
        type Value = Vec<SealedShareEnvelope>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a bounded array of sealed folder grants")
        }

        fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
        where
            A: serde::de::SeqAccess<'de>,
        {
            let max_grants = MAX_FOLDER_MEMBERS + 1;
            let mut grants = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(max_grants));
            while let Some(grant) = seq.next_element()? {
                if grants.len() >= max_grants {
                    return Err(serde::de::Error::custom(
                        "shared folder recipient grants exceed maximum",
                    ));
                }
                grants.push(grant);
            }
            Ok(grants)
        }
    }

    deserializer.deserialize_seq(BoundedGrantsVisitor)
}

#[derive(Debug, Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct SharedFolderSummary {
    #[zeroize(skip)]
    pub folder_id: Uuid,
    pub name: String,
    #[zeroize(skip)]
    pub key_epoch: u64,
    #[zeroize(skip)]
    pub member_count: usize,
    #[zeroize(skip)]
    pub is_owner: bool,
}

pub fn folder_grant(folder_id: Uuid, name: &str, meta: &SharedFolderMeta) -> FolderKeyGrant {
    FolderKeyGrant {
        folder_id,
        name: name.to_owned(),
        key_epoch: meta.key_epoch,
        owner_fingerprint: meta.owner_fingerprint.clone(),
        fek_base64: meta.fek_base64.clone(),
        epoch_token: meta.epoch_anchor,
        owner_auth_tag: [0u8; 48],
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
    let decoded = crate::pqc::decode_base64_bounded(encoded, 32)
        .map_err(|_| VaultError::AuthenticationFailed)?;
    let mut bytes = Zeroizing::new(bytes_to_array::<32>(&decoded)?);
    LockedKey::from_mut_array(&mut bytes)
}

pub fn merge_same_epoch_members(
    owner_fingerprint: &str,
    primary_members: &[FolderMember],
    secondary_members: &[FolderMember],
) -> Result<Vec<FolderMember>, VaultError> {
    let mut by_fingerprint = std::collections::BTreeMap::<String, FolderMember>::new();
    for member in secondary_members.iter().chain(primary_members) {
        by_fingerprint.insert(member.fingerprint.clone(), member.clone());
    }
    if by_fingerprint.len() > MAX_FOLDER_MEMBERS {
        return Err(VaultError::Crypto("folder member limit reached"));
    }
    let mut combined = Vec::with_capacity(by_fingerprint.len());
    if let Some(owner) = by_fingerprint.remove(owner_fingerprint) {
        combined.push(owner);
    }
    combined.extend(by_fingerprint.into_values());
    Ok(combined)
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

fn push_transcript_field(output: &mut Vec<u8>, bytes: &[u8]) {
    output.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
    output.extend_from_slice(bytes);
}

pub fn folder_grant_transcript(grant: &FolderKeyGrant) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let members =
        Zeroizing::new(serde_json::to_vec(&grant.members).map_err(|_| VaultError::Serialization)?);
    let mut transcript = Zeroizing::new(Vec::new());
    push_transcript_field(
        &mut transcript,
        &crate::storage::FORMAT_VERSION.to_le_bytes(),
    );
    push_transcript_field(&mut transcript, grant.folder_id.as_bytes());
    push_transcript_field(&mut transcript, grant.name.as_bytes());
    push_transcript_field(&mut transcript, &grant.key_epoch.to_le_bytes());
    push_transcript_field(&mut transcript, grant.owner_fingerprint.as_bytes());
    push_transcript_field(&mut transcript, grant.fek_base64.as_bytes());
    push_transcript_field(&mut transcript, &grant.epoch_token);
    push_transcript_field(&mut transcript, &members);
    Ok(transcript)
}

pub fn sealed_owner_folder_grant(
    owner_seed: &crate::memory::LockedHybridSeed,
    owner_pk: &HybridPublicKey,
    recipient: &HybridPublicKey,
    grant: &FolderKeyGrant,
    context_aad: &[u8],
) -> Result<SealedShareEnvelope, VaultError> {
    let mut grant = grant.clone();
    let root = crate::pqc::folder_epoch_root(owner_seed, &grant.folder_id)?;
    if !(1..=MAX_FOLDER_EPOCHS).contains(&grant.key_epoch) {
        return Err(VaultError::Crypto("folder epoch exceeds supported range"));
    }
    grant.epoch_token = crate::pqc::advance_epoch_token(&root, MAX_FOLDER_EPOCHS - grant.key_epoch);
    let transcript = folder_grant_transcript(&grant)?;
    grant.owner_auth_tag =
        crate::pqc::compute_owner_grant_tag(owner_seed, owner_pk, recipient, &transcript)?;
    sealed_folder_grant(recipient, &grant, context_aad)
}

pub fn validate_folder_grant(
    grant: &FolderKeyGrant,
    folder_id: &Uuid,
    key_epoch: u64,
    recipient_seed: &crate::memory::LockedHybridSeed,
    recipient_pk: &HybridPublicKey,
) -> Result<(), VaultError> {
    if grant.folder_id != *folder_id
        || grant.key_epoch != key_epoch
        || !(1..=MAX_FOLDER_EPOCHS).contains(&grant.key_epoch)
        || grant.name.is_empty()
        || grant.name.chars().count() > 256
        || grant
            .name
            .chars()
            .any(|character| character.is_control() || crate::envelope::is_bidi_control(character))
        || grant.members.is_empty()
        || grant.members.len() > MAX_FOLDER_MEMBERS
    {
        return Err(VaultError::AuthenticationFailed);
    }
    locked_fek_base64(&grant.fek_base64)?;
    let mut fingerprints = std::collections::BTreeSet::new();
    let mut owner_pk = None;
    for member in &grant.members {
        crate::storage::validate_slot_label(&member.label)
            .map_err(|_| VaultError::AuthenticationFailed)?;
        let public_key = member
            .bundle
            .to_public_key()
            .map_err(|_| VaultError::AuthenticationFailed)?;
        if member.fingerprint != public_key.short_fingerprint()
            || !fingerprints.insert(member.fingerprint.clone())
        {
            return Err(VaultError::AuthenticationFailed);
        }
        if member.fingerprint == grant.owner_fingerprint {
            owner_pk = Some(public_key);
        }
    }
    let owner_pk = owner_pk.ok_or(VaultError::AuthenticationFailed)?;
    let transcript = folder_grant_transcript(grant)?;
    crate::pqc::verify_owner_grant_tag(
        recipient_seed,
        recipient_pk,
        &owner_pk,
        &transcript,
        &grant.owner_auth_tag,
    )
}
