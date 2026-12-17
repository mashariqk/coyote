// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    VaultError,
    crypto::{DerivedAeadEnvelope, aead_open_with_subkey, aead_seal_with_subkey},
    files::FileMeta,
    memory::LockedKey,
    sharing::SharedFolderMeta,
    sync::{FieldClocks, HlcTimestamp},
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
    Tombstone,
    SharedFolder,
    File,
}

fn default_revision() -> u64 {
    1
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct VaultRecord {
    pub kind: RecordKind,
    #[serde(default = "default_revision")]
    pub revision: u64,
    pub title: String,
    pub username: String,
    pub password: String,
    pub url: Option<String>,
    pub notes: Option<String>,
    pub updated_at_unix: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[zeroize(skip)]
    pub folder_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "HlcTimestamp::is_zero")]
    pub hlc: HlcTimestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clocks: Option<FieldClocks>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared_folder: Option<SharedFolderMeta>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<FileMeta>,
}

impl std::fmt::Debug for VaultRecord {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("VaultRecord")
            .field("kind", &self.kind)
            .field("revision", &self.revision)
            .field("title", &self.title)
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field("url", &self.url)
            .field("notes", &"[REDACTED]")
            .field("updated_at_unix", &self.updated_at_unix)
            .field("folder_id", &self.folder_id)
            .field("hlc", &self.hlc)
            .field("clocks", &self.clocks)
            .field("shared_folder", &self.shared_folder)
            .field("file", &self.file)
            .finish()
    }
}

impl VaultRecord {
    pub fn max_hlc(&self) -> HlcTimestamp {
        let mut latest = self.clocks.as_ref().map_or(self.hlc, |clocks| {
            self.hlc
                .max(clocks.title)
                .max(clocks.username)
                .max(clocks.password)
                .max(clocks.url)
                .max(clocks.notes)
                .max(clocks.folder)
        });
        if let Some(file) = &self.file {
            latest = latest.max(file.parent_hlc).max(file.content_hlc);
        }
        latest
    }

    pub fn scrubbed_tombstone(&self, hlc: HlcTimestamp) -> Self {
        Self {
            kind: RecordKind::Tombstone,
            revision: self.revision,
            title: String::new(),
            username: String::new(),
            password: String::new(),
            url: None,
            notes: None,
            updated_at_unix: self.updated_at_unix,
            folder_id: self.folder_id,
            hlc,
            clocks: None,
            shared_folder: None,
            file: None,
        }
    }
}

pub fn generate_chaff_record() -> Result<VaultRecord, VaultError> {
    let mut random = Zeroizing::new([0u8; 79]);
    getrandom::fill(random.as_mut_slice()).map_err(|_| VaultError::Rng)?;
    let tier = random.first().copied().ok_or(VaultError::Rng)?;
    let noise_len = if tier < 32 {
        Some(336)
    } else if tier < 48 {
        Some(1_800)
    } else {
        None
    };
    let notes = noise_len
        .map(|length| {
            let mut noise = Zeroizing::new(vec![0u8; length]);
            getrandom::fill(noise.as_mut_slice()).map_err(|_| VaultError::Rng)?;
            Ok::<String, VaultError>(STANDARD_NO_PAD.encode(noise.as_slice()))
        })
        .transpose()?;
    Ok(VaultRecord {
        kind: RecordKind::Chaff,
        revision: 1,
        title: STANDARD_NO_PAD.encode(random.get(1..25).ok_or(VaultError::Rng)?),
        username: STANDARD_NO_PAD.encode(random.get(25..43).ok_or(VaultError::Rng)?),
        password: STANDARD_NO_PAD.encode(random.get(43..79).ok_or(VaultError::Rng)?),
        url: None,
        notes,
        updated_at_unix: 0,
        folder_id: None,
        hlc: HlcTimestamp::default(),
        clocks: None,
        shared_folder: None,
        file: None,
    })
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
    if padded.get(marker_index) != Some(&0x80)
        || padded.len().saturating_sub(marker_index) > PAD_BLOCK_SIZE
    {
        return Err(VaultError::AuthenticationFailed);
    }
    padded
        .get(..marker_index)
        .ok_or(VaultError::AuthenticationFailed)
}

fn item_domain_info(id: &Uuid) -> Vec<u8> {
    format!("coyote:v1:cnsa2:item-subkey:{id}").into_bytes()
}

fn item_aad(id: &Uuid) -> Vec<u8> {
    format!("coyote:v1:cnsa2:item-aad:{id}").into_bytes()
}

pub fn encrypt_record(
    dek: &LockedKey,
    id: &Uuid,
    record: &VaultRecord,
) -> Result<DerivedAeadEnvelope, VaultError> {
    if record.revision == 0 {
        return Err(VaultError::Serialization);
    }
    let serialized =
        Zeroizing::new(serde_json::to_vec(record).map_err(|_| VaultError::Serialization)?);
    let padded = pad_payload(&serialized)?;
    aead_seal_with_subkey(dek.expose(), &item_domain_info(id), &padded, &item_aad(id))
}

pub fn decrypt_record(
    dek: &LockedKey,
    id: &Uuid,
    envelope: &DerivedAeadEnvelope,
) -> Result<VaultRecord, VaultError> {
    let valid_len = envelope.ciphertext.len() <= MAX_RECORD_CIPHERTEXT_BYTES
        && envelope
            .ciphertext
            .len()
            .checked_sub(16)
            .is_some_and(|len| len >= PAD_BLOCK_SIZE && len.is_multiple_of(PAD_BLOCK_SIZE));
    if !valid_len {
        return Err(VaultError::AuthenticationFailed);
    }
    let padded =
        aead_open_with_subkey(dek.expose(), &item_domain_info(id), envelope, &item_aad(id))?;
    let plaintext = unpad_payload(&padded)?;
    let record: VaultRecord =
        serde_json::from_slice(plaintext).map_err(|_| VaultError::AuthenticationFailed)?;
    if record.revision == 0 {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(record)
}
