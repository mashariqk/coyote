// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    VaultError,
    crypto::DerivedAeadEnvelope,
    envelope::{RecordKind, VaultRecord},
};

pub const MAX_HLC_DRIFT_MS: u64 = 86_400_000;
pub const SYNC_PAD_BLOCK_SIZE: usize = 4096;
pub const MAX_SYNC_BUNDLE_PLAINTEXT_BYTES: usize = 60 * 1024 * 1024;
pub const MAX_SYNC_BUNDLE_CIPHERTEXT_BYTES: usize =
    MAX_SYNC_BUNDLE_PLAINTEXT_BYTES + SYNC_PAD_BLOCK_SIZE + 16;

#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Zeroize,
)]
#[serde(deny_unknown_fields)]
pub struct FieldClocks {
    pub title: HlcTimestamp,
    pub username: HlcTimestamp,
    pub password: HlcTimestamp,
    pub url: HlcTimestamp,
    pub notes: HlcTimestamp,
    pub folder: HlcTimestamp,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Zeroize)]
pub struct HlcTimestamp {
    pub wall_ms: u64,
    pub logical: u32,
    pub node_id: u64,
}

impl HlcTimestamp {
    pub fn is_zero(&self) -> bool {
        *self == Self::default()
    }

    pub fn to_bytes(&self) -> [u8; 20] {
        let mut output = [0u8; 20];
        let (wall, rest) = output.split_at_mut(8);
        let (logical, node) = rest.split_at_mut(4);
        wall.copy_from_slice(&self.wall_ms.to_be_bytes());
        logical.copy_from_slice(&self.logical.to_be_bytes());
        node.copy_from_slice(&self.node_id.to_be_bytes());
        output
    }

    pub fn from_bytes(bytes: &[u8; 20]) -> Self {
        let (wall, rest) = bytes.split_at(8);
        let (logical, node) = rest.split_at(4);
        let wall = <[u8; 8]>::try_from(wall).unwrap_or([0u8; 8]);
        let logical = <[u8; 4]>::try_from(logical).unwrap_or([0u8; 4]);
        let node = <[u8; 8]>::try_from(node).unwrap_or([0u8; 8]);
        Self {
            wall_ms: u64::from_be_bytes(wall),
            logical: u32::from_be_bytes(logical),
            node_id: u64::from_be_bytes(node),
        }
    }
}

impl Serialize for HlcTimestamp {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&STANDARD_NO_PAD.encode(self.to_bytes()))
    }
}

impl<'de> Deserialize<'de> for HlcTimestamp {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let encoded = String::deserialize(deserializer)?;
        let decoded = crate::pqc::decode_base64_flexible(&encoded)
            .map_err(|_| serde::de::Error::custom("invalid HLC Base64"))?;
        let bytes = <[u8; 20]>::try_from(decoded.as_slice())
            .map_err(|_| serde::de::Error::custom("invalid HLC length"))?;
        Ok(Self::from_bytes(&bytes))
    }
}

pub struct HlcClock {
    node_id: u64,
    last: HlcTimestamp,
}

impl HlcClock {
    pub fn new() -> Result<Self, VaultError> {
        loop {
            let mut random = Zeroizing::new([0u8; 8]);
            getrandom::fill(random.as_mut_slice()).map_err(|_| VaultError::Rng)?;
            let node_id = u64::from_le_bytes(*random);
            if node_id != 0 {
                return Ok(Self {
                    node_id,
                    last: HlcTimestamp::default(),
                });
            }
        }
    }

    pub fn observe_local(&mut self, ts: &HlcTimestamp) {
        self.last = self.last.max(*ts);
    }

    pub fn tick(&mut self, now_wall_ms: u64) -> Result<HlcTimestamp, VaultError> {
        let wall_ms = now_wall_ms.max(self.last.wall_ms);
        let logical = if wall_ms == self.last.wall_ms {
            self.last
                .logical
                .checked_add(1)
                .ok_or(VaultError::Crypto("HLC logical counter overflow"))?
        } else {
            0
        };
        let next = HlcTimestamp {
            wall_ms,
            logical,
            node_id: self.node_id,
        };
        self.last = next;
        Ok(next)
    }

    pub fn validate_and_observe_remote(
        &mut self,
        remote: &HlcTimestamp,
        now_wall_ms: u64,
    ) -> Result<(), VaultError> {
        if remote.wall_ms > now_wall_ms.saturating_add(MAX_HLC_DRIFT_MS) {
            return Err(VaultError::AuthenticationFailed);
        }
        self.observe_local(remote);
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SyncMergeReport {
    pub inserted: usize,
    pub merged: usize,
    pub unchanged: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncryptedSyncBundle {
    pub version: u32,
    pub envelope: DerivedAeadEnvelope,
}

pub fn pad_sync_bytes(plaintext: &[u8]) -> Result<zeroize::Zeroizing<Vec<u8>>, VaultError> {
    if plaintext.len() > MAX_SYNC_BUNDLE_PLAINTEXT_BYTES {
        return Err(VaultError::Serialization);
    }
    let padded_len = plaintext
        .len()
        .checked_add(1)
        .ok_or(VaultError::Serialization)?
        .div_ceil(SYNC_PAD_BLOCK_SIZE)
        .checked_mul(SYNC_PAD_BLOCK_SIZE)
        .ok_or(VaultError::Serialization)?;
    let mut padded = zeroize::Zeroizing::new(vec![0u8; padded_len]);
    if let Some(destination) = padded.get_mut(..plaintext.len()) {
        destination.copy_from_slice(plaintext);
    }
    if let Some(marker) = padded.get_mut(plaintext.len()) {
        *marker = 0x80;
    }
    Ok(padded)
}

pub fn unpad_sync_bytes(padded: &[u8]) -> Result<&[u8], VaultError> {
    if padded.is_empty()
        || padded.len() > MAX_SYNC_BUNDLE_PLAINTEXT_BYTES + SYNC_PAD_BLOCK_SIZE
        || !padded.len().is_multiple_of(SYNC_PAD_BLOCK_SIZE)
    {
        return Err(VaultError::AuthenticationFailed);
    }
    let marker_index = padded
        .iter()
        .rposition(|byte| *byte != 0)
        .ok_or(VaultError::AuthenticationFailed)?;
    if padded.get(marker_index) != Some(&0x80)
        || padded.len().saturating_sub(marker_index) > SYNC_PAD_BLOCK_SIZE
    {
        return Err(VaultError::AuthenticationFailed);
    }
    padded
        .get(..marker_index)
        .ok_or(VaultError::AuthenticationFailed)
}

fn choose_field<T>(
    local: &T,
    remote: &T,
    local_clock: HlcTimestamp,
    remote_clock: HlcTimestamp,
) -> Result<(bool, T, HlcTimestamp), VaultError>
where
    T: Clone + Serialize,
{
    match local_clock.cmp(&remote_clock) {
        std::cmp::Ordering::Greater => Ok((true, local.clone(), local_clock)),
        std::cmp::Ordering::Less => Ok((false, remote.clone(), remote_clock)),
        std::cmp::Ordering::Equal => {
            let local_bytes = serde_json::to_vec(local).map_err(|_| VaultError::Serialization)?;
            let remote_bytes = serde_json::to_vec(remote).map_err(|_| VaultError::Serialization)?;
            if local_bytes >= remote_bytes {
                Ok((true, local.clone(), local_clock))
            } else {
                Ok((false, remote.clone(), remote_clock))
            }
        }
    }
}

pub fn merge_crdt_records(
    local: &VaultRecord,
    remote: &VaultRecord,
) -> Result<VaultRecord, VaultError> {
    if local == remote {
        return Ok(local.clone());
    }
    match (local.kind, remote.kind) {
        (RecordKind::Real, RecordKind::Real) => merge_real_records(local, remote),
        (RecordKind::Tombstone, RecordKind::Tombstone) => {
            let mut merged = local.scrubbed_tombstone(local.hlc.max(remote.hlc));
            merged.revision = local.revision.max(remote.revision);
            merged.updated_at_unix = local.updated_at_unix.max(remote.updated_at_unix);
            merged.folder_id = local.folder_id.or(remote.folder_id);
            Ok(merged)
        }
        (RecordKind::Real, RecordKind::Tombstone) => merge_real_tombstone(local, remote),
        (RecordKind::Tombstone, RecordKind::Real) => merge_real_tombstone(remote, local),
        (RecordKind::SharedFolder, RecordKind::SharedFolder) => {
            match local
                .shared_folder
                .as_ref()
                .map(|meta| meta.key_epoch)
                .cmp(&remote.shared_folder.as_ref().map(|meta| meta.key_epoch))
            {
                std::cmp::Ordering::Greater => Ok(local.clone()),
                std::cmp::Ordering::Less => Ok(remote.clone()),
                std::cmp::Ordering::Equal => match local.hlc.cmp(&remote.hlc) {
                    std::cmp::Ordering::Greater => Ok(local.clone()),
                    std::cmp::Ordering::Less => Ok(remote.clone()),
                    std::cmp::Ordering::Equal => {
                        let left =
                            serde_json::to_vec(local).map_err(|_| VaultError::Serialization)?;
                        let right =
                            serde_json::to_vec(remote).map_err(|_| VaultError::Serialization)?;
                        if left >= right {
                            Ok(local.clone())
                        } else {
                            Ok(remote.clone())
                        }
                    }
                },
            }
        }
        _ => Err(VaultError::AuthenticationFailed),
    }
}

fn merge_real_tombstone(
    real: &VaultRecord,
    tombstone: &VaultRecord,
) -> Result<VaultRecord, VaultError> {
    if tombstone.hlc >= real.max_hlc() {
        let mut merged = tombstone.scrubbed_tombstone(tombstone.hlc);
        merged.folder_id = tombstone.folder_id.or(real.folder_id);
        merged.revision = tombstone.revision.max(real.revision);
        merged.updated_at_unix = tombstone.updated_at_unix.max(real.updated_at_unix);
        Ok(merged)
    } else {
        Ok(real.clone())
    }
}

fn merge_real_records(
    local: &VaultRecord,
    remote: &VaultRecord,
) -> Result<VaultRecord, VaultError> {
    let local_clocks = local.clocks.unwrap_or(FieldClocks {
        title: local.hlc,
        username: local.hlc,
        password: local.hlc,
        url: local.hlc,
        notes: local.hlc,
        folder: local.hlc,
    });
    let remote_clocks = remote.clocks.unwrap_or(FieldClocks {
        title: remote.hlc,
        username: remote.hlc,
        password: remote.hlc,
        url: remote.hlc,
        notes: remote.hlc,
        folder: remote.hlc,
    });
    let (title_local, title, title_clock) = choose_field(
        &local.title,
        &remote.title,
        local_clocks.title,
        remote_clocks.title,
    )?;
    let (username_local, username, username_clock) = choose_field(
        &local.username,
        &remote.username,
        local_clocks.username,
        remote_clocks.username,
    )?;
    let (password_local, password, password_clock) = choose_field(
        &local.password,
        &remote.password,
        local_clocks.password,
        remote_clocks.password,
    )?;
    let (url_local, url, url_clock) =
        choose_field(&local.url, &remote.url, local_clocks.url, remote_clocks.url)?;
    let (notes_local, notes, notes_clock) = choose_field(
        &local.notes,
        &remote.notes,
        local_clocks.notes,
        remote_clocks.notes,
    )?;
    let (folder_local, folder_id, folder_clock) = choose_field(
        &local.folder_id,
        &remote.folder_id,
        local_clocks.folder,
        remote_clocks.folder,
    )?;
    let winning = FieldClocks {
        title: title_clock,
        username: username_clock,
        password: password_clock,
        url: url_clock,
        notes: notes_clock,
        folder: folder_clock,
    };
    let hlc = title_clock
        .max(username_clock)
        .max(password_clock)
        .max(url_clock)
        .max(notes_clock)
        .max(folder_clock);
    let all_local =
        title_local && username_local && password_local && url_local && notes_local && folder_local;
    let all_remote = !title_local
        && !username_local
        && !password_local
        && !url_local
        && !notes_local
        && !folder_local;
    let mut merged = local.clone();
    merged.title = title;
    merged.username = username;
    merged.password = password;
    merged.url = url;
    merged.notes = notes;
    merged.folder_id = folder_id;
    merged.updated_at_unix = local.updated_at_unix.max(remote.updated_at_unix);
    merged.hlc = hlc;
    merged.clocks = if winning
        == (FieldClocks {
            title: hlc,
            username: hlc,
            password: hlc,
            url: hlc,
            notes: hlc,
            folder: hlc,
        }) {
        None
    } else {
        Some(winning)
    };
    merged.revision = if all_local {
        local.revision
    } else if all_remote {
        remote.revision
    } else {
        local
            .revision
            .max(remote.revision)
            .checked_add(1)
            .ok_or(VaultError::Crypto("item revision overflow"))?
    };
    Ok(merged)
}
