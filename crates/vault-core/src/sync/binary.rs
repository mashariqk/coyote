// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write,
};

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use hmac::Mac;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384};
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    VaultError,
    crypto::{KdfParams, MAX_MASTER_PASSWORD_BYTES, argon2_hash_into_zeroized, bytes_to_array},
    envelope::{RecordKind, VaultRecord},
    sync::HlcTimestamp,
};

pub const SYNC_OBJECT_BYTES: usize = 32_768;
pub const SYNC_OUTER_SALT_BYTES: usize = 32;
pub const SYNC_BLIND_TAG_BYTES: usize = 32;
pub const SYNC_NONCE_BYTES: usize = 12;
pub const SYNC_AEAD_TAG_BYTES: usize = 16;
pub const SYNC_INNER_BYTES: usize = SYNC_OBJECT_BYTES
    - SYNC_OUTER_SALT_BYTES
    - SYNC_BLIND_TAG_BYTES
    - SYNC_NONCE_BYTES
    - SYNC_AEAD_TAG_BYTES;
pub const CAS_CHUNK_BYTES: usize = SYNC_INNER_BYTES - 3;
pub const SYNC_POOL_QUANTUM: usize = 16;
pub const SYNC_MIN_CHAFF_OBJECTS: usize = 4;
pub const SYNC_SHARD_PAYLOAD_BYTES: usize = SYNC_INNER_BYTES - 71;
pub const MAX_DELTA_OP_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_CHECKPOINT_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_SYNC_RECORDS_PER_FRAME: usize = 32_768;
pub const MAX_APPLIED_OP_IDS: usize = 65_536;
pub const BOOTSTRAP_M_COST_KIB: u32 = 262_144;
pub const BOOTSTRAP_T_COST: u32 = 3;
pub const BOOTSTRAP_P_COST: u32 = 4;
const SYNC_LOCATOR_PREFIX_BYTES: usize = 64;
const LOCATOR_PLAINTEXT_BYTES: usize = 16;
const MAX_SYNC_SHARDS: u16 = 2048;
const CAPSULE_LOCATOR_INFO: &[u8] = b"coyote:v1:cnsa2:sync-capsule-locator:";
const CAPSULE_LOCATOR_AAD: &[u8] = b"coyote:v1:cnsa2:sync-capsule-locator-aad:";
const CAPSULE_BODY_INFO: &[u8] = b"coyote:v1:cnsa2:sync-body-capsule:";
const CAPSULE_BODY_AAD: &[u8] = b"coyote:v1:cnsa2:sync-body-capsule-aad:";
const CAPSULE_INNER_AAD: &[u8] = b"coyote:v1:cnsa2:sync-capsule-inner:";
const CAPSULE_KEK_INFO: &[u8] = b"coyote:v1:cnsa2:sync-capsule-kek";
const OP_LOCATOR_INFO: &[u8] = b"coyote:v1:cnsa2:sync-op-locator:";
const OP_LOCATOR_AAD: &[u8] = b"coyote:v1:cnsa2:sync-op-locator-aad:";
const OP_BODY_INFO: &[u8] = b"coyote:v1:cnsa2:sync-body-operation:";
const OP_BODY_AAD: &[u8] = b"coyote:v1:cnsa2:sync-body-operation-aad:";
const CAS_BODY_INFO: &[u8] = b"coyote:v1:cnsa2:sync-body-cas:";
const CAS_BODY_AAD: &[u8] = b"coyote:v1:cnsa2:sync-body-cas-aad:";
const SHARED_LOCATOR_INFO: &[u8] = b"coyote:v1:cnsa2:sync-shared-locator:";
const SHARED_LOCATOR_AAD: &[u8] = b"coyote:v1:cnsa2:sync-shared-locator-aad:";
const SHARED_BODY_INFO: &[u8] = b"coyote:v1:cnsa2:sync-body-shared:";
const SHARED_BODY_AAD: &[u8] = b"coyote:v1:cnsa2:sync-body-shared-aad:";

mod zeroizing_array32 {
    use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
    use serde::{Deserializer, Serializer};
    use zeroize::Zeroizing;

    pub fn serialize<S>(value: &Zeroizing<[u8; 32]>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&STANDARD_NO_PAD.encode(value.as_slice()))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Zeroizing<[u8; 32]>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let encoded = crate::pqc::deserialize_bounded_base64_str(deserializer, 32)?;
        let decoded = crate::pqc::decode_base64_bounded(&encoded, 32)
            .map_err(|_| serde::de::Error::custom("invalid sync key"))?;
        let bytes = <[u8; 32]>::try_from(decoded.as_slice()).map_err(serde::de::Error::custom)?;
        Ok(Zeroizing::new(bytes))
    }
}

mod zeroizing_object_bytes {
    use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
    use serde::{Deserializer, Serializer};
    use zeroize::Zeroizing;

    pub fn serialize<S>(value: &Zeroizing<Vec<u8>>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&STANDARD_NO_PAD.encode(value.as_slice()))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Zeroizing<Vec<u8>>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let encoded =
            crate::pqc::deserialize_bounded_base64_str(deserializer, super::SYNC_OBJECT_BYTES)?;
        let decoded = crate::pqc::decode_base64_bounded(&encoded, super::SYNC_OBJECT_BYTES)
            .map_err(|_| serde::de::Error::custom("invalid pending capsule"))?;
        if decoded.len() != super::SYNC_OBJECT_BYTES {
            return Err(serde::de::Error::custom("invalid pending capsule length"));
        }
        Ok(Zeroizing::new(decoded.to_vec()))
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BootstrapKdfProfile {
    #[default]
    Production,
    Testing,
}

impl BootstrapKdfProfile {
    fn costs(self) -> (u32, u32, u32) {
        match self {
            Self::Production => (BOOTSTRAP_M_COST_KIB, BOOTSTRAP_T_COST, BOOTSTRAP_P_COST),
            Self::Testing => (crate::crypto::MIN_TEST_M_COST_KIB, 1, 1),
        }
    }
}

mod zeroizing_bytes {
    use serde::{Deserializer, Serializer};
    use zeroize::Zeroizing;

    pub fn serialize<S>(value: &Zeroizing<Vec<u8>>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        super::zeroizing_object_bytes::serialize(value, serializer)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Zeroizing<Vec<u8>>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let encoded = crate::pqc::deserialize_bounded_base64_str(deserializer, 4096)?;
        crate::pqc::decode_base64_bounded(&encoded, 4096)
            .map_err(|_| serde::de::Error::custom("invalid sealed capsule box"))
    }
}

mod hybrid_seed_base64 {
    use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
    use serde::{Deserializer, Serializer};

    pub fn serialize<S>(value: &[u8; 96], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&STANDARD_NO_PAD.encode(value))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 96], D::Error>
    where
        D: Deserializer<'de>,
    {
        let encoded = crate::pqc::deserialize_bounded_base64_str(deserializer, 96)?;
        let decoded = crate::pqc::decode_base64_bounded(&encoded, 96)
            .map_err(|_| serde::de::Error::custom("invalid hybrid identity seed"))?;
        <[u8; 96]>::try_from(decoded.as_slice()).map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct SyncChannelSecrets {
    #[serde(with = "zeroizing_array32")]
    pub sync_root_key: Zeroizing<[u8; 32]>,
    #[serde(with = "zeroizing_array32")]
    pub channel_root_secret: Zeroizing<[u8; 32]>,
    pub sync_epoch: u64,
    #[serde(with = "zeroizing_array32")]
    pub epoch_key: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for SyncChannelSecrets {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SyncChannelSecrets")
            .field("sync_root_key", &"[REDACTED]")
            .field("channel_root_secret", &"[REDACTED]")
            .field("sync_epoch", &self.sync_epoch)
            .field("epoch_key", &"[REDACTED]")
            .finish()
    }
}

impl SyncChannelSecrets {
    pub fn from_recovery_seed(recovery_seed: &[u8; 32]) -> Result<Self, VaultError> {
        let sync_root_key = hkdf_sha384_32(recovery_seed, &[], b"coyote:v1:cnsa2:sync-root-key")?;
        let mut root = Zeroizing::new([0u8; 32]);
        let mut epoch = Zeroizing::new([0u8; 32]);
        getrandom::fill(root.as_mut_slice()).map_err(|_| VaultError::Rng)?;
        getrandom::fill(epoch.as_mut_slice()).map_err(|_| VaultError::Rng)?;
        Ok(Self {
            sync_root_key,
            channel_root_secret: root,
            sync_epoch: 1,
            epoch_key: epoch,
        })
    }

    pub fn blind_channel_id(&self) -> Result<[u8; 32], VaultError> {
        blind_channel_id(&self.sync_root_key)
    }

    pub fn blind_channel_id_hex(&self) -> Result<String, VaultError> {
        Ok(hex_lower(&self.blind_channel_id()?))
    }
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct FileSyncManifest {
    #[zeroize(skip)]
    pub file_id: Uuid,
    pub record: VaultRecord,
    pub total_size: u32,
    pub blob_ids: Vec<[u8; 16]>,
    pub file_hmac: [u8; 32],
}

impl FileSyncManifest {
    pub fn from_bytes(
        file_id: Uuid,
        mut record: VaultRecord,
        channel: &SyncChannelSecrets,
        bytes: &[u8],
    ) -> Result<Self, VaultError> {
        if record.kind != RecordKind::File || bytes.len() > crate::files::MAX_FILE_BYTES {
            return Err(VaultError::Serialization);
        }
        if let Some(file) = &mut record.file {
            file.local_storage = None;
        }
        let blob_ids = bytes
            .chunks(CAS_CHUNK_BYTES)
            .map(|chunk| cas_blob_id(channel, chunk))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            file_id,
            record,
            total_size: u32::try_from(bytes.len()).map_err(|_| VaultError::Serialization)?,
            blob_ids,
            file_hmac: cas_file_hmac(channel, bytes)?,
        })
    }

    pub fn validate(&self) -> Result<(), VaultError> {
        let expected = if self.total_size == 0 {
            0
        } else {
            (self.total_size as usize).div_ceil(CAS_CHUNK_BYTES)
        };
        if self.record.kind != RecordKind::File
            || self.total_size as usize > crate::files::MAX_FILE_BYTES
            || self.blob_ids.len() != expected
            || self
                .record
                .file
                .as_ref()
                .is_none_or(|file| file.local_storage.is_some() || file.byte_len != self.total_size)
        {
            return Err(VaultError::AuthenticationFailed);
        }
        Ok(())
    }
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct SyncRecord {
    #[zeroize(skip)]
    pub id: Uuid,
    pub record: VaultRecord,
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct SyncDeltaPayload {
    pub op_id: [u8; 16],
    pub sync_epoch: u64,
    pub emitted_hlc: HlcTimestamp,
    pub records: Vec<SyncRecord>,
    pub files: Vec<FileSyncManifest>,
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct SyncCheckpointPayload {
    pub checkpoint_id: [u8; 16],
    pub sync_epoch: u64,
    pub covered_up_to_hlc: HlcTimestamp,
    pub superseded_op_ids: Vec<[u8; 16]>,
    pub records: Vec<SyncRecord>,
    pub files: Vec<FileSyncManifest>,
}

#[derive(Clone, Serialize, Deserialize, Zeroize)]
#[serde(deny_unknown_fields)]
pub struct PendingSyncCapsule {
    pub sequence: u64,
    pub object_id: [u8; 16],
    #[serde(with = "zeroizing_object_bytes")]
    pub bytes: Zeroizing<Vec<u8>>,
    #[serde(with = "zeroizing_bytes")]
    pub sealed_capsule_box: Zeroizing<Vec<u8>>,
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CloudSyncState {
    pub channel: Option<SyncChannelSecrets>,
    pub dirty_record_ids: BTreeSet<Uuid>,
    pub applied_op_ids: BTreeSet<[u8; 16]>,
    pub pending_file_manifests: BTreeMap<Uuid, FileSyncManifest>,
    pub capsule_seq: u64,
    pub capsule_object_id: [u8; 16],
    #[serde(with = "zeroizing_bytes")]
    pub sealed_capsule_box: Zeroizing<Vec<u8>>,
    pub pending_capsule: Option<PendingSyncCapsule>,
    pub last_checkpoint_hlc: HlcTimestamp,
    pub channel_created_at_unix: i64,
}

impl Zeroize for CloudSyncState {
    fn zeroize(&mut self) {
        self.channel.zeroize();
        self.dirty_record_ids.clear();
        for mut id in std::mem::take(&mut self.applied_op_ids) {
            id.zeroize();
        }
        for (_, mut manifest) in std::mem::take(&mut self.pending_file_manifests) {
            manifest.zeroize();
        }
        self.capsule_seq.zeroize();
        self.capsule_object_id.zeroize();
        self.sealed_capsule_box.zeroize();
        self.pending_capsule.zeroize();
        self.last_checkpoint_hlc.zeroize();
        self.channel_created_at_unix.zeroize();
    }
}

impl ZeroizeOnDrop for CloudSyncState {}

impl Drop for CloudSyncState {
    fn drop(&mut self) {
        self.zeroize();
    }
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct BootstrapPayload {
    pub format_revision: u16,
    pub sync_epoch: u64,
    pub channel_root_secret: [u8; 32],
    pub epoch_key: [u8; 32],
    pub recovery_seed: [u8; 32],
    #[serde(with = "hybrid_seed_base64")]
    pub hybrid_identity_seed: [u8; 96],
    pub channel_created_at_unix: i64,
    pub capsule_updated_at_unix: i64,
}

impl BootstrapPayload {
    pub fn validate(&self) -> Result<(), VaultError> {
        if self.format_revision != 1 || self.sync_epoch == 0 {
            return Err(VaultError::AuthenticationFailed);
        }
        Ok(())
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct OpenedBootstrapCapsule {
    pub payload: BootstrapPayload,
    #[zeroize(skip)]
    pub capsule_seq: u64,
    pub sealed_capsule_box: Zeroizing<Vec<u8>>,
}

#[derive(Clone)]
pub struct CloudSyncFrame {
    pub id: [u8; 16],
    pub bytes: Zeroizing<Vec<u8>>,
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SealedCasBlob {
    pub blob_id: [u8; 16],
    #[zeroize(skip)]
    pub frame: CloudSyncFrame,
}

#[derive(Clone, Default)]
pub struct SyncCommitToken {
    pub frame_id: [u8; 16],
    pub object_ids: Vec<[u8; 16]>,
    pub record_hlcs: BTreeMap<Uuid, HlcTimestamp>,
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SyncDeltaExport {
    #[zeroize(skip)]
    pub token: SyncCommitToken,
    #[zeroize(skip)]
    pub frames: Vec<CloudSyncFrame>,
    pub blobs: Vec<SealedCasBlob>,
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SyncCheckpointExport {
    #[zeroize(skip)]
    pub token: SyncCommitToken,
    pub covered_up_to_hlc: HlcTimestamp,
    #[zeroize(skip)]
    pub frames: Vec<CloudSyncFrame>,
    pub blobs: Vec<SealedCasBlob>,
    pub superseded_op_ids: Vec<[u8; 16]>,
}

#[derive(Clone, Default, Debug, PartialEq, Eq)]
pub struct CloudSyncMergeReport {
    pub inserted: usize,
    pub merged: usize,
    pub unchanged: usize,
    pub imported_files: usize,
    pub pending_files: usize,
    pub applied_frames: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShardDescriptor {
    pub kind: u8,
    pub shard_index: u16,
    pub shard_count: u16,
}

pub enum PersonalSyncObject {
    Delta {
        object_ids: Vec<[u8; 16]>,
        payload: SyncDeltaPayload,
    },
    Checkpoint {
        object_ids: Vec<[u8; 16]>,
        payload: SyncCheckpointPayload,
    },
}

pub struct SharedSyncObject {
    pub group_id: [u8; 16],
    pub object_ids: Vec<[u8; 16]>,
    pub checkpoint: bool,
    pub bundle: crate::sharing::SharedFolderSyncBundle,
}

pub fn random_object_id() -> Result<[u8; 16], VaultError> {
    let mut id = [0u8; 16];
    getrandom::fill(&mut id).map_err(|_| VaultError::Rng)?;
    Ok(id)
}

pub fn new_chaff_object() -> Result<CloudSyncFrame, VaultError> {
    let mut bytes = Zeroizing::new(vec![0u8; SYNC_OBJECT_BYTES]);
    getrandom::fill(bytes.as_mut_slice()).map_err(|_| VaultError::Rng)?;
    Ok(CloudSyncFrame {
        id: random_object_id()?,
        bytes,
    })
}

pub fn hkdf_sha384_32(
    ikm: &[u8],
    salt: &[u8],
    info: &[u8],
) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    let hkdf = Hkdf::<Sha384>::new(Some(salt), ikm);
    let mut output = Zeroizing::new([0u8; 32]);
    hkdf.expand(info, output.as_mut_slice())
        .map_err(|_| VaultError::Crypto("HKDF-SHA384 expansion failed"))?;
    Ok(output)
}

pub fn blind_channel_id(sync_root_key: &[u8; 32]) -> Result<[u8; 32], VaultError> {
    Ok(*hkdf_sha384_32(
        sync_root_key,
        &[],
        b"coyote:v1:cnsa2:sync-blind-channel-id",
    )?)
}

pub fn hex_lower(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        let _ = write!(output, "{byte:02x}");
    }
    output
}

pub fn parse_hex_array<const N: usize>(input: &str) -> Result<[u8; N], VaultError> {
    if input.len() != N.checked_mul(2).ok_or(VaultError::Serialization)? || !input.is_ascii() {
        return Err(VaultError::Serialization);
    }
    let mut output = [0u8; N];
    let (pairs, remainder) = input.as_bytes().as_chunks::<2>();
    if !remainder.is_empty() {
        return Err(VaultError::Serialization);
    }
    for (slot, pair) in output.iter_mut().zip(pairs) {
        let high = pair.first().and_then(|value| hex_nibble(*value));
        let low = pair.get(1).and_then(|value| hex_nibble(*value));
        let (Some(high), Some(low)) = (high, low) else {
            return Err(VaultError::Serialization);
        };
        *slot = (high << 4) | low;
    }
    Ok(output)
}

fn hex_nibble(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        b'A'..=b'F' => Some(value - b'A' + 10),
        _ => None,
    }
}

fn aes_seal(
    key: &[u8; 32],
    nonce: &[u8; 12],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, VaultError> {
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|_| VaultError::Crypto("AES-256-GCM configuration failed"))?;
    cipher
        .encrypt(
            &Nonce::from(*nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| VaultError::Crypto("AES-256-GCM encryption failed"))
}

fn aes_open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| VaultError::AuthenticationFailed)?;
    cipher
        .decrypt(
            &Nonce::from(*nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| VaultError::AuthenticationFailed)
}

fn locator_seal(
    parent_key: &[u8; 32],
    salt: &[u8; 32],
    info: &[u8],
    aad: &[u8],
    descriptor: &[u8; LOCATOR_PLAINTEXT_BYTES],
) -> Result<[u8; SYNC_BLIND_TAG_BYTES], VaultError> {
    let key = hkdf_sha384_32(parent_key, salt, info)?;
    let sealed = aes_seal(&key, &[0u8; 12], descriptor, aad)?;
    bytes_to_array::<32>(&sealed).map_err(|_| VaultError::Crypto("invalid locator length"))
}

fn locator_open(
    parent_key: &[u8; 32],
    salt: &[u8; 32],
    info: &[u8],
    aad: &[u8],
    locator: &[u8],
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let salt = bytes_to_array::<32>(salt)?;
    let key =
        hkdf_sha384_32(parent_key, &salt, info).map_err(|_| VaultError::AuthenticationFailed)?;
    let plaintext = aes_open(&key, &[0u8; 12], locator, aad)?;
    if plaintext.len() != LOCATOR_PLAINTEXT_BYTES {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(plaintext)
}

fn append_parts(target: &mut Vec<u8>, parts: &[&[u8]]) {
    for part in parts {
        target.extend_from_slice(part);
    }
}

fn capsule_locator_parts(
    channel: &[u8; 32],
    object_id: &[u8; 16],
    salt: &[u8; 32],
) -> (Vec<u8>, Vec<u8>) {
    let mut info = Vec::new();
    append_parts(&mut info, &[CAPSULE_LOCATOR_INFO, channel, object_id]);
    let mut aad = Vec::new();
    append_parts(&mut aad, &[CAPSULE_LOCATOR_AAD, channel, object_id, salt]);
    (info, aad)
}

fn personal_locator_parts(
    channel: &SyncChannelSecrets,
    object_id: &[u8; 16],
    salt: &[u8; 32],
) -> (Vec<u8>, Vec<u8>) {
    let epoch = channel.sync_epoch.to_le_bytes();
    let mut info = Vec::new();
    append_parts(&mut info, &[OP_LOCATOR_INFO, &epoch, object_id]);
    let mut aad = Vec::new();
    append_parts(&mut aad, &[OP_LOCATOR_AAD, &epoch, object_id, salt]);
    (info, aad)
}

fn shared_locator_parts(
    folder_id: &Uuid,
    object_id: &[u8; 16],
    salt: &[u8; 32],
) -> (Vec<u8>, Vec<u8>) {
    let mut info = Vec::new();
    append_parts(
        &mut info,
        &[SHARED_LOCATOR_INFO, folder_id.as_bytes(), object_id],
    );
    let mut aad = Vec::new();
    append_parts(
        &mut aad,
        &[SHARED_LOCATOR_AAD, folder_id.as_bytes(), object_id, salt],
    );
    (info, aad)
}

fn body_aad(
    prefix: &[u8],
    context: &[&[u8]],
    salt: &[u8; 32],
    locator: &[u8; 32],
    nonce: &[u8; 12],
    object_id: &[u8; 16],
) -> Vec<u8> {
    let mut aad = Vec::new();
    aad.extend_from_slice(prefix);
    for part in context {
        aad.extend_from_slice(part);
    }
    append_parts(&mut aad, &[salt, locator, nonce, object_id]);
    aad
}

struct BodyContext<'a> {
    parent_key: &'a [u8; 32],
    info: &'a [u8],
    aad_prefix: &'a [u8],
    aad_context: &'a [&'a [u8]],
    object_id: &'a [u8; 16],
}

struct ObjectParts<'a> {
    salt: [u8; 32],
    locator: [u8; 32],
    nonce: [u8; 12],
    ciphertext: &'a [u8],
}

fn seal_body(
    context: BodyContext<'_>,
    salt: &[u8; 32],
    locator: &[u8; 32],
    inner: &[u8],
) -> Result<CloudSyncFrame, VaultError> {
    let BodyContext {
        parent_key,
        info,
        aad_prefix,
        aad_context,
        object_id,
    } = context;
    if inner.len() != SYNC_INNER_BYTES {
        return Err(VaultError::Serialization);
    }
    let mut nonce = [0u8; SYNC_NONCE_BYTES];
    getrandom::fill(&mut nonce).map_err(|_| VaultError::Rng)?;
    let key = hkdf_sha384_32(parent_key, salt, info)?;
    let aad = body_aad(aad_prefix, aad_context, salt, locator, &nonce, object_id);
    let ciphertext = aes_seal(&key, &nonce, inner, &aad)?;
    if ciphertext.len() != SYNC_INNER_BYTES + SYNC_AEAD_TAG_BYTES {
        return Err(VaultError::Crypto("invalid sync ciphertext length"));
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(SYNC_OBJECT_BYTES));
    append_parts(&mut bytes, &[salt, locator, &nonce, &ciphertext]);
    if bytes.len() != SYNC_OBJECT_BYTES {
        return Err(VaultError::Crypto("invalid sync object length"));
    }
    Ok(CloudSyncFrame {
        id: *object_id,
        bytes,
    })
}

fn split_object(frame: &CloudSyncFrame) -> Result<ObjectParts<'_>, VaultError> {
    if frame.bytes.len() != SYNC_OBJECT_BYTES {
        return Err(VaultError::AuthenticationFailed);
    }
    let salt = bytes_to_array::<32>(
        frame
            .bytes
            .get(..SYNC_OUTER_SALT_BYTES)
            .ok_or(VaultError::AuthenticationFailed)?,
    )?;
    let locator = bytes_to_array::<32>(
        frame
            .bytes
            .get(SYNC_OUTER_SALT_BYTES..SYNC_LOCATOR_PREFIX_BYTES)
            .ok_or(VaultError::AuthenticationFailed)?,
    )?;
    let nonce = bytes_to_array::<12>(
        frame
            .bytes
            .get(SYNC_LOCATOR_PREFIX_BYTES..76)
            .ok_or(VaultError::AuthenticationFailed)?,
    )?;
    let ciphertext = frame
        .bytes
        .get(76..)
        .ok_or(VaultError::AuthenticationFailed)?;
    Ok(ObjectParts {
        salt,
        locator,
        nonce,
        ciphertext,
    })
}

fn open_body(
    context: BodyContext<'_>,
    parts: &ObjectParts<'_>,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let BodyContext {
        parent_key,
        info,
        aad_prefix,
        aad_context,
        object_id,
    } = context;
    let ObjectParts {
        salt,
        locator,
        nonce,
        ciphertext,
    } = parts;
    if ciphertext.len() != SYNC_INNER_BYTES + SYNC_AEAD_TAG_BYTES {
        return Err(VaultError::AuthenticationFailed);
    }
    let key =
        hkdf_sha384_32(parent_key, salt, info).map_err(|_| VaultError::AuthenticationFailed)?;
    let aad = body_aad(aad_prefix, aad_context, salt, locator, nonce, object_id);
    let inner = aes_open(&key, nonce, ciphertext, &aad)?;
    if inner.len() != SYNC_INNER_BYTES {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(inner)
}

fn derive_capsule_kek(
    master_password: &[u8],
    sync_root_key: &[u8; 32],
    params: &KdfParams,
) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    if master_password.is_empty() || master_password.len() > MAX_MASTER_PASSWORD_BYTES {
        return Err(VaultError::Crypto("invalid master password length"));
    }
    params.validate()?;
    let argon2 = Argon2::new_with_secret(
        sync_root_key,
        Algorithm::Argon2id,
        Version::V0x13,
        Params::new(params.m_cost_kib, params.t_cost, params.p_cost, Some(48))
            .map_err(|_| VaultError::Crypto("invalid bootstrap Argon2id parameters"))?,
    )
    .map_err(|_| VaultError::Crypto("invalid bootstrap Argon2id secret"))?;
    let mut muk = Zeroizing::new([0u8; 48]);
    argon2_hash_into_zeroized(&argon2, master_password, &params.salt, muk.as_mut_slice())?;
    hkdf_sha384_32(muk.as_slice(), &params.salt, CAPSULE_KEK_INFO)
}

pub fn seal_capsule_box(
    master_password: &[u8],
    sync_root_key: &[u8; 32],
    payload: &BootstrapPayload,
    profile: BootstrapKdfProfile,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    payload.validate()?;
    let (m_cost, t_cost, p_cost) = profile.costs();
    let params = KdfParams::with_costs(m_cost, t_cost, p_cost)?;
    let serialized =
        Zeroizing::new(serde_json::to_vec(payload).map_err(|_| VaultError::Serialization)?);
    let mut nonce = [0u8; SYNC_NONCE_BYTES];
    getrandom::fill(&mut nonce).map_err(|_| VaultError::Rng)?;
    let key = derive_capsule_kek(master_password, sync_root_key, &params)?;
    let channel = blind_channel_id(sync_root_key)?;
    let aad = [CAPSULE_INNER_AAD, channel.as_slice()].concat();
    let ciphertext = aes_seal(&key, &nonce, serialized.as_slice(), &aad)?;
    let mut boxed = Zeroizing::new(Vec::with_capacity(40 + ciphertext.len()));
    append_parts(
        &mut boxed,
        &[&params.canonical_bytes(), &nonce, &ciphertext],
    );
    Ok(boxed)
}

pub fn open_sealed_capsule_box(
    master_password: &[u8],
    sync_root_key: &[u8; 32],
    boxed: &[u8],
) -> Result<BootstrapPayload, VaultError> {
    if boxed.len() < 56 {
        return Err(VaultError::AuthenticationFailed);
    }
    let params =
        KdfParams::from_canonical_bytes(boxed.get(..28).ok_or(VaultError::AuthenticationFailed)?)?;
    let nonce = bytes_to_array::<12>(boxed.get(28..40).ok_or(VaultError::AuthenticationFailed)?)?;
    let ciphertext = boxed.get(40..).ok_or(VaultError::AuthenticationFailed)?;
    let key = derive_capsule_kek(master_password, sync_root_key, &params)
        .map_err(|_| VaultError::AuthenticationFailed)?;
    let channel = blind_channel_id(sync_root_key).map_err(|_| VaultError::AuthenticationFailed)?;
    let aad = [CAPSULE_INNER_AAD, channel.as_slice()].concat();
    let plaintext = aes_open(&key, &nonce, ciphertext, &aad)?;
    let payload: BootstrapPayload =
        serde_json::from_slice(&plaintext).map_err(|_| VaultError::AuthenticationFailed)?;
    payload.validate()?;
    Ok(payload)
}

pub fn bootstrap_capsule_locator(
    recovery_key: &[u8; 32],
    object_id: &[u8; 16],
    prefix: &[u8],
) -> Result<Option<u64>, VaultError> {
    if prefix.len() != SYNC_LOCATOR_PREFIX_BYTES {
        return Err(VaultError::AuthenticationFailed);
    }
    let channel = blind_channel_id(recovery_key)?;
    let salt = bytes_to_array::<32>(
        prefix
            .get(..SYNC_OUTER_SALT_BYTES)
            .ok_or(VaultError::AuthenticationFailed)?,
    )?;
    let locator = prefix
        .get(SYNC_OUTER_SALT_BYTES..SYNC_LOCATOR_PREFIX_BYTES)
        .ok_or(VaultError::AuthenticationFailed)?;
    let (info, aad) = capsule_locator_parts(&channel, object_id, &salt);
    let Ok(descriptor) = locator_open(recovery_key, &salt, &info, &aad, locator) else {
        return Ok(None);
    };
    if descriptor.first() != Some(&0x01) || descriptor.get(1..8) != Some(&[0u8; 7]) {
        return Ok(None);
    }
    let sequence = u64::from_le_bytes(bytes_to_array::<8>(
        descriptor
            .get(8..16)
            .ok_or(VaultError::AuthenticationFailed)?,
    )?);
    if sequence == 0 {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(Some(sequence))
}

pub fn seal_bootstrap_capsule(
    master_password: &[u8],
    recovery_key: &[u8; 32],
    payload: &BootstrapPayload,
) -> Result<CloudSyncFrame, VaultError> {
    seal_bootstrap_capsule_with_profile(
        master_password,
        recovery_key,
        payload,
        1,
        &random_object_id()?,
        BootstrapKdfProfile::Production,
    )
}

pub fn seal_bootstrap_capsule_with_profile(
    master_password: &[u8],
    recovery_key: &[u8; 32],
    payload: &BootstrapPayload,
    capsule_seq: u64,
    object_id: &[u8; 16],
    profile: BootstrapKdfProfile,
) -> Result<CloudSyncFrame, VaultError> {
    let boxed = seal_capsule_box(master_password, recovery_key, payload, profile)?;
    seal_capsule_object(recovery_key, &boxed, capsule_seq, object_id)
}

pub fn seal_capsule_object(
    recovery_key: &[u8; 32],
    boxed: &[u8],
    capsule_seq: u64,
    object_id: &[u8; 16],
) -> Result<CloudSyncFrame, VaultError> {
    if capsule_seq == 0 || boxed.is_empty() || boxed.len() > SYNC_INNER_BYTES - 3 {
        return Err(VaultError::Serialization);
    }
    let mut inner = Zeroizing::new(vec![0u8; SYNC_INNER_BYTES]);
    let payload_len = u16::try_from(boxed.len()).map_err(|_| VaultError::Serialization)?;
    let end = boxed
        .len()
        .checked_add(3)
        .ok_or(VaultError::Serialization)?;
    if let Some(kind) = inner.first_mut() {
        *kind = 0x01;
    }
    if let Some(length) = inner.get_mut(1..3) {
        length.copy_from_slice(&payload_len.to_le_bytes());
    }
    if let Some(destination) = inner.get_mut(3..end) {
        destination.copy_from_slice(boxed);
    }
    if let Some(padding) = inner.get_mut(end..) {
        getrandom::fill(padding).map_err(|_| VaultError::Rng)?;
    }
    let channel = blind_channel_id(recovery_key)?;
    let mut salt = [0u8; 32];
    getrandom::fill(&mut salt).map_err(|_| VaultError::Rng)?;
    let mut descriptor = Zeroizing::new([0u8; LOCATOR_PLAINTEXT_BYTES]);
    if let Some(kind) = descriptor.first_mut() {
        *kind = 0x01;
    }
    if let Some(sequence) = descriptor.get_mut(8..16) {
        sequence.copy_from_slice(&capsule_seq.to_le_bytes());
    }
    let (locator_info, locator_aad) = capsule_locator_parts(&channel, object_id, &salt);
    let locator = locator_seal(
        recovery_key,
        &salt,
        &locator_info,
        &locator_aad,
        &descriptor,
    )?;
    let mut body_info = Vec::new();
    append_parts(&mut body_info, &[CAPSULE_BODY_INFO, &channel, object_id]);
    seal_body(
        BodyContext {
            parent_key: recovery_key,
            info: &body_info,
            aad_prefix: CAPSULE_BODY_AAD,
            aad_context: &[&channel],
            object_id,
        },
        &salt,
        &locator,
        &inner,
    )
}

pub fn open_bootstrap_capsule(
    master_password: &[u8],
    recovery_key: &[u8; 32],
    frame: &CloudSyncFrame,
) -> Result<OpenedBootstrapCapsule, VaultError> {
    let channel = blind_channel_id(recovery_key).map_err(|_| VaultError::AuthenticationFailed)?;
    open_bootstrap_capsule_at_channel(master_password, recovery_key, &channel, frame)
}

pub fn open_bootstrap_capsule_at_channel(
    master_password: &[u8],
    recovery_key: &[u8; 32],
    expected_blind_channel: &[u8; 32],
    frame: &CloudSyncFrame,
) -> Result<OpenedBootstrapCapsule, VaultError> {
    let channel = blind_channel_id(recovery_key).map_err(|_| VaultError::AuthenticationFailed)?;
    if !bool::from(channel.ct_eq(expected_blind_channel)) {
        return Err(VaultError::AuthenticationFailed);
    }
    let parts = split_object(frame)?;
    let salt = parts.salt;
    let locator = parts.locator;
    let mut prefix = Zeroizing::new(Vec::with_capacity(SYNC_LOCATOR_PREFIX_BYTES));
    append_parts(&mut prefix, &[&salt, &locator]);
    if bootstrap_capsule_locator(recovery_key, &frame.id, &prefix)?.is_none() {
        return Err(VaultError::AuthenticationFailed);
    }
    let mut body_info = Vec::new();
    append_parts(&mut body_info, &[CAPSULE_BODY_INFO, &channel, &frame.id]);
    let inner = open_body(
        BodyContext {
            parent_key: recovery_key,
            info: &body_info,
            aad_prefix: CAPSULE_BODY_AAD,
            aad_context: &[&channel],
            object_id: &frame.id,
        },
        &parts,
    )?;
    if inner.first() != Some(&0x01) {
        return Err(VaultError::AuthenticationFailed);
    }
    let length = u16::from_le_bytes(bytes_to_array::<2>(
        inner.get(1..3).ok_or(VaultError::AuthenticationFailed)?,
    )?) as usize;
    let end = length
        .checked_add(3)
        .ok_or(VaultError::AuthenticationFailed)?;
    if end > inner.len() {
        return Err(VaultError::AuthenticationFailed);
    }
    let sealed_capsule_box = Zeroizing::new(
        inner
            .get(3..end)
            .ok_or(VaultError::AuthenticationFailed)?
            .to_vec(),
    );
    let payload = open_sealed_capsule_box(master_password, recovery_key, &sealed_capsule_box)?;
    let capsule_seq = bootstrap_capsule_locator(recovery_key, &frame.id, &prefix)?
        .ok_or(VaultError::AuthenticationFailed)?;
    Ok(OpenedBootstrapCapsule {
        payload,
        capsule_seq,
        sealed_capsule_box,
    })
}

fn descriptor_bytes(kind: u8, shard_index: u16, shard_count: u16) -> Zeroizing<[u8; 16]> {
    let mut descriptor = Zeroizing::new([0u8; 16]);
    if let Some(value) = descriptor.first_mut() {
        *value = kind;
    }
    if let Some(value) = descriptor.get_mut(2..4) {
        value.copy_from_slice(&shard_index.to_le_bytes());
    }
    if let Some(value) = descriptor.get_mut(4..6) {
        value.copy_from_slice(&shard_count.to_le_bytes());
    }
    descriptor
}

fn parse_descriptor(
    descriptor: &[u8],
    kinds: &[u8],
) -> Result<Option<ShardDescriptor>, VaultError> {
    if descriptor.len() != LOCATOR_PLAINTEXT_BYTES {
        return Err(VaultError::AuthenticationFailed);
    }
    let Some(kind) = descriptor.first().copied() else {
        return Err(VaultError::AuthenticationFailed);
    };
    if !kinds.contains(&kind) {
        return Ok(None);
    }
    if descriptor.get(1) != Some(&0) || descriptor.get(6..16) != Some(&[0u8; 10]) {
        return Err(VaultError::AuthenticationFailed);
    }
    let shard_index = u16::from_le_bytes(bytes_to_array::<2>(
        descriptor
            .get(2..4)
            .ok_or(VaultError::AuthenticationFailed)?,
    )?);
    let shard_count = u16::from_le_bytes(bytes_to_array::<2>(
        descriptor
            .get(4..6)
            .ok_or(VaultError::AuthenticationFailed)?,
    )?);
    if shard_count == 0 || shard_count > MAX_SYNC_SHARDS || shard_index >= shard_count {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(Some(ShardDescriptor {
        kind,
        shard_index,
        shard_count,
    }))
}

pub fn personal_shard_locator(
    channel: &SyncChannelSecrets,
    object_id: &[u8; 16],
    prefix: &[u8],
) -> Result<Option<ShardDescriptor>, VaultError> {
    if prefix.len() != SYNC_LOCATOR_PREFIX_BYTES {
        return Err(VaultError::AuthenticationFailed);
    }
    let salt = bytes_to_array::<32>(
        prefix
            .get(..SYNC_OUTER_SALT_BYTES)
            .ok_or(VaultError::AuthenticationFailed)?,
    )?;
    let locator = prefix
        .get(SYNC_OUTER_SALT_BYTES..SYNC_LOCATOR_PREFIX_BYTES)
        .ok_or(VaultError::AuthenticationFailed)?;
    let (info, aad) = personal_locator_parts(channel, object_id, &salt);
    let Ok(descriptor) = locator_open(&channel.epoch_key, &salt, &info, &aad, locator) else {
        return Ok(None);
    };
    parse_descriptor(&descriptor, &[0x02, 0x03])
}

pub fn shared_shard_locator(
    discovery_key: &[u8; 32],
    folder_id: &Uuid,
    object_id: &[u8; 16],
    prefix: &[u8],
) -> Result<Option<ShardDescriptor>, VaultError> {
    if prefix.len() != SYNC_LOCATOR_PREFIX_BYTES {
        return Err(VaultError::AuthenticationFailed);
    }
    let salt = bytes_to_array::<32>(
        prefix
            .get(..SYNC_OUTER_SALT_BYTES)
            .ok_or(VaultError::AuthenticationFailed)?,
    )?;
    let locator = prefix
        .get(SYNC_OUTER_SALT_BYTES..SYNC_LOCATOR_PREFIX_BYTES)
        .ok_or(VaultError::AuthenticationFailed)?;
    let (info, aad) = shared_locator_parts(folder_id, object_id, &salt);
    let Ok(descriptor) = locator_open(discovery_key, &salt, &info, &aad, locator) else {
        return Ok(None);
    };
    parse_descriptor(&descriptor, &[0x05, 0x06])
}

struct OpenShard<'a> {
    kind: u8,
    group_id: [u8; 16],
    shard_index: u16,
    shard_count: u16,
    whole_sha384: [u8; 48],
    slice: Zeroizing<Vec<u8>>,
    frame: &'a CloudSyncFrame,
}

fn parse_shard_inner<'a>(
    descriptor: ShardDescriptor,
    inner: &[u8],
    frame: &'a CloudSyncFrame,
) -> Result<OpenShard<'a>, VaultError> {
    if inner.len() != SYNC_INNER_BYTES || inner.first() != Some(&descriptor.kind) {
        return Err(VaultError::AuthenticationFailed);
    }
    let group_id = bytes_to_array::<16>(inner.get(1..17).ok_or(VaultError::AuthenticationFailed)?)?;
    let shard_index = u16::from_le_bytes(bytes_to_array::<2>(
        inner.get(17..19).ok_or(VaultError::AuthenticationFailed)?,
    )?);
    let shard_count = u16::from_le_bytes(bytes_to_array::<2>(
        inner.get(19..21).ok_or(VaultError::AuthenticationFailed)?,
    )?);
    let slice_len = u16::from_le_bytes(bytes_to_array::<2>(
        inner.get(21..23).ok_or(VaultError::AuthenticationFailed)?,
    )?) as usize;
    let whole_sha384 =
        bytes_to_array::<48>(inner.get(23..71).ok_or(VaultError::AuthenticationFailed)?)?;
    let end = slice_len
        .checked_add(71)
        .ok_or(VaultError::AuthenticationFailed)?;
    if shard_index != descriptor.shard_index
        || shard_count != descriptor.shard_count
        || slice_len == 0
        || slice_len > SYNC_SHARD_PAYLOAD_BYTES
        || end > inner.len()
    {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(OpenShard {
        kind: descriptor.kind,
        group_id,
        shard_index,
        shard_count,
        whole_sha384,
        slice: Zeroizing::new(
            inner
                .get(71..end)
                .ok_or(VaultError::AuthenticationFailed)?
                .to_vec(),
        ),
        frame,
    })
}

fn seal_sharded_payload(
    channel: &SyncChannelSecrets,
    kind: u8,
    group_id: &[u8; 16],
    serialized: &[u8],
    maximum: usize,
) -> Result<Vec<CloudSyncFrame>, VaultError> {
    if serialized.is_empty() || serialized.len() > maximum || !matches!(kind, 0x02 | 0x03) {
        return Err(VaultError::Serialization);
    }
    let count = serialized.len().div_ceil(SYNC_SHARD_PAYLOAD_BYTES);
    let shard_count = u16::try_from(count).map_err(|_| VaultError::Serialization)?;
    if shard_count > MAX_SYNC_SHARDS {
        return Err(VaultError::Serialization);
    }
    let digest = Sha384::digest(serialized);
    let mut frames = Vec::with_capacity(count);
    for (index, slice) in serialized.chunks(SYNC_SHARD_PAYLOAD_BYTES).enumerate() {
        let shard_index = u16::try_from(index).map_err(|_| VaultError::Serialization)?;
        let object_id = random_object_id()?;
        let mut salt = [0u8; 32];
        getrandom::fill(&mut salt).map_err(|_| VaultError::Rng)?;
        let descriptor = descriptor_bytes(kind, shard_index, shard_count);
        let (locator_info, locator_aad) = personal_locator_parts(channel, &object_id, &salt);
        let locator = locator_seal(
            &channel.epoch_key,
            &salt,
            &locator_info,
            &locator_aad,
            &descriptor,
        )?;
        let mut inner = Zeroizing::new(vec![0u8; SYNC_INNER_BYTES]);
        fill_shard_inner(
            &mut inner,
            kind,
            group_id,
            shard_index,
            shard_count,
            slice,
            &digest,
        )?;
        let epoch = channel.sync_epoch.to_le_bytes();
        let mut body_info = Vec::new();
        append_parts(&mut body_info, &[OP_BODY_INFO, &epoch, &object_id]);
        frames.push(seal_body(
            BodyContext {
                parent_key: &channel.epoch_key,
                info: &body_info,
                aad_prefix: OP_BODY_AAD,
                aad_context: &[&epoch],
                object_id: &object_id,
            },
            &salt,
            &locator,
            &inner,
        )?);
    }
    Ok(frames)
}

fn fill_shard_inner(
    inner: &mut [u8],
    kind: u8,
    group_id: &[u8; 16],
    shard_index: u16,
    shard_count: u16,
    slice: &[u8],
    whole_sha384: &[u8],
) -> Result<(), VaultError> {
    let slice_len = u16::try_from(slice.len()).map_err(|_| VaultError::Serialization)?;
    if inner.len() != SYNC_INNER_BYTES
        || whole_sha384.len() != 48
        || slice.is_empty()
        || slice.len() > SYNC_SHARD_PAYLOAD_BYTES
    {
        return Err(VaultError::Serialization);
    }
    let end = slice
        .len()
        .checked_add(71)
        .ok_or(VaultError::Serialization)?;
    if let Some(value) = inner.first_mut() {
        *value = kind;
    }
    if let Some(value) = inner.get_mut(1..17) {
        value.copy_from_slice(group_id);
    }
    if let Some(value) = inner.get_mut(17..19) {
        value.copy_from_slice(&shard_index.to_le_bytes());
    }
    if let Some(value) = inner.get_mut(19..21) {
        value.copy_from_slice(&shard_count.to_le_bytes());
    }
    if let Some(value) = inner.get_mut(21..23) {
        value.copy_from_slice(&slice_len.to_le_bytes());
    }
    if let Some(value) = inner.get_mut(23..71) {
        value.copy_from_slice(whole_sha384);
    }
    if let Some(value) = inner.get_mut(71..end) {
        value.copy_from_slice(slice);
    }
    if let Some(padding) = inner.get_mut(end..) {
        getrandom::fill(padding).map_err(|_| VaultError::Rng)?;
    }
    Ok(())
}

pub fn seal_delta_op(
    channel: &SyncChannelSecrets,
    payload: &SyncDeltaPayload,
) -> Result<Vec<CloudSyncFrame>, VaultError> {
    if payload.sync_epoch != channel.sync_epoch
        || payload.records.len() > MAX_SYNC_RECORDS_PER_FRAME
        || payload.files.len() > MAX_SYNC_RECORDS_PER_FRAME
    {
        return Err(VaultError::Serialization);
    }
    let serialized =
        Zeroizing::new(serde_json::to_vec(payload).map_err(|_| VaultError::Serialization)?);
    seal_sharded_payload(
        channel,
        0x02,
        &payload.op_id,
        &serialized,
        MAX_DELTA_OP_BYTES,
    )
}

pub fn seal_checkpoint(
    channel: &SyncChannelSecrets,
    payload: &SyncCheckpointPayload,
) -> Result<Vec<CloudSyncFrame>, VaultError> {
    if payload.sync_epoch != channel.sync_epoch
        || payload.records.len() > MAX_SYNC_RECORDS_PER_FRAME
        || payload.files.len() > MAX_SYNC_RECORDS_PER_FRAME
        || payload.superseded_op_ids.len() > MAX_APPLIED_OP_IDS
    {
        return Err(VaultError::Serialization);
    }
    let serialized =
        Zeroizing::new(serde_json::to_vec(payload).map_err(|_| VaultError::Serialization)?);
    seal_sharded_payload(
        channel,
        0x03,
        &payload.checkpoint_id,
        &serialized,
        MAX_CHECKPOINT_BYTES,
    )
}

fn open_personal_shard<'a>(
    channel: &SyncChannelSecrets,
    frame: &'a CloudSyncFrame,
) -> Result<OpenShard<'a>, VaultError> {
    let parts = split_object(frame)?;
    let salt = parts.salt;
    let locator = parts.locator;
    let mut prefix = Zeroizing::new(Vec::with_capacity(SYNC_LOCATOR_PREFIX_BYTES));
    append_parts(&mut prefix, &[&salt, &locator]);
    let descriptor = personal_shard_locator(channel, &frame.id, &prefix)?
        .ok_or(VaultError::AuthenticationFailed)?;
    let epoch = channel.sync_epoch.to_le_bytes();
    let mut body_info = Vec::new();
    append_parts(&mut body_info, &[OP_BODY_INFO, &epoch, &frame.id]);
    let inner = open_body(
        BodyContext {
            parent_key: &channel.epoch_key,
            info: &body_info,
            aad_prefix: OP_BODY_AAD,
            aad_context: &[&epoch],
            object_id: &frame.id,
        },
        &parts,
    )?;
    parse_shard_inner(descriptor, &inner, frame)
}

fn open_shared_shard<'a>(
    discovery_key: &[u8; 32],
    folder_id: &Uuid,
    frame: &'a CloudSyncFrame,
) -> Result<OpenShard<'a>, VaultError> {
    let parts = split_object(frame)?;
    let salt = parts.salt;
    let locator = parts.locator;
    let mut prefix = Zeroizing::new(Vec::with_capacity(SYNC_LOCATOR_PREFIX_BYTES));
    append_parts(&mut prefix, &[&salt, &locator]);
    let descriptor = shared_shard_locator(discovery_key, folder_id, &frame.id, &prefix)?
        .ok_or(VaultError::AuthenticationFailed)?;
    let mut body_info = Vec::new();
    append_parts(
        &mut body_info,
        &[SHARED_BODY_INFO, folder_id.as_bytes(), &frame.id],
    );
    let inner = open_body(
        BodyContext {
            parent_key: discovery_key,
            info: &body_info,
            aad_prefix: SHARED_BODY_AAD,
            aad_context: &[folder_id.as_bytes()],
            object_id: &frame.id,
        },
        &parts,
    )?;
    parse_shard_inner(descriptor, &inner, frame)
}

struct ReassembledGroup {
    kind: u8,
    group_id: [u8; 16],
    object_ids: Vec<[u8; 16]>,
    payload: Zeroizing<Vec<u8>>,
}

fn reassemble<'a>(shards: Vec<OpenShard<'a>>) -> Result<Vec<ReassembledGroup>, VaultError> {
    let mut groups = BTreeMap::<(u8, [u8; 16], u16, [u8; 48]), Vec<OpenShard<'a>>>::new();
    let mut identities = BTreeMap::<(u8, [u8; 16]), (u16, [u8; 48])>::new();
    for shard in shards {
        let identity = (shard.shard_count, shard.whole_sha384);
        if identities
            .insert((shard.kind, shard.group_id), identity)
            .is_some_and(|previous| previous != identity)
        {
            return Err(VaultError::AuthenticationFailed);
        }
        let group = groups
            .entry((
                shard.kind,
                shard.group_id,
                shard.shard_count,
                shard.whole_sha384,
            ))
            .or_default();
        if group.iter().any(|existing| {
            existing.shard_index == shard.shard_index || existing.frame.id == shard.frame.id
        }) {
            return Err(VaultError::AuthenticationFailed);
        }
        group.push(shard);
    }
    let mut output = Vec::new();
    for ((kind, group_id, shard_count, whole_sha384), mut shards) in groups {
        if shards.len() != usize::from(shard_count) {
            continue;
        }
        shards.sort_by_key(|shard| shard.shard_index);
        let mut payload = Zeroizing::new(Vec::new());
        let mut object_ids = Vec::with_capacity(shards.len());
        for (index, shard) in shards.into_iter().enumerate() {
            if usize::from(shard.shard_index) != index {
                return Err(VaultError::AuthenticationFailed);
            }
            let next = payload
                .len()
                .checked_add(shard.slice.len())
                .ok_or(VaultError::AuthenticationFailed)?;
            if next > MAX_CHECKPOINT_BYTES {
                return Err(VaultError::AuthenticationFailed);
            }
            payload.extend_from_slice(&shard.slice);
            object_ids.push(shard.frame.id);
        }
        let digest = Sha384::digest(payload.as_slice());
        if !bool::from(digest.as_slice().ct_eq(&whole_sha384)) {
            return Err(VaultError::AuthenticationFailed);
        }
        output.push(ReassembledGroup {
            kind,
            group_id,
            object_ids,
            payload,
        });
    }
    Ok(output)
}

fn validate_records(records: &[SyncRecord], files: &[FileSyncManifest]) -> Result<(), VaultError> {
    if records.len() > MAX_SYNC_RECORDS_PER_FRAME || files.len() > MAX_SYNC_RECORDS_PER_FRAME {
        return Err(VaultError::AuthenticationFailed);
    }
    for file in files {
        file.validate()?;
    }
    Ok(())
}

pub fn open_personal_objects(
    channel: &SyncChannelSecrets,
    frames: &[CloudSyncFrame],
) -> Result<Vec<PersonalSyncObject>, VaultError> {
    let mut shards = Vec::new();
    for frame in frames {
        shards.push(open_personal_shard(channel, frame)?);
    }
    let mut output = Vec::new();
    for group in reassemble(shards)? {
        let kind = group.kind;
        let group_id = group.group_id;
        let object_ids = group.object_ids;
        let serialized = group.payload;
        match kind {
            0x02 => {
                if serialized.len() > MAX_DELTA_OP_BYTES {
                    return Err(VaultError::AuthenticationFailed);
                }
                let payload: SyncDeltaPayload = serde_json::from_slice(&serialized)
                    .map_err(|_| VaultError::AuthenticationFailed)?;
                if payload.op_id != group_id || payload.sync_epoch != channel.sync_epoch {
                    return Err(VaultError::AuthenticationFailed);
                }
                validate_records(&payload.records, &payload.files)?;
                output.push(PersonalSyncObject::Delta {
                    object_ids,
                    payload,
                });
            }
            0x03 => {
                let payload: SyncCheckpointPayload = serde_json::from_slice(&serialized)
                    .map_err(|_| VaultError::AuthenticationFailed)?;
                if payload.checkpoint_id != group_id
                    || payload.sync_epoch != channel.sync_epoch
                    || payload.superseded_op_ids.len() > MAX_APPLIED_OP_IDS
                {
                    return Err(VaultError::AuthenticationFailed);
                }
                validate_records(&payload.records, &payload.files)?;
                output.push(PersonalSyncObject::Checkpoint {
                    object_ids,
                    payload,
                });
            }
            _ => return Err(VaultError::AuthenticationFailed),
        }
    }
    Ok(output)
}

fn hmac384(key: &[u8; 32], parts: &[&[u8]]) -> Result<Zeroizing<[u8; 48]>, VaultError> {
    let mut mac = <hmac::Hmac<Sha384> as KeyInit>::new_from_slice(key)
        .map_err(|_| VaultError::Crypto("HMAC-SHA384 configuration failed"))?;
    for part in parts {
        mac.update(part);
    }
    let bytes = mac.finalize().into_bytes();
    let mut output = Zeroizing::new([0u8; 48]);
    output.copy_from_slice(&bytes);
    Ok(output)
}

pub fn cas_id_key(channel: &SyncChannelSecrets) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    hkdf_sha384_32(
        channel.channel_root_secret.as_slice(),
        b"coyote:v1:cnsa2:sync-cas-id-salt",
        b"coyote:v1:cnsa2:sync-cas-id-key",
    )
}

pub fn cas_blob_id(channel: &SyncChannelSecrets, raw_chunk: &[u8]) -> Result<[u8; 16], VaultError> {
    if raw_chunk.is_empty() || raw_chunk.len() > CAS_CHUNK_BYTES {
        return Err(VaultError::Serialization);
    }
    let key = cas_id_key(channel)?;
    let length = u32::try_from(raw_chunk.len())
        .map_err(|_| VaultError::Serialization)?
        .to_le_bytes();
    let tag = hmac384(&key, &[&length, raw_chunk])?;
    let mut id = [0u8; 16];
    if let Some(prefix) = tag.get(..16) {
        id.copy_from_slice(prefix);
    }
    Ok(id)
}

pub fn cas_file_hmac(channel: &SyncChannelSecrets, bytes: &[u8]) -> Result<[u8; 32], VaultError> {
    let key = cas_id_key(channel)?;
    let tag = hmac384(&key, &[b"coyote:v1:cnsa2:sync-cas-file", bytes])?;
    let mut output = [0u8; 32];
    if let Some(prefix) = tag.get(..32) {
        output.copy_from_slice(prefix);
    }
    Ok(output)
}

pub fn verify_cas_file_hmac(
    channel: &SyncChannelSecrets,
    manifest: &FileSyncManifest,
    bytes: &[u8],
) -> Result<(), VaultError> {
    manifest.validate()?;
    if manifest.total_size as usize != bytes.len() {
        return Err(VaultError::AuthenticationFailed);
    }
    let expected = cas_file_hmac(channel, bytes).map_err(|_| VaultError::AuthenticationFailed)?;
    if !bool::from(expected.ct_eq(&manifest.file_hmac)) {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(())
}

pub fn seal_cas_blob(
    channel: &SyncChannelSecrets,
    raw_chunk: &[u8],
) -> Result<SealedCasBlob, VaultError> {
    let blob_id = cas_blob_id(channel, raw_chunk)?;
    let mut inner = Zeroizing::new(vec![0u8; SYNC_INNER_BYTES]);
    let length = u16::try_from(raw_chunk.len()).map_err(|_| VaultError::Serialization)?;
    let end = raw_chunk
        .len()
        .checked_add(3)
        .ok_or(VaultError::Serialization)?;
    if let Some(kind) = inner.first_mut() {
        *kind = 0x04;
    }
    if let Some(value) = inner.get_mut(1..3) {
        value.copy_from_slice(&length.to_le_bytes());
    }
    if let Some(value) = inner.get_mut(3..end) {
        value.copy_from_slice(raw_chunk);
    }
    if let Some(padding) = inner.get_mut(end..) {
        getrandom::fill(padding).map_err(|_| VaultError::Rng)?;
    }
    let mut salt = [0u8; 32];
    let mut locator = [0u8; 32];
    getrandom::fill(&mut salt).map_err(|_| VaultError::Rng)?;
    getrandom::fill(&mut locator).map_err(|_| VaultError::Rng)?;
    let mut info = Vec::new();
    append_parts(&mut info, &[CAS_BODY_INFO, &blob_id]);
    let frame = seal_body(
        BodyContext {
            parent_key: &channel.channel_root_secret,
            info: &info,
            aad_prefix: CAS_BODY_AAD,
            aad_context: &[&blob_id],
            object_id: &blob_id,
        },
        &salt,
        &locator,
        &inner,
    )?;
    Ok(SealedCasBlob { blob_id, frame })
}

pub fn open_cas_blob(
    channel: &SyncChannelSecrets,
    expected_blob_id: &[u8; 16],
    frame: &CloudSyncFrame,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    if frame.id != *expected_blob_id {
        return Err(VaultError::AuthenticationFailed);
    }
    let parts = split_object(frame)?;
    let mut info = Vec::new();
    append_parts(&mut info, &[CAS_BODY_INFO, expected_blob_id]);
    let inner = open_body(
        BodyContext {
            parent_key: &channel.channel_root_secret,
            info: &info,
            aad_prefix: CAS_BODY_AAD,
            aad_context: &[expected_blob_id],
            object_id: &frame.id,
        },
        &parts,
    )?;
    if inner.first() != Some(&0x04) {
        return Err(VaultError::AuthenticationFailed);
    }
    let length = u16::from_le_bytes(bytes_to_array::<2>(
        inner.get(1..3).ok_or(VaultError::AuthenticationFailed)?,
    )?) as usize;
    let end = length
        .checked_add(3)
        .ok_or(VaultError::AuthenticationFailed)?;
    if length == 0 || length > CAS_CHUNK_BYTES || end > inner.len() {
        return Err(VaultError::AuthenticationFailed);
    }
    let raw = Zeroizing::new(
        inner
            .get(3..end)
            .ok_or(VaultError::AuthenticationFailed)?
            .to_vec(),
    );
    let actual = cas_blob_id(channel, &raw).map_err(|_| VaultError::AuthenticationFailed)?;
    if !bool::from(actual.ct_eq(expected_blob_id)) {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(raw)
}

pub fn seal_cas_chunks(
    channel: &SyncChannelSecrets,
    bytes: &[u8],
) -> Result<Vec<SealedCasBlob>, VaultError> {
    if bytes.len() > crate::files::MAX_FILE_BYTES {
        return Err(VaultError::Serialization);
    }
    bytes
        .chunks(CAS_CHUNK_BYTES)
        .map(|chunk| seal_cas_blob(channel, chunk))
        .collect()
}

pub fn shared_channel_discovery_key(
    folder_id: &Uuid,
    epoch_one_anchor: &[u8; 48],
) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    let mut info = Vec::new();
    append_parts(
        &mut info,
        &[
            b"coyote:v1:cnsa2:sync-shared-discovery:",
            folder_id.as_bytes(),
        ],
    );
    hkdf_sha384_32(
        epoch_one_anchor,
        b"coyote:v1:cnsa2:sync-shared-discovery-salt",
        &info,
    )
}

pub fn seal_shared_folder_objects(
    discovery_key: &[u8; 32],
    group_id: &[u8; 16],
    bundle: &crate::sharing::SharedFolderSyncBundle,
    checkpoint: bool,
) -> Result<Vec<CloudSyncFrame>, VaultError> {
    if bundle.version != crate::storage::FORMAT_VERSION
        || bundle.key_epoch == 0
        || bundle.recipient_grants.len() > crate::sharing::MAX_FOLDER_MEMBERS + 1
    {
        return Err(VaultError::Serialization);
    }
    let serialized =
        Zeroizing::new(serde_json::to_vec(bundle).map_err(|_| VaultError::Serialization)?);
    if serialized.is_empty() || serialized.len() > MAX_CHECKPOINT_BYTES {
        return Err(VaultError::Serialization);
    }
    let kind = if checkpoint { 0x06 } else { 0x05 };
    let count = serialized.len().div_ceil(SYNC_SHARD_PAYLOAD_BYTES);
    let shard_count = u16::try_from(count).map_err(|_| VaultError::Serialization)?;
    if shard_count > MAX_SYNC_SHARDS {
        return Err(VaultError::Serialization);
    }
    let digest = Sha384::digest(serialized.as_slice());
    let mut frames = Vec::with_capacity(count);
    for (index, slice) in serialized.chunks(SYNC_SHARD_PAYLOAD_BYTES).enumerate() {
        let shard_index = u16::try_from(index).map_err(|_| VaultError::Serialization)?;
        let object_id = random_object_id()?;
        let mut salt = [0u8; 32];
        getrandom::fill(&mut salt).map_err(|_| VaultError::Rng)?;
        let descriptor = descriptor_bytes(kind, shard_index, shard_count);
        let (locator_info, locator_aad) =
            shared_locator_parts(&bundle.folder_id, &object_id, &salt);
        let locator = locator_seal(
            discovery_key,
            &salt,
            &locator_info,
            &locator_aad,
            &descriptor,
        )?;
        let mut inner = Zeroizing::new(vec![0u8; SYNC_INNER_BYTES]);
        fill_shard_inner(
            &mut inner,
            kind,
            group_id,
            shard_index,
            shard_count,
            slice,
            &digest,
        )?;
        let mut body_info = Vec::new();
        append_parts(
            &mut body_info,
            &[SHARED_BODY_INFO, bundle.folder_id.as_bytes(), &object_id],
        );
        frames.push(seal_body(
            BodyContext {
                parent_key: discovery_key,
                info: &body_info,
                aad_prefix: SHARED_BODY_AAD,
                aad_context: &[bundle.folder_id.as_bytes()],
                object_id: &object_id,
            },
            &salt,
            &locator,
            &inner,
        )?);
    }
    Ok(frames)
}

pub fn open_shared_folder_objects(
    discovery_key: &[u8; 32],
    folder_id: &Uuid,
    frames: &[CloudSyncFrame],
) -> Result<Vec<SharedSyncObject>, VaultError> {
    let mut shards = Vec::new();
    for frame in frames {
        shards.push(open_shared_shard(discovery_key, folder_id, frame)?);
    }
    let mut output = Vec::new();
    for group in reassemble(shards)? {
        let kind = group.kind;
        let group_id = group.group_id;
        let object_ids = group.object_ids;
        let serialized = group.payload;
        if !matches!(kind, 0x05 | 0x06) || serialized.len() > MAX_CHECKPOINT_BYTES {
            return Err(VaultError::AuthenticationFailed);
        }
        let bundle: crate::sharing::SharedFolderSyncBundle =
            serde_json::from_slice(&serialized).map_err(|_| VaultError::AuthenticationFailed)?;
        if bundle.version != crate::storage::FORMAT_VERSION
            || &bundle.folder_id != folder_id
            || bundle.key_epoch == 0
            || bundle.recipient_grants.len() > crate::sharing::MAX_FOLDER_MEMBERS + 1
        {
            return Err(VaultError::AuthenticationFailed);
        }
        output.push(SharedSyncObject {
            group_id,
            object_ids,
            checkpoint: kind == 0x06,
            bundle,
        });
    }
    Ok(output)
}
