// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write,
};

use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use hmac::{Mac, digest::KeyInit};
use serde::{Deserialize, Serialize};
use sha2::Sha384;
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    VaultError,
    crypto::{
        DerivedAeadEnvelope, MAX_MASTER_PASSWORD_BYTES, aead_open_with_subkey,
        aead_seal_with_subkey, aead_seal_with_subkey_and_salt, bytes_to_array,
    },
    envelope::{RecordKind, VaultRecord},
    sync::HlcTimestamp,
};

pub const COY2_MAGIC: [u8; 4] = *b"COY2";
pub const COY2_OUTER_HEADER_BYTES: usize = 48;
pub const COY2_FRAMING_OVERHEAD: usize = 64;
pub const BOOTSTRAP_CAPSULE_BYTES: usize = 4096;
pub const DELTA_OP_BUCKET_BYTES: usize = 4096;
pub const CHECKPOINT_BUCKET_BYTES: usize = 16_384;
pub const MAX_DELTA_OP_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_CHECKPOINT_BYTES: usize = 64 * 1024 * 1024;
pub const CAS_INNER_BYTES: usize = 65_536;
pub const CAS_BLOB_BYTES: usize = 65_600;
pub const CAS_CHUNK_BYTES: usize = 65_531;
pub const BOOTSTRAP_M_COST_KIB: u32 = 262_144;
pub const BOOTSTRAP_T_COST: u32 = 3;
pub const BOOTSTRAP_P_COST: u32 = 4;
pub const SYNC_RECOVERY_KEY_CHARS: usize = 60;
pub const MAX_SYNC_RECORDS_PER_FRAME: usize = 32_768;
pub const MAX_APPLIED_OP_IDS: usize = 65_536;

const DISCOVERY_SALT: &[u8] = b"coyote.sync.v2.discovery.v1";
const CAS_SALT: &[u8] = b"coyote.sync.v2.cas.v1";
const OP_AEAD_INFO: &[u8] = b"coyote.sync.v2.op.aead.v1";
const OP_FRAME_INFO: &[u8] = b"coyote.sync.v2.op.frame.v1";
const OP_AAD: &[u8] = b"coyote.sync.v2.op.aad.v1";
const BOOTSTRAP_AEAD_INFO: &[u8] = b"coyote.sync.v2.bootstrap.aead.v1";
const BOOTSTRAP_FRAME_INFO: &[u8] = b"coyote.sync.v2.bootstrap.frame.v1";
const BOOTSTRAP_AAD: &[u8] = b"coyote.sync.v2.bootstrap.aad.v1";
const BLOB_AAD: &[u8] = b"coyote.sync.v2.blob.aad.v1";
const BLOB_INFO: &[u8] = b"coyote.sync.v2.blob.v1";
const BASE32_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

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
            .map_err(|_| serde::de::Error::custom("invalid Sync v2 key"))?;
        let bytes = <[u8; 32]>::try_from(decoded.as_slice()).map_err(serde::de::Error::custom)?;
        Ok(Zeroizing::new(bytes))
    }
}

mod zeroizing_optional_bytes {
    use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
    use serde::{Deserialize, Deserializer, Serializer};
    use zeroize::Zeroizing;

    pub fn serialize<S>(
        value: &Option<Zeroizing<Vec<u8>>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match value {
            Some(bytes) => serializer.serialize_some(&STANDARD_NO_PAD.encode(bytes.as_slice())),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<Zeroizing<Vec<u8>>>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let encoded = Option::<String>::deserialize(deserializer)?;
        encoded
            .map(|encoded| {
                let decoded = crate::pqc::decode_base64_bounded(&encoded, 4096)
                    .map_err(|_| serde::de::Error::custom("invalid pending capsule"))?;
                if decoded.len() != 4096 {
                    return Err(serde::de::Error::custom("invalid pending capsule length"));
                }
                Ok(Zeroizing::new(decoded.to_vec()))
            })
            .transpose()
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

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct SyncChannelSecrets {
    #[serde(with = "zeroizing_array32")]
    pub sync_recovery_key: Zeroizing<[u8; 32]>,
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
            .field("sync_recovery_key", &"[REDACTED]")
            .field("channel_root_secret", &"[REDACTED]")
            .field("sync_epoch", &self.sync_epoch)
            .field("epoch_key", &"[REDACTED]")
            .finish()
    }
}

impl SyncChannelSecrets {
    pub fn generate() -> Result<Self, VaultError> {
        let mut recovery = Zeroizing::new([0u8; 32]);
        let mut root = Zeroizing::new([0u8; 32]);
        let mut epoch = Zeroizing::new([0u8; 32]);
        getrandom::fill(recovery.as_mut_slice()).map_err(|_| VaultError::Rng)?;
        getrandom::fill(root.as_mut_slice()).map_err(|_| VaultError::Rng)?;
        getrandom::fill(epoch.as_mut_slice()).map_err(|_| VaultError::Rng)?;
        Ok(Self {
            sync_recovery_key: recovery,
            channel_root_secret: root,
            sync_epoch: 1,
            epoch_key: epoch,
        })
    }

    pub fn blind_channel_id(&self) -> [u8; 32] {
        blind_channel_id(&self.sync_recovery_key)
    }

    pub fn blind_channel_id_hex(&self) -> String {
        hex_lower(&self.blind_channel_id())
    }

    pub fn capsule_file_id(&self) -> [u8; 16] {
        capsule_file_id(&self.sync_recovery_key)
    }
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct FileSyncManifestV2 {
    #[zeroize(skip)]
    pub file_id: Uuid,
    pub record: VaultRecord,
    pub total_size: u32,
    pub blob_ids: Vec<[u8; 32]>,
    pub file_hmac: [u8; 32],
}

impl FileSyncManifestV2 {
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
        let expected = if bytes.is_empty() {
            0
        } else {
            bytes.len().div_ceil(CAS_CHUNK_BYTES)
        };
        if blob_ids.len() != expected {
            return Err(VaultError::Serialization);
        }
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
pub struct SyncRecordV2 {
    #[zeroize(skip)]
    pub id: Uuid,
    pub record: VaultRecord,
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct SyncDeltaPayloadV2 {
    pub op_id: [u8; 16],
    pub sync_epoch: u64,
    pub emitted_hlc: HlcTimestamp,
    pub records: Vec<SyncRecordV2>,
    pub files: Vec<FileSyncManifestV2>,
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct SyncCheckpointPayloadV2 {
    pub checkpoint_id: [u8; 16],
    pub sync_epoch: u64,
    pub covered_up_to_hlc: HlcTimestamp,
    pub superseded_op_ids: Vec<[u8; 16]>,
    pub records: Vec<SyncRecordV2>,
    pub files: Vec<FileSyncManifestV2>,
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncV2LocalState {
    pub channel: Option<SyncChannelSecrets>,
    pub dirty_record_ids: BTreeSet<Uuid>,
    pub applied_op_ids: BTreeSet<[u8; 16]>,
    pub pending_file_manifests: BTreeMap<Uuid, FileSyncManifestV2>,
    pub capsule_rekey_pending: bool,
    #[serde(with = "zeroizing_optional_bytes")]
    pub pending_capsule: Option<Zeroizing<Vec<u8>>>,
    pub last_checkpoint_hlc: HlcTimestamp,
    pub channel_created_at_unix: i64,
}

impl Zeroize for SyncV2LocalState {
    fn zeroize(&mut self) {
        self.channel.zeroize();
        self.dirty_record_ids.clear();
        for id in std::mem::take(&mut self.applied_op_ids) {
            let mut id = id;
            id.zeroize();
        }
        for (_, mut manifest) in std::mem::take(&mut self.pending_file_manifests) {
            manifest.zeroize();
        }
        self.capsule_rekey_pending.zeroize();
        self.pending_capsule.zeroize();
        self.last_checkpoint_hlc.zeroize();
        self.channel_created_at_unix.zeroize();
    }
}

impl ZeroizeOnDrop for SyncV2LocalState {}

impl Drop for SyncV2LocalState {
    fn drop(&mut self) {
        self.zeroize();
    }
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct BootstrapPayloadV2 {
    pub format_revision: u16,
    pub sync_epoch: u64,
    pub channel_root_secret: [u8; 32],
    pub epoch_key: [u8; 32],
    pub hybrid_identity_seed: [u8; 32],
    pub channel_created_at_unix: i64,
    pub capsule_updated_at_unix: i64,
}

impl BootstrapPayloadV2 {
    pub fn validate(&self) -> Result<(), VaultError> {
        if self.format_revision != 2 || self.sync_epoch == 0 {
            return Err(VaultError::AuthenticationFailed);
        }
        Ok(())
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SealedCasBlob {
    pub blob_id: [u8; 32],
    pub bytes: Zeroizing<Vec<u8>>,
}

#[derive(Clone)]
pub struct SyncV2Frame {
    pub id: [u8; 16],
    pub bytes: Zeroizing<Vec<u8>>,
}

#[derive(Clone, Default)]
pub struct SyncCommitToken {
    pub frame_id: [u8; 16],
    pub record_hlcs: BTreeMap<Uuid, HlcTimestamp>,
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SyncDeltaExport {
    #[zeroize(skip)]
    pub token: SyncCommitToken,
    pub frame: Zeroizing<Vec<u8>>,
    pub blobs: Vec<SealedCasBlob>,
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SyncCheckpointExport {
    #[zeroize(skip)]
    pub token: SyncCommitToken,
    pub covered_up_to_hlc: HlcTimestamp,
    pub frame: Zeroizing<Vec<u8>>,
    pub blobs: Vec<SealedCasBlob>,
    pub superseded_op_ids: Vec<[u8; 16]>,
}

#[derive(Clone, Default, Debug, PartialEq, Eq)]
pub struct SyncV2MergeReport {
    pub inserted: usize,
    pub merged: usize,
    pub unchanged: usize,
    pub imported_files: usize,
    pub pending_files: usize,
    pub applied_frames: usize,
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

pub fn blind_channel_id(k: &[u8; 32]) -> [u8; 32] {
    let mut output = [0u8; 32];
    let hkdf = Hkdf::<Sha384>::new(Some(DISCOVERY_SALT), k);
    if hkdf.expand(b"blind-channel-dir", &mut output).is_err() {
        return [0u8; 32];
    }
    output
}

pub fn capsule_file_id(k: &[u8; 32]) -> [u8; 16] {
    let mut output = [0u8; 16];
    let hkdf = Hkdf::<Sha384>::new(Some(DISCOVERY_SALT), k);
    if hkdf.expand(b"bootstrap-capsule-id", &mut output).is_err() {
        return [0u8; 16];
    }
    output
}

pub fn cas_id_key(channel: &SyncChannelSecrets) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    hkdf_sha384_32(
        channel.channel_root_secret.as_slice(),
        CAS_SALT,
        b"blob-hmac-id-key",
    )
}

pub fn cas_master_aead_key(
    channel: &SyncChannelSecrets,
) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    hkdf_sha384_32(
        channel.channel_root_secret.as_slice(),
        CAS_SALT,
        b"blob-aead-master",
    )
}

pub fn op_aead_key(
    channel: &SyncChannelSecrets,
    frame_salt: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    let mut info = Vec::with_capacity(OP_AEAD_INFO.len() + 8);
    info.extend_from_slice(OP_AEAD_INFO);
    info.extend_from_slice(&channel.sync_epoch.to_le_bytes());
    hkdf_sha384_32(channel.epoch_key.as_slice(), frame_salt, &info)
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

fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

pub fn encode_sync_recovery_key(k: &[u8; 32]) -> String {
    let mut payload = Zeroizing::new([0u8; 33]);
    if let Some(version) = payload.first_mut() {
        *version = 2;
    }
    if let Some(destination) = payload.get_mut(1..33) {
        destination.copy_from_slice(k);
    }
    let checksum = crc32_ieee(payload.as_slice()).to_le_bytes();
    let mut encoded = String::with_capacity(SYNC_RECOVERY_KEY_CHARS);
    let mut accumulator = 0u32;
    let mut bits = 0u8;
    for byte in payload.iter().chain(checksum.iter()) {
        accumulator = (accumulator << 8) | u32::from(*byte);
        bits = bits.saturating_add(8);
        while bits >= 5 {
            bits -= 5;
            let index = usize::try_from((accumulator >> bits) & 31).unwrap_or(0);
            if let Some(character) = BASE32_ALPHABET.get(index) {
                encoded.push(char::from(*character));
            }
        }
        accumulator &= 1u32
            .checked_shl(u32::from(bits))
            .unwrap_or(0)
            .saturating_sub(1);
    }
    if bits > 0 {
        let index = usize::try_from((accumulator << (5 - bits)) & 31).unwrap_or(0);
        if let Some(character) = BASE32_ALPHABET.get(index) {
            encoded.push(char::from(*character));
        }
    }
    let mut grouped = String::from("CYT2");
    for (index, character) in encoded.chars().enumerate() {
        if index.is_multiple_of(5) {
            grouped.push('-');
        }
        grouped.push(character);
    }
    grouped
}

fn normalize_recovery_key(input: &str) -> Result<Zeroizing<String>, VaultError> {
    let trimmed = input.trim_ascii();
    let prefix = trimmed.get(..5).ok_or(VaultError::InvalidSyncRecoveryKey)?;
    if !prefix.eq_ignore_ascii_case("CYT2-") {
        return Err(VaultError::InvalidSyncRecoveryKey);
    }
    let mut normalized = Zeroizing::new(String::with_capacity(SYNC_RECOVERY_KEY_CHARS));
    for character in trimmed.get(5..).unwrap_or_default().chars() {
        if character.is_whitespace() || character == '-' {
            continue;
        }
        let normalized_character = match character.to_ascii_uppercase() {
            'O' => '0',
            'I' | 'L' => '1',
            other => other,
        };
        normalized.push(normalized_character);
    }
    if normalized.len() != SYNC_RECOVERY_KEY_CHARS {
        return Err(VaultError::InvalidSyncRecoveryKey);
    }
    Ok(normalized)
}

fn base32_value(character: char) -> Option<u8> {
    BASE32_ALPHABET
        .iter()
        .position(|candidate| char::from(*candidate) == character)
        .and_then(|index| u8::try_from(index).ok())
}

pub fn decode_sync_recovery_key(input: &str) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    let normalized = normalize_recovery_key(input)?;
    let mut decoded = Zeroizing::new(Vec::with_capacity(37));
    let mut accumulator = 0u32;
    let mut bits = 0u8;
    for character in normalized.chars() {
        let value = base32_value(character).ok_or(VaultError::InvalidSyncRecoveryKey)?;
        accumulator = (accumulator << 5) | u32::from(value);
        bits = bits.saturating_add(5);
        if bits >= 8 {
            bits -= 8;
            decoded.push(
                u8::try_from((accumulator >> bits) & 255)
                    .map_err(|_| VaultError::InvalidSyncRecoveryKey)?,
            );
        }
        accumulator &= 1u32
            .checked_shl(u32::from(bits))
            .unwrap_or(0)
            .saturating_sub(1);
    }
    if decoded.len() != 37 || accumulator != 0 || decoded.first() != Some(&2) {
        return Err(VaultError::InvalidSyncRecoveryKey);
    }
    let expected = u32::from_le_bytes(bytes_to_array::<4>(
        decoded
            .get(33..37)
            .ok_or(VaultError::InvalidSyncRecoveryKey)?,
    )?);
    let actual = crc32_ieee(
        decoded
            .get(..33)
            .ok_or(VaultError::InvalidSyncRecoveryKey)?,
    );
    if expected != actual {
        return Err(VaultError::InvalidSyncRecoveryKey);
    }
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(
        decoded
            .get(1..33)
            .ok_or(VaultError::InvalidSyncRecoveryKey)?,
    );
    Ok(key)
}

fn inner_frame(
    kind: u8,
    payload: &[u8],
    bucket: usize,
    exact: Option<usize>,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let payload_len = u32::try_from(payload.len()).map_err(|_| VaultError::Serialization)?;
    let minimum = payload
        .len()
        .checked_add(5)
        .ok_or(VaultError::Serialization)?;
    let inner_len = if let Some(exact) = exact {
        exact
    } else {
        minimum
            .checked_add(COY2_FRAMING_OVERHEAD)
            .ok_or(VaultError::Serialization)?
            .div_ceil(bucket)
            .checked_mul(bucket)
            .and_then(|total| total.checked_sub(COY2_FRAMING_OVERHEAD))
            .ok_or(VaultError::Serialization)?
    };
    if inner_len < minimum
        || (exact.is_none()
            && !inner_len
                .checked_add(COY2_FRAMING_OVERHEAD)
                .is_some_and(|total| total.is_multiple_of(bucket)))
    {
        return Err(VaultError::Serialization);
    }
    let mut inner = Zeroizing::new(vec![0u8; inner_len]);
    if let Some(value) = inner.first_mut() {
        *value = kind;
    }
    if let Some(destination) = inner.get_mut(1..5) {
        destination.copy_from_slice(&payload_len.to_le_bytes());
    }
    if let Some(destination) = inner.get_mut(5..minimum) {
        destination.copy_from_slice(payload);
    }
    if let Some(padding) = inner.get_mut(minimum..) {
        getrandom::fill(padding).map_err(|_| VaultError::Rng)?;
    }
    Ok(inner)
}

fn open_inner(inner: &[u8], expected_kind: u8) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    if inner.len() < 5 || inner.first() != Some(&expected_kind) {
        return Err(VaultError::AuthenticationFailed);
    }
    let payload_len = u32::from_le_bytes(bytes_to_array::<4>(
        inner.get(1..5).ok_or(VaultError::AuthenticationFailed)?,
    )?) as usize;
    let end = payload_len
        .checked_add(5)
        .ok_or(VaultError::AuthenticationFailed)?;
    if end > inner.len() {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(Zeroizing::new(
        inner
            .get(5..end)
            .ok_or(VaultError::AuthenticationFailed)?
            .to_vec(),
    ))
}

struct FrameProfile<'a> {
    bucket: usize,
    exact_inner: Option<usize>,
    salt: Option<&'a [u8; 32]>,
}

fn seal_frame(
    parent_key: &[u8; 32],
    domain_info: &[u8],
    kind: u8,
    payload: &[u8],
    caller_aad: &[u8],
    profile: FrameProfile<'_>,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let inner = inner_frame(kind, payload, profile.bucket, profile.exact_inner)?;
    let envelope = if let Some(salt) = profile.salt {
        aead_seal_with_subkey_and_salt(parent_key, domain_info, &inner, caller_aad, salt)?
    } else {
        aead_seal_with_subkey(parent_key, domain_info, &inner, caller_aad)?
    };
    let capacity = COY2_OUTER_HEADER_BYTES
        .checked_add(envelope.ciphertext.len())
        .ok_or(VaultError::Serialization)?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(capacity));
    bytes.extend_from_slice(&COY2_MAGIC);
    bytes.extend_from_slice(&envelope.salt);
    bytes.extend_from_slice(&envelope.nonce);
    bytes.extend_from_slice(&envelope.ciphertext);
    Ok(bytes)
}

fn open_frame(
    parent_key: &[u8; 32],
    domain_info: &[u8],
    expected_kind: u8,
    frame: &[u8],
    maximum: usize,
    caller_aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    if frame.len() < COY2_FRAMING_OVERHEAD
        || frame.len() > maximum
        || frame.get(..4) != Some(COY2_MAGIC.as_slice())
    {
        return Err(VaultError::AuthenticationFailed);
    }
    let envelope = DerivedAeadEnvelope {
        salt: bytes_to_array::<32>(frame.get(4..36).ok_or(VaultError::AuthenticationFailed)?)?,
        nonce: bytes_to_array::<12>(frame.get(36..48).ok_or(VaultError::AuthenticationFailed)?)?,
        ciphertext: frame
            .get(48..)
            .ok_or(VaultError::AuthenticationFailed)?
            .to_vec(),
    };
    let inner = aead_open_with_subkey(parent_key, domain_info, &envelope, caller_aad)?;
    open_inner(&inner, expected_kind)
}

fn derive_bootstrap_key(
    master_password: &[u8],
    recovery_key: &[u8; 32],
    salt: &[u8; 32],
    profile: BootstrapKdfProfile,
) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    if master_password.is_empty() || master_password.len() > MAX_MASTER_PASSWORD_BYTES {
        return Err(VaultError::Crypto("invalid master password length"));
    }
    let (m_cost, t_cost, p_cost) = profile.costs();
    let params = Params::new(m_cost, t_cost, p_cost, Some(64))
        .map_err(|_| VaultError::Crypto("invalid bootstrap Argon2id parameters"))?;
    let argon2 = Argon2::new_with_secret(recovery_key, Algorithm::Argon2id, Version::V0x13, params)
        .map_err(|_| VaultError::Crypto("invalid bootstrap Argon2id secret"))?;
    let mut blocks = Zeroizing::new(vec![
        argon2::Block::default();
        argon2.params().block_count()
    ]);
    let mut derived = Zeroizing::new([0u8; 64]);
    argon2
        .hash_password_into_with_memory(
            master_password,
            salt,
            derived.as_mut_slice(),
            blocks.as_mut_slice(),
        )
        .map_err(|_| VaultError::Crypto("bootstrap Argon2id derivation failed"))?;
    hkdf_sha384_32(derived.as_slice(), salt, BOOTSTRAP_AEAD_INFO)
}

fn bootstrap_aad(blind_channel: &[u8; 32]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(BOOTSTRAP_AAD.len() + 36);
    aad.extend_from_slice(BOOTSTRAP_AAD);
    aad.extend_from_slice(&COY2_MAGIC);
    aad.extend_from_slice(blind_channel);
    aad
}

pub fn seal_bootstrap_capsule(
    master_password: &[u8],
    recovery_key: &[u8; 32],
    payload: &BootstrapPayloadV2,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    seal_bootstrap_capsule_with_profile(
        master_password,
        recovery_key,
        payload,
        BootstrapKdfProfile::Production,
    )
}

pub fn seal_bootstrap_capsule_with_profile(
    master_password: &[u8],
    recovery_key: &[u8; 32],
    payload: &BootstrapPayloadV2,
    profile: BootstrapKdfProfile,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    payload.validate().map_err(|_| VaultError::Serialization)?;
    let serialized =
        Zeroizing::new(serde_json::to_vec(payload).map_err(|_| VaultError::Serialization)?);
    let mut salt = [0u8; 32];
    getrandom::fill(&mut salt).map_err(|_| VaultError::Rng)?;
    let parent = derive_bootstrap_key(master_password, recovery_key, &salt, profile)?;
    let mut domain = Vec::with_capacity(BOOTSTRAP_FRAME_INFO.len() + 32);
    domain.extend_from_slice(BOOTSTRAP_FRAME_INFO);
    domain.extend_from_slice(&salt);
    let blind = blind_channel_id(recovery_key);
    let bytes = seal_frame(
        &parent,
        &domain,
        0x01,
        &serialized,
        &bootstrap_aad(&blind),
        FrameProfile {
            bucket: DELTA_OP_BUCKET_BYTES,
            exact_inner: Some(BOOTSTRAP_CAPSULE_BYTES - COY2_FRAMING_OVERHEAD),
            salt: Some(&salt),
        },
    )?;
    if bytes.len() != BOOTSTRAP_CAPSULE_BYTES {
        return Err(VaultError::Crypto("invalid bootstrap capsule length"));
    }
    Ok(bytes)
}

pub fn open_bootstrap_capsule(
    master_password: &[u8],
    recovery_key: &[u8; 32],
    capsule: &[u8],
) -> Result<BootstrapPayloadV2, VaultError> {
    let blind = blind_channel_id(recovery_key);
    open_bootstrap_capsule_at_channel(
        master_password,
        recovery_key,
        &blind,
        capsule,
        BootstrapKdfProfile::Production,
    )
}

pub fn open_bootstrap_capsule_with_profile(
    master_password: &[u8],
    recovery_key: &[u8; 32],
    capsule: &[u8],
    profile: BootstrapKdfProfile,
) -> Result<BootstrapPayloadV2, VaultError> {
    let blind = blind_channel_id(recovery_key);
    open_bootstrap_capsule_at_channel(master_password, recovery_key, &blind, capsule, profile)
}

pub fn open_bootstrap_capsule_at_channel(
    master_password: &[u8],
    recovery_key: &[u8; 32],
    expected_blind_channel: &[u8; 32],
    capsule: &[u8],
    profile: BootstrapKdfProfile,
) -> Result<BootstrapPayloadV2, VaultError> {
    if capsule.len() != BOOTSTRAP_CAPSULE_BYTES
        || !bool::from(blind_channel_id(recovery_key).ct_eq(expected_blind_channel))
    {
        return Err(VaultError::AuthenticationFailed);
    }
    let salt = bytes_to_array::<32>(capsule.get(4..36).ok_or(VaultError::AuthenticationFailed)?)?;
    let parent = derive_bootstrap_key(master_password, recovery_key, &salt, profile)
        .map_err(|_| VaultError::AuthenticationFailed)?;
    let mut domain = Vec::with_capacity(BOOTSTRAP_FRAME_INFO.len() + 32);
    domain.extend_from_slice(BOOTSTRAP_FRAME_INFO);
    domain.extend_from_slice(&salt);
    let serialized = open_frame(
        &parent,
        &domain,
        0x01,
        capsule,
        BOOTSTRAP_CAPSULE_BYTES,
        &bootstrap_aad(expected_blind_channel),
    )?;
    let payload: BootstrapPayloadV2 =
        serde_json::from_slice(&serialized).map_err(|_| VaultError::AuthenticationFailed)?;
    payload.validate()?;
    Ok(payload)
}

fn op_domain(
    channel: &SyncChannelSecrets,
    salt: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    op_aead_key(channel, salt)
}

fn op_aad(sync_epoch: u64, op_id: &[u8; 16]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(OP_AAD.len() + 28);
    aad.extend_from_slice(OP_AAD);
    aad.extend_from_slice(&COY2_MAGIC);
    aad.extend_from_slice(&sync_epoch.to_le_bytes());
    aad.extend_from_slice(op_id);
    aad
}

pub fn seal_delta_op(
    channel: &SyncChannelSecrets,
    payload: &SyncDeltaPayloadV2,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    if payload.sync_epoch != channel.sync_epoch
        || payload.records.len() > MAX_SYNC_RECORDS_PER_FRAME
        || payload.files.len() > MAX_SYNC_RECORDS_PER_FRAME
    {
        return Err(VaultError::Serialization);
    }
    let serialized =
        Zeroizing::new(serde_json::to_vec(payload).map_err(|_| VaultError::Serialization)?);
    let mut salt = [0u8; 32];
    getrandom::fill(&mut salt).map_err(|_| VaultError::Rng)?;
    let parent = op_domain(channel, &salt)?;
    seal_frame(
        &parent,
        OP_FRAME_INFO,
        0x02,
        &serialized,
        &op_aad(channel.sync_epoch, &payload.op_id),
        FrameProfile {
            bucket: DELTA_OP_BUCKET_BYTES,
            exact_inner: None,
            salt: Some(&salt),
        },
    )
}

pub fn open_delta_op(
    channel: &SyncChannelSecrets,
    expected_op_id: &[u8; 16],
    frame: &[u8],
) -> Result<SyncDeltaPayloadV2, VaultError> {
    if frame.len() < DELTA_OP_BUCKET_BYTES
        || frame.len() > MAX_DELTA_OP_BYTES
        || !frame.len().is_multiple_of(DELTA_OP_BUCKET_BYTES)
    {
        return Err(VaultError::AuthenticationFailed);
    }
    let salt = bytes_to_array::<32>(frame.get(4..36).ok_or(VaultError::AuthenticationFailed)?)?;
    let parent = op_domain(channel, &salt).map_err(|_| VaultError::AuthenticationFailed)?;
    let serialized = open_frame(
        &parent,
        OP_FRAME_INFO,
        0x02,
        frame,
        MAX_DELTA_OP_BYTES,
        &op_aad(channel.sync_epoch, expected_op_id),
    )?;
    let payload: SyncDeltaPayloadV2 =
        serde_json::from_slice(&serialized).map_err(|_| VaultError::AuthenticationFailed)?;
    if payload.sync_epoch != channel.sync_epoch
        || !bool::from(payload.op_id.ct_eq(expected_op_id))
        || payload.records.len() > MAX_SYNC_RECORDS_PER_FRAME
        || payload.files.len() > MAX_SYNC_RECORDS_PER_FRAME
    {
        return Err(VaultError::AuthenticationFailed);
    }
    for file in &payload.files {
        file.validate()?;
    }
    Ok(payload)
}

pub fn seal_checkpoint(
    channel: &SyncChannelSecrets,
    payload: &SyncCheckpointPayloadV2,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    if payload.sync_epoch != channel.sync_epoch
        || payload.records.len() > MAX_SYNC_RECORDS_PER_FRAME
        || payload.files.len() > MAX_SYNC_RECORDS_PER_FRAME
        || payload.superseded_op_ids.len() > MAX_APPLIED_OP_IDS
    {
        return Err(VaultError::Serialization);
    }
    let serialized =
        Zeroizing::new(serde_json::to_vec(payload).map_err(|_| VaultError::Serialization)?);
    let mut salt = [0u8; 32];
    getrandom::fill(&mut salt).map_err(|_| VaultError::Rng)?;
    let parent = op_domain(channel, &salt)?;
    seal_frame(
        &parent,
        OP_FRAME_INFO,
        0x03,
        &serialized,
        &op_aad(channel.sync_epoch, &payload.checkpoint_id),
        FrameProfile {
            bucket: CHECKPOINT_BUCKET_BYTES,
            exact_inner: None,
            salt: Some(&salt),
        },
    )
}

pub fn open_checkpoint(
    channel: &SyncChannelSecrets,
    expected_checkpoint_id: &[u8; 16],
    frame: &[u8],
) -> Result<SyncCheckpointPayloadV2, VaultError> {
    if frame.len() < CHECKPOINT_BUCKET_BYTES
        || frame.len() > MAX_CHECKPOINT_BYTES
        || !frame.len().is_multiple_of(CHECKPOINT_BUCKET_BYTES)
    {
        return Err(VaultError::AuthenticationFailed);
    }
    let salt = bytes_to_array::<32>(frame.get(4..36).ok_or(VaultError::AuthenticationFailed)?)?;
    let parent = op_domain(channel, &salt).map_err(|_| VaultError::AuthenticationFailed)?;
    let serialized = open_frame(
        &parent,
        OP_FRAME_INFO,
        0x03,
        frame,
        MAX_CHECKPOINT_BYTES,
        &op_aad(channel.sync_epoch, expected_checkpoint_id),
    )?;
    let payload: SyncCheckpointPayloadV2 =
        serde_json::from_slice(&serialized).map_err(|_| VaultError::AuthenticationFailed)?;
    if payload.sync_epoch != channel.sync_epoch
        || !bool::from(payload.checkpoint_id.ct_eq(expected_checkpoint_id))
        || payload.records.len() > MAX_SYNC_RECORDS_PER_FRAME
        || payload.files.len() > MAX_SYNC_RECORDS_PER_FRAME
        || payload.superseded_op_ids.len() > MAX_APPLIED_OP_IDS
    {
        return Err(VaultError::AuthenticationFailed);
    }
    for file in &payload.files {
        file.validate()?;
    }
    Ok(payload)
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

pub fn cas_blob_id(channel: &SyncChannelSecrets, raw_chunk: &[u8]) -> Result<[u8; 32], VaultError> {
    if raw_chunk.len() > CAS_CHUNK_BYTES {
        return Err(VaultError::Serialization);
    }
    let key = cas_id_key(channel)?;
    let length = u32::try_from(raw_chunk.len())
        .map_err(|_| VaultError::Serialization)?
        .to_le_bytes();
    let tag = hmac384(&key, &[&length, raw_chunk])?;
    let mut id = [0u8; 32];
    if let Some(prefix) = tag.get(..32) {
        id.copy_from_slice(prefix);
    }
    Ok(id)
}

pub fn cas_file_hmac(channel: &SyncChannelSecrets, bytes: &[u8]) -> Result<[u8; 32], VaultError> {
    let key = cas_id_key(channel)?;
    let tag = hmac384(&key, &[b"file-complete", bytes])?;
    let mut output = [0u8; 32];
    if let Some(prefix) = tag.get(..32) {
        output.copy_from_slice(prefix);
    }
    Ok(output)
}

pub fn verify_cas_file_hmac(
    channel: &SyncChannelSecrets,
    manifest: &FileSyncManifestV2,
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

fn blob_domain(blob_id: &[u8; 32]) -> Vec<u8> {
    let mut domain = Vec::with_capacity(BLOB_INFO.len() + 32);
    domain.extend_from_slice(BLOB_INFO);
    domain.extend_from_slice(blob_id);
    domain
}

fn blob_aad(blob_id: &[u8; 32]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(BLOB_AAD.len() + 36);
    aad.extend_from_slice(BLOB_AAD);
    aad.extend_from_slice(&COY2_MAGIC);
    aad.extend_from_slice(blob_id);
    aad
}

pub fn seal_cas_blob(
    channel: &SyncChannelSecrets,
    raw_chunk: &[u8],
) -> Result<SealedCasBlob, VaultError> {
    let blob_id = cas_blob_id(channel, raw_chunk)?;
    let master = cas_master_aead_key(channel)?;
    let bytes = seal_frame(
        &master,
        &blob_domain(&blob_id),
        0x04,
        raw_chunk,
        &blob_aad(&blob_id),
        FrameProfile {
            bucket: CAS_INNER_BYTES,
            exact_inner: Some(CAS_INNER_BYTES),
            salt: None,
        },
    )?;
    if bytes.len() != CAS_BLOB_BYTES {
        return Err(VaultError::Crypto("invalid CAS blob length"));
    }
    Ok(SealedCasBlob { blob_id, bytes })
}

pub fn open_cas_blob(
    channel: &SyncChannelSecrets,
    expected_blob_id: &[u8; 32],
    frame: &[u8],
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    if frame.len() != CAS_BLOB_BYTES {
        return Err(VaultError::AuthenticationFailed);
    }
    let master = cas_master_aead_key(channel).map_err(|_| VaultError::AuthenticationFailed)?;
    let raw = open_frame(
        &master,
        &blob_domain(expected_blob_id),
        0x04,
        frame,
        CAS_BLOB_BYTES,
        &blob_aad(expected_blob_id),
    )?;
    if raw.len() > CAS_CHUNK_BYTES {
        return Err(VaultError::AuthenticationFailed);
    }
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
    let mut info = Vec::with_capacity(32);
    info.extend_from_slice(b"shared-folder-discovery");
    info.extend_from_slice(folder_id.as_bytes());
    hkdf_sha384_32(
        epoch_one_anchor,
        b"coyote.sync.v2.shared.discovery.v1",
        &info,
    )
}

fn shared_frame_aad(frame_id: &[u8; 16], checkpoint: bool) -> Vec<u8> {
    let mut aad = Vec::with_capacity(64);
    aad.extend_from_slice(b"coyote.sync.v2.shared.aad.v1");
    aad.extend_from_slice(&COY2_MAGIC);
    aad.extend_from_slice(frame_id);
    aad.push(u8::from(checkpoint));
    aad
}

pub fn seal_shared_folder_frame(
    discovery_key: &[u8; 32],
    frame_id: &[u8; 16],
    bundle: &crate::sharing::SharedFolderSyncBundle,
    checkpoint: bool,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    if bundle.version != crate::storage::FORMAT_VERSION
        || bundle.key_epoch == 0
        || bundle.recipient_grants.len() > crate::sharing::MAX_FOLDER_MEMBERS + 1
    {
        return Err(VaultError::Serialization);
    }
    let serialized =
        Zeroizing::new(serde_json::to_vec(bundle).map_err(|_| VaultError::Serialization)?);
    seal_frame(
        discovery_key,
        b"coyote.sync.v2.shared.outer.v1",
        if checkpoint { 0x06 } else { 0x05 },
        &serialized,
        &shared_frame_aad(frame_id, checkpoint),
        FrameProfile {
            bucket: if checkpoint {
                CHECKPOINT_BUCKET_BYTES
            } else {
                DELTA_OP_BUCKET_BYTES
            },
            exact_inner: None,
            salt: None,
        },
    )
}

pub fn open_shared_folder_frame(
    discovery_key: &[u8; 32],
    frame_id: &[u8; 16],
    frame: &[u8],
    checkpoint: bool,
) -> Result<crate::sharing::SharedFolderSyncBundle, VaultError> {
    let maximum = if checkpoint {
        MAX_CHECKPOINT_BYTES
    } else {
        MAX_DELTA_OP_BYTES
    };
    let bucket = if checkpoint {
        CHECKPOINT_BUCKET_BYTES
    } else {
        DELTA_OP_BUCKET_BYTES
    };
    if frame.len() < bucket || !frame.len().is_multiple_of(bucket) {
        return Err(VaultError::AuthenticationFailed);
    }
    let serialized = open_frame(
        discovery_key,
        b"coyote.sync.v2.shared.outer.v1",
        if checkpoint { 0x06 } else { 0x05 },
        frame,
        maximum,
        &shared_frame_aad(frame_id, checkpoint),
    )?;
    let bundle: crate::sharing::SharedFolderSyncBundle =
        serde_json::from_slice(&serialized).map_err(|_| VaultError::AuthenticationFailed)?;
    if bundle.version != crate::storage::FORMAT_VERSION
        || bundle.key_epoch == 0
        || bundle.recipient_grants.len() > crate::sharing::MAX_FOLDER_MEMBERS + 1
    {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(bundle)
}

pub fn identity_seed_from_recovery(
    root: &[u8; 32],
) -> Result<crate::memory::LockedHybridSeed, VaultError> {
    let mut pq_seed = Zeroizing::new([0u8; 64]);
    let hkdf = Hkdf::<Sha384>::new(Some(b"coyote.sync.v2.identity.v1"), root);
    hkdf.expand(b"mlkem1024-keygen-d-z", pq_seed.as_mut_slice())
        .map_err(|_| VaultError::Crypto("hybrid identity expansion failed"))?;
    let mut seed = Zeroizing::new([0u8; 96]);
    if let Some(destination) = seed.get_mut(..32) {
        destination.copy_from_slice(root);
    }
    if let Some(destination) = seed.get_mut(32..96) {
        destination.copy_from_slice(pq_seed.as_slice());
    }
    crate::memory::LockedHybridSeed::from_mut_array(&mut seed)
}

pub fn identity_recovery_seed(
    seed: &crate::memory::LockedHybridSeed,
) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    let root = Zeroizing::new(bytes_to_array::<32>(
        seed.expose()
            .get(..32)
            .ok_or(VaultError::AuthenticationFailed)?,
    )?);
    let reconstructed = identity_seed_from_recovery(&root)?;
    if !bool::from(reconstructed.expose().ct_eq(seed.expose())) {
        return Err(VaultError::Crypto(
            "vault identity requires a Sync v2 recovery seed",
        ));
    }
    Ok(root)
}
