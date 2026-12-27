// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Uniform `512 KiB` (`524,288`-byte) magic-free blind sync object pool (`BlindSyncPool`).
//!
//! Every file inside `<data_dir>/<blind_channel_id>/` has the exact byte length `object_bytes`
//! (`524,288` bytes in `v1`), zero plaintext headers or magic bytes, and fresh single-use
//! `HKDF-SHA384` `AES-256-GCM` subkeys:
//!
//! ```text
//! Outer Object Frame (524,288 bytes total in v1; 92-byte AEAD/locator overhead)
//! ┌────────────────────┬────────────────────┬────────────────────┬───────────────────────────┐
//! │ 0..32: outer_salt  │ 32..64: locator    │ 64..76: body_nonce │ 76..524_288: ciphertext   │
//! │ (32B CSPRNG)       │ (32B AEAD or rand) │ (12B CSPRNG)       │ (524,196B inner + 16B tag)│
//! └────────────────────┴────────────────────┴────────────────────┴───────────────────────────┘
//! ```
//!
//! Inner payload kinds (all using 4-byte little-endian `u32` length fields and CSPRNG tail padding,
//! allocated exclusively on the heap via `Zeroizing<Vec<u8>>` to protect worker thread stacks):
//! - `0x01`: Two-layer password-bound Setup Capsule (`[0x01][u32 box_len][sealed_capsule_box][pad]`)
//! - `0x02`: Personal CRDT delta shard (`[0x02][16B group_id][u16 idx][u16 cnt][u32 len][48B sha384][slice][pad]`)
//! - `0x03`: Personal CRDT checkpoint shard (same 73-byte sharded header as `0x02`)
//! - `0x04`: Content-addressed attachment slice (`[0x04][u32 chunk_len][chunk][pad]`, random `32..64` bytes)
//! - `0x05`: Shared-folder delta shard (73-byte sharded header under `shared_discovery_key`)
//! - `0x06`: Shared-folder checkpoint shard (73-byte sharded header under `shared_discovery_key`)
//! - Decoy chaff objects: `524,288` uniform CSPRNG bytes (`Quantum: 8`, minimum `3` decoys).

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

/// Uniform blind sync object byte length for format `v1` (`512 KiB`).
pub const SYNC_OBJECT_BYTES_V1: u32 = 524_288;
/// Sync object byte sizes supported by this Coyote release.
pub const SUPPORTED_OBJECT_BYTES: &[u32] = &[SYNC_OBJECT_BYTES_V1];
/// Largest uniform sync object size supported by this Coyote release.
pub const MAX_SUPPORTED_OBJECT_BYTES: u32 = SYNC_OBJECT_BYTES_V1;
/// Candidate future power-of-two object sizes probed if a `v1`channel directory is absent.
pub const FUTURE_PROBE_OBJECT_BYTES: &[u32] = &[1_048_576, 2_097_152, 4_194_304, 8_388_608];
/// Convenience `usize` alias for [`SYNC_OBJECT_BYTES_V1`].
pub const SYNC_OBJECT_BYTES: usize = SYNC_OBJECT_BYTES_V1 as usize;

/// Per-object random HKDF salt prefix (`0..32`).
pub const SYNC_OUTER_SALT_BYTES: usize = 32;
/// Per-object encrypted locator tag or CSPRNG bytes (`32..64`).
pub const SYNC_BLIND_TAG_BYTES: usize = 32;
/// Per-object random `AES-256-GCM` body nonce (`64..76`).
pub const SYNC_NONCE_BYTES: usize = 12;
/// `AES-256-GCM` authentication tag length (`16` bytes).
pub const SYNC_AEAD_TAG_BYTES: usize = 16;
/// Total outer framing overhead (`32 + 32 + 12 + 16 = 92` bytes).
pub const SYNC_FRAME_OVERHEAD_BYTES: usize =
    SYNC_OUTER_SALT_BYTES + SYNC_BLIND_TAG_BYTES + SYNC_NONCE_BYTES + SYNC_AEAD_TAG_BYTES;

/// Directory object count quantization multiple (`8` files = `4 MiB` initial pool).
pub const SYNC_POOL_QUANTUM: usize = 8;
/// Minimum decoy chaff `.bin` files maintained in every quantized channel pool.
pub const SYNC_MIN_CHAFF_OBJECTS: usize = 3;
/// Number of decoy chaff `.bin` files replaced during password rotation and compaction.
pub const SYNC_CHURN_CHAFF_COUNT: usize = 2;

/// Computes the decrypted inner payload byte length for a given `object_bytes` (`524,196` for `512 KiB`).
///
/// These helpers are public and `const`, so they must never underflow when a caller passes an
/// unvalidated size: an impossibly small `object_bytes` yields `0`, which every downstream length
/// check then rejects instead of wrapping to a huge `usize`.
pub const fn sync_inner_bytes(object_bytes: u32) -> usize {
    (object_bytes as usize).saturating_sub(SYNC_FRAME_OVERHEAD_BYTES)
}

/// Computes the maximum raw attachment chunk bytes per `0x04` CAS object (`524,191` for `512 KiB`).
/// Saturates at `0` for invalid sizes (see [`sync_inner_bytes`]).
pub const fn max_cas_chunk_bytes(object_bytes: u32) -> usize {
    sync_inner_bytes(object_bytes).saturating_sub(5)
}

/// Computes the maximum serialized JSON slice bytes per sharded `0x02`/`0x03`/`0x05`/`0x06` object (`524,123` for `512 KiB`).
/// Saturates at `0` for invalid sizes (see [`sync_inner_bytes`]).
pub const fn max_shard_slice_bytes(object_bytes: u32) -> usize {
    sync_inner_bytes(object_bytes).saturating_sub(73)
}

/// Decrypted inner payload size for `v1` (`524,196` bytes).
pub const SYNC_INNER_BYTES: usize = sync_inner_bytes(SYNC_OBJECT_BYTES_V1);
/// Maximum raw attachment slice size per `v1` CAS object (`524,191` bytes).
pub const CAS_CHUNK_BYTES: usize = max_cas_chunk_bytes(SYNC_OBJECT_BYTES_V1);
/// Maximum JSON slice size per `v1` sharded sync object (`524,123` bytes).
pub const SYNC_SHARD_PAYLOAD_BYTES: usize = max_shard_slice_bytes(SYNC_OBJECT_BYTES_V1);

/// Maximum serialized delta payload size (`32 MiB`).
pub const MAX_DELTA_OP_BYTES: usize = 32 * 1024 * 1024;
/// Maximum serialized checkpoint or shared-folder bundle payload size (`192 MiB`).
pub const MAX_CHECKPOINT_BYTES: usize = 192 * 1024 * 1024;
/// Aggregate decoded payload byte budget retained across reassembled groups in a single batch (`256 MiB`).
pub const MAX_BATCH_REASSEMBLED_BYTES: usize = 256 * 1024 * 1024;
/// Maximum record or file manifest entries permitted inside a single `0x02` delta payload.
pub const MAX_SYNC_RECORDS_PER_FRAME: usize = 32_768;
/// Maximum record or file manifest entries permitted inside a full-state `0x03` checkpoint payload.
pub const MAX_CHECKPOINT_RECORDS: usize = 262_144;
/// Sliding-window cap on tracked applied/ignored 16-byte object and group IDs.
pub const MAX_APPLIED_OP_IDS: usize = 65_536;
/// Production Argon2id memory cost for the Setup Capsule's inner password-bound box (`256 MiB`).
pub const BOOTSTRAP_M_COST_KIB: u32 = 262_144;
/// Production Argon2id time cost for the Setup Capsule (`3` passes).
pub const BOOTSTRAP_T_COST: u32 = 3;
/// Production Argon2id parallelism for the Setup Capsule (`4` lanes).
pub const BOOTSTRAP_P_COST: u32 = 4;

/// Prefix length read during fast header-only locator scans (`outer_salt || blind_locator` = `64` bytes).
pub const SYNC_LOCATOR_PREFIX_BYTES: usize = 64;
const LOCATOR_PLAINTEXT_BYTES: usize = 16;
const MAX_SYNC_SHARDS: u16 = 2048;
const MAX_REASONABLE_OBJECT_BYTES: u32 = 64 * 1024 * 1024;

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

/// Returns `true` when `object_bytes` is a power-of-two block size within `[512 KiB, 64 MiB]`.
pub const fn is_valid_object_bytes_shape(object_bytes: u32) -> bool {
    object_bytes >= SYNC_OBJECT_BYTES_V1
        && object_bytes <= MAX_REASONABLE_OBJECT_BYTES
        && object_bytes.is_power_of_two()
}

/// Verifies `object_bytes` is supported by this Coyote release, returning
/// [`VaultError::UpdateRequired`] for valid larger future block sizes and
/// [`VaultError::AuthenticationFailed`] for malformed sizes.
pub fn ensure_supported_object_bytes(object_bytes: u32) -> Result<(), VaultError> {
    if !is_valid_object_bytes_shape(object_bytes) {
        return Err(VaultError::AuthenticationFailed);
    }
    if SUPPORTED_OBJECT_BYTES.contains(&object_bytes) {
        Ok(())
    } else {
        Err(VaultError::UpdateRequired {
            required_object_bytes: object_bytes,
        })
    }
}

/// Sender capability metadata included in sync payloads for future block-size negotiation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
#[serde(deny_unknown_fields)]
pub struct SyncDeviceMetadata {
    pub max_supported_object_bytes: u32,
}

impl Default for SyncDeviceMetadata {
    fn default() -> Self {
        Self {
            max_supported_object_bytes: MAX_SUPPORTED_OBJECT_BYTES,
        }
    }
}

impl SyncDeviceMetadata {
    /// Validates structural bounds on the sender's advertised `max_supported_object_bytes`.
    pub fn validate(&self) -> Result<(), VaultError> {
        if !is_valid_object_bytes_shape(self.max_supported_object_bytes) {
            return Err(VaultError::AuthenticationFailed);
        }
        Ok(())
    }
}

/// Forward-compatible control notice carried inside authenticated personal or shared sync payloads.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SyncControlNotice {
    /// Announces that a channel is transitioning to `next_object_bytes` at `cutover_epoch`.
    ChannelUpgradeNotice {
        next_object_bytes: u32,
        cutover_epoch: u64,
    },
}

impl SyncControlNotice {
    /// Validates notice fields and returns [`VaultError::UpdateRequired`] if `next_object_bytes`
    /// exceeds [`SUPPORTED_OBJECT_BYTES`].
    pub fn validate_supported(&self) -> Result<(), VaultError> {
        match *self {
            Self::ChannelUpgradeNotice {
                next_object_bytes,
                cutover_epoch,
            } => {
                if cutover_epoch == 0 || !is_valid_object_bytes_shape(next_object_bytes) {
                    return Err(VaultError::AuthenticationFailed);
                }
                ensure_supported_object_bytes(next_object_bytes)
            }
        }
    }
}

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

/// Selects production (`256 MiB`) vs. fast test (`19 MiB`) Argon2id costs for the Setup Capsule.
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

/// Active personal sync channel keys persisted inside `DEK`-encrypted [`CloudSyncState`].
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct SyncChannelSecrets {
    #[serde(with = "zeroizing_array32")]
    pub sync_root_key: Zeroizing<[u8; 32]>,
    #[serde(with = "zeroizing_array32")]
    pub channel_root_secret: Zeroizing<[u8; 32]>,
    pub sync_epoch: u64,
    pub object_bytes: u32,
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
            .field("object_bytes", &self.object_bytes)
            .field("epoch_key", &"[REDACTED]")
            .finish()
    }
}

impl SyncChannelSecrets {
    /// Mints fresh channel and epoch secrets anchored to `recovery_seed` for a `v1` `512 KiB` pool.
    pub fn from_recovery_seed(recovery_seed: &[u8; 32]) -> Result<Self, VaultError> {
        let sync_root_key = derive_sync_root_key(recovery_seed)?;
        let mut root = Zeroizing::new([0u8; 32]);
        let mut epoch = Zeroizing::new([0u8; 32]);
        getrandom::fill(root.as_mut_slice()).map_err(|_| VaultError::Rng)?;
        getrandom::fill(epoch.as_mut_slice()).map_err(|_| VaultError::Rng)?;
        Ok(Self {
            sync_root_key,
            channel_root_secret: root,
            sync_epoch: 1,
            object_bytes: SYNC_OBJECT_BYTES_V1,
            epoch_key: epoch,
        })
    }

    /// Derives the 32-byte blind directory identifier bound to `self.object_bytes`.
    pub fn blind_channel_id(&self) -> Result<[u8; 32], VaultError> {
        blind_channel_id(&self.sync_root_key, self.object_bytes)
    }

    /// Formats [`Self::blind_channel_id`] as 64 lowercase hexadecimal characters.
    pub fn blind_channel_id_hex(&self) -> Result<String, VaultError> {
        Ok(hex_lower(&self.blind_channel_id()?))
    }
}

/// File metadata and content-addressed `512 KiB` slice IDs carried inside delta/checkpoint payloads.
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
    /// Splits `bytes` into `max_cas_chunk_bytes(channel.object_bytes)` slices and computes
    /// deterministic `HMAC-SHA384` slice IDs plus a whole-file HMAC.
    pub fn from_bytes(
        file_id: Uuid,
        mut record: VaultRecord,
        channel: &SyncChannelSecrets,
        bytes: &[u8],
    ) -> Result<Self, VaultError> {
        ensure_supported_object_bytes(channel.object_bytes)?;
        if record.kind != RecordKind::File || bytes.len() > crate::files::MAX_FILE_BYTES {
            return Err(VaultError::Serialization);
        }
        if let Some(file) = &mut record.file {
            file.local_storage = None;
        }
        let chunk_cap = max_cas_chunk_bytes(channel.object_bytes);
        let blob_ids = bytes
            .chunks(chunk_cap)
            .map(|chunk| cas_blob_id(channel, channel.object_bytes, chunk))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            file_id,
            record,
            total_size: u32::try_from(bytes.len()).map_err(|_| VaultError::Serialization)?,
            blob_ids,
            file_hmac: cas_file_hmac(channel, bytes)?,
        })
    }

    /// Validates slice count, byte length bounds, and stripped `local_storage` metadata.
    pub fn validate_for_object_bytes(&self, object_bytes: u32) -> Result<(), VaultError> {
        ensure_supported_object_bytes(object_bytes)?;
        let chunk_cap = max_cas_chunk_bytes(object_bytes);
        let expected = if self.total_size == 0 {
            0
        } else {
            (self.total_size as usize).div_ceil(chunk_cap)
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

    /// Validates against the `v1` `512 KiB` object frame size.
    pub fn validate(&self) -> Result<(), VaultError> {
        self.validate_for_object_bytes(SYNC_OBJECT_BYTES_V1)
    }
}

/// Single `(id, VaultRecord)` entry inside a personal sync delta or checkpoint.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct SyncRecord {
    #[zeroize(skip)]
    pub id: Uuid,
    pub record: VaultRecord,
}

/// Batched CRDT delta payload (`0x02`) carrying one or more item/folder/file mutations.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct SyncDeltaPayload {
    pub op_id: [u8; 16],
    pub sync_epoch: u64,
    pub emitted_hlc: HlcTimestamp,
    #[serde(default)]
    pub device_metadata: SyncDeviceMetadata,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notices: Vec<SyncControlNotice>,
    pub records: Vec<SyncRecord>,
    pub files: Vec<FileSyncManifest>,
}

/// Full-state CRDT checkpoint payload (`0x03`) recording superseded delta/checkpoint group IDs.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct SyncCheckpointPayload {
    pub checkpoint_id: [u8; 16],
    pub sync_epoch: u64,
    pub covered_up_to_hlc: HlcTimestamp,
    pub superseded_group_ids: Vec<[u8; 16]>,
    #[serde(default)]
    pub device_metadata: SyncDeviceMetadata,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notices: Vec<SyncControlNotice>,
    pub records: Vec<SyncRecord>,
    pub files: Vec<FileSyncManifest>,
}

/// Newly sealed `512 KiB` Setup Capsule staged in SQLite until written to `<data_dir>/<blind_channel_id>/`.
#[derive(Clone, Serialize, Deserialize, Zeroize)]
#[serde(deny_unknown_fields)]
pub struct PendingSyncCapsule {
    pub sequence: u64,
    pub object_id: [u8; 16],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_object_id: Option<[u8; 16]>,
    #[serde(with = "zeroizing_object_bytes")]
    pub bytes: Zeroizing<Vec<u8>>,
    #[serde(with = "zeroizing_bytes")]
    pub sealed_capsule_box: Zeroizing<Vec<u8>>,
}

const MAX_PACKED_UUID_SET_BYTES: usize = MAX_CHECKPOINT_RECORDS * 16;
const MAX_PACKED_ID16_SET_BYTES: usize = MAX_APPLIED_OP_IDS * 16;
const MAX_PACKED_CHANNEL_CHAFF_CHANNELS: usize = 256;
const MAX_PACKED_CHANNEL_CHAFF_BYTES: usize = 512 * 16;
const MAX_PACKED_FILE_BLOBS_BYTES: usize = 2 * 1024 * 1024;
const MAX_PACKED_BLOBS_PER_FILE: usize = 256;

mod packed_uuid_set {
    use std::collections::BTreeSet;

    use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
    use serde::{Deserializer, Serializer};
    use uuid::Uuid;
    use zeroize::Zeroizing;

    pub fn serialize<S>(value: &BTreeSet<Uuid>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut raw = Zeroizing::new(Vec::with_capacity(value.len().saturating_mul(16)));
        for id in value {
            raw.extend_from_slice(id.as_bytes());
        }
        serializer.serialize_str(&STANDARD_NO_PAD.encode(raw.as_slice()))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<BTreeSet<Uuid>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let encoded = crate::pqc::deserialize_bounded_base64_str(
            deserializer,
            super::MAX_PACKED_UUID_SET_BYTES,
        )?;
        if encoded.is_empty() {
            return Ok(BTreeSet::new());
        }
        let decoded = crate::pqc::decode_base64_bounded(&encoded, super::MAX_PACKED_UUID_SET_BYTES)
            .map_err(|_| serde::de::Error::custom("invalid packed UUID set"))?;
        let (chunks, remainder) = decoded.as_chunks::<16>();
        if !remainder.is_empty() {
            return Err(serde::de::Error::custom("invalid packed UUID set length"));
        }
        let mut out = BTreeSet::new();
        for chunk in chunks {
            if !out.insert(Uuid::from_bytes(*chunk)) {
                return Err(serde::de::Error::custom("duplicate UUID in packed set"));
            }
        }
        Ok(out)
    }
}

mod packed_id16_set {
    use std::collections::BTreeSet;

    use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
    use serde::{Deserializer, Serializer};
    use zeroize::Zeroizing;

    pub fn serialize<S>(value: &BTreeSet<[u8; 16]>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut raw = Zeroizing::new(Vec::with_capacity(value.len().saturating_mul(16)));
        for id in value {
            raw.extend_from_slice(id);
        }
        serializer.serialize_str(&STANDARD_NO_PAD.encode(raw.as_slice()))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<BTreeSet<[u8; 16]>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let encoded = crate::pqc::deserialize_bounded_base64_str(
            deserializer,
            super::MAX_PACKED_ID16_SET_BYTES,
        )?;
        if encoded.is_empty() {
            return Ok(BTreeSet::new());
        }
        let decoded = crate::pqc::decode_base64_bounded(&encoded, super::MAX_PACKED_ID16_SET_BYTES)
            .map_err(|_| serde::de::Error::custom("invalid packed object ID set"))?;
        let (chunks, remainder) = decoded.as_chunks::<16>();
        if !remainder.is_empty() {
            return Err(serde::de::Error::custom(
                "invalid packed object ID set length",
            ));
        }
        let mut out = BTreeSet::new();
        for chunk in chunks {
            if !out.insert(*chunk) {
                return Err(serde::de::Error::custom(
                    "duplicate object ID in packed set",
                ));
            }
        }
        Ok(out)
    }
}

mod packed_channel_id16_map {
    use std::collections::{BTreeMap, BTreeSet};

    use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use zeroize::Zeroizing;

    pub fn serialize<S>(
        value: &BTreeMap<String, BTreeSet<[u8; 16]>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut encoded_map = BTreeMap::new();
        for (channel, ids) in value {
            let mut raw = Zeroizing::new(Vec::with_capacity(ids.len().saturating_mul(16)));
            for id in ids {
                raw.extend_from_slice(id);
            }
            encoded_map.insert(channel.as_str(), STANDARD_NO_PAD.encode(raw.as_slice()));
        }
        encoded_map.serialize(serializer)
    }

    pub fn deserialize<'de, D>(
        deserializer: D,
    ) -> Result<BTreeMap<String, BTreeSet<[u8; 16]>>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let encoded_map = BTreeMap::<String, String>::deserialize(deserializer)?;
        if encoded_map.len() > super::MAX_PACKED_CHANNEL_CHAFF_CHANNELS {
            return Err(serde::de::Error::custom("too many chaff channels"));
        }
        let mut out = BTreeMap::new();
        for (channel, encoded) in encoded_map {
            if encoded.is_empty() {
                out.insert(channel, BTreeSet::new());
                continue;
            }
            let decoded =
                crate::pqc::decode_base64_bounded(&encoded, super::MAX_PACKED_CHANNEL_CHAFF_BYTES)
                    .map_err(|_| serde::de::Error::custom("invalid packed chaff IDs"))?;
            let (chunks, remainder) = decoded.as_chunks::<16>();
            if !remainder.is_empty() {
                return Err(serde::de::Error::custom("invalid packed chaff IDs length"));
            }
            let mut ids = BTreeSet::new();
            for chunk in chunks {
                if !ids.insert(*chunk) {
                    return Err(serde::de::Error::custom("duplicate packed chaff ID"));
                }
            }
            out.insert(channel, ids);
        }
        Ok(out)
    }
}

mod packed_file_blob_map {
    use std::collections::BTreeMap;

    use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
    use serde::{Deserializer, Serializer};
    use uuid::Uuid;
    use zeroize::Zeroizing;

    pub fn serialize<S>(
        value: &BTreeMap<Uuid, Vec<[u8; 16]>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut raw = Zeroizing::new(Vec::new());
        for (file_id, blobs) in value {
            let count = u16::try_from(blobs.len()).map_err(serde::ser::Error::custom)?;
            raw.extend_from_slice(file_id.as_bytes());
            raw.extend_from_slice(&count.to_le_bytes());
            for blob_id in blobs {
                raw.extend_from_slice(blob_id);
            }
        }
        serializer.serialize_str(&STANDARD_NO_PAD.encode(raw.as_slice()))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<BTreeMap<Uuid, Vec<[u8; 16]>>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let encoded = crate::pqc::deserialize_bounded_base64_str(
            deserializer,
            super::MAX_PACKED_FILE_BLOBS_BYTES,
        )?;
        if encoded.is_empty() {
            return Ok(BTreeMap::new());
        }
        let decoded =
            crate::pqc::decode_base64_bounded(&encoded, super::MAX_PACKED_FILE_BLOBS_BYTES)
                .map_err(|_| serde::de::Error::custom("invalid packed file CAS blob map"))?;
        let mut cursor = decoded.as_slice();
        let mut out = BTreeMap::new();
        while !cursor.is_empty() {
            let (id_bytes, rest) = cursor
                .split_at_checked(16)
                .ok_or_else(|| serde::de::Error::custom("truncated file ID in CAS blob map"))?;
            let (count_bytes, rest) = rest
                .split_at_checked(2)
                .ok_or_else(|| serde::de::Error::custom("truncated count in CAS blob map"))?;
            let id_array = <[u8; 16]>::try_from(id_bytes).map_err(serde::de::Error::custom)?;
            let count_array = <[u8; 2]>::try_from(count_bytes).map_err(serde::de::Error::custom)?;
            let count = usize::from(u16::from_le_bytes(count_array));
            if count > super::MAX_PACKED_BLOBS_PER_FILE {
                return Err(serde::de::Error::custom("too many CAS blobs for file"));
            }
            let blob_byte_len = count
                .checked_mul(16)
                .ok_or_else(|| serde::de::Error::custom("CAS blob length overflow"))?;
            let (blobs_bytes, rest) = rest
                .split_at_checked(blob_byte_len)
                .ok_or_else(|| serde::de::Error::custom("truncated CAS blobs"))?;
            let (chunks, remainder) = blobs_bytes.as_chunks::<16>();
            if !remainder.is_empty() {
                return Err(serde::de::Error::custom("misaligned CAS blobs"));
            }
            let file_id = Uuid::from_bytes(id_array);
            if out.insert(file_id, chunks.to_vec()).is_some() {
                return Err(serde::de::Error::custom(
                    "duplicate file ID in CAS blob map",
                ));
            }
            cursor = rest;
        }
        Ok(out)
    }
}

/// Durable two-phase recovery-kit rotation state stored inside `DEK`-encrypted [`CloudSyncState`]
/// until the caller acknowledges receipt of the new `CYQ1` Recovery Kit and the superseded
/// `<data_dir>/<previous_channel_id>/` directory is purged.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct PendingRecoveryRotation {
    pub previous_channel_id: String,
    pub new_channel_id: String,
    pub rotated_at_unix: i64,
    #[serde(default)]
    pub acknowledged: bool,
}

/// Persistent `DEK`-encrypted sync state stored inside [`crate::crypto::SlotsManifest`].
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CloudSyncState {
    pub channel: SyncChannelSecrets,
    #[serde(with = "packed_uuid_set")]
    pub dirty_record_ids: BTreeSet<Uuid>,
    #[serde(with = "packed_id16_set")]
    pub applied_op_ids: BTreeSet<[u8; 16]>,
    #[serde(default, with = "packed_id16_set")]
    pub ignored_object_ids: BTreeSet<[u8; 16]>,
    #[serde(default)]
    pub applied_delta_groups: u32,
    pub pending_file_manifests: BTreeMap<Uuid, FileSyncManifest>,
    pub capsule_seq: u64,
    pub capsule_object_id: [u8; 16],
    #[serde(with = "zeroizing_bytes")]
    pub sealed_capsule_box: Zeroizing<Vec<u8>>,
    pub pending_capsule: Option<PendingSyncCapsule>,
    pub last_checkpoint_hlc: HlcTimestamp,
    pub channel_created_at_unix: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_upgrade_object_bytes: Option<u32>,
    /// Decoy chaff object IDs **this device** minted, keyed by 64-hex channel directory name.
    ///
    /// Chaff is uniform random noise, so it can never be authenticated after the fact. Pool
    /// maintenance therefore only ever trims chaff it can *prove* it created; any other
    /// unrecognized `.bin` file (a peer's freshly-arriving shard, capsule, CAS slice, or a peer's
    /// own chaff) is preserved and counted toward quantization instead of being deleted.
    #[serde(default, with = "packed_channel_id16_map")]
    pub local_chaff_ids: BTreeMap<String, BTreeSet<[u8; 16]>>,
    /// Content-addressed `0x04` CAS slice IDs referenced by locally materialized `RecordKind::File`
    /// items on the current personal channel, enabling `O(1)` `sync_structured_object_ids`.
    #[serde(default, with = "packed_file_blob_map")]
    pub file_cas_blobs: BTreeMap<Uuid, Vec<[u8; 16]>>,
    /// Per-shared-channel / epoch cache of non-matching `.bin` object IDs so uniform `512 KiB`
    /// first-touch scans read decoy chaff at most once.
    #[serde(default, with = "packed_channel_id16_map")]
    pub ignored_shared_object_ids: BTreeMap<String, BTreeSet<[u8; 16]>>,
    /// Active unacknowledged recovery-kit rotation awaiting client receipt confirmation and
    /// superseded channel purge.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_recovery_rotation: Option<PendingRecoveryRotation>,
}

impl Zeroize for CloudSyncState {
    fn zeroize(&mut self) {
        self.channel.zeroize();
        self.dirty_record_ids.clear();
        for mut id in std::mem::take(&mut self.applied_op_ids) {
            id.zeroize();
        }
        for mut id in std::mem::take(&mut self.ignored_object_ids) {
            id.zeroize();
        }
        self.applied_delta_groups.zeroize();
        for (_, mut manifest) in std::mem::take(&mut self.pending_file_manifests) {
            manifest.zeroize();
        }
        self.capsule_seq.zeroize();
        self.capsule_object_id.zeroize();
        self.sealed_capsule_box.zeroize();
        self.pending_capsule.zeroize();
        self.last_checkpoint_hlc.zeroize();
        self.channel_created_at_unix.zeroize();
        self.required_upgrade_object_bytes.zeroize();
        for (mut channel, ids) in std::mem::take(&mut self.local_chaff_ids) {
            channel.zeroize();
            for mut id in ids {
                id.zeroize();
            }
        }
        for (_, mut blobs) in std::mem::take(&mut self.file_cas_blobs) {
            for blob in &mut blobs {
                blob.zeroize();
            }
        }
        for (mut scope, ids) in std::mem::take(&mut self.ignored_shared_object_ids) {
            scope.zeroize();
            for mut id in ids {
                id.zeroize();
            }
        }
        self.pending_recovery_rotation.zeroize();
    }
}

impl ZeroizeOnDrop for CloudSyncState {}

impl Drop for CloudSyncState {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Inner plaintext of the two-layer password-bound Setup Capsule (`kind = 0x01`).
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct BootstrapPayload {
    pub format_revision: u16,
    pub object_bytes: u32,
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
    /// Validates structural invariants before checking whether `object_bytes` is supported.
    pub fn validate_shape(&self) -> Result<(), VaultError> {
        if self.format_revision != 1
            || self.sync_epoch == 0
            || !is_valid_object_bytes_shape(self.object_bytes)
            || bool::from(self.recovery_seed.ct_eq(&[0u8; 32]))
        {
            return Err(VaultError::AuthenticationFailed);
        }
        Ok(())
    }

    /// Validates both structural invariants and [`SUPPORTED_OBJECT_BYTES`] compatibility.
    pub fn validate(&self) -> Result<(), VaultError> {
        self.validate_shape()?;
        ensure_supported_object_bytes(self.object_bytes)
    }
}

/// Authenticated Setup Capsule contents returned during `ConnectVaultDataFolder`.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct OpenedBootstrapCapsule {
    pub payload: BootstrapPayload,
    #[zeroize(skip)]
    pub capsule_seq: u64,
    pub sealed_capsule_box: Zeroizing<Vec<u8>>,
}

/// Heap-allocated uniform sync object frame (`id` -> `<id_hex>.bin`, `bytes` -> `524,288` B).
#[derive(Clone)]
pub struct CloudSyncFrame {
    pub id: [u8; 16],
    pub bytes: Zeroizing<Vec<u8>>,
}

/// Encrypted `0x04` content-addressed attachment slice paired with its 16-byte `HMAC-SHA384` ID.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SealedCasBlob {
    pub blob_id: [u8; 16],
    #[zeroize(skip)]
    pub frame: CloudSyncFrame,
}

/// Commit receipt acknowledging that exported delta/checkpoint shards landed on disk.
#[derive(Clone, Default)]
pub struct SyncCommitToken {
    pub frame_id: [u8; 16],
    pub object_ids: Vec<[u8; 16]>,
    pub record_hlcs: BTreeMap<Uuid, HlcTimestamp>,
}

/// Outbound batched delta shards and any new CAS attachment slices ready to write to `data_dir`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SyncDeltaExport {
    #[zeroize(skip)]
    pub token: SyncCommitToken,
    #[zeroize(skip)]
    pub frames: Vec<CloudSyncFrame>,
    pub blobs: Vec<SealedCasBlob>,
}

/// Outbound full-state checkpoint shards, missing CAS slices, and superseded group IDs.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SyncCheckpointExport {
    #[zeroize(skip)]
    pub token: SyncCommitToken,
    pub covered_up_to_hlc: HlcTimestamp,
    #[zeroize(skip)]
    pub frames: Vec<CloudSyncFrame>,
    pub blobs: Vec<SealedCasBlob>,
    pub superseded_group_ids: Vec<[u8; 16]>,
}

/// Summary of items and files merged during a personal sync ingestion pass.
#[derive(Clone, Default, Debug, PartialEq, Eq)]
pub struct CloudSyncMergeReport {
    pub inserted: usize,
    pub merged: usize,
    pub unchanged: usize,
    pub imported_files: usize,
    pub pending_files: usize,
    pub applied_frames: usize,
}

/// Decrypted 16-byte locator descriptor from bytes `32..64` of a sharded sync object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShardDescriptor {
    pub kind: u8,
    pub shard_index: u16,
    pub shard_count: u16,
}

/// Reassembled personal delta (`0x02`) or checkpoint (`0x03`) group.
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

/// Reassembled shared-folder delta (`0x05`) or checkpoint (`0x06`) group.
pub struct SharedSyncObject {
    pub group_id: [u8; 16],
    pub object_ids: Vec<[u8; 16]>,
    pub checkpoint: bool,
    pub bundle: crate::sharing::SharedFolderSyncBundle,
}

/// Samples a fresh 128-bit random object or group identifier from the OS CSPRNG.
pub fn random_object_id() -> Result<[u8; 16], VaultError> {
    let mut id = [0u8; 16];
    getrandom::fill(&mut id).map_err(|_| VaultError::Rng)?;
    Ok(id)
}

/// Allocates a `512 KiB` (`524,288`-byte) decoy chaff object on the heap filled directly from CSPRNG.
pub fn new_chaff_object() -> Result<CloudSyncFrame, VaultError> {
    new_chaff_object_with_bytes(SYNC_OBJECT_BYTES_V1)
}

/// Allocates a heap-backed decoy chaff object of `object_bytes` uniform CSPRNG bytes.
pub fn new_chaff_object_with_bytes(object_bytes: u32) -> Result<CloudSyncFrame, VaultError> {
    if !is_valid_object_bytes_shape(object_bytes) {
        return Err(VaultError::Serialization);
    }
    let mut bytes = Zeroizing::new(vec![0u8; object_bytes as usize]);
    getrandom::fill(bytes.as_mut_slice()).map_err(|_| VaultError::Rng)?;
    Ok(CloudSyncFrame {
        id: random_object_id()?,
        bytes,
    })
}

/// Expands a 32-byte subkey via `HKDF-SHA384` using an explicit salt.
pub fn hkdf_sha384_32(
    ikm: &[u8],
    salt: &[u8],
    info: &[u8],
) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    let hkdf = if salt.is_empty() {
        Hkdf::<Sha384>::new(None, ikm)
    } else {
        Hkdf::<Sha384>::new(Some(salt), ikm)
    };
    let mut output = Zeroizing::new([0u8; 32]);
    hkdf.expand(info, output.as_mut_slice())
        .map_err(|_| VaultError::Crypto("HKDF-SHA384 expansion failed"))?;
    Ok(output)
}

/// Derives `sync_root_key` from the 32-byte `CYQ1` `recovery_seed`:
/// `HKDF-SHA384(ikm = recovery_seed, salt = None, info = "coyote:v1:cnsa2:sync-root-key")[..32]`.
pub fn derive_sync_root_key(recovery_seed: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    if bool::from(recovery_seed.ct_eq(&[0u8; 32])) {
        return Err(VaultError::Crypto("invalid all-zero recovery seed"));
    }
    hkdf_sha384_32(recovery_seed, &[], b"coyote:v1:cnsa2:sync-root-key")
}

/// Derives the 32-byte blind channel directory ID bound to `u32::le(object_bytes)`:
/// `HKDF-SHA384(ikm = sync_root_key, salt = None, info = "coyote:v1:cnsa2:sync-blind-channel-id:" || u32::le(object_bytes))[..32]`.
pub fn blind_channel_id(
    sync_root_key: &[u8; 32],
    object_bytes: u32,
) -> Result<[u8; 32], VaultError> {
    if !is_valid_object_bytes_shape(object_bytes) {
        return Err(VaultError::Serialization);
    }
    let mut info = Vec::with_capacity(42);
    append_parts(
        &mut info,
        &[
            b"coyote:v1:cnsa2:sync-blind-channel-id:",
            &object_bytes.to_le_bytes(),
        ],
    );
    Ok(*hkdf_sha384_32(sync_root_key, &[], &info)?)
}

/// Formats `blind_channel_id(sync_root_key, object_bytes)` as 64 lowercase hex characters.
pub fn blind_channel_id_hex(
    sync_root_key: &[u8; 32],
    object_bytes: u32,
) -> Result<String, VaultError> {
    Ok(hex_lower(&blind_channel_id(sync_root_key, object_bytes)?))
}

/// Encodes arbitrary bytes as lowercase hexadecimal text.
pub fn hex_lower(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        let _ = write!(output, "{byte:02x}");
    }
    output
}

/// Parses a fixed-length ASCII hexadecimal string into `[u8; N]`.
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
    object_bytes: u32,
) -> (Vec<u8>, Vec<u8>) {
    let size_bytes = object_bytes.to_le_bytes();
    let mut info = Vec::new();
    append_parts(
        &mut info,
        &[CAPSULE_LOCATOR_INFO, channel, object_id, &size_bytes],
    );
    let mut aad = Vec::new();
    append_parts(
        &mut aad,
        &[CAPSULE_LOCATOR_AAD, channel, object_id, salt, &size_bytes],
    );
    (info, aad)
}

fn personal_locator_parts(
    channel: &SyncChannelSecrets,
    object_id: &[u8; 16],
    salt: &[u8; 32],
) -> (Vec<u8>, Vec<u8>) {
    let epoch = channel.sync_epoch.to_le_bytes();
    let size_bytes = channel.object_bytes.to_le_bytes();
    let mut info = Vec::new();
    append_parts(
        &mut info,
        &[OP_LOCATOR_INFO, &epoch, object_id, &size_bytes],
    );
    let mut aad = Vec::new();
    append_parts(
        &mut aad,
        &[OP_LOCATOR_AAD, &epoch, object_id, salt, &size_bytes],
    );
    (info, aad)
}

fn shared_locator_parts(
    folder_id: &Uuid,
    object_id: &[u8; 16],
    salt: &[u8; 32],
    object_bytes: u32,
) -> (Vec<u8>, Vec<u8>) {
    let size_bytes = object_bytes.to_le_bytes();
    let mut info = Vec::new();
    append_parts(
        &mut info,
        &[
            SHARED_LOCATOR_INFO,
            folder_id.as_bytes(),
            object_id,
            &size_bytes,
        ],
    );
    let mut aad = Vec::new();
    append_parts(
        &mut aad,
        &[
            SHARED_LOCATOR_AAD,
            folder_id.as_bytes(),
            object_id,
            salt,
            &size_bytes,
        ],
    );
    (info, aad)
}

fn body_aad(
    context: &BodyContext<'_>,
    salt: &[u8; 32],
    locator: &[u8; 32],
    nonce: &[u8; 12],
) -> Vec<u8> {
    let size_bytes = context.object_bytes.to_le_bytes();
    let mut aad = Vec::new();
    aad.extend_from_slice(context.aad_prefix);
    for part in context.aad_context {
        aad.extend_from_slice(part);
    }
    append_parts(
        &mut aad,
        &[salt, locator, nonce, context.object_id, &size_bytes],
    );
    aad
}

struct BodyContext<'a> {
    parent_key: &'a [u8; 32],
    info: &'a [u8],
    aad_prefix: &'a [u8],
    aad_context: &'a [&'a [u8]],
    object_id: &'a [u8; 16],
    object_bytes: u32,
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
    if !is_valid_object_bytes_shape(context.object_bytes) {
        return Err(VaultError::Serialization);
    }
    let expected_inner = sync_inner_bytes(context.object_bytes);
    let expected_object = context.object_bytes as usize;
    if inner.len() != expected_inner {
        return Err(VaultError::Serialization);
    }
    let mut nonce = [0u8; SYNC_NONCE_BYTES];
    getrandom::fill(&mut nonce).map_err(|_| VaultError::Rng)?;
    let key = hkdf_sha384_32(context.parent_key, salt, context.info)?;
    let aad = body_aad(&context, salt, locator, &nonce);
    let ciphertext = aes_seal(&key, &nonce, inner, &aad)?;
    if ciphertext.len() != expected_inner + SYNC_AEAD_TAG_BYTES {
        return Err(VaultError::Crypto("invalid sync ciphertext length"));
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(expected_object));
    append_parts(&mut bytes, &[salt, locator, &nonce, &ciphertext]);
    if bytes.len() != expected_object {
        return Err(VaultError::Crypto("invalid sync object length"));
    }
    Ok(CloudSyncFrame {
        id: *context.object_id,
        bytes,
    })
}

fn split_object_for_bytes(
    frame: &CloudSyncFrame,
    object_bytes: u32,
) -> Result<ObjectParts<'_>, VaultError> {
    if !is_valid_object_bytes_shape(object_bytes) || frame.bytes.len() != object_bytes as usize {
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
    let expected_inner = sync_inner_bytes(context.object_bytes);
    let ObjectParts {
        salt,
        locator,
        nonce,
        ciphertext,
    } = parts;
    if ciphertext.len() != expected_inner + SYNC_AEAD_TAG_BYTES {
        return Err(VaultError::AuthenticationFailed);
    }
    let key = hkdf_sha384_32(context.parent_key, salt, context.info)
        .map_err(|_| VaultError::AuthenticationFailed)?;
    let aad = body_aad(&context, salt, locator, nonce);
    let inner = aes_open(&key, nonce, ciphertext, &aad)?;
    if inner.len() != expected_inner {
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

/// Seals the inner password-bound `sealed_capsule_box` (`params || nonce || ciphertext_and_tag`),
/// binding `"coyote:v1:cnsa2:sync-capsule-inner:" || blind_channel_id || u32::le(object_bytes)`.
pub fn seal_capsule_box(
    master_password: &[u8],
    sync_root_key: &[u8; 32],
    payload: &BootstrapPayload,
    profile: BootstrapKdfProfile,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    payload.validate_shape()?;
    let (m_cost, t_cost, p_cost) = profile.costs();
    let params = KdfParams::with_costs(m_cost, t_cost, p_cost)?;
    let serialized =
        Zeroizing::new(serde_json::to_vec(payload).map_err(|_| VaultError::Serialization)?);
    let mut nonce = [0u8; SYNC_NONCE_BYTES];
    getrandom::fill(&mut nonce).map_err(|_| VaultError::Rng)?;
    let key = derive_capsule_kek(master_password, sync_root_key, &params)?;
    let channel = blind_channel_id(sync_root_key, payload.object_bytes)?;
    let size_bytes = payload.object_bytes.to_le_bytes();
    let mut aad = Vec::with_capacity(CAPSULE_INNER_AAD.len() + 36);
    append_parts(&mut aad, &[CAPSULE_INNER_AAD, &channel, &size_bytes]);
    let ciphertext = aes_seal(&key, &nonce, serialized.as_slice(), &aad)?;
    let mut boxed = Zeroizing::new(Vec::with_capacity(40 + ciphertext.len()));
    append_parts(
        &mut boxed,
        &[&params.canonical_bytes(), &nonce, &ciphertext],
    );
    Ok(boxed)
}

/// Opens and authenticates an inner `sealed_capsule_box` for `object_bytes`, returning
/// [`VaultError::UpdateRequired`] if the authentic payload requires a newer Coyote release.
pub fn open_sealed_capsule_box_for_object_bytes(
    master_password: &[u8],
    sync_root_key: &[u8; 32],
    object_bytes: u32,
    boxed: &[u8],
) -> Result<BootstrapPayload, VaultError> {
    if !is_valid_object_bytes_shape(object_bytes) || boxed.len() < 56 {
        return Err(VaultError::AuthenticationFailed);
    }
    let params =
        KdfParams::from_canonical_bytes(boxed.get(..28).ok_or(VaultError::AuthenticationFailed)?)?;
    let nonce = bytes_to_array::<12>(boxed.get(28..40).ok_or(VaultError::AuthenticationFailed)?)?;
    let ciphertext = boxed.get(40..).ok_or(VaultError::AuthenticationFailed)?;
    let key = derive_capsule_kek(master_password, sync_root_key, &params)
        .map_err(|_| VaultError::AuthenticationFailed)?;
    let channel = blind_channel_id(sync_root_key, object_bytes)
        .map_err(|_| VaultError::AuthenticationFailed)?;
    let size_bytes = object_bytes.to_le_bytes();
    let mut aad = Vec::with_capacity(CAPSULE_INNER_AAD.len() + 36);
    append_parts(&mut aad, &[CAPSULE_INNER_AAD, &channel, &size_bytes]);
    let plaintext = aes_open(&key, &nonce, ciphertext, &aad)?;
    let payload: BootstrapPayload =
        serde_json::from_slice(&plaintext).map_err(|_| VaultError::AuthenticationFailed)?;
    if payload.object_bytes != object_bytes {
        return Err(VaultError::AuthenticationFailed);
    }
    payload.validate()?;
    Ok(payload)
}

/// Opens an inner `sealed_capsule_box` expecting `v1` `SYNC_OBJECT_BYTES_V1` (`512 KiB`).
pub fn open_sealed_capsule_box(
    master_password: &[u8],
    sync_root_key: &[u8; 32],
    boxed: &[u8],
) -> Result<BootstrapPayload, VaultError> {
    open_sealed_capsule_box_for_object_bytes(
        master_password,
        sync_root_key,
        SYNC_OBJECT_BYTES_V1,
        boxed,
    )
}

/// Probes the 64-byte header prefix of a `.bin` object for a `v1` Setup Capsule (`0x01`) locator.
pub fn bootstrap_capsule_locator(
    sync_root_key: &[u8; 32],
    object_id: &[u8; 16],
    prefix: &[u8],
) -> Result<Option<u64>, VaultError> {
    bootstrap_capsule_locator_with_bytes(sync_root_key, SYNC_OBJECT_BYTES_V1, object_id, prefix)
}

/// Probes a 64-byte header prefix for a Setup Capsule (`0x01`) locator at `object_bytes`.
pub fn bootstrap_capsule_locator_with_bytes(
    sync_root_key: &[u8; 32],
    object_bytes: u32,
    object_id: &[u8; 16],
    prefix: &[u8],
) -> Result<Option<u64>, VaultError> {
    if !is_valid_object_bytes_shape(object_bytes) || prefix.len() != SYNC_LOCATOR_PREFIX_BYTES {
        return Err(VaultError::AuthenticationFailed);
    }
    let channel = blind_channel_id(sync_root_key, object_bytes)
        .map_err(|_| VaultError::AuthenticationFailed)?;
    let salt = bytes_to_array::<32>(
        prefix
            .get(..SYNC_OUTER_SALT_BYTES)
            .ok_or(VaultError::AuthenticationFailed)?,
    )?;
    let locator = prefix
        .get(SYNC_OUTER_SALT_BYTES..SYNC_LOCATOR_PREFIX_BYTES)
        .ok_or(VaultError::AuthenticationFailed)?;
    let (info, aad) = capsule_locator_parts(&channel, object_id, &salt, object_bytes);
    let Ok(descriptor) = locator_open(sync_root_key, &salt, &info, &aad, locator) else {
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

/// Seals a complete two-layer Setup Capsule (`0x01`) using production Argon2id parameters.
pub fn seal_bootstrap_capsule(
    master_password: &[u8],
    sync_root_key: &[u8; 32],
    payload: &BootstrapPayload,
) -> Result<CloudSyncFrame, VaultError> {
    seal_bootstrap_capsule_with_profile(
        master_password,
        sync_root_key,
        payload,
        1,
        &random_object_id()?,
        BootstrapKdfProfile::Production,
    )
}

/// Seals a complete two-layer Setup Capsule (`0x01`) with an explicit KDF profile and sequence.
pub fn seal_bootstrap_capsule_with_profile(
    master_password: &[u8],
    sync_root_key: &[u8; 32],
    payload: &BootstrapPayload,
    capsule_seq: u64,
    object_id: &[u8; 16],
    profile: BootstrapKdfProfile,
) -> Result<CloudSyncFrame, VaultError> {
    let boxed = seal_capsule_box(master_password, sync_root_key, payload, profile)?;
    seal_capsule_object_with_bytes(
        sync_root_key,
        payload.object_bytes,
        &boxed,
        capsule_seq,
        object_id,
    )
}

/// Wraps a cached `sealed_capsule_box` into a fresh `512 KiB` (`v1`) outer frame without requiring
/// the Master Password (used during password-free background compaction).
pub fn seal_capsule_object(
    sync_root_key: &[u8; 32],
    boxed: &[u8],
    capsule_seq: u64,
    object_id: &[u8; 16],
) -> Result<CloudSyncFrame, VaultError> {
    seal_capsule_object_with_bytes(
        sync_root_key,
        SYNC_OBJECT_BYTES_V1,
        boxed,
        capsule_seq,
        object_id,
    )
}

/// Wraps `sealed_capsule_box` into an outer Setup Capsule frame of size `object_bytes` using a
/// 4-byte little-endian `u32` box length and CSPRNG tail padding.
pub fn seal_capsule_object_with_bytes(
    sync_root_key: &[u8; 32],
    object_bytes: u32,
    boxed: &[u8],
    capsule_seq: u64,
    object_id: &[u8; 16],
) -> Result<CloudSyncFrame, VaultError> {
    if !is_valid_object_bytes_shape(object_bytes) {
        return Err(VaultError::Serialization);
    }
    let inner_len = sync_inner_bytes(object_bytes);
    if capsule_seq == 0 || boxed.is_empty() || boxed.len() > inner_len - 5 {
        return Err(VaultError::Serialization);
    }
    let mut inner = Zeroizing::new(vec![0u8; inner_len]);
    let payload_len = u32::try_from(boxed.len()).map_err(|_| VaultError::Serialization)?;
    let end = boxed
        .len()
        .checked_add(5)
        .ok_or(VaultError::Serialization)?;
    if let Some(kind) = inner.first_mut() {
        *kind = 0x01;
    }
    if let Some(length) = inner.get_mut(1..5) {
        length.copy_from_slice(&payload_len.to_le_bytes());
    }
    if let Some(destination) = inner.get_mut(5..end) {
        destination.copy_from_slice(boxed);
    }
    if let Some(padding) = inner.get_mut(end..) {
        getrandom::fill(padding).map_err(|_| VaultError::Rng)?;
    }
    let channel = blind_channel_id(sync_root_key, object_bytes)?;
    let mut salt = [0u8; 32];
    getrandom::fill(&mut salt).map_err(|_| VaultError::Rng)?;
    let mut descriptor = Zeroizing::new([0u8; LOCATOR_PLAINTEXT_BYTES]);
    if let Some(kind) = descriptor.first_mut() {
        *kind = 0x01;
    }
    if let Some(sequence) = descriptor.get_mut(8..16) {
        sequence.copy_from_slice(&capsule_seq.to_le_bytes());
    }
    let (locator_info, locator_aad) =
        capsule_locator_parts(&channel, object_id, &salt, object_bytes);
    let locator = locator_seal(
        sync_root_key,
        &salt,
        &locator_info,
        &locator_aad,
        &descriptor,
    )?;
    let size_bytes = object_bytes.to_le_bytes();
    let mut body_info = Vec::new();
    append_parts(
        &mut body_info,
        &[CAPSULE_BODY_INFO, &channel, object_id, &size_bytes],
    );
    seal_body(
        BodyContext {
            parent_key: sync_root_key,
            info: &body_info,
            aad_prefix: CAPSULE_BODY_AAD,
            aad_context: &[&channel],
            object_id,
            object_bytes,
        },
        &salt,
        &locator,
        &inner,
    )
}

/// Opens a `v1` (`512 KiB`) Setup Capsule (`0x01`) using `master_password` and `sync_root_key`.
pub fn open_bootstrap_capsule(
    master_password: &[u8],
    sync_root_key: &[u8; 32],
    frame: &CloudSyncFrame,
) -> Result<OpenedBootstrapCapsule, VaultError> {
    let channel = blind_channel_id(sync_root_key, SYNC_OBJECT_BYTES_V1)
        .map_err(|_| VaultError::AuthenticationFailed)?;
    open_bootstrap_capsule_at_channel_with_bytes(
        master_password,
        sync_root_key,
        &channel,
        SYNC_OBJECT_BYTES_V1,
        frame,
    )
}

/// Opens a `v1` (`512 KiB`) Setup Capsule verifying the expected blind channel ID.
pub fn open_bootstrap_capsule_at_channel(
    master_password: &[u8],
    sync_root_key: &[u8; 32],
    expected_blind_channel: &[u8; 32],
    frame: &CloudSyncFrame,
) -> Result<OpenedBootstrapCapsule, VaultError> {
    open_bootstrap_capsule_at_channel_with_bytes(
        master_password,
        sync_root_key,
        expected_blind_channel,
        SYNC_OBJECT_BYTES_V1,
        frame,
    )
}

/// Opens and authenticates a Setup Capsule (`0x01`) of size `object_bytes`, surfacing
/// [`VaultError::UpdateRequired`] cleanly if `object_bytes` exceeds [`SUPPORTED_OBJECT_BYTES`].
pub fn open_bootstrap_capsule_at_channel_with_bytes(
    master_password: &[u8],
    sync_root_key: &[u8; 32],
    expected_blind_channel: &[u8; 32],
    object_bytes: u32,
    frame: &CloudSyncFrame,
) -> Result<OpenedBootstrapCapsule, VaultError> {
    if !is_valid_object_bytes_shape(object_bytes) {
        return Err(VaultError::AuthenticationFailed);
    }
    let channel = blind_channel_id(sync_root_key, object_bytes)
        .map_err(|_| VaultError::AuthenticationFailed)?;
    if !bool::from(channel.ct_eq(expected_blind_channel)) {
        return Err(VaultError::AuthenticationFailed);
    }
    let parts = split_object_for_bytes(frame, object_bytes)?;
    let salt = parts.salt;
    let locator = parts.locator;
    let mut prefix = Zeroizing::new(Vec::with_capacity(SYNC_LOCATOR_PREFIX_BYTES));
    append_parts(&mut prefix, &[&salt, &locator]);
    let Some(capsule_seq) =
        bootstrap_capsule_locator_with_bytes(sync_root_key, object_bytes, &frame.id, &prefix)?
    else {
        return Err(VaultError::AuthenticationFailed);
    };
    let size_bytes = object_bytes.to_le_bytes();
    let mut body_info = Vec::new();
    append_parts(
        &mut body_info,
        &[CAPSULE_BODY_INFO, &channel, &frame.id, &size_bytes],
    );
    let inner = open_body(
        BodyContext {
            parent_key: sync_root_key,
            info: &body_info,
            aad_prefix: CAPSULE_BODY_AAD,
            aad_context: &[&channel],
            object_id: &frame.id,
            object_bytes,
        },
        &parts,
    )?;
    if inner.first() != Some(&0x01) {
        return Err(VaultError::AuthenticationFailed);
    }
    let length = u32::from_le_bytes(bytes_to_array::<4>(
        inner.get(1..5).ok_or(VaultError::AuthenticationFailed)?,
    )?) as usize;
    let end = length
        .checked_add(5)
        .ok_or(VaultError::AuthenticationFailed)?;
    if length == 0 || end > inner.len() {
        return Err(VaultError::AuthenticationFailed);
    }
    let sealed_capsule_box = Zeroizing::new(
        inner
            .get(5..end)
            .ok_or(VaultError::AuthenticationFailed)?
            .to_vec(),
    );
    let payload = open_sealed_capsule_box_for_object_bytes(
        master_password,
        sync_root_key,
        object_bytes,
        &sealed_capsule_box,
    )?;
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

/// Probes the 64-byte header prefix of an unseen `.bin` file against `channel.epoch_key`.
///
/// Returns `Ok(None)` for CAS attachment slices (`0x04`), Setup Capsules (`0x01`), and decoy chaff
/// so callers can cache their `object_id` in `CloudSyncState.ignored_object_ids` and skip future reads.
pub fn personal_shard_locator(
    channel: &SyncChannelSecrets,
    object_id: &[u8; 16],
    prefix: &[u8],
) -> Result<Option<ShardDescriptor>, VaultError> {
    ensure_supported_object_bytes(channel.object_bytes)?;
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

/// Probes a 64-byte header prefix for a shared-folder delta (`0x05`) or checkpoint (`0x06`) shard.
pub fn shared_shard_locator(
    discovery_key: &[u8; 32],
    folder_id: &Uuid,
    object_bytes: u32,
    object_id: &[u8; 16],
    prefix: &[u8],
) -> Result<Option<ShardDescriptor>, VaultError> {
    ensure_supported_object_bytes(object_bytes)?;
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
    let (info, aad) = shared_locator_parts(folder_id, object_id, &salt, object_bytes);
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

struct OpenShardMeta<'a> {
    kind: u8,
    group_id: [u8; 16],
    shard_index: u16,
    shard_count: u16,
    slice_len: usize,
    whole_sha384: [u8; 48],
    frame: &'a CloudSyncFrame,
}

fn parse_shard_meta<'a>(
    descriptor: ShardDescriptor,
    object_bytes: u32,
    inner: &[u8],
    frame: &'a CloudSyncFrame,
) -> Result<OpenShardMeta<'a>, VaultError> {
    let expected_inner = sync_inner_bytes(object_bytes);
    let max_slice = max_shard_slice_bytes(object_bytes);
    if inner.len() != expected_inner || inner.first() != Some(&descriptor.kind) {
        return Err(VaultError::AuthenticationFailed);
    }
    let group_id = bytes_to_array::<16>(inner.get(1..17).ok_or(VaultError::AuthenticationFailed)?)?;
    let shard_index = u16::from_le_bytes(bytes_to_array::<2>(
        inner.get(17..19).ok_or(VaultError::AuthenticationFailed)?,
    )?);
    let shard_count = u16::from_le_bytes(bytes_to_array::<2>(
        inner.get(19..21).ok_or(VaultError::AuthenticationFailed)?,
    )?);
    let slice_len = u32::from_le_bytes(bytes_to_array::<4>(
        inner.get(21..25).ok_or(VaultError::AuthenticationFailed)?,
    )?) as usize;
    let whole_sha384 =
        bytes_to_array::<48>(inner.get(25..73).ok_or(VaultError::AuthenticationFailed)?)?;
    let end = slice_len
        .checked_add(73)
        .ok_or(VaultError::AuthenticationFailed)?;
    if shard_index != descriptor.shard_index
        || shard_count != descriptor.shard_count
        || slice_len == 0
        || slice_len > max_slice
        || end > inner.len()
    {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(OpenShardMeta {
        kind: descriptor.kind,
        group_id,
        shard_index,
        shard_count,
        slice_len,
        whole_sha384,
        frame,
    })
}

fn parse_shard_inner<'a>(
    descriptor: ShardDescriptor,
    object_bytes: u32,
    inner: &[u8],
    frame: &'a CloudSyncFrame,
) -> Result<OpenShard<'a>, VaultError> {
    let meta = parse_shard_meta(descriptor, object_bytes, inner, frame)?;
    let end = meta
        .slice_len
        .checked_add(73)
        .ok_or(VaultError::AuthenticationFailed)?;
    Ok(OpenShard {
        kind: meta.kind,
        group_id: meta.group_id,
        shard_index: meta.shard_index,
        shard_count: meta.shard_count,
        whole_sha384: meta.whole_sha384,
        slice: Zeroizing::new(
            inner
                .get(73..end)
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
    ensure_supported_object_bytes(channel.object_bytes)?;
    if serialized.is_empty() || serialized.len() > maximum || !matches!(kind, 0x02 | 0x03) {
        return Err(VaultError::Serialization);
    }
    let inner_len = sync_inner_bytes(channel.object_bytes);
    let slice_cap = max_shard_slice_bytes(channel.object_bytes);
    let count = serialized.len().div_ceil(slice_cap);
    let shard_count = u16::try_from(count).map_err(|_| VaultError::Serialization)?;
    if shard_count > MAX_SYNC_SHARDS {
        return Err(VaultError::Serialization);
    }
    let digest = Sha384::digest(serialized);
    let epoch = channel.sync_epoch.to_le_bytes();
    let size_bytes = channel.object_bytes.to_le_bytes();
    let mut frames = Vec::with_capacity(count);
    for (index, slice) in serialized.chunks(slice_cap).enumerate() {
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
        let mut inner = Zeroizing::new(vec![0u8; inner_len]);
        fill_shard_inner(
            &mut inner,
            channel.object_bytes,
            ShardHeader {
                kind,
                group_id,
                shard_index,
                shard_count,
            },
            slice,
            &digest,
        )?;
        let mut body_info = Vec::new();
        append_parts(
            &mut body_info,
            &[OP_BODY_INFO, &epoch, &object_id, &size_bytes],
        );
        frames.push(seal_body(
            BodyContext {
                parent_key: &channel.epoch_key,
                info: &body_info,
                aad_prefix: OP_BODY_AAD,
                aad_context: &[&epoch],
                object_id: &object_id,
                object_bytes: channel.object_bytes,
            },
            &salt,
            &locator,
            &inner,
        )?);
    }
    Ok(frames)
}

#[derive(Clone, Copy)]
struct ShardHeader<'a> {
    kind: u8,
    group_id: &'a [u8; 16],
    shard_index: u16,
    shard_count: u16,
}

fn fill_shard_inner(
    inner: &mut [u8],
    object_bytes: u32,
    header: ShardHeader<'_>,
    slice: &[u8],
    whole_sha384: &[u8],
) -> Result<(), VaultError> {
    let slice_len = u32::try_from(slice.len()).map_err(|_| VaultError::Serialization)?;
    if inner.len() != sync_inner_bytes(object_bytes)
        || whole_sha384.len() != 48
        || slice.is_empty()
        || slice.len() > max_shard_slice_bytes(object_bytes)
    {
        return Err(VaultError::Serialization);
    }
    let end = slice
        .len()
        .checked_add(73)
        .ok_or(VaultError::Serialization)?;
    if let Some(value) = inner.first_mut() {
        *value = header.kind;
    }
    if let Some(value) = inner.get_mut(1..17) {
        value.copy_from_slice(header.group_id);
    }
    if let Some(value) = inner.get_mut(17..19) {
        value.copy_from_slice(&header.shard_index.to_le_bytes());
    }
    if let Some(value) = inner.get_mut(19..21) {
        value.copy_from_slice(&header.shard_count.to_le_bytes());
    }
    if let Some(value) = inner.get_mut(21..25) {
        value.copy_from_slice(&slice_len.to_le_bytes());
    }
    if let Some(value) = inner.get_mut(25..73) {
        value.copy_from_slice(whole_sha384);
    }
    if let Some(value) = inner.get_mut(73..end) {
        value.copy_from_slice(slice);
    }
    if let Some(padding) = inner.get_mut(end..) {
        getrandom::fill(padding).map_err(|_| VaultError::Rng)?;
    }
    Ok(())
}

/// Seals a batched personal delta (`0x02`) into one or more `512 KiB` sharded frames.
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

/// Seals a full-state personal checkpoint (`0x03`) into one or more `512 KiB` sharded frames.
pub fn seal_checkpoint(
    channel: &SyncChannelSecrets,
    payload: &SyncCheckpointPayload,
) -> Result<Vec<CloudSyncFrame>, VaultError> {
    if payload.sync_epoch != channel.sync_epoch
        || payload.records.len() > MAX_CHECKPOINT_RECORDS
        || payload.files.len() > MAX_CHECKPOINT_RECORDS
        || payload.superseded_group_ids.len() > MAX_APPLIED_OP_IDS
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
    ensure_supported_object_bytes(channel.object_bytes)?;
    let parts = split_object_for_bytes(frame, channel.object_bytes)?;
    let salt = parts.salt;
    let locator = parts.locator;
    let mut prefix = Zeroizing::new(Vec::with_capacity(SYNC_LOCATOR_PREFIX_BYTES));
    append_parts(&mut prefix, &[&salt, &locator]);
    let descriptor = personal_shard_locator(channel, &frame.id, &prefix)?
        .ok_or(VaultError::AuthenticationFailed)?;
    let epoch = channel.sync_epoch.to_le_bytes();
    let size_bytes = channel.object_bytes.to_le_bytes();
    let mut body_info = Vec::new();
    append_parts(
        &mut body_info,
        &[OP_BODY_INFO, &epoch, &frame.id, &size_bytes],
    );
    let inner = open_body(
        BodyContext {
            parent_key: &channel.epoch_key,
            info: &body_info,
            aad_prefix: OP_BODY_AAD,
            aad_context: &[&epoch],
            object_id: &frame.id,
            object_bytes: channel.object_bytes,
        },
        &parts,
    )?;
    parse_shard_inner(descriptor, channel.object_bytes, &inner, frame)
}

fn open_shared_shard<'a>(
    discovery_key: &[u8; 32],
    folder_id: &Uuid,
    object_bytes: u32,
    frame: &'a CloudSyncFrame,
) -> Result<OpenShard<'a>, VaultError> {
    ensure_supported_object_bytes(object_bytes)?;
    let parts = split_object_for_bytes(frame, object_bytes)?;
    let salt = parts.salt;
    let locator = parts.locator;
    let mut prefix = Zeroizing::new(Vec::with_capacity(SYNC_LOCATOR_PREFIX_BYTES));
    append_parts(&mut prefix, &[&salt, &locator]);
    let descriptor =
        shared_shard_locator(discovery_key, folder_id, object_bytes, &frame.id, &prefix)?
            .ok_or(VaultError::AuthenticationFailed)?;
    let size_bytes = object_bytes.to_le_bytes();
    let mut body_info = Vec::new();
    append_parts(
        &mut body_info,
        &[
            SHARED_BODY_INFO,
            folder_id.as_bytes(),
            &frame.id,
            &size_bytes,
        ],
    );
    let inner = open_body(
        BodyContext {
            parent_key: discovery_key,
            info: &body_info,
            aad_prefix: SHARED_BODY_AAD,
            aad_context: &[folder_id.as_bytes()],
            object_id: &frame.id,
            object_bytes,
        },
        &parts,
    )?;
    parse_shard_inner(descriptor, object_bytes, &inner, frame)
}

fn open_personal_shard_meta<'a>(
    channel: &SyncChannelSecrets,
    frame: &'a CloudSyncFrame,
) -> Result<OpenShardMeta<'a>, VaultError> {
    ensure_supported_object_bytes(channel.object_bytes)?;
    let parts = split_object_for_bytes(frame, channel.object_bytes)?;
    let salt = parts.salt;
    let locator = parts.locator;
    let mut prefix = Zeroizing::new(Vec::with_capacity(SYNC_LOCATOR_PREFIX_BYTES));
    append_parts(&mut prefix, &[&salt, &locator]);
    let descriptor = personal_shard_locator(channel, &frame.id, &prefix)?
        .ok_or(VaultError::AuthenticationFailed)?;
    let epoch = channel.sync_epoch.to_le_bytes();
    let size_bytes = channel.object_bytes.to_le_bytes();
    let mut body_info = Vec::new();
    append_parts(
        &mut body_info,
        &[OP_BODY_INFO, &epoch, &frame.id, &size_bytes],
    );
    let inner = open_body(
        BodyContext {
            parent_key: &channel.epoch_key,
            info: &body_info,
            aad_prefix: OP_BODY_AAD,
            aad_context: &[&epoch],
            object_id: &frame.id,
            object_bytes: channel.object_bytes,
        },
        &parts,
    )?;
    parse_shard_meta(descriptor, channel.object_bytes, &inner, frame)
}

fn open_shared_shard_meta<'a>(
    discovery_key: &[u8; 32],
    folder_id: &Uuid,
    object_bytes: u32,
    frame: &'a CloudSyncFrame,
) -> Result<OpenShardMeta<'a>, VaultError> {
    ensure_supported_object_bytes(object_bytes)?;
    let parts = split_object_for_bytes(frame, object_bytes)?;
    let salt = parts.salt;
    let locator = parts.locator;
    let mut prefix = Zeroizing::new(Vec::with_capacity(SYNC_LOCATOR_PREFIX_BYTES));
    append_parts(&mut prefix, &[&salt, &locator]);
    let descriptor =
        shared_shard_locator(discovery_key, folder_id, object_bytes, &frame.id, &prefix)?
            .ok_or(VaultError::AuthenticationFailed)?;
    let size_bytes = object_bytes.to_le_bytes();
    let mut body_info = Vec::new();
    append_parts(
        &mut body_info,
        &[
            SHARED_BODY_INFO,
            folder_id.as_bytes(),
            &frame.id,
            &size_bytes,
        ],
    );
    let inner = open_body(
        BodyContext {
            parent_key: discovery_key,
            info: &body_info,
            aad_prefix: SHARED_BODY_AAD,
            aad_context: &[folder_id.as_bytes()],
            object_id: &frame.id,
            object_bytes,
        },
        &parts,
    )?;
    parse_shard_meta(descriptor, object_bytes, &inner, frame)
}

struct ReassembledGroup {
    kind: u8,
    group_id: [u8; 16],
    object_ids: Vec<[u8; 16]>,
    payload: Zeroizing<Vec<u8>>,
}

/// Groups decrypted shards by `(kind, group_id)`, deferring incomplete groups cleanly so in-flight
/// cloud sync downloads complete on the next tick while rejecting conflicting or tampered shards
/// via constant-time `whole_sha384` verification.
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
    let mut total_reassembled_bytes = 0usize;
    for ((kind, group_id, shard_count, whole_sha384), mut shards) in groups {
        if shards.len() != usize::from(shard_count) {
            // Fewer than `shard_count` shards have landed on disk so far; defer until complete.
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
        if total_reassembled_bytes > 0
            && total_reassembled_bytes.saturating_add(payload.len()) > MAX_BATCH_REASSEMBLED_BYTES
        {
            return Err(VaultError::Crypto(
                "sync batch exceeds aggregate reassembly memory budget",
            ));
        }
        let digest = Sha384::digest(payload.as_slice());
        if !bool::from(digest.as_slice().ct_eq(&whole_sha384)) {
            return Err(VaultError::AuthenticationFailed);
        }
        total_reassembled_bytes = total_reassembled_bytes.saturating_add(payload.len());
        output.push(ReassembledGroup {
            kind,
            group_id,
            object_ids,
            payload,
        });
    }
    Ok(output)
}

fn validate_records(
    object_bytes: u32,
    records: &[SyncRecord],
    files: &[FileSyncManifest],
    max_records: usize,
) -> Result<(), VaultError> {
    if records.len() > max_records || files.len() > max_records {
        return Err(VaultError::AuthenticationFailed);
    }
    for file in files {
        file.validate_for_object_bytes(object_bytes)?;
    }
    Ok(())
}

/// Output of fault-isolated batch opening of personal `0x02` / `0x03` blind sync frames.
#[derive(Default)]
pub struct PersonalBatchOpenOutput {
    pub objects: Vec<PersonalSyncObject>,
    pub rejected_object_ids: Vec<[u8; 16]>,
    pub deferred_object_ids: Vec<[u8; 16]>,
    pub budget_deferred_object_ids: Vec<[u8; 16]>,
}

/// Output of fault-isolated batch opening of shared-folder `0x05` / `0x06` blind sync frames.
#[derive(Default)]
pub struct SharedBatchOpenOutput {
    pub objects: Vec<SharedSyncObject>,
    pub rejected_object_ids: Vec<[u8; 16]>,
    pub deferred_object_ids: Vec<[u8; 16]>,
    pub budget_deferred_object_ids: Vec<[u8; 16]>,
}

/// Maximum candidate combinations evaluated for a multi-shard `(kind, group_id, shard_count, whole_sha384)`
/// bucket when duplicate `shard_index` slices collide on disk.
const MAX_DUPLICATE_INDEX_COMBINATIONS: usize = 32;

struct AdmittedGroupPlan<'a> {
    kind: u8,
    group_id: [u8; 16],
    shard_count: u16,
    whole_sha384: [u8; 48],
    total_bytes: usize,
    candidates_by_index: Vec<Vec<OpenShardMeta<'a>>>,
}

impl<'a> AdmittedGroupPlan<'a> {
    fn all_frame_ids(&self) -> Vec<[u8; 16]> {
        self.candidates_by_index
            .iter()
            .flat_map(|bucket| bucket.iter().map(|meta| meta.frame.id))
            .collect()
    }
}

struct PlannedIsolatedGroups<'a> {
    admitted: Vec<AdmittedGroupPlan<'a>>,
    rejected_object_ids: Vec<[u8; 16]>,
    deferred_object_ids: Vec<[u8; 16]>,
    budget_deferred_object_ids: Vec<[u8; 16]>,
}

fn is_checkpoint_kind(kind: u8) -> bool {
    matches!(kind, 0x03 | 0x06)
}

type GroupBucketKey = (std::cmp::Reverse<u8>, [u8; 16], u16, [u8; 48]);

/// Plans complete shard groups within `max_batch_bytes` using lightweight shard headers so neither
/// incomplete/poisoned multi-shard groups nor large backlogs of complete groups can retain
/// unbounded payload bytes in memory at once.
///
/// Buckets are keyed by `(Reverse(kind), group_id, shard_count, whole_sha384)` so forged shards
/// carrying a colliding `group_id` with an altered `shard_count` or `whole_sha384` land in an
/// isolated bucket and can never cause valid peer checkpoints or deltas to be rejected. Once any
/// checkpoint (`0x03`, `0x06`) is deferred by `max_batch_bytes`, lower-priority deltas (`0x02`,
/// `0x05`) are also budget-deferred so checkpoints always apply in passes before deltas.
fn plan_isolated_groups<'a>(
    shards: Vec<OpenShardMeta<'a>>,
    max_batch_bytes: usize,
) -> PlannedIsolatedGroups<'a> {
    let effective_budget = max_batch_bytes.max(1);
    let mut by_group = BTreeMap::<GroupBucketKey, Vec<OpenShardMeta<'a>>>::new();
    let mut rejected_object_ids = Vec::new();
    for shard in shards {
        if shard.shard_count == 0
            || shard.shard_count > MAX_SYNC_SHARDS
            || shard.shard_index >= shard.shard_count
        {
            rejected_object_ids.push(shard.frame.id);
            continue;
        }
        by_group
            .entry((
                std::cmp::Reverse(shard.kind),
                shard.group_id,
                shard.shard_count,
                shard.whole_sha384,
            ))
            .or_default()
            .push(shard);
    }
    let mut admitted = Vec::new();
    let mut deferred_object_ids = Vec::new();
    let mut budget_deferred_object_ids = Vec::new();
    let mut planned_bytes = 0usize;
    let mut checkpoint_budget_deferred = false;

    for ((std::cmp::Reverse(kind), group_id, shard_count, whole_sha384), group_shards) in by_group {
        let count_usize = usize::from(shard_count);
        let mut candidates_by_index: Vec<Vec<OpenShardMeta<'a>>> =
            (0..count_usize).map(|_| Vec::new()).collect();
        let mut seen_frames = BTreeSet::new();
        for shard in group_shards {
            if !seen_frames.insert(shard.frame.id) {
                continue;
            }
            if let Some(slot) = candidates_by_index.get_mut(usize::from(shard.shard_index)) {
                slot.push(shard);
            } else {
                rejected_object_ids.push(shard.frame.id);
            }
        }
        if candidates_by_index.iter().any(Vec::is_empty) {
            deferred_object_ids.extend(
                candidates_by_index
                    .into_iter()
                    .flat_map(|bucket| bucket.into_iter().map(|shard| shard.frame.id)),
            );
            continue;
        }
        let mut min_total_bytes = 0usize;
        let mut max_total_bytes = 0usize;
        let mut impossible = false;
        for bucket in &candidates_by_index {
            let min_slice = bucket.iter().map(|meta| meta.slice_len).min().unwrap_or(0);
            let max_slice = bucket.iter().map(|meta| meta.slice_len).max().unwrap_or(0);
            let Some(next_min) = min_total_bytes.checked_add(min_slice) else {
                impossible = true;
                break;
            };
            if next_min > MAX_CHECKPOINT_BYTES {
                impossible = true;
                break;
            }
            min_total_bytes = next_min;
            max_total_bytes = max_total_bytes
                .saturating_add(max_slice)
                .min(MAX_CHECKPOINT_BYTES);
        }
        if impossible {
            rejected_object_ids.extend(
                candidates_by_index
                    .into_iter()
                    .flat_map(|bucket| bucket.into_iter().map(|shard| shard.frame.id)),
            );
            continue;
        }
        let must_defer_for_checkpoint = !is_checkpoint_kind(kind) && checkpoint_budget_deferred;
        let exceeds_budget =
            planned_bytes > 0 && planned_bytes.saturating_add(max_total_bytes) > effective_budget;
        if must_defer_for_checkpoint || exceeds_budget {
            if is_checkpoint_kind(kind) {
                checkpoint_budget_deferred = true;
            }
            let ids: Vec<[u8; 16]> = candidates_by_index
                .into_iter()
                .flat_map(|bucket| bucket.into_iter().map(|shard| shard.frame.id))
                .collect();
            deferred_object_ids.extend_from_slice(&ids);
            budget_deferred_object_ids.extend(ids);
            continue;
        }
        planned_bytes = planned_bytes.saturating_add(max_total_bytes);
        admitted.push(AdmittedGroupPlan {
            kind,
            group_id,
            shard_count,
            whole_sha384,
            total_bytes: max_total_bytes,
            candidates_by_index,
        });
    }
    PlannedIsolatedGroups {
        admitted,
        rejected_object_ids,
        deferred_object_ids,
        budget_deferred_object_ids,
    }
}

struct MaterializedGroupOutcome {
    group: Option<ReassembledGroup>,
    rejected_object_ids: Vec<[u8; 16]>,
    deferred_object_ids: Vec<[u8; 16]>,
}

fn materialize_admitted_group<'a>(
    plan: AdmittedGroupPlan<'a>,
    mut open_fn: impl FnMut(&'a CloudSyncFrame) -> Result<OpenShard<'a>, VaultError>,
) -> MaterializedGroupOutcome {
    let count_usize = usize::from(plan.shard_count);
    let mut rejected_object_ids = Vec::new();
    let mut valid_by_index: Vec<Vec<OpenShard<'a>>> =
        Vec::with_capacity(plan.candidates_by_index.len());

    for (index, bucket) in plan.candidates_by_index.into_iter().enumerate() {
        let mut valid_bucket = Vec::with_capacity(bucket.len());
        for meta in bucket {
            let Ok(shard) = open_fn(meta.frame) else {
                rejected_object_ids.push(meta.frame.id);
                continue;
            };
            if shard.kind != plan.kind
                || shard.group_id != plan.group_id
                || shard.shard_count != plan.shard_count
                || usize::from(shard.shard_index) != index
                || shard.slice.len() != meta.slice_len
                || !bool::from(shard.whole_sha384.ct_eq(&plan.whole_sha384))
            {
                rejected_object_ids.push(meta.frame.id);
                continue;
            }
            valid_bucket.push(shard);
        }
        valid_by_index.push(valid_bucket);
    }

    if valid_by_index.iter().any(Vec::is_empty) {
        let deferred_object_ids = valid_by_index
            .into_iter()
            .flat_map(|bucket| bucket.into_iter().map(|shard| shard.frame.id))
            .collect();
        return MaterializedGroupOutcome {
            group: None,
            rejected_object_ids,
            deferred_object_ids,
        };
    }

    if count_usize == 1 {
        let Some(bucket) = valid_by_index.into_iter().next() else {
            return MaterializedGroupOutcome {
                group: None,
                rejected_object_ids,
                deferred_object_ids: Vec::new(),
            };
        };
        let mut matched: Option<ReassembledGroup> = None;
        for shard in bucket {
            if shard.slice.len() > MAX_CHECKPOINT_BYTES {
                rejected_object_ids.push(shard.frame.id);
                continue;
            }
            let digest = Sha384::digest(shard.slice.as_slice());
            if bool::from(digest.as_slice().ct_eq(&plan.whole_sha384)) {
                if matched.is_none() {
                    matched = Some(ReassembledGroup {
                        kind: plan.kind,
                        group_id: plan.group_id,
                        object_ids: vec![shard.frame.id],
                        payload: shard.slice,
                    });
                } else {
                    rejected_object_ids.push(shard.frame.id);
                }
            } else {
                rejected_object_ids.push(shard.frame.id);
            }
        }
        return MaterializedGroupOutcome {
            group: matched,
            rejected_object_ids,
            deferred_object_ids: Vec::new(),
        };
    }

    let mut total_combinations = 1usize;
    let mut exhausted_search_space = true;
    for bucket in &valid_by_index {
        match total_combinations.checked_mul(bucket.len()) {
            Some(product) if product <= MAX_DUPLICATE_INDEX_COMBINATIONS => {
                total_combinations = product;
            }
            _ => {
                exhausted_search_space = false;
                break;
            }
        }
    }

    let mut cursor = vec![0usize; count_usize];
    let mut attempts = 0usize;
    while attempts < MAX_DUPLICATE_INDEX_COMBINATIONS {
        attempts += 1;
        let mut payload = Zeroizing::new(Vec::with_capacity(plan.total_bytes));
        let mut object_ids = Vec::with_capacity(count_usize);
        let mut length_valid = true;
        for (idx, bucket) in valid_by_index.iter().enumerate() {
            let choice = cursor.get(idx).copied().unwrap_or(0);
            let Some(shard) = bucket.get(choice) else {
                length_valid = false;
                break;
            };
            let Some(next_len) = payload.len().checked_add(shard.slice.len()) else {
                length_valid = false;
                break;
            };
            if next_len > MAX_CHECKPOINT_BYTES {
                length_valid = false;
                break;
            }
            payload.extend_from_slice(&shard.slice);
            object_ids.push(shard.frame.id);
        }
        if length_valid {
            let digest = Sha384::digest(payload.as_slice());
            if bool::from(digest.as_slice().ct_eq(&plan.whole_sha384)) {
                for (idx, bucket) in valid_by_index.into_iter().enumerate() {
                    let chosen = cursor.get(idx).copied().unwrap_or(0);
                    for (cand_idx, shard) in bucket.into_iter().enumerate() {
                        if cand_idx != chosen {
                            rejected_object_ids.push(shard.frame.id);
                        }
                    }
                }
                return MaterializedGroupOutcome {
                    group: Some(ReassembledGroup {
                        kind: plan.kind,
                        group_id: plan.group_id,
                        object_ids,
                        payload,
                    }),
                    rejected_object_ids,
                    deferred_object_ids: Vec::new(),
                };
            }
        }

        let mut advanced = false;
        for pos in (0..count_usize).rev() {
            let bucket_len = valid_by_index.get(pos).map_or(0, Vec::len);
            if let Some(slot) = cursor.get_mut(pos) {
                if *slot + 1 < bucket_len {
                    *slot += 1;
                    advanced = true;
                    break;
                }
                *slot = 0;
            }
        }
        if !advanced {
            break;
        }
    }

    if exhausted_search_space {
        rejected_object_ids.extend(
            valid_by_index
                .into_iter()
                .flat_map(|bucket| bucket.into_iter().map(|shard| shard.frame.id)),
        );
    }
    MaterializedGroupOutcome {
        group: None,
        rejected_object_ids,
        deferred_object_ids: Vec::new(),
    }
}

fn personal_object_in_memory_bytes(raw_bytes: usize, object: &PersonalSyncObject) -> usize {
    let (record_count, file_count) = match object {
        PersonalSyncObject::Delta { payload, .. } => (payload.records.len(), payload.files.len()),
        PersonalSyncObject::Checkpoint { payload, .. } => {
            (payload.records.len(), payload.files.len())
        }
    };
    let struct_bytes = record_count
        .saturating_mul(std::mem::size_of::<SyncRecord>())
        .saturating_add(file_count.saturating_mul(std::mem::size_of::<FileSyncManifest>()));
    raw_bytes.saturating_add(struct_bytes)
}

fn shared_object_in_memory_bytes(raw_bytes: usize, object: &SharedSyncObject) -> usize {
    let grant_bytes = object
        .bundle
        .recipient_grants
        .len()
        .saturating_mul(std::mem::size_of::<crate::pqc::SealedShareEnvelope>());
    raw_bytes
        .max(object.bundle.encrypted_items.ciphertext.len())
        .saturating_add(grant_bytes)
        .saturating_add(std::mem::size_of::<SharedSyncObject>())
}

fn decode_personal_group(
    channel: &SyncChannelSecrets,
    group: ReassembledGroup,
) -> Result<PersonalSyncObject, Vec<[u8; 16]>> {
    let kind = group.kind;
    let group_id = group.group_id;
    let object_ids = group.object_ids;
    let serialized = group.payload;
    match kind {
        0x02 => {
            if serialized.len() > MAX_DELTA_OP_BYTES {
                return Err(object_ids);
            }
            let Ok(payload) = serde_json::from_slice::<SyncDeltaPayload>(&serialized) else {
                return Err(object_ids);
            };
            if payload.op_id != group_id
                || payload.sync_epoch != channel.sync_epoch
                || payload.notices.len() > 16
                || payload.device_metadata.validate().is_err()
                || validate_records(
                    channel.object_bytes,
                    &payload.records,
                    &payload.files,
                    MAX_SYNC_RECORDS_PER_FRAME,
                )
                .is_err()
            {
                return Err(object_ids);
            }
            Ok(PersonalSyncObject::Delta {
                object_ids,
                payload,
            })
        }
        0x03 => {
            let Ok(payload) = serde_json::from_slice::<SyncCheckpointPayload>(&serialized) else {
                return Err(object_ids);
            };
            if payload.checkpoint_id != group_id
                || payload.sync_epoch != channel.sync_epoch
                || payload.superseded_group_ids.len() > MAX_APPLIED_OP_IDS
                || payload.notices.len() > 16
                || payload.device_metadata.validate().is_err()
                || validate_records(
                    channel.object_bytes,
                    &payload.records,
                    &payload.files,
                    MAX_CHECKPOINT_RECORDS,
                )
                .is_err()
            {
                return Err(object_ids);
            }
            Ok(PersonalSyncObject::Checkpoint {
                object_ids,
                payload,
            })
        }
        _ => Err(object_ids),
    }
}

fn decode_shared_group(
    folder_id: &Uuid,
    object_bytes: u32,
    group: ReassembledGroup,
) -> Result<SharedSyncObject, Vec<[u8; 16]>> {
    let kind = group.kind;
    let group_id = group.group_id;
    let object_ids = group.object_ids;
    let serialized = group.payload;
    if !matches!(kind, 0x05 | 0x06) || serialized.len() > MAX_CHECKPOINT_BYTES {
        return Err(object_ids);
    }
    let Ok(bundle) = serde_json::from_slice::<crate::sharing::SharedFolderSyncBundle>(&serialized)
    else {
        return Err(object_ids);
    };
    if bundle.version != crate::storage::FORMAT_VERSION
        || bundle.object_bytes != object_bytes
        || &bundle.folder_id != folder_id
        || bundle.key_epoch == 0
        || bundle.recipient_grants.len() > crate::sharing::MAX_FOLDER_MEMBERS + 1
    {
        return Err(object_ids);
    }
    Ok(SharedSyncObject {
        group_id,
        object_ids,
        checkpoint: kind == 0x06,
        bundle,
    })
}

/// Decrypts and reassembles personal delta (`0x02`) and checkpoint (`0x03`) groups with per-shard
/// and per-group fault isolation within [`MAX_BATCH_REASSEMBLED_BYTES`].
pub fn open_personal_objects_isolated(
    channel: &SyncChannelSecrets,
    frames: &[CloudSyncFrame],
) -> Result<PersonalBatchOpenOutput, VaultError> {
    open_personal_objects_isolated_with_budget(channel, frames, MAX_BATCH_REASSEMBLED_BYTES)
}

/// Decrypts and reassembles personal delta (`0x02`) and checkpoint (`0x03`) groups with per-shard
/// and per-group fault isolation, deferring additional complete groups once `max_batch_bytes` of
/// reassembled payloads have been admitted in this pass.
pub fn open_personal_objects_isolated_with_budget(
    channel: &SyncChannelSecrets,
    frames: &[CloudSyncFrame],
    max_batch_bytes: usize,
) -> Result<PersonalBatchOpenOutput, VaultError> {
    ensure_supported_object_bytes(channel.object_bytes)?;
    let effective_budget = max_batch_bytes.max(1);
    let mut shards = Vec::new();
    let mut rejected_object_ids = Vec::new();
    for frame in frames {
        match open_personal_shard_meta(channel, frame) {
            Ok(shard) => shards.push(shard),
            Err(_) => rejected_object_ids.push(frame.id),
        }
    }
    let mut planned = plan_isolated_groups(shards, effective_budget);
    rejected_object_ids.extend(planned.rejected_object_ids);
    let mut objects = Vec::new();
    let mut live_memory_bytes = 0usize;
    let mut budget_saturated = false;
    for plan in planned.admitted {
        if budget_saturated {
            let ids = plan.all_frame_ids();
            planned.deferred_object_ids.extend_from_slice(&ids);
            planned.budget_deferred_object_ids.extend(ids);
            continue;
        }
        let raw_bytes = plan.total_bytes;
        let outcome = materialize_admitted_group(plan, |frame| open_personal_shard(channel, frame));
        rejected_object_ids.extend(outcome.rejected_object_ids);
        planned
            .deferred_object_ids
            .extend(outcome.deferred_object_ids);
        let Some(group) = outcome.group else {
            continue;
        };
        match decode_personal_group(channel, group) {
            Ok(object) => {
                let footprint = personal_object_in_memory_bytes(raw_bytes, &object);
                if !objects.is_empty()
                    && live_memory_bytes.saturating_add(footprint) > effective_budget
                {
                    let ids = match &object {
                        PersonalSyncObject::Delta { object_ids, .. }
                        | PersonalSyncObject::Checkpoint { object_ids, .. } => object_ids.clone(),
                    };
                    drop(object);
                    planned.deferred_object_ids.extend_from_slice(&ids);
                    planned.budget_deferred_object_ids.extend(ids);
                    budget_saturated = true;
                    continue;
                }
                live_memory_bytes = live_memory_bytes.saturating_add(footprint);
                if live_memory_bytes >= effective_budget {
                    budget_saturated = true;
                }
                objects.push(object);
            }
            Err(failed_ids) => rejected_object_ids.extend(failed_ids),
        }
    }
    Ok(PersonalBatchOpenOutput {
        objects,
        rejected_object_ids,
        deferred_object_ids: planned.deferred_object_ids,
        budget_deferred_object_ids: planned.budget_deferred_object_ids,
    })
}

/// Decrypts and reassembles complete personal delta (`0x02`) and checkpoint (`0x03`) groups.
pub fn open_personal_objects(
    channel: &SyncChannelSecrets,
    frames: &[CloudSyncFrame],
) -> Result<Vec<PersonalSyncObject>, VaultError> {
    ensure_supported_object_bytes(channel.object_bytes)?;
    let mut shards = Vec::new();
    for frame in frames {
        shards.push(open_personal_shard(channel, frame)?);
    }
    let mut output = Vec::new();
    let mut live_memory_bytes = 0usize;
    for group in reassemble(shards)? {
        let kind = group.kind;
        let group_id = group.group_id;
        let object_ids = group.object_ids;
        let serialized = group.payload;
        let raw_len = serialized.len();
        let decoded = match kind {
            0x02 => {
                if raw_len > MAX_DELTA_OP_BYTES {
                    return Err(VaultError::AuthenticationFailed);
                }
                let payload: SyncDeltaPayload = serde_json::from_slice(&serialized)
                    .map_err(|_| VaultError::AuthenticationFailed)?;
                if payload.op_id != group_id
                    || payload.sync_epoch != channel.sync_epoch
                    || payload.notices.len() > 16
                {
                    return Err(VaultError::AuthenticationFailed);
                }
                payload.device_metadata.validate()?;
                validate_records(
                    channel.object_bytes,
                    &payload.records,
                    &payload.files,
                    MAX_SYNC_RECORDS_PER_FRAME,
                )?;
                PersonalSyncObject::Delta {
                    object_ids,
                    payload,
                }
            }
            0x03 => {
                let payload: SyncCheckpointPayload = serde_json::from_slice(&serialized)
                    .map_err(|_| VaultError::AuthenticationFailed)?;
                if payload.checkpoint_id != group_id
                    || payload.sync_epoch != channel.sync_epoch
                    || payload.superseded_group_ids.len() > MAX_APPLIED_OP_IDS
                    || payload.notices.len() > 16
                {
                    return Err(VaultError::AuthenticationFailed);
                }
                payload.device_metadata.validate()?;
                validate_records(
                    channel.object_bytes,
                    &payload.records,
                    &payload.files,
                    MAX_CHECKPOINT_RECORDS,
                )?;
                PersonalSyncObject::Checkpoint {
                    object_ids,
                    payload,
                }
            }
            _ => return Err(VaultError::AuthenticationFailed),
        };
        drop(serialized);
        let footprint = personal_object_in_memory_bytes(raw_len, &decoded);
        if !output.is_empty()
            && live_memory_bytes.saturating_add(footprint) > MAX_BATCH_REASSEMBLED_BYTES
        {
            return Err(VaultError::Crypto(
                "sync batch exceeds aggregate reassembly memory budget",
            ));
        }
        live_memory_bytes = live_memory_bytes.saturating_add(footprint);
        output.push(decoded);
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

/// Derives the per-channel `HMAC-SHA384` key used for content-addressed `0x04` slice IDs.
pub fn cas_id_key(channel: &SyncChannelSecrets) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    hkdf_sha384_32(
        channel.channel_root_secret.as_slice(),
        b"coyote:v1:cnsa2:sync-cas-id-salt",
        b"coyote:v1:cnsa2:sync-cas-id-key",
    )
}

/// Computes the 16-byte content-addressed filename ID for an attachment slice:
/// `HMAC-SHA384(cas_id_key, u32::le(object_bytes) || u32::le(raw_chunk.len()) || raw_chunk)[..16]`.
pub fn cas_blob_id(
    channel: &SyncChannelSecrets,
    object_bytes: u32,
    raw_chunk: &[u8],
) -> Result<[u8; 16], VaultError> {
    ensure_supported_object_bytes(object_bytes)?;
    if raw_chunk.is_empty() || raw_chunk.len() > max_cas_chunk_bytes(object_bytes) {
        return Err(VaultError::Serialization);
    }
    let key = cas_id_key(channel)?;
    let size_bytes = object_bytes.to_le_bytes();
    let length = u32::try_from(raw_chunk.len())
        .map_err(|_| VaultError::Serialization)?
        .to_le_bytes();
    let tag = hmac384(&key, &[&size_bytes, &length, raw_chunk])?;
    let mut id = [0u8; 16];
    if let Some(prefix) = tag.get(..16) {
        id.copy_from_slice(prefix);
    }
    Ok(id)
}

/// Computes a 32-byte whole-file `HMAC-SHA384` over reassembled attachment bytes.
pub fn cas_file_hmac(channel: &SyncChannelSecrets, bytes: &[u8]) -> Result<[u8; 32], VaultError> {
    let key = cas_id_key(channel)?;
    let tag = hmac384(&key, &[b"coyote:v1:cnsa2:sync-cas-file", bytes])?;
    let mut output = [0u8; 32];
    if let Some(prefix) = tag.get(..32) {
        output.copy_from_slice(prefix);
    }
    Ok(output)
}

/// Verifies `manifest.file_hmac` in constant time over reassembled file bytes.
pub fn verify_cas_file_hmac(
    channel: &SyncChannelSecrets,
    manifest: &FileSyncManifest,
    bytes: &[u8],
) -> Result<(), VaultError> {
    manifest.validate_for_object_bytes(channel.object_bytes)?;
    if manifest.total_size as usize != bytes.len() {
        return Err(VaultError::AuthenticationFailed);
    }
    let expected = cas_file_hmac(channel, bytes).map_err(|_| VaultError::AuthenticationFailed)?;
    if !bool::from(expected.ct_eq(&manifest.file_hmac)) {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(())
}

/// Seals a single attachment chunk (`1..=524_191` bytes in `v1`) into a `512 KiB` `0x04` CAS object
/// with 32 CSPRNG bytes in `32..64` (no scan locator).
pub fn seal_cas_blob(
    channel: &SyncChannelSecrets,
    raw_chunk: &[u8],
) -> Result<SealedCasBlob, VaultError> {
    ensure_supported_object_bytes(channel.object_bytes)?;
    let blob_id = cas_blob_id(channel, channel.object_bytes, raw_chunk)?;
    let inner_len = sync_inner_bytes(channel.object_bytes);
    let mut inner = Zeroizing::new(vec![0u8; inner_len]);
    let length = u32::try_from(raw_chunk.len()).map_err(|_| VaultError::Serialization)?;
    let end = raw_chunk
        .len()
        .checked_add(5)
        .ok_or(VaultError::Serialization)?;
    if let Some(kind) = inner.first_mut() {
        *kind = 0x04;
    }
    if let Some(value) = inner.get_mut(1..5) {
        value.copy_from_slice(&length.to_le_bytes());
    }
    if let Some(value) = inner.get_mut(5..end) {
        value.copy_from_slice(raw_chunk);
    }
    if let Some(padding) = inner.get_mut(end..) {
        getrandom::fill(padding).map_err(|_| VaultError::Rng)?;
    }
    let mut salt = [0u8; 32];
    let mut locator = [0u8; 32];
    getrandom::fill(&mut salt).map_err(|_| VaultError::Rng)?;
    getrandom::fill(&mut locator).map_err(|_| VaultError::Rng)?;
    let size_bytes = channel.object_bytes.to_le_bytes();
    let mut info = Vec::new();
    append_parts(&mut info, &[CAS_BODY_INFO, &blob_id, &size_bytes]);
    let frame = seal_body(
        BodyContext {
            parent_key: &channel.channel_root_secret,
            info: &info,
            aad_prefix: CAS_BODY_AAD,
            aad_context: &[&blob_id],
            object_id: &blob_id,
            object_bytes: channel.object_bytes,
        },
        &salt,
        &locator,
        &inner,
    )?;
    Ok(SealedCasBlob { blob_id, frame })
}

/// Opens and authenticates a `0x04` CAS attachment slice and verifies its content-addressed ID.
pub fn open_cas_blob(
    channel: &SyncChannelSecrets,
    expected_blob_id: &[u8; 16],
    frame: &CloudSyncFrame,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    ensure_supported_object_bytes(channel.object_bytes)?;
    if frame.id != *expected_blob_id {
        return Err(VaultError::AuthenticationFailed);
    }
    let parts = split_object_for_bytes(frame, channel.object_bytes)?;
    let size_bytes = channel.object_bytes.to_le_bytes();
    let mut info = Vec::new();
    append_parts(&mut info, &[CAS_BODY_INFO, expected_blob_id, &size_bytes]);
    let inner = open_body(
        BodyContext {
            parent_key: &channel.channel_root_secret,
            info: &info,
            aad_prefix: CAS_BODY_AAD,
            aad_context: &[expected_blob_id],
            object_id: &frame.id,
            object_bytes: channel.object_bytes,
        },
        &parts,
    )?;
    if inner.first() != Some(&0x04) {
        return Err(VaultError::AuthenticationFailed);
    }
    let length = u32::from_le_bytes(bytes_to_array::<4>(
        inner.get(1..5).ok_or(VaultError::AuthenticationFailed)?,
    )?) as usize;
    let end = length
        .checked_add(5)
        .ok_or(VaultError::AuthenticationFailed)?;
    let chunk_cap = max_cas_chunk_bytes(channel.object_bytes);
    if length == 0 || length > chunk_cap || end > inner.len() {
        return Err(VaultError::AuthenticationFailed);
    }
    let raw = Zeroizing::new(
        inner
            .get(5..end)
            .ok_or(VaultError::AuthenticationFailed)?
            .to_vec(),
    );
    let actual = cas_blob_id(channel, channel.object_bytes, &raw)
        .map_err(|_| VaultError::AuthenticationFailed)?;
    if !bool::from(actual.ct_eq(expected_blob_id)) {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(raw)
}

/// Splits `bytes` into `max_cas_chunk_bytes(channel.object_bytes)` slices and seals each slice.
pub fn seal_cas_chunks(
    channel: &SyncChannelSecrets,
    bytes: &[u8],
) -> Result<Vec<SealedCasBlob>, VaultError> {
    ensure_supported_object_bytes(channel.object_bytes)?;
    if bytes.len() > crate::files::MAX_FILE_BYTES {
        return Err(VaultError::Serialization);
    }
    let chunk_cap = max_cas_chunk_bytes(channel.object_bytes);
    bytes
        .chunks(chunk_cap)
        .map(|chunk| seal_cas_blob(channel, chunk))
        .collect()
}

/// Derives the shared-folder outer-frame discovery key bound to `folder_id` and `object_bytes`.
pub fn shared_channel_discovery_key(
    folder_id: &Uuid,
    epoch_one_anchor: &[u8; 48],
    object_bytes: u32,
) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    if !is_valid_object_bytes_shape(object_bytes) {
        return Err(VaultError::Serialization);
    }
    let size_bytes = object_bytes.to_le_bytes();
    let mut info = Vec::new();
    append_parts(
        &mut info,
        &[
            b"coyote:v1:cnsa2:sync-shared-discovery:",
            folder_id.as_bytes(),
            &size_bytes,
        ],
    );
    hkdf_sha384_32(
        epoch_one_anchor,
        b"coyote:v1:cnsa2:sync-shared-discovery-salt",
        &info,
    )
}

/// Seals a [`crate::sharing::SharedFolderSyncBundle`] into sharded `0x05` / `0x06` pool objects.
pub fn seal_shared_folder_objects(
    discovery_key: &[u8; 32],
    group_id: &[u8; 16],
    bundle: &crate::sharing::SharedFolderSyncBundle,
    checkpoint: bool,
) -> Result<Vec<CloudSyncFrame>, VaultError> {
    ensure_supported_object_bytes(bundle.object_bytes)?;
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
    let inner_len = sync_inner_bytes(bundle.object_bytes);
    let slice_cap = max_shard_slice_bytes(bundle.object_bytes);
    let count = serialized.len().div_ceil(slice_cap);
    let shard_count = u16::try_from(count).map_err(|_| VaultError::Serialization)?;
    if shard_count > MAX_SYNC_SHARDS {
        return Err(VaultError::Serialization);
    }
    let digest = Sha384::digest(serialized.as_slice());
    let size_bytes = bundle.object_bytes.to_le_bytes();
    let mut frames = Vec::with_capacity(count);
    for (index, slice) in serialized.chunks(slice_cap).enumerate() {
        let shard_index = u16::try_from(index).map_err(|_| VaultError::Serialization)?;
        let object_id = random_object_id()?;
        let mut salt = [0u8; 32];
        getrandom::fill(&mut salt).map_err(|_| VaultError::Rng)?;
        let descriptor = descriptor_bytes(kind, shard_index, shard_count);
        let (locator_info, locator_aad) =
            shared_locator_parts(&bundle.folder_id, &object_id, &salt, bundle.object_bytes);
        let locator = locator_seal(
            discovery_key,
            &salt,
            &locator_info,
            &locator_aad,
            &descriptor,
        )?;
        let mut inner = Zeroizing::new(vec![0u8; inner_len]);
        fill_shard_inner(
            &mut inner,
            bundle.object_bytes,
            ShardHeader {
                kind,
                group_id,
                shard_index,
                shard_count,
            },
            slice,
            &digest,
        )?;
        let mut body_info = Vec::new();
        append_parts(
            &mut body_info,
            &[
                SHARED_BODY_INFO,
                bundle.folder_id.as_bytes(),
                &object_id,
                &size_bytes,
            ],
        );
        frames.push(seal_body(
            BodyContext {
                parent_key: discovery_key,
                info: &body_info,
                aad_prefix: SHARED_BODY_AAD,
                aad_context: &[bundle.folder_id.as_bytes()],
                object_id: &object_id,
                object_bytes: bundle.object_bytes,
            },
            &salt,
            &locator,
            &inner,
        )?);
    }
    Ok(frames)
}

/// Opens and reassembles sharded `0x05` / `0x06` shared-folder objects with per-shard and
/// per-group fault isolation within [`MAX_BATCH_REASSEMBLED_BYTES`].
pub fn open_shared_folder_objects_isolated(
    discovery_key: &[u8; 32],
    folder_id: &Uuid,
    object_bytes: u32,
    frames: &[CloudSyncFrame],
) -> Result<SharedBatchOpenOutput, VaultError> {
    open_shared_folder_objects_isolated_with_budget(
        discovery_key,
        folder_id,
        object_bytes,
        frames,
        MAX_BATCH_REASSEMBLED_BYTES,
    )
}

/// Opens and reassembles sharded `0x05` / `0x06` shared-folder objects with per-shard and
/// per-group fault isolation, deferring additional complete groups once `max_batch_bytes` of
/// reassembled payloads have been admitted in this pass.
pub fn open_shared_folder_objects_isolated_with_budget(
    discovery_key: &[u8; 32],
    folder_id: &Uuid,
    object_bytes: u32,
    frames: &[CloudSyncFrame],
    max_batch_bytes: usize,
) -> Result<SharedBatchOpenOutput, VaultError> {
    ensure_supported_object_bytes(object_bytes)?;
    let effective_budget = max_batch_bytes.max(1);
    let mut shards = Vec::new();
    let mut rejected_object_ids = Vec::new();
    for frame in frames {
        match open_shared_shard_meta(discovery_key, folder_id, object_bytes, frame) {
            Ok(shard) => shards.push(shard),
            Err(_) => rejected_object_ids.push(frame.id),
        }
    }
    let mut planned = plan_isolated_groups(shards, effective_budget);
    rejected_object_ids.extend(planned.rejected_object_ids);
    let mut objects = Vec::new();
    let mut live_memory_bytes = 0usize;
    let mut budget_saturated = false;
    for plan in planned.admitted {
        if budget_saturated {
            let ids = plan.all_frame_ids();
            planned.deferred_object_ids.extend_from_slice(&ids);
            planned.budget_deferred_object_ids.extend(ids);
            continue;
        }
        let raw_bytes = plan.total_bytes;
        let outcome = materialize_admitted_group(plan, |frame| {
            open_shared_shard(discovery_key, folder_id, object_bytes, frame)
        });
        rejected_object_ids.extend(outcome.rejected_object_ids);
        planned
            .deferred_object_ids
            .extend(outcome.deferred_object_ids);
        let Some(group) = outcome.group else {
            continue;
        };
        match decode_shared_group(folder_id, object_bytes, group) {
            Ok(object) => {
                let footprint = shared_object_in_memory_bytes(raw_bytes, &object);
                if !objects.is_empty()
                    && live_memory_bytes.saturating_add(footprint) > effective_budget
                {
                    let ids = object.object_ids.clone();
                    drop(object);
                    planned.deferred_object_ids.extend_from_slice(&ids);
                    planned.budget_deferred_object_ids.extend(ids);
                    budget_saturated = true;
                    continue;
                }
                live_memory_bytes = live_memory_bytes.saturating_add(footprint);
                if live_memory_bytes >= effective_budget {
                    budget_saturated = true;
                }
                objects.push(object);
            }
            Err(failed_ids) => rejected_object_ids.extend(failed_ids),
        }
    }
    Ok(SharedBatchOpenOutput {
        objects,
        rejected_object_ids,
        deferred_object_ids: planned.deferred_object_ids,
        budget_deferred_object_ids: planned.budget_deferred_object_ids,
    })
}

/// Opens and reassembles sharded `0x05` / `0x06` shared-folder objects for `object_bytes`.
pub fn open_shared_folder_objects(
    discovery_key: &[u8; 32],
    folder_id: &Uuid,
    object_bytes: u32,
    frames: &[CloudSyncFrame],
) -> Result<Vec<SharedSyncObject>, VaultError> {
    ensure_supported_object_bytes(object_bytes)?;
    let mut shards = Vec::new();
    for frame in frames {
        shards.push(open_shared_shard(
            discovery_key,
            folder_id,
            object_bytes,
            frame,
        )?);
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
            || bundle.object_bytes != object_bytes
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{crypto::XChaChaEnvelope, sharing::SharedFolderSyncBundle};

    fn forge_shared_shard(
        discovery_key: &[u8; 32],
        folder_id: &Uuid,
        group_id: &[u8; 16],
        shard_index: u16,
        shard_count: u16,
        whole_sha384: &[u8; 48],
        slice: &[u8],
    ) -> Result<CloudSyncFrame, VaultError> {
        let object_id = random_object_id()?;
        let mut salt = [0u8; 32];
        getrandom::fill(&mut salt).map_err(|_| VaultError::Rng)?;
        let descriptor = descriptor_bytes(0x06, shard_index, shard_count);
        let (locator_info, locator_aad) =
            shared_locator_parts(folder_id, &object_id, &salt, SYNC_OBJECT_BYTES_V1);
        let locator = locator_seal(
            discovery_key,
            &salt,
            &locator_info,
            &locator_aad,
            &descriptor,
        )?;
        let mut inner = Zeroizing::new(vec![0u8; sync_inner_bytes(SYNC_OBJECT_BYTES_V1)]);
        fill_shard_inner(
            &mut inner,
            SYNC_OBJECT_BYTES_V1,
            ShardHeader {
                kind: 0x06,
                group_id,
                shard_index,
                shard_count,
            },
            slice,
            whole_sha384,
        )?;
        let size_bytes = SYNC_OBJECT_BYTES_V1.to_le_bytes();
        let mut body_info = Vec::new();
        append_parts(
            &mut body_info,
            &[
                SHARED_BODY_INFO,
                folder_id.as_bytes(),
                &object_id,
                &size_bytes,
            ],
        );
        seal_body(
            BodyContext {
                parent_key: discovery_key,
                info: &body_info,
                aad_prefix: SHARED_BODY_AAD,
                aad_context: &[folder_id.as_bytes()],
                object_id: &object_id,
                object_bytes: SYNC_OBJECT_BYTES_V1,
            },
            &salt,
            &locator,
            &inner,
        )
    }

    #[test]
    fn isolated_shared_revocation_checkpoint_survives_forged_group_id_and_duplicate_shard_index()
    -> Result<(), VaultError> {
        let folder_id = Uuid::from_u128(0x0195_1234_5678_7000_8000_0000_0000_0042);
        let discovery_key = [0x5Au8; 32];
        let group_id = [0xC6u8; 16];
        let valid_bundle = SharedFolderSyncBundle {
            version: crate::storage::FORMAT_VERSION,
            object_bytes: SYNC_OBJECT_BYTES_V1,
            folder_id,
            key_epoch: 2,
            fek_commitment: [0x33u8; 32],
            recipient_grants: Vec::new(),
            encrypted_items: XChaChaEnvelope {
                nonce: [0x11u8; 24],
                ciphertext: vec![0x22u8; 32],
            },
        };
        let serialized =
            serde_json::to_vec(&valid_bundle).map_err(|_| VaultError::Serialization)?;
        let mut legit_sha384 = [0u8; 48];
        legit_sha384.copy_from_slice(&Sha384::digest(&serialized));

        let legit_frames =
            seal_shared_folder_objects(&discovery_key, &group_id, &valid_bundle, true)?;
        let legit_frame = legit_frames
            .first()
            .cloned()
            .ok_or(VaultError::Crypto("missing sealed shared checkpoint shard"))?;

        // Forged shard A: colliding `(0x06, group_id)` with altered `(shard_count = 2, whole_sha384)`.
        let forged_altered_header = forge_shared_shard(
            &discovery_key,
            &folder_id,
            &group_id,
            0,
            2,
            &[0x99u8; 48],
            b"{\"forged\":\"incomplete-bucket\"}",
        )?;
        // Forged shard B: colliding `(0x06, group_id, shard_count = 1, shard_index = 0, whole_sha384)`
        // with corrupted slice bytes so `whole_sha384` fails on this candidate while succeeding on `legit_frame`.
        let forged_duplicate_index = forge_shared_shard(
            &discovery_key,
            &folder_id,
            &group_id,
            0,
            1,
            &legit_sha384,
            b"{\"forged\":\"duplicate-index-corrupt-slice\"}",
        )?;

        let frames = vec![
            forged_altered_header.clone(),
            forged_duplicate_index.clone(),
            legit_frame.clone(),
        ];
        let output = open_shared_folder_objects_isolated_with_budget(
            &discovery_key,
            &folder_id,
            SYNC_OBJECT_BYTES_V1,
            &frames,
            MAX_BATCH_REASSEMBLED_BYTES,
        )?;
        if output.objects.len() != 1
            || output.objects.first().map(|o| o.bundle.key_epoch) != Some(2)
            || !output.objects.first().is_some_and(|o| o.checkpoint)
        {
            return Err(VaultError::Crypto(
                "authentic 0x06 revocation checkpoint was suppressed by forged shards",
            ));
        }
        if output.rejected_object_ids != vec![forged_duplicate_index.id] {
            return Err(VaultError::Crypto(
                "expected only forged duplicate-index shard in rejected_object_ids",
            ));
        }
        if output.deferred_object_ids != vec![forged_altered_header.id] {
            return Err(VaultError::Crypto(
                "expected incomplete altered-header bucket in deferred_object_ids",
            ));
        }
        if output.rejected_object_ids.contains(&legit_frame.id) {
            return Err(VaultError::Crypto(
                "authentic checkpoint shard must never be rejected",
            ));
        }
        Ok(())
    }

    #[test]
    fn personal_isolated_budget_defers_deltas_behind_deferred_checkpoint() -> Result<(), VaultError>
    {
        let channel = SyncChannelSecrets::from_recovery_seed(&[0x77u8; 32])?;
        let device_metadata = SyncDeviceMetadata::default();
        let cp1 = SyncCheckpointPayload {
            checkpoint_id: [0x11u8; 16],
            sync_epoch: 1,
            covered_up_to_hlc: HlcTimestamp::default(),
            superseded_group_ids: Vec::new(),
            records: Vec::new(),
            files: Vec::new(),
            notices: Vec::new(),
            device_metadata,
        };
        let cp2 = SyncCheckpointPayload {
            checkpoint_id: [0x22u8; 16],
            sync_epoch: 1,
            covered_up_to_hlc: HlcTimestamp::default(),
            superseded_group_ids: Vec::new(),
            records: Vec::new(),
            files: Vec::new(),
            notices: Vec::new(),
            device_metadata,
        };
        let delta = SyncDeltaPayload {
            op_id: [0x33u8; 16],
            sync_epoch: 1,
            emitted_hlc: HlcTimestamp::default(),
            records: Vec::new(),
            files: Vec::new(),
            notices: Vec::new(),
            device_metadata,
        };

        let mut frames = Vec::new();
        let cp1_frames = seal_checkpoint(&channel, &cp1)?;
        let cp2_frames = seal_checkpoint(&channel, &cp2)?;
        let delta_frames = seal_delta_op(&channel, &delta)?;
        let cp2_id = cp2_frames
            .first()
            .map(|f| f.id)
            .ok_or(VaultError::Crypto("missing cp2 frame"))?;
        let delta_id = delta_frames
            .first()
            .map(|f| f.id)
            .ok_or(VaultError::Crypto("missing delta frame"))?;
        frames.extend(cp1_frames);
        frames.extend(cp2_frames);
        frames.extend(delta_frames);

        // `max_reassembled_bytes = 1` admits the first `0x03` checkpoint (`!objects.is_empty()`
        // guarantees forward progress), budget-defers `cp2`, and MUST also budget-defer `delta`
        // rather than letting a `0x02` delta jump ahead of a deferred `0x03` checkpoint.
        let output = open_personal_objects_isolated_with_budget(&channel, &frames, 1)?;
        if output.objects.len() != 1 {
            return Err(VaultError::Crypto(
                "expected exactly one admitted checkpoint under 1-byte budget",
            ));
        }
        if !output.budget_deferred_object_ids.contains(&cp2_id)
            || !output.budget_deferred_object_ids.contains(&delta_id)
        {
            return Err(VaultError::Crypto(
                "expected both second checkpoint and trailing delta in budget_deferred_object_ids",
            ));
        }
        Ok(())
    }
}
