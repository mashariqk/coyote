// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Uniform `512 KiB` (`524,288`-byte) magic-free blind sync object pool (`BlindSyncPool`).
//!
//! Every file inside `<data_dir>/<blind_channel_id>/` has the exact byte length `object_bytes`
//! (`524,288` bytes in `v1`), zero plaintext headers or magic bytes, and fresh single-use
//! `HKDF-SHA384` `AES-256-GCM` subkeys prefixed with `coyote:v1:cnsa2:`:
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
//! - `0x07`: Trusted Contact Emergency Capsule (`[0x07][u32 body_len][EmergencyCapsuleBody JSON][pad]`, keyed under `locator_key`)
//! - Decoy chaff objects: `524,288` uniform CSPRNG bytes (`Quantum: 8`, minimum `3` decoys).
//!
//! # Security & Trust-Boundary Invariants
//!
//! - **Headless & Indistinguishable Framing:** Pure-Rust framing with zero filesystem/network I/O;
//!   every structured `.bin` frame is indistinguishable in size and byte distribution from CSPRNG
//!   decoy chaff to an untrusted cloud sync provider without the channel secrets.
//! - **Two-Layer Password Binding:** Paper `CYQ1` kits carry only `recovery_seed[32]`; Master
//!   Password verification lives inside `sealed_capsule_box` (`Argon2id` keyed with `sync_root_key`),
//!   allowing background compaction to re-wrap outer `0x01` frames without password prompts.
//! - **Fault-Isolated Reassembly & Forward-Compatibility Hooks:** Multi-shard reassembly isolates
//!   buckets by `(Reverse(kind), group_id, shard_count, whole_sha384)` under [`MAX_BATCH_REASSEMBLED_BYTES`],
//!   and binds `u32::le(object_bytes)` into channel IDs, HKDF `info`, AEAD AAD, and CAS IDs so larger
//!   future block sizes surface [`VaultError::UpdateRequired`] cleanly.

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
///
/// # Arguments
/// * `object_bytes` - Total outer blind sync object byte length (`524,288` in `v1`).
///
/// # Returns
/// Decrypted inner payload capacity (`object_bytes.saturating_sub(92)`), saturating at `0`.
pub const fn sync_inner_bytes(object_bytes: u32) -> usize {
    (object_bytes as usize).saturating_sub(SYNC_FRAME_OVERHEAD_BYTES)
}

/// Computes the maximum raw attachment chunk bytes per `0x04` CAS object (`524,191` for `512 KiB`).
/// Saturates at `0` for invalid sizes (see [`sync_inner_bytes`]).
///
/// # Arguments
/// * `object_bytes` - Total outer blind sync object byte length.
///
/// # Returns
/// Maximum raw attachment slice size (`sync_inner_bytes(object_bytes).saturating_sub(5)`).
pub const fn max_cas_chunk_bytes(object_bytes: u32) -> usize {
    sync_inner_bytes(object_bytes).saturating_sub(5)
}

/// Computes the maximum serialized JSON slice bytes per sharded `0x02`/`0x03`/`0x05`/`0x06` object (`524,123` for `512 KiB`).
/// Saturates at `0` for invalid sizes (see [`sync_inner_bytes`]).
///
/// # Arguments
/// * `object_bytes` - Total outer blind sync object byte length.
///
/// # Returns
/// Maximum per-shard JSON slice length (`sync_inner_bytes(object_bytes).saturating_sub(73)`).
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
/// Maximum serialized checkpoint or shared-folder bundle payload size (`384 MiB`).
pub const MAX_CHECKPOINT_BYTES: usize = 384 * 1024 * 1024;
/// Aggregate decoded payload byte budget retained across reassembled groups in a single batch (`448 MiB`).
pub const MAX_BATCH_REASSEMBLED_BYTES: usize = 448 * 1024 * 1024;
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
/// Blind-pool inner & locator discriminator byte (`0x07`) for Trusted Contact Emergency Capsules.
pub use crate::emergency::SYNC_KIND_EMERGENCY_CAPSULE;
pub(crate) const LOCATOR_PLAINTEXT_BYTES: usize = 16;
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
///
/// # Arguments
/// * `object_bytes` - Candidate blind sync object frame length in bytes.
///
/// # Returns
/// `true` if `object_bytes` is a power of two between `524,288` (`512 KiB`) and `67,108,864` (`64 MiB`); `false` otherwise.
pub const fn is_valid_object_bytes_shape(object_bytes: u32) -> bool {
    object_bytes >= SYNC_OBJECT_BYTES_V1
        && object_bytes <= MAX_REASONABLE_OBJECT_BYTES
        && object_bytes.is_power_of_two()
}

/// Verifies `object_bytes` is supported by this Coyote release, returning
/// [`VaultError::UpdateRequired`] for valid larger future block sizes and
/// [`VaultError::AuthenticationFailed`] for malformed sizes.
///
/// # Arguments
/// * `object_bytes` - Uniform blind sync object frame size to check against [`SUPPORTED_OBJECT_BYTES`].
///
/// # Returns
/// `Ok(())` when `object_bytes` is supported in this release (`524,288`),
/// [`VaultError::UpdateRequired`] for valid larger power-of-two sizes, or
/// [`VaultError::AuthenticationFailed`] when [`is_valid_object_bytes_shape`] fails.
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
    /// Advertises [`MAX_SUPPORTED_OBJECT_BYTES`] (`512 KiB` in `v1`) as this device's maximum frame capability.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// Default [`SyncDeviceMetadata`] for the current Coyote release.
    fn default() -> Self {
        Self {
            max_supported_object_bytes: MAX_SUPPORTED_OBJECT_BYTES,
        }
    }
}

impl SyncDeviceMetadata {
    /// Validates structural bounds on the sender's advertised `max_supported_object_bytes`.
    ///
    /// # Arguments
    /// * `self` - Sender capability metadata decoded from a sync payload.
    ///
    /// # Returns
    /// `Ok(())` if `max_supported_object_bytes` passes [`is_valid_object_bytes_shape`], or
    /// [`VaultError::AuthenticationFailed`] otherwise.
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
    ///
    /// # Arguments
    /// * `self` - Control notice variant decoded from an authenticated sync payload.
    ///
    /// # Returns
    /// `Ok(())` when `cutover_epoch > 0` and `next_object_bytes` is supported in this release,
    /// [`VaultError::UpdateRequired`] for valid larger future frame sizes, or
    /// [`VaultError::AuthenticationFailed`] if `cutover_epoch == 0` or `next_object_bytes` is malformed.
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

pub(crate) mod zeroizing_array32 {
    use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
    use serde::{Deserializer, Serializer};
    use zeroize::Zeroizing;

    /// Serializes a 32-byte zeroizing key array as unpadded standard Base64 text.
    ///
    /// # Arguments
    /// * `value` - Zeroizing 32-byte secret key to encode.
    /// * `serializer` - Serde [`Serializer`] destination.
    ///
    /// # Returns
    /// Serialized Base64 string token or `S::Error`.
    pub fn serialize<S>(value: &Zeroizing<[u8; 32]>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&STANDARD_NO_PAD.encode(value.as_slice()))
    }

    /// Deserializes a length-bounded Base64 string (`32` decoded bytes) into `Zeroizing<[u8; 32]>`.
    ///
    /// # Arguments
    /// * `deserializer` - Serde [`Deserializer`] source.
    ///
    /// # Returns
    /// Decoded `Zeroizing<[u8; 32]>`, or `D::Error` if Base64 syntax or decoded length (`!= 32`) is invalid.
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

pub(crate) const MAX_SEALED_CAPSULE_BOX_BYTES: usize = 4_096;

pub(crate) mod zeroizing_object_bytes {
    use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
    use serde::{Deserializer, Serializer};
    use zeroize::Zeroizing;

    /// Serializes a zeroizing byte vector as unpadded standard Base64 text.
    ///
    /// # Arguments
    /// * `value` - `Zeroizing<Vec<u8>>` buffer (such as a `512 KiB` staged Setup Capsule) to encode.
    /// * `serializer` - Serde [`Serializer`] destination.
    ///
    /// # Returns
    /// Serialized Base64 string token or `S::Error`.
    pub fn serialize<S>(value: &Zeroizing<Vec<u8>>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        if value.len() != super::SYNC_OBJECT_BYTES {
            return Err(serde::ser::Error::custom("invalid pending capsule length"));
        }
        serializer.serialize_str(&STANDARD_NO_PAD.encode(value.as_slice()))
    }

    /// Deserializes a Base64-encoded pending Setup Capsule verifying exact `SYNC_OBJECT_BYTES` (`512 KiB`) length.
    ///
    /// # Arguments
    /// * `deserializer` - Serde [`Deserializer`] source.
    ///
    /// # Returns
    /// `Zeroizing<Vec<u8>>` of exact length `SYNC_OBJECT_BYTES`, or `D::Error` on Base64/length mismatch.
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
    /// Resolves `(m_cost_kib, t_cost, p_cost)` Argon2id parameters for this Setup Capsule profile.
    ///
    /// # Arguments
    /// * `self` - Selected [`BootstrapKdfProfile`] (`Production` or `Testing`).
    ///
    /// # Returns
    /// Tuple `(m_cost_kib, t_cost, p_cost)` (`(262_144, 3, 4)` in production or `(19_456, 1, 1)` in testing).
    fn costs(self) -> (u32, u32, u32) {
        match self {
            Self::Production => (BOOTSTRAP_M_COST_KIB, BOOTSTRAP_T_COST, BOOTSTRAP_P_COST),
            Self::Testing => (crate::crypto::MIN_TEST_M_COST_KIB, 1, 1),
        }
    }
}

mod zeroizing_bytes {
    use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
    use serde::{Deserializer, Serializer};
    use zeroize::Zeroizing;

    /// Serializes a bounded (`1..=4,096` bytes) `sealed_capsule_box` byte buffer as unpadded Base64 text.
    ///
    /// # Arguments
    /// * `value` - `Zeroizing<Vec<u8>>` containing the sealed inner capsule box.
    /// * `serializer` - Serde [`Serializer`] destination.
    ///
    /// # Returns
    /// Serialized Base64 string token or `S::Error` if empty or exceeding `MAX_SEALED_CAPSULE_BOX_BYTES`.
    pub fn serialize<S>(value: &Zeroizing<Vec<u8>>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        if value.is_empty() || value.len() > super::MAX_SEALED_CAPSULE_BOX_BYTES {
            return Err(serde::ser::Error::custom(
                "invalid sealed capsule box length",
            ));
        }
        serializer.serialize_str(&STANDARD_NO_PAD.encode(value.as_slice()))
    }

    /// Deserializes a bounded (`1..=4,096` bytes) Base64 string into a `Zeroizing<Vec<u8>>` `sealed_capsule_box`.
    ///
    /// # Arguments
    /// * `deserializer` - Serde [`Deserializer`] source.
    ///
    /// # Returns
    /// Decoded `Zeroizing<Vec<u8>>`, or `D::Error` if empty, exceeding 4,096 decoded bytes, or malformed Base64.
    pub fn deserialize<'de, D>(deserializer: D) -> Result<Zeroizing<Vec<u8>>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let encoded = crate::pqc::deserialize_bounded_base64_str(
            deserializer,
            super::MAX_SEALED_CAPSULE_BOX_BYTES,
        )?;
        let decoded =
            crate::pqc::decode_base64_bounded(&encoded, super::MAX_SEALED_CAPSULE_BOX_BYTES)
                .map_err(|_| serde::de::Error::custom("invalid sealed capsule box"))?;
        if decoded.is_empty() {
            return Err(serde::de::Error::custom("empty sealed capsule box"));
        }
        Ok(decoded)
    }
}

mod hybrid_seed_base64 {
    use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
    use serde::{Deserializer, Serializer};

    /// Serializes a 96-byte hybrid post-quantum identity seed (`X25519 + ML-KEM-1024`) as unpadded Base64.
    ///
    /// # Arguments
    /// * `value` - 96-byte hybrid identity seed array.
    /// * `serializer` - Serde [`Serializer`] destination.
    ///
    /// # Returns
    /// Serialized Base64 string token or `S::Error`.
    pub fn serialize<S>(value: &[u8; 96], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&STANDARD_NO_PAD.encode(value))
    }

    /// Deserializes a bounded Base64 string (`96` decoded bytes) into a `[u8; 96]` hybrid identity seed.
    ///
    /// # Arguments
    /// * `deserializer` - Serde [`Deserializer`] source.
    ///
    /// # Returns
    /// `[u8; 96]` hybrid identity seed, or `D::Error` if Base64 syntax or decoded length (`!= 96`) fails.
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
    /// Formats [`SyncChannelSecrets`] while redacting `sync_root_key`, `channel_root_secret`, and `epoch_key`.
    ///
    /// # Arguments
    /// * `formatter` - Destination [`std::fmt::Formatter`] receiving the redacted debug struct.
    ///
    /// # Returns
    /// [`std::fmt::Result`] indicating whether formatting succeeded.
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
    ///
    /// # Arguments
    /// * `recovery_seed` - Non-zero 32-byte `CYQ1` recovery seed from which `sync_root_key` is derived.
    ///
    /// # Returns
    /// Fresh [`SyncChannelSecrets`] at `sync_epoch = 1` and `object_bytes = SYNC_OBJECT_BYTES_V1`, or
    /// [`VaultError`] if `recovery_seed` is all-zero or CSPRNG/HKDF fails.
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
    ///
    /// # Arguments
    /// * `self` - Active channel secrets supplying `sync_root_key` and `object_bytes`.
    ///
    /// # Returns
    /// 32-byte blind channel ID array, or [`VaultError`] if `object_bytes` is invalid or HKDF fails.
    pub fn blind_channel_id(&self) -> Result<[u8; 32], VaultError> {
        blind_channel_id(&self.sync_root_key, self.object_bytes)
    }

    /// Formats [`Self::blind_channel_id`] as 64 lowercase hexadecimal characters.
    ///
    /// # Arguments
    /// * `self` - Active channel secrets supplying `sync_root_key` and `object_bytes`.
    ///
    /// # Returns
    /// 64-character lowercase hexadecimal directory name `<blind_channel_id>`, or [`VaultError`].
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
    ///
    /// # Arguments
    /// * `file_id` - Unique UUID of the `RecordKind::File` attachment item.
    /// * `record` - Attachment [`VaultRecord`] (whose device-local `file.local_storage` is stripped for the wire).
    /// * `channel` - Active [`SyncChannelSecrets`] deriving CAS slice IDs and `file_hmac`.
    /// * `bytes` - Raw unchunked file plaintext (`<= MAX_FILE_BYTES`).
    ///
    /// # Returns
    /// Populated [`FileSyncManifest`], or [`VaultError`] if `record.kind != RecordKind::File` or size bounds fail.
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
    ///
    /// # Arguments
    /// * `object_bytes` - Uniform blind-pool object size determining expected CAS slice count.
    ///
    /// # Returns
    /// `Ok(())` when `record.kind == RecordKind::File`, `total_size <= MAX_FILE_BYTES`, `blob_ids.len()`
    /// matches `total_size`, and `local_storage.is_none()`; otherwise [`VaultError::AuthenticationFailed`] / [`VaultError::UpdateRequired`].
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
    ///
    /// # Arguments
    /// * `self` - File manifest to validate under [`SYNC_OBJECT_BYTES_V1`].
    ///
    /// # Returns
    /// `Ok(())` when valid for `512 KiB` `v1` frames, or [`VaultError::AuthenticationFailed`].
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

/// Maximum aggregate dirty record count across the union of `Real` (`262,144`), `File` (`65,536`),
/// `PersonalFolder` (`16,384`), `SharedFolder` (`4,096`), `GuardianPass` (`64`), and singleton
/// system (`IntegrationSettings` + `EmergencyPolicy` = `2`) record ceilings.
pub const MAX_UNION_DIRTY_RECORDS: usize = MAX_CHECKPOINT_RECORDS + 65_536 + 16_384 + 4_096 + 66;
const MAX_PACKED_UUID_SET_BYTES: usize = MAX_UNION_DIRTY_RECORDS * 16;
const MAX_PACKED_ID16_SET_BYTES: usize = MAX_APPLIED_OP_IDS * 16;
const MAX_PACKED_CHANNEL_CHAFF_CHANNELS: usize = 256;
const MAX_PACKED_CHANNEL_CHAFF_BYTES: usize = 512 * 16;
const MAX_PACKED_SHARED_DIRTY_FOLDERS: usize = 4_096;
pub(crate) const MAX_PACKED_FILE_BLOBS_BYTES: usize = 4 * 1024 * 1024;
pub(crate) const MAX_PACKED_PENDING_FILE_MANIFESTS_BYTES: usize = 10 * 1024 * 1024;
const MAX_PACKED_BLOBS_PER_FILE: usize = 256;
const PENDING_FILE_HEADER_BYTES: usize = 16 + 4 + 32 + 20 + 48 + 2;

/// Compact CAS transport descriptor for an unmaterialized `RecordKind::File` row already committed
/// to `vault_items` whose `0x04` slice `.bin` objects have not yet arrived in `data_dir`.
#[derive(Clone, Debug, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct PendingFileManifest {
    #[zeroize(skip)]
    pub file_id: Uuid,
    pub total_size: u32,
    pub file_hmac: [u8; 32],
    pub content_hlc: HlcTimestamp,
    pub sha384: [u8; 48],
    pub blob_ids: Vec<[u8; 16]>,
}

impl PendingFileManifest {
    /// Projects a wire [`FileSyncManifest`] into its fixed-header [`PendingFileManifest`] entry
    /// without duplicating the full `VaultRecord` already stored in `vault_items`.
    ///
    /// # Arguments
    /// * `manifest` - Validated [`FileSyncManifest`] whose `0x04` CAS slices are still pending.
    ///
    /// # Returns
    /// `Ok(PendingFileManifest)` carrying CAS slice IDs, HMAC, size, `content_hlc`, and `sha384`,
    /// or [`VaultError::AuthenticationFailed`] if `manifest.record.file` is missing or inconsistent.
    pub fn from_wire(manifest: &FileSyncManifest) -> Result<Self, VaultError> {
        let meta = manifest
            .record
            .file
            .as_ref()
            .ok_or(VaultError::AuthenticationFailed)?;
        if manifest.record.kind != crate::envelope::RecordKind::File
            || meta.byte_len != manifest.total_size
            || manifest.total_size as usize > crate::files::MAX_FILE_BYTES
        {
            return Err(VaultError::AuthenticationFailed);
        }
        Ok(Self {
            file_id: manifest.file_id,
            total_size: manifest.total_size,
            file_hmac: manifest.file_hmac,
            content_hlc: meta.content_hlc,
            sha384: meta.sha384,
            blob_ids: manifest.blob_ids.clone(),
        })
    }
}

mod packed_pending_file_manifests {
    use std::collections::BTreeMap;

    use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
    use serde::{Deserializer, Serializer};
    use uuid::Uuid;
    use zeroize::Zeroizing;

    use super::PendingFileManifest;
    use crate::sync::HlcTimestamp;

    /// Packs `BTreeMap<Uuid, PendingFileManifest>` into one sorted binary-Base64 string
    /// (`file_id[16] || total_size_u32_le[4] || file_hmac[32] || content_hlc_be[20] || sha384[48] || count_u16_le[2] || blob_ids[16 * count]`).
    ///
    /// # Arguments
    /// * `value` - Ordered map of pending file [`Uuid`]s to [`PendingFileManifest`] descriptors.
    /// * `serializer` - Serde [`Serializer`] destination.
    ///
    /// # Returns
    /// Serialized Base64 string token or `S::Error` if byte or per-file slice bounds are exceeded.
    pub fn serialize<S>(
        value: &BTreeMap<Uuid, PendingFileManifest>,
        serializer: S,
    ) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut raw = Zeroizing::new(Vec::new());
        for (file_id, entry) in value {
            if entry.file_id != *file_id
                || entry.total_size as usize > crate::files::MAX_FILE_BYTES
                || entry.blob_ids.len() > super::MAX_PACKED_BLOBS_PER_FILE
            {
                return Err(serde::ser::Error::custom(
                    "invalid pending file manifest entry",
                ));
            }
            let count = u16::try_from(entry.blob_ids.len()).map_err(serde::ser::Error::custom)?;
            raw.extend_from_slice(file_id.as_bytes());
            raw.extend_from_slice(&entry.total_size.to_le_bytes());
            raw.extend_from_slice(&entry.file_hmac);
            raw.extend_from_slice(&entry.content_hlc.to_bytes());
            raw.extend_from_slice(&entry.sha384);
            raw.extend_from_slice(&count.to_le_bytes());
            for blob_id in &entry.blob_ids {
                raw.extend_from_slice(blob_id);
            }
            if raw.len() > super::MAX_PACKED_PENDING_FILE_MANIFESTS_BYTES {
                return Err(serde::ser::Error::custom(
                    "packed pending file manifests exceed maximum byte budget",
                ));
            }
        }
        serializer.serialize_str(&STANDARD_NO_PAD.encode(raw.as_slice()))
    }

    /// Deserializes a bounded binary-Base64 `pending_file_manifests` stream into a strictly
    /// ascending, duplicate-free `BTreeMap<Uuid, PendingFileManifest>`.
    ///
    /// # Arguments
    /// * `deserializer` - Serde [`Deserializer`] source.
    ///
    /// # Returns
    /// Reconstructed `BTreeMap<Uuid, PendingFileManifest>`, or `D::Error` on oversized input,
    /// truncated fields, out-of-range `total_size`/`blob_ids`, or non-ascending/duplicate `file_id`s.
    pub fn deserialize<'de, D>(
        deserializer: D,
    ) -> Result<BTreeMap<Uuid, PendingFileManifest>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let encoded = crate::pqc::deserialize_bounded_base64_str(
            deserializer,
            super::MAX_PACKED_PENDING_FILE_MANIFESTS_BYTES,
        )?;
        if encoded.is_empty() {
            return Ok(BTreeMap::new());
        }
        let decoded = crate::pqc::decode_base64_bounded(
            &encoded,
            super::MAX_PACKED_PENDING_FILE_MANIFESTS_BYTES,
        )
        .map_err(|_| serde::de::Error::custom("invalid packed pending file manifests"))?;
        let mut cursor = decoded.as_slice();
        let mut out = BTreeMap::new();
        let mut prev_id: Option<Uuid> = None;
        while !cursor.is_empty() {
            let (header, rest) = cursor
                .split_at_checked(super::PENDING_FILE_HEADER_BYTES)
                .ok_or_else(|| serde::de::Error::custom("truncated pending file header"))?;
            let (id_bytes, header_rest) = header
                .split_at_checked(16)
                .ok_or_else(|| serde::de::Error::custom("truncated pending file ID"))?;
            let (size_bytes, header_rest) = header_rest
                .split_at_checked(4)
                .ok_or_else(|| serde::de::Error::custom("truncated pending file size"))?;
            let (hmac_bytes, header_rest) = header_rest
                .split_at_checked(32)
                .ok_or_else(|| serde::de::Error::custom("truncated pending file HMAC"))?;
            let (hlc_bytes, header_rest) = header_rest
                .split_at_checked(20)
                .ok_or_else(|| serde::de::Error::custom("truncated pending file HLC"))?;
            let (sha_bytes, count_bytes) = header_rest
                .split_at_checked(48)
                .ok_or_else(|| serde::de::Error::custom("truncated pending file SHA-384"))?;
            let id_array = <[u8; 16]>::try_from(id_bytes).map_err(serde::de::Error::custom)?;
            let size_array = <[u8; 4]>::try_from(size_bytes).map_err(serde::de::Error::custom)?;
            let file_hmac = <[u8; 32]>::try_from(hmac_bytes).map_err(serde::de::Error::custom)?;
            let hlc_array = <[u8; 20]>::try_from(hlc_bytes).map_err(serde::de::Error::custom)?;
            let sha384 = <[u8; 48]>::try_from(sha_bytes).map_err(serde::de::Error::custom)?;
            let count_array = <[u8; 2]>::try_from(count_bytes).map_err(serde::de::Error::custom)?;

            let file_id = Uuid::from_bytes(id_array);
            if prev_id.is_some_and(|prev| file_id <= prev) {
                return Err(serde::de::Error::custom(
                    "unsorted or duplicate file ID in pending manifests",
                ));
            }
            prev_id = Some(file_id);

            let total_size = u32::from_le_bytes(size_array);
            if total_size as usize > crate::files::MAX_FILE_BYTES {
                return Err(serde::de::Error::custom(
                    "pending file manifest exceeds MAX_FILE_BYTES",
                ));
            }
            let count = usize::from(u16::from_le_bytes(count_array));
            if count > super::MAX_PACKED_BLOBS_PER_FILE {
                return Err(serde::de::Error::custom(
                    "too many CAS blobs in pending file manifest",
                ));
            }
            let blobs_byte_len = count
                .checked_mul(16)
                .ok_or_else(|| serde::de::Error::custom("pending CAS blob length overflow"))?;
            let (blobs_bytes, rest) = rest
                .split_at_checked(blobs_byte_len)
                .ok_or_else(|| serde::de::Error::custom("truncated pending CAS blobs"))?;
            let (chunks, remainder) = blobs_bytes.as_chunks::<16>();
            if !remainder.is_empty() {
                return Err(serde::de::Error::custom("misaligned pending CAS blobs"));
            }
            out.insert(
                file_id,
                PendingFileManifest {
                    file_id,
                    total_size,
                    file_hmac,
                    content_hlc: HlcTimestamp::from_bytes(&hlc_array),
                    sha384,
                    blob_ids: chunks.to_vec(),
                },
            );
            cursor = rest;
        }
        Ok(out)
    }
}

mod packed_uuid_set {
    use std::collections::BTreeSet;

    use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
    use serde::{Deserializer, Serializer};
    use uuid::Uuid;
    use zeroize::Zeroizing;

    /// Packs a `BTreeSet<Uuid>` into contiguous 16-byte big-endian entries encoded as unpadded Base64.
    ///
    /// # Arguments
    /// * `value` - Ordered set of dirty record [`Uuid`]s to pack.
    /// * `serializer` - Serde [`Serializer`] destination.
    ///
    /// # Returns
    /// Serialized Base64 string token or `S::Error`.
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

    /// Deserializes a bounded Base64 string of packed 16-byte entries into a duplicate-free `BTreeSet<Uuid>`.
    ///
    /// # Arguments
    /// * `deserializer` - Serde [`Deserializer`] source.
    ///
    /// # Returns
    /// Reconstructed `BTreeSet<Uuid>`, or `D::Error` on oversized input, non-multiple-of-16 length, or duplicate UUIDs.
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

    /// Packs a `BTreeSet<[u8; 16]>` of applied or ignored 16-byte object IDs into unpadded Base64.
    ///
    /// # Arguments
    /// * `value` - Ordered set of 16-byte object/group IDs to pack.
    /// * `serializer` - Serde [`Serializer`] destination.
    ///
    /// # Returns
    /// Serialized Base64 string token or `S::Error`.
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

    /// Deserializes a bounded Base64 string of packed 16-byte IDs into a duplicate-free `BTreeSet<[u8; 16]>`.
    ///
    /// # Arguments
    /// * `deserializer` - Serde [`Deserializer`] source.
    ///
    /// # Returns
    /// Reconstructed `BTreeSet<[u8; 16]>`, or `D::Error` on oversized input, misaligned length, or duplicate IDs.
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

    /// Serializes a per-channel or per-scope map of 16-byte object ID sets using packed Base64 values.
    ///
    /// # Arguments
    /// * `value` - Map from channel/scope key to `BTreeSet<[u8; 16]>`.
    /// * `serializer` - Serde [`Serializer`] destination.
    ///
    /// # Returns
    /// Serialized map of channel keys to packed Base64 ID strings, or `S::Error`.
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

    /// Deserializes a bounded per-channel map of packed Base64 16-byte object ID sets.
    ///
    /// # Arguments
    /// * `deserializer` - Serde [`Deserializer`] source.
    ///
    /// # Returns
    /// `BTreeMap<String, BTreeSet<[u8; 16]>>`, or `D::Error` if channel count, byte bounds, alignment, or uniqueness fails.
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

    /// Packs `BTreeMap<Uuid, Vec<[u8; 16]>>` (`file_id[16] || u16::le(count) || blob_ids[count * 16]`) as Base64.
    ///
    /// # Arguments
    /// * `value` - Map of file [`Uuid`]s to ordered content-addressed `0x04` slice IDs.
    /// * `serializer` - Serde [`Serializer`] destination.
    ///
    /// # Returns
    /// Serialized Base64 string token or `S::Error` if any file exceeds `u16::MAX` blobs.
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
        if raw.len() > super::MAX_PACKED_FILE_BLOBS_BYTES {
            return Err(serde::ser::Error::custom(
                "packed file CAS blob map exceeds maximum byte budget",
            ));
        }
        serializer.serialize_str(&STANDARD_NO_PAD.encode(raw.as_slice()))
    }

    /// Deserializes a bounded Base64 `file_id -> Vec<blob_id>` index enforcing per-file and total size limits.
    ///
    /// # Arguments
    /// * `deserializer` - Serde [`Deserializer`] source.
    ///
    /// # Returns
    /// Reconstructed `BTreeMap<Uuid, Vec<[u8; 16]>>`, or `D::Error` on truncated records, `> 256` blobs/file, or duplicate file IDs.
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

mod packed_uuid_set_map {
    use std::collections::{BTreeMap, BTreeSet};

    use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
    use serde::{Deserialize, Deserializer, Serializer};
    use uuid::Uuid;
    use zeroize::Zeroizing;

    /// Serializes a per-shared-folder map of dirty record [`Uuid`] sets using packed 16-byte Base64 values.
    ///
    /// # Arguments
    /// * `value` - Map from shared-folder [`Uuid`] to non-empty `BTreeSet<Uuid>` dirty record sets.
    /// * `serializer` - Serde [`Serializer`] destination.
    ///
    /// # Returns
    /// Serialized map of folder [`Uuid`] keys to unpadded Base64 UUID sets, or `S::Error`.
    pub fn serialize<S>(
        value: &BTreeMap<Uuid, BTreeSet<Uuid>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        use serde::ser::SerializeMap;

        let non_empty_count = value.values().filter(|ids| !ids.is_empty()).count();
        let mut map = serializer.serialize_map(Some(non_empty_count))?;
        for (folder_id, ids) in value {
            if ids.is_empty() {
                continue;
            }
            let mut raw = Zeroizing::new(Vec::with_capacity(ids.len().saturating_mul(16)));
            for id in ids {
                raw.extend_from_slice(id.as_bytes());
            }
            let encoded = Zeroizing::new(STANDARD_NO_PAD.encode(raw.as_slice()));
            map.serialize_entry(folder_id, encoded.as_str())?;
        }
        map.end()
    }

    /// Deserializes a bounded per-shared-folder map of packed Base64 16-byte record [`Uuid`] sets.
    ///
    /// # Arguments
    /// * `deserializer` - Serde [`Deserializer`] source.
    ///
    /// # Returns
    /// Reconstructed `BTreeMap<Uuid, BTreeSet<Uuid>>`, or `D::Error` if folder count, cumulative
    /// record count, Base64 syntax, 16-byte alignment, non-emptiness, or UUID uniqueness fails.
    pub fn deserialize<'de, D>(deserializer: D) -> Result<BTreeMap<Uuid, BTreeSet<Uuid>>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let encoded_map = BTreeMap::<Uuid, String>::deserialize(deserializer)?;
        if encoded_map.len() > super::MAX_PACKED_SHARED_DIRTY_FOLDERS {
            return Err(serde::de::Error::custom("too many dirty shared folders"));
        }
        let mut total_ids = 0usize;
        let mut out = BTreeMap::new();
        for (folder_id, encoded) in encoded_map {
            if encoded.is_empty() {
                return Err(serde::de::Error::custom(
                    "empty dirty shared-folder record set",
                ));
            }
            let decoded =
                crate::pqc::decode_base64_bounded(&encoded, super::MAX_PACKED_UUID_SET_BYTES)
                    .map_err(|_| serde::de::Error::custom("invalid packed shared dirty UUIDs"))?;
            let (chunks, remainder) = decoded.as_chunks::<16>();
            if !remainder.is_empty() || chunks.is_empty() {
                return Err(serde::de::Error::custom(
                    "invalid packed shared dirty UUID length",
                ));
            }
            total_ids = total_ids
                .checked_add(chunks.len())
                .ok_or_else(|| serde::de::Error::custom("shared dirty UUID count overflow"))?;
            if total_ids > super::MAX_UNION_DIRTY_RECORDS {
                return Err(serde::de::Error::custom(
                    "too many dirty shared-folder records",
                ));
            }
            let mut ids = BTreeSet::new();
            for chunk in chunks {
                if !ids.insert(Uuid::from_bytes(*chunk)) {
                    return Err(serde::de::Error::custom(
                        "duplicate UUID in packed shared dirty set",
                    ));
                }
            }
            out.insert(folder_id, ids);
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

/// Newly sealed `512 KiB` Trusted Contact Emergency Capsule (`0x07`) staged in SQLite until
/// durably written to `<data_dir>/<blind_channel_id>/`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct PendingEmergencyCapsule {
    pub policy_epoch: u64,
    pub object_id: [u8; 16],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_object_id: Option<[u8; 16]>,
    #[serde(with = "zeroizing_object_bytes")]
    pub bytes: Zeroizing<Vec<u8>>,
}

/// Active Trusted Contact Emergency Recovery sync state persisted inside `DEK`-encrypted
/// [`CloudSyncState`] (with `locator_key` pinned in `CachedManifestState`'s `LockedBuffer<160>`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct CloudEmergencyState {
    #[zeroize(skip)]
    pub relationship_id: Uuid,
    pub policy_epoch: u64,
    pub threshold: u8,
    pub total_guardians: u8,
    pub cooldown_hours: u16,
    #[serde(with = "zeroizing_array32")]
    pub locator_key: Zeroizing<[u8; 32]>,
    pub capsule_object_id: [u8; 16],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_emergency_capsule: Option<PendingEmergencyCapsule>,
}

impl std::fmt::Debug for CloudEmergencyState {
    /// Formats [`CloudEmergencyState`] redacting `locator_key` and any staged `pending_emergency_capsule`.
    ///
    /// # Arguments
    /// * `formatter` - Destination [`std::fmt::Formatter`].
    ///
    /// # Returns
    /// [`std::fmt::Result`] indicating whether formatting succeeded.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CloudEmergencyState")
            .field("relationship_id", &self.relationship_id)
            .field("policy_epoch", &self.policy_epoch)
            .field("threshold", &self.threshold)
            .field("total_guardians", &self.total_guardians)
            .field("cooldown_hours", &self.cooldown_hours)
            .field("locator_key", &"[REDACTED]")
            .field("capsule_object_id", &self.capsule_object_id)
            .field(
                "has_pending_emergency_capsule",
                &self.pending_emergency_capsule.is_some(),
            )
            .finish()
    }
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
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        with = "packed_pending_file_manifests"
    )]
    pub pending_file_manifests: BTreeMap<Uuid, PendingFileManifest>,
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
    /// Per-shared-folder dirty record UUIDs (`Real`, `File`, and `Tombstone`) awaiting outbound
    /// `0x05` shared-folder delta export.
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        with = "packed_uuid_set_map"
    )]
    pub dirty_shared_records: BTreeMap<Uuid, BTreeSet<Uuid>>,
    /// Shared-folder UUIDs requiring an outbound `0x06` full checkpoint export (on folder
    /// creation, invite acceptance, rename, membership/epoch rotation, record departure, or
    /// peer merge convergence).
    #[serde(
        default,
        skip_serializing_if = "BTreeSet::is_empty",
        with = "packed_uuid_set"
    )]
    pub full_shared_checkpoint_folders: BTreeSet<Uuid>,
    /// Optional Trusted Contact Emergency Recovery (`0x07`) channel metadata and `locator_key`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub emergency_recovery: Option<CloudEmergencyState>,
    /// Superseded or disabled `0x07` Emergency Capsule `.bin` object IDs on the active personal
    /// channel awaiting mandatory unlink prior to decoy-chaff quantization.
    #[serde(
        default,
        skip_serializing_if = "BTreeSet::is_empty",
        with = "packed_id16_set"
    )]
    pub retired_emergency_capsule_ids: BTreeSet<[u8; 16]>,
}

impl Zeroize for CloudSyncState {
    /// Scrubs all sync channel keys, staged capsules, pending manifests, CAS slice maps, and object ID sets.
    ///
    /// # Arguments
    /// * `self` - Mutable [`CloudSyncState`] instance to zeroize in place.
    ///
    /// # Returns
    /// `()` after clearing and zeroizing all secret and metadata collections.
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
        self.dirty_shared_records.clear();
        self.full_shared_checkpoint_folders.clear();
        self.emergency_recovery.zeroize();
        for mut id in std::mem::take(&mut self.retired_emergency_capsule_ids) {
            id.zeroize();
        }
    }
}

impl ZeroizeOnDrop for CloudSyncState {}

impl Drop for CloudSyncState {
    /// Invokes `Zeroize::zeroize` automatically when [`CloudSyncState`] is dropped.
    ///
    /// # Arguments
    /// * `self` - Mutable [`CloudSyncState`] leaving scope.
    ///
    /// # Returns
    /// `()` after scrubbing all channel keys and sync metadata.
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
    ///
    /// # Arguments
    /// * `self` - Decrypted [`BootstrapPayload`] to check for format revision, epoch, shape, and non-zero seed.
    ///
    /// # Returns
    /// `Ok(())` when `format_revision == 1`, `sync_epoch > 0`, `object_bytes` has a valid power-of-two shape,
    /// and `recovery_seed` is non-zero; otherwise [`VaultError::AuthenticationFailed`].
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
    ///
    /// # Arguments
    /// * `self` - Decrypted [`BootstrapPayload`] to validate against both shape and current release capabilities.
    ///
    /// # Returns
    /// `Ok(())` when valid and supported, [`VaultError::UpdateRequired`] if `object_bytes` requires a
    /// newer Coyote release, or [`VaultError::AuthenticationFailed`] on structural invalidity.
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
    pub added_active_passkey_rps: BTreeSet<String>,
    pub removed_active_passkey: bool,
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

/// Persisted outbound shared-folder sync work item loaded from [`CloudSyncState`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingSharedFolderPush {
    pub folder_id: Uuid,
    pub full_checkpoint: bool,
    pub dirty_record_ids: BTreeSet<Uuid>,
}

/// Causal HLC, member-set, and folder-revision receipt captured when exporting a shared-folder
/// `0x05` delta or `0x06` checkpoint so [`crate::storage::Vault::commit_shared_folder_push`]
/// clears only records and folder checkpoints that were not modified concurrently mid-push.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SharedFolderPushReceipt {
    pub folder_id: Uuid,
    pub pushed_full_checkpoint: bool,
    pub folder_revision: u64,
    pub folder_hlc: HlcTimestamp,
    pub exported_member_ids: BTreeSet<Uuid>,
    pub exported_record_hlcs: BTreeMap<Uuid, HlcTimestamp>,
    pub requested_delta_ids: BTreeSet<Uuid>,
}

/// Samples a fresh 128-bit random object or group identifier from the OS CSPRNG.
///
/// # Arguments
/// * None.
///
/// # Returns
/// 16-byte CSPRNG identifier (`[u8; 16]`), or [`VaultError::Rng`] on entropy failure.
pub fn random_object_id() -> Result<[u8; 16], VaultError> {
    let mut id = [0u8; 16];
    getrandom::fill(&mut id).map_err(|_| VaultError::Rng)?;
    Ok(id)
}

/// Allocates a `512 KiB` (`524,288`-byte) decoy chaff object on the heap filled directly from CSPRNG.
///
/// # Arguments
/// * None.
///
/// # Returns
/// Uniform `512 KiB` CSPRNG [`CloudSyncFrame`] indistinguishable from encrypted pool objects, or [`VaultError::Rng`].
pub fn new_chaff_object() -> Result<CloudSyncFrame, VaultError> {
    new_chaff_object_with_bytes(SYNC_OBJECT_BYTES_V1)
}

/// Allocates a heap-backed decoy chaff object of `object_bytes` uniform CSPRNG bytes.
///
/// # Arguments
/// * `object_bytes` - Target power-of-two object byte length (`[512 KiB, 64 MiB]`).
///
/// # Returns
/// Heap-allocated [`CloudSyncFrame`] filled with `object_bytes` CSPRNG bytes, or
/// [`VaultError::Serialization`] / [`VaultError::Rng`] if `object_bytes` is invalid or RNG fails.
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

/// Expands a 32-byte subkey via `HKDF-SHA384` using an explicit salt (or unsalted extract when `salt` is empty).
///
/// # Arguments
/// * `ikm` - Input keying material slice.
/// * `salt` - Optional HKDF salt slice (`&[]` passes `None` to `Hkdf::<Sha384>::new`).
/// * `info` - Domain-separated context string (`coyote:v1:cnsa2:*`).
///
/// # Returns
/// `Zeroizing<[u8; 32]>` derived subkey, or [`VaultError::Crypto`] if HKDF expansion fails.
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
///
/// # Arguments
/// * `recovery_seed` - Non-zero 32-byte `CYQ1` recovery seed.
///
/// # Returns
/// `Zeroizing<[u8; 32]>` `sync_root_key`, or [`VaultError::Crypto`] if `recovery_seed` is all-zero.
pub fn derive_sync_root_key(recovery_seed: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    if bool::from(recovery_seed.ct_eq(&[0u8; 32])) {
        return Err(VaultError::Crypto("invalid all-zero recovery seed"));
    }
    hkdf_sha384_32(recovery_seed, &[], b"coyote:v1:cnsa2:sync-root-key")
}

/// Derives the 32-byte blind channel directory ID bound to `u32::le(object_bytes)`:
/// `HKDF-SHA384(ikm = sync_root_key, salt = None, info = "coyote:v1:cnsa2:sync-blind-channel-id:" || u32::le(object_bytes))[..32]`.
///
/// # Arguments
/// * `sync_root_key` - 32-byte personal sync root key derived from `recovery_seed`.
/// * `object_bytes` - Power-of-two uniform blind-pool frame size in bytes.
///
/// # Returns
/// 32-byte blind channel identifier (`[u8; 32]`), or [`VaultError::Serialization`] / [`VaultError::Crypto`].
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
///
/// # Arguments
/// * `sync_root_key` - 32-byte personal sync root key.
/// * `object_bytes` - Power-of-two uniform blind-pool frame size in bytes.
///
/// # Returns
/// 64-character lowercase ASCII hexadecimal directory name, or [`VaultError`].
pub fn blind_channel_id_hex(
    sync_root_key: &[u8; 32],
    object_bytes: u32,
) -> Result<String, VaultError> {
    Ok(hex_lower(&blind_channel_id(sync_root_key, object_bytes)?))
}

/// Encodes arbitrary bytes as lowercase hexadecimal text.
///
/// # Arguments
/// * `bytes` - Raw byte slice to format.
///
/// # Returns
/// Lowercase hexadecimal [`String`] of length `bytes.len() * 2`.
pub fn hex_lower(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        let _ = write!(output, "{byte:02x}");
    }
    output
}

/// Parses a fixed-length ASCII hexadecimal string into `[u8; N]`.
///
/// # Arguments
/// * `input` - ASCII hexadecimal string of exact length `N * 2`.
///
/// # Returns
/// Decoded `[u8; N]` byte array, or [`VaultError::Serialization`] if length or hex syntax is invalid.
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

/// Converts a single ASCII hexadecimal byte (`0-9`, `a-f`, `A-F`) into its 4-bit nibble value.
///
/// # Arguments
/// * `value` - Candidate ASCII byte.
///
/// # Returns
/// `Some(0..=15)` for valid hexadecimal ASCII digits, or `None` otherwise.
fn hex_nibble(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        b'A'..=b'F' => Some(value - b'A' + 10),
        _ => None,
    }
}

/// Encrypts `plaintext` under `AES-256-GCM` with an explicit 96-bit `nonce` and `aad`.
///
/// # Arguments
/// * `key` - Single-use 32-byte `AES-256-GCM` subkey derived via `HKDF-SHA384`.
/// * `nonce` - 12-byte GCM nonce (`[0u8; 12]` for single-use salt-derived locator keys, or 12 CSPRNG bytes for bodies).
/// * `plaintext` - Plaintext byte slice to seal.
/// * `aad` - Domain-separated associated data (`coyote:v1:cnsa2:*`) authenticated alongside `plaintext`.
///
/// # Returns
/// Ciphertext concatenated with its 16-byte GCM authentication tag, or [`VaultError::Crypto`].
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

/// Decrypts and authenticates `AES-256-GCM` `ciphertext` with `aad` into a `Zeroizing<Vec<u8>>`,
/// collapsing all authentication failures to [`VaultError::AuthenticationFailed`].
///
/// # Arguments
/// * `key` - Single-use 32-byte `AES-256-GCM` subkey.
/// * `nonce` - 12-byte GCM nonce.
/// * `ciphertext` - Ciphertext slice ending with a 16-byte GCM tag.
/// * `aad` - Associated data slice expected by the AEAD tag.
///
/// # Returns
/// Decrypted `Zeroizing<Vec<u8>>` plaintext, or [`VaultError::AuthenticationFailed`] on tag mismatch.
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

/// Seals a 16-byte outer frame `descriptor` into bytes `32..64` (`SYNC_BLIND_TAG_BYTES`) under a
/// single-use `HKDF-SHA384(parent_key, salt, info)` `AES-256-GCM` subkey.
///
/// # Arguments
/// * `parent_key` - 32-byte discovery root (`sync_root_key`, `epoch_key`, or `shared_discovery_key`).
/// * `salt` - Per-object 32-byte CSPRNG `outer_salt` (`0..32`).
/// * `info` - Domain-separated HKDF `info` binding channel/epoch/folder, `object_id`, and `object_bytes`.
/// * `aad` - Domain-separated AEAD AAD binding `outer_salt`, `object_id`, and `object_bytes`.
/// * `descriptor` - 16-byte plaintext locator descriptor (`kind` + sequence or shard metadata).
///
/// # Returns
/// 32-byte encrypted locator tag (`16B ciphertext || 16B GCM tag`), or [`VaultError::Crypto`].
pub(crate) fn locator_seal(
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

/// Decrypts and authenticates a 32-byte outer frame `locator` (`32..64`) into its 16-byte plaintext descriptor.
///
/// # Arguments
/// * `parent_key` - 32-byte candidate key (`sync_root_key`, `epoch_key`, or `shared_discovery_key`).
/// * `salt` - 32-byte `outer_salt` read from bytes `0..32` of the `.bin` object.
/// * `info` - Domain-separated HKDF `info` string matching [`locator_seal`].
/// * `aad` - Domain-separated AEAD AAD slice matching [`locator_seal`].
/// * `locator` - 32-byte encrypted locator slice read from bytes `32..64`.
///
/// # Returns
/// 16-byte `Zeroizing<Vec<u8>>` descriptor plaintext, or [`VaultError::AuthenticationFailed`] for
/// chaff, CAS objects, wrong keys, or tampered headers.
pub(crate) fn locator_open(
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

/// Appends each byte slice in `parts` sequentially onto `target`.
///
/// # Arguments
/// * `target` - Destination `Vec<u8>` buffer to extend.
/// * `parts` - Ordered slice of byte slices concatenated into `target`.
///
/// # Returns
/// `()` after extending `target`.
pub(crate) fn append_parts(target: &mut Vec<u8>, parts: &[&[u8]]) {
    for part in parts {
        target.extend_from_slice(part);
    }
}

/// Builds the domain-separated `(hkdf_info, aead_aad)` byte vectors for a Setup Capsule (`0x01`) header locator.
///
/// # Arguments
/// * `channel` - 32-byte `blind_channel_id` bound to `object_bytes`.
/// * `object_id` - 16-byte `.bin` filename identifier.
/// * `salt` - 32-byte per-object `outer_salt`.
/// * `object_bytes` - Uniform blind-pool object byte size encoded as little-endian `u32`.
///
/// # Returns
/// `(locator_info, locator_aad)` byte vectors prefixed with `coyote:v1:cnsa2:sync-capsule-locator*`.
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

/// Builds the domain-separated `(hkdf_info, aead_aad)` byte vectors for a personal delta/checkpoint (`0x02`/`0x03`) header locator.
///
/// # Arguments
/// * `channel` - Active [`SyncChannelSecrets`] supplying `sync_epoch` and `object_bytes`.
/// * `object_id` - 16-byte `.bin` filename identifier.
/// * `salt` - 32-byte per-object `outer_salt`.
///
/// # Returns
/// `(locator_info, locator_aad)` byte vectors prefixed with `coyote:v1:cnsa2:sync-op-locator*`.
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

/// Builds the domain-separated `(hkdf_info, aead_aad)` byte vectors for a shared-folder (`0x05`/`0x06`) header locator.
///
/// # Arguments
/// * `folder_id` - Shared folder [`Uuid`] bound into both HKDF `info` and AEAD AAD.
/// * `object_id` - 16-byte `.bin` filename identifier.
/// * `salt` - 32-byte per-object `outer_salt`.
/// * `object_bytes` - Uniform blind-pool object byte size encoded as little-endian `u32`.
///
/// # Returns
/// `(locator_info, locator_aad)` byte vectors prefixed with `coyote:v1:cnsa2:sync-shared-locator*`.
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

/// Assembles the full `AES-256-GCM` body AAD binding `aad_prefix`, `aad_context`, `outer_salt`,
/// `locator`, `body_nonce`, `object_id`, and `u32::le(object_bytes)`.
///
/// # Arguments
/// * `context` - `BodyContext` specifying domain prefix, channel/epoch/folder slices, `object_id`, and `object_bytes`.
/// * `salt` - 32-byte `outer_salt` (`0..32`).
/// * `locator` - 32-byte outer locator or random CAS bytes (`32..64`).
/// * `nonce` - 12-byte random `body_nonce` (`64..76`).
///
/// # Returns
/// Concatenated AAD `Vec<u8>` authenticating the entire 76-byte outer prefix and filename ID.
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

pub(crate) struct BodyContext<'a> {
    pub(crate) parent_key: &'a [u8; 32],
    pub(crate) info: &'a [u8],
    pub(crate) aad_prefix: &'a [u8],
    pub(crate) aad_context: &'a [&'a [u8]],
    pub(crate) object_id: &'a [u8; 16],
    pub(crate) object_bytes: u32,
}

pub(crate) struct ObjectParts<'a> {
    pub(crate) salt: [u8; 32],
    pub(crate) locator: [u8; 32],
    pub(crate) nonce: [u8; 12],
    pub(crate) ciphertext: &'a [u8],
}

/// Encrypts an exact-size inner payload (`sync_inner_bytes(object_bytes)`) under a single-use
/// `HKDF-SHA384` `AES-256-GCM` body subkey and packages `salt || locator || nonce || ciphertext` into a [`CloudSyncFrame`].
///
/// # Arguments
/// * `context` - `BodyContext` carrying the parent key, HKDF `info`, AAD bindings, `object_id`, and `object_bytes`.
/// * `salt` - 32-byte per-object `outer_salt`.
/// * `locator` - 32-byte encrypted locator tag (or 32 CSPRNG bytes for `0x04` CAS slices).
/// * `inner` - Padded inner plaintext slice of exact length `sync_inner_bytes(context.object_bytes)`.
///
/// # Returns
/// Heap-allocated [`CloudSyncFrame`] of exact length `context.object_bytes`, or [`VaultError`].
pub(crate) fn seal_body(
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

/// Validates `frame.bytes.len() == object_bytes` and splits the outer frame into `(salt, locator, nonce, ciphertext)`.
///
/// # Arguments
/// * `frame` - Candidate [`CloudSyncFrame`] read from `<data_dir>/<channel_id>/<id>.bin`.
/// * `object_bytes` - Expected uniform frame length in bytes.
///
/// # Returns
/// `ObjectParts` borrowing `ciphertext` (`76..`), or [`VaultError::AuthenticationFailed`] if frame size is invalid.
pub(crate) fn split_object_for_bytes(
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

/// Derives the single-use `HKDF-SHA384` body subkey and authenticates `parts.ciphertext` into a
/// `Zeroizing<Vec<u8>>` inner buffer of exact length `sync_inner_bytes(context.object_bytes)`.
///
/// # Arguments
/// * `context` - `BodyContext` supplying `parent_key`, HKDF `info`, AAD context, `object_id`, and `object_bytes`.
/// * `parts` - Parsed `ObjectParts` (`salt`, `locator`, `nonce`, `ciphertext`) from [`split_object_for_bytes`].
///
/// # Returns
/// Decrypted `Zeroizing<Vec<u8>>` inner frame bytes, or [`VaultError::AuthenticationFailed`] on any AEAD or length failure.
pub(crate) fn open_body(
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

/// Derives the 32-byte `AES-256-GCM` Key Encryption Key protecting the inner `sealed_capsule_box`
/// using `Argon2id` keyed with `sync_root_key` (`new_with_secret`) followed by `HKDF-SHA384`.
///
/// # Arguments
/// * `master_password` - Non-empty UTF-8 Master Password bytes (`<= MAX_MASTER_PASSWORD_BYTES`).
/// * `sync_root_key` - 32-byte personal sync root key derived from the `CYQ1` `recovery_seed`.
/// * `params` - Validated Argon2id [`KdfParams`] (`m_cost_kib`, `t_cost`, `p_cost`, and 16-byte salt).
///
/// # Returns
/// `Zeroizing<[u8; 32]>` capsule KEK, or [`VaultError`] if password bounds or Argon2id parameters are invalid.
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
///
/// # Arguments
/// * `master_password` - Non-empty Master Password bytes binding the Setup Capsule.
/// * `sync_root_key` - 32-byte personal sync root key derived from `recovery_seed`.
/// * `payload` - [`BootstrapPayload`] containing channel secrets, `recovery_seed`, and `hybrid_identity_seed`.
/// * `profile` - [`BootstrapKdfProfile`] selecting `256 MiB` production or `19 MiB` test Argon2id costs.
///
/// # Returns
/// `Zeroizing<Vec<u8>>` containing `canonical_kdf_params[28] || nonce[12] || ciphertext_and_tag`, or [`VaultError`].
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
///
/// # Arguments
/// * `master_password` - Candidate Master Password bytes.
/// * `sync_root_key` - 32-byte `sync_root_key` derived from the `CYQ1` `recovery_seed`.
/// * `object_bytes` - Expected uniform frame size bound into the inner capsule AAD.
/// * `boxed` - Serialized `sealed_capsule_box` bytes (`>= 56` bytes).
///
/// # Returns
/// Authenticated [`BootstrapPayload`], [`VaultError::UpdateRequired`] if `payload.object_bytes`
/// exceeds `SUPPORTED_OBJECT_BYTES`, or [`VaultError::AuthenticationFailed`] on wrong password/tampering.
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
///
/// # Arguments
/// * `master_password` - Candidate Master Password bytes.
/// * `sync_root_key` - 32-byte `sync_root_key` derived from `recovery_seed`.
/// * `boxed` - Serialized `sealed_capsule_box` slice.
///
/// # Returns
/// Authenticated `v1` [`BootstrapPayload`], or [`VaultError::AuthenticationFailed`].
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
///
/// # Arguments
/// * `sync_root_key` - 32-byte `sync_root_key` derived from the `CYQ1` `recovery_seed`.
/// * `object_id` - 16-byte `.bin` filename identifier.
/// * `prefix` - 64-byte `outer_salt || locator` header prefix read from disk.
///
/// # Returns
/// `Ok(Some(capsule_seq))` when `prefix` authenticates as a `v1` Setup Capsule (`0x01`), `Ok(None)`
/// for non-capsule pool objects (deltas, checkpoints, CAS slices, or chaff), or [`VaultError::AuthenticationFailed`] on malformed prefix/zero sequence.
pub fn bootstrap_capsule_locator(
    sync_root_key: &[u8; 32],
    object_id: &[u8; 16],
    prefix: &[u8],
) -> Result<Option<u64>, VaultError> {
    bootstrap_capsule_locator_with_bytes(sync_root_key, SYNC_OBJECT_BYTES_V1, object_id, prefix)
}

/// Probes a 64-byte header prefix for a Setup Capsule (`0x01`) locator at `object_bytes`.
///
/// # Arguments
/// * `sync_root_key` - 32-byte `sync_root_key` derived from `recovery_seed`.
/// * `object_bytes` - Candidate power-of-two blind-pool object size (`[512 KiB, 64 MiB]`).
/// * `object_id` - 16-byte `.bin` filename identifier.
/// * `prefix` - 64-byte `outer_salt || locator` header prefix.
///
/// # Returns
/// `Ok(Some(capsule_seq))` when `prefix` authenticates as a Setup Capsule at `object_bytes`, `Ok(None)`
/// when the locator belongs to another object kind or chaff, or [`VaultError::AuthenticationFailed`] on invalid bounds/zero sequence.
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
///
/// # Arguments
/// * `master_password` - UTF-8 Master Password bytes binding the inner `sealed_capsule_box`.
/// * `sync_root_key` - 32-byte `sync_root_key` derived from `recovery_seed`.
/// * `payload` - [`BootstrapPayload`] to seal at `capsule_seq = 1` under a random 16-byte `object_id`.
///
/// # Returns
/// Uniform [`CloudSyncFrame`] of size `payload.object_bytes`, or [`VaultError`].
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
///
/// # Arguments
/// * `master_password` - UTF-8 Master Password bytes binding `sealed_capsule_box`.
/// * `sync_root_key` - 32-byte `sync_root_key` protecting both outer and inner capsule layers.
/// * `payload` - [`BootstrapPayload`] to serialize and encrypt.
/// * `capsule_seq` - Monotonic non-zero Setup Capsule sequence number encoded in the outer locator.
/// * `object_id` - 16-byte `.bin` filename identifier bound into outer HKDF `info` and AAD.
/// * `profile` - [`BootstrapKdfProfile`] (`Production` or `Testing`).
///
/// # Returns
/// Sealed [`CloudSyncFrame`] of length `payload.object_bytes`, or [`VaultError`].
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
///
/// # Arguments
/// * `sync_root_key` - 32-byte `sync_root_key` protecting the outer `0x01` locator and body.
/// * `boxed` - Pre-sealed inner `sealed_capsule_box` bytes.
/// * `capsule_seq` - Next monotonic non-zero capsule sequence number.
/// * `object_id` - Fresh 16-byte `.bin` filename identifier.
///
/// # Returns
/// Re-wrapped `512 KiB` [`CloudSyncFrame`] with fresh salt, nonce, and CSPRNG tail padding, or [`VaultError`].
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
///
/// # Arguments
/// * `sync_root_key` - 32-byte `sync_root_key` protecting the outer `0x01` locator and body.
/// * `object_bytes` - Target power-of-two blind-pool object size (`[512 KiB, 64 MiB]`).
/// * `boxed` - Inner `sealed_capsule_box` byte slice (`1..=sync_inner_bytes(object_bytes) - 5`).
/// * `capsule_seq` - Monotonic non-zero capsule sequence number encoded in the outer locator.
/// * `object_id` - 16-byte `.bin` filename identifier.
///
/// # Returns
/// Outer-sealed [`CloudSyncFrame`] of exact length `object_bytes`, or [`VaultError`].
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
///
/// # Arguments
/// * `master_password` - Candidate UTF-8 Master Password bytes.
/// * `sync_root_key` - 32-byte `sync_root_key` derived from the `CYQ1` `recovery_seed`.
/// * `frame` - `512 KiB` Setup Capsule [`CloudSyncFrame`] read from `<data_dir>/<blind_channel_id>/`.
///
/// # Returns
/// [`OpenedBootstrapCapsule`] containing the authenticated [`BootstrapPayload`], `capsule_seq`, and
/// `sealed_capsule_box`, or [`VaultError::AuthenticationFailed`].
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
///
/// # Arguments
/// * `master_password` - Candidate UTF-8 Master Password bytes.
/// * `sync_root_key` - 32-byte `sync_root_key` derived from `recovery_seed`.
/// * `expected_blind_channel` - Expected 32-byte blind channel ID verified in constant time.
/// * `frame` - `512 KiB` Setup Capsule [`CloudSyncFrame`].
///
/// # Returns
/// [`OpenedBootstrapCapsule`] on success, or [`VaultError::AuthenticationFailed`] on channel/key/AEAD mismatch.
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
///
/// # Arguments
/// * `master_password` - Candidate UTF-8 Master Password bytes.
/// * `sync_root_key` - 32-byte `sync_root_key` derived from `recovery_seed`.
/// * `expected_blind_channel` - Expected 32-byte blind channel ID bound to `object_bytes`.
/// * `object_bytes` - Candidate power-of-two uniform frame length (`[512 KiB, 64 MiB]`).
/// * `frame` - Setup Capsule [`CloudSyncFrame`] of length `object_bytes`.
///
/// # Returns
/// [`OpenedBootstrapCapsule`], [`VaultError::UpdateRequired`] if an authentic capsule targets a newer
/// `object_bytes` size, or [`VaultError::AuthenticationFailed`] on any AEAD/password/channel failure.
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

/// Encodes `(kind, shard_index, shard_count)` into a zeroizing 16-byte plaintext locator descriptor.
///
/// # Arguments
/// * `kind` - Inner sharded object kind (`0x02`, `0x03`, `0x05`, or `0x06`).
/// * `shard_index` - Zero-based shard index (`< shard_count`) encoded in little-endian at bytes `2..4`.
/// * `shard_count` - Total shard count (`1..=MAX_SYNC_SHARDS`) encoded in little-endian at bytes `4..6`.
///
/// # Returns
/// `Zeroizing<[u8; 16]>` locator plaintext ready for [`locator_seal`].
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

/// Parses and validates a decrypted 16-byte locator buffer against expected sharded `kinds`,
/// reserved zero padding bytes, and `MAX_SYNC_SHARDS` (`2048`) bounds.
///
/// # Arguments
/// * `descriptor` - Decrypted 16-byte locator slice returned by [`locator_open`].
/// * `kinds` - Allowed payload kind tags (`&[0x02, 0x03]` for personal or `&[0x05, 0x06]` for shared).
///
/// # Returns
/// `Ok(Some(ShardDescriptor))` when `kind` is in `kinds` and indices/padding are valid, `Ok(None)` when
/// `kind` is outside `kinds`, or [`VaultError::AuthenticationFailed`] on malformed reserved bytes or shard bounds.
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
///
/// # Arguments
/// * `channel` - Active personal [`SyncChannelSecrets`] supplying `epoch_key`, `sync_epoch`, and `object_bytes`.
/// * `object_id` - 16-byte `.bin` filename identifier.
/// * `prefix` - 64-byte `outer_salt || locator` header prefix read from disk.
///
/// # Returns
/// `Ok(Some(ShardDescriptor))` for `0x02`/`0x03` shards matching `channel`, `Ok(None)` for non-matching
/// objects (capsules, CAS blobs, chaff), or [`VaultError`] if `prefix.len() != 64` or descriptor invariants fail.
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
///
/// # Arguments
/// * `discovery_key` - 32-byte shared-folder outer discovery key from [`shared_channel_discovery_key`].
/// * `folder_id` - Shared folder [`Uuid`] bound into the locator HKDF `info` and AAD.
/// * `object_bytes` - Uniform blind-pool object frame length.
/// * `object_id` - 16-byte `.bin` filename identifier.
/// * `prefix` - 64-byte `outer_salt || locator` header prefix read from disk.
///
/// # Returns
/// `Ok(Some(ShardDescriptor))` for matching `0x05`/`0x06` shards, `Ok(None)` for decoy chaff or
/// unrelated objects, or [`VaultError`] on unsupported `object_bytes`, wrong prefix length, or invalid descriptor bounds.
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

/// Parses and validates the 73-byte inner shard header (`kind`, `group_id`, `shard_index`,
/// `shard_count`, `slice_len`, `whole_sha384`) without retaining a copy of the payload slice bytes.
///
/// # Arguments
/// * `descriptor` - Outer [`ShardDescriptor`] authenticated from the 64-byte header prefix.
/// * `object_bytes` - Uniform blind-pool object byte size.
/// * `inner` - Decrypted inner frame buffer of length `sync_inner_bytes(object_bytes)`.
/// * `frame` - Borrowed [`CloudSyncFrame`] retained for deferred materialization.
///
/// # Returns
/// Lightweight `OpenShardMeta` for group admission planning, or [`VaultError::AuthenticationFailed`]
/// if inner header fields disagree with `descriptor` or exceed slice bounds.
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

/// Parses the 73-byte inner shard header via [`parse_shard_meta`] and copies the unpadded JSON
/// slice (`73..73 + slice_len`) into a `Zeroizing<Vec<u8>>`.
///
/// # Arguments
/// * `descriptor` - Outer [`ShardDescriptor`] authenticated from bytes `32..64`.
/// * `object_bytes` - Uniform blind-pool object byte size.
/// * `inner` - Decrypted inner frame buffer.
/// * `frame` - Borrowed source [`CloudSyncFrame`].
///
/// # Returns
/// `OpenShard` holding both shard metadata and the zeroizing payload slice, or [`VaultError::AuthenticationFailed`].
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

/// Splits a serialized personal delta (`0x02`) or checkpoint (`0x03`) JSON buffer into
/// `max_shard_slice_bytes(channel.object_bytes)` slices, stamps each with the whole-payload
/// `SHA-384` digest, CSPRNG-pads the tail, and seals each shard into a [`CloudSyncFrame`].
///
/// # Arguments
/// * `channel` - Active [`SyncChannelSecrets`] supplying `epoch_key`, `sync_epoch`, and `object_bytes`.
/// * `kind` - Personal sharded payload kind (`0x02` for delta, `0x03` for checkpoint).
/// * `group_id` - 16-byte operation or checkpoint identifier shared across all shards in the group.
/// * `serialized` - Serialized JSON bytes of the delta or checkpoint (`1..=maximum`).
/// * `maximum` - Byte ceiling (`MAX_DELTA_OP_BYTES` or `MAX_CHECKPOINT_BYTES`).
///
/// # Returns
/// Ordered vector of sealed [`CloudSyncFrame`] shards (`1..=MAX_SYNC_SHARDS`), or [`VaultError`].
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

/// Writes the 73-byte sharded header (`kind`, `group_id`, `shard_index`, `shard_count`,
/// `u32::le(slice.len())`, `whole_sha384`), copies `slice`, and fills trailing bytes with CSPRNG noise.
///
/// # Arguments
/// * `inner` - Mutable inner payload buffer of exact length `sync_inner_bytes(object_bytes)`.
/// * `object_bytes` - Uniform blind-pool object byte size.
/// * `header` - `ShardHeader` identifying `kind`, `group_id`, `shard_index`, and `shard_count`.
/// * `slice` - Non-empty payload slice (`<= max_shard_slice_bytes(object_bytes)`).
/// * `whole_sha384` - 48-byte `SHA-384` digest over the entire unsharded serialized payload.
///
/// # Returns
/// `Ok(())` once `inner` is populated and CSPRNG-padded, or [`VaultError`] on bounds or RNG failure.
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
///
/// # Arguments
/// * `channel` - Active personal [`SyncChannelSecrets`] (`payload.sync_epoch` must match `channel.sync_epoch`).
/// * `payload` - [`SyncDeltaPayload`] containing `<= MAX_SYNC_RECORDS_PER_FRAME` records and file manifests.
///
/// # Returns
/// Vector of sharded `0x02` [`CloudSyncFrame`]s (`<= MAX_DELTA_OP_BYTES` total JSON), or [`VaultError`].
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
///
/// # Arguments
/// * `channel` - Active personal [`SyncChannelSecrets`] (`payload.sync_epoch` must match `channel.sync_epoch`).
/// * `payload` - [`SyncCheckpointPayload`] containing `<= MAX_CHECKPOINT_RECORDS` items/files and superseded IDs.
///
/// # Returns
/// Vector of sharded `0x03` [`CloudSyncFrame`]s (`<= MAX_CHECKPOINT_BYTES` total JSON), or [`VaultError`].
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

/// Seals an owned full-state personal checkpoint (`0x03`) into `512 KiB` sharded frames, dropping
/// and zeroizing the input `Vec<SyncRecord>` and `Vec<FileSyncManifest>` immediately after JSON
/// serialization so 100,000+-item compactions and recovery rotations avoid holding both struct and
/// shard representations simultaneously in RAM.
///
/// # Arguments
/// * `channel` - Active personal [`SyncChannelSecrets`] (`payload.sync_epoch` must match `channel.sync_epoch`).
/// * `payload` - Owned [`SyncCheckpointPayload`] consumed and zeroized immediately after serialization.
///
/// # Returns
/// Vector of sharded `0x03` [`CloudSyncFrame`]s (`<= MAX_CHECKPOINT_BYTES` total JSON), or [`VaultError`].
pub fn seal_checkpoint_owned(
    channel: &SyncChannelSecrets,
    payload: SyncCheckpointPayload,
) -> Result<Vec<CloudSyncFrame>, VaultError> {
    if payload.sync_epoch != channel.sync_epoch
        || payload.records.len() > MAX_CHECKPOINT_RECORDS
        || payload.files.len() > MAX_CHECKPOINT_RECORDS
        || payload.superseded_group_ids.len() > MAX_APPLIED_OP_IDS
    {
        return Err(VaultError::Serialization);
    }
    let checkpoint_id = payload.checkpoint_id;
    let serialized =
        Zeroizing::new(serde_json::to_vec(&payload).map_err(|_| VaultError::Serialization)?);
    drop(payload);
    seal_sharded_payload(
        channel,
        0x03,
        &checkpoint_id,
        &serialized,
        MAX_CHECKPOINT_BYTES,
    )
}

/// Decrypts and authenticates a single personal `0x02`/`0x03` shard frame including its JSON slice bytes.
///
/// # Arguments
/// * `channel` - Active personal [`SyncChannelSecrets`].
/// * `frame` - Candidate [`CloudSyncFrame`] to open under `channel.epoch_key`.
///
/// # Returns
/// Authenticated `OpenShard`, or [`VaultError::AuthenticationFailed`] / [`VaultError::UpdateRequired`].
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

/// Decrypts and authenticates a single shared-folder `0x05`/`0x06` shard frame including its JSON slice bytes.
///
/// # Arguments
/// * `discovery_key` - 32-byte shared-folder outer discovery key.
/// * `folder_id` - Shared folder [`Uuid`].
/// * `object_bytes` - Uniform blind-pool object frame length.
/// * `frame` - Candidate [`CloudSyncFrame`] to open.
///
/// # Returns
/// Authenticated `OpenShard`, or [`VaultError::AuthenticationFailed`] / [`VaultError::UpdateRequired`].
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

/// Authenticates a personal `0x02`/`0x03` shard frame and extracts only its 73-byte `OpenShardMeta`
/// header (dropping the `512 KiB` inner plaintext immediately so planning retains `O(1)` memory per shard).
///
/// # Arguments
/// * `channel` - Active personal [`SyncChannelSecrets`].
/// * `frame` - Candidate [`CloudSyncFrame`] to inspect.
///
/// # Returns
/// `OpenShardMeta` for budget-aware isolated group planning, or [`VaultError`].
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

/// Authenticates a shared-folder `0x05`/`0x06` shard frame and extracts only its lightweight
/// `OpenShardMeta` header without retaining the decrypted slice in memory during group planning.
///
/// # Arguments
/// * `discovery_key` - 32-byte shared-folder outer discovery key.
/// * `folder_id` - Shared folder [`Uuid`].
/// * `object_bytes` - Uniform blind-pool object frame length.
/// * `frame` - Candidate [`CloudSyncFrame`] to inspect.
///
/// # Returns
/// `OpenShardMeta` for budget-aware isolated group planning, or [`VaultError`].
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
///
/// # Arguments
/// * `shards` - Vector of authenticated `OpenShard` slices opened in strict batch mode.
///
/// # Returns
/// Vector of complete, `SHA-384`-verified `ReassembledGroup` payloads within
/// [`MAX_BATCH_REASSEMBLED_BYTES`], or [`VaultError`] on conflicting headers, duplicate indices,
/// `whole_sha384` mismatch, or memory-budget overflow.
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

/// Enforces `max_records` cardinality bounds and per-manifest CAS invariants on decoded records and files.
///
/// # Arguments
/// * `object_bytes` - Uniform blind-pool frame size governing CAS slice count validation.
/// * `records` - Decoded [`SyncRecord`] slice from a delta or checkpoint payload.
/// * `files` - Decoded [`FileSyncManifest`] slice from a delta or checkpoint payload.
/// * `max_records` - Maximum entry count allowed (`MAX_SYNC_RECORDS_PER_FRAME` or `MAX_CHECKPOINT_RECORDS`).
///
/// # Returns
/// `Ok(())` when counts and every [`FileSyncManifest`] are valid, or [`VaultError`] otherwise.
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
    /// Collects every candidate `.bin` frame ID across all shard index buckets in this planned group.
    ///
    /// # Arguments
    /// * `self` - Planned multi-shard group whose candidate frame IDs are enumerated.
    ///
    /// # Returns
    /// Flattened `Vec<[u8; 16]>` of all candidate frame IDs (used when budget-deferring the group).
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

/// Returns `true` when `kind` identifies a personal (`0x03`) or shared-folder (`0x06`) checkpoint shard.
///
/// # Arguments
/// * `kind` - Inner payload kind tag byte.
///
/// # Returns
/// `true` for checkpoint kinds `0x03` and `0x06`; `false` otherwise.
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
///
/// # Arguments
/// * `shards` - Lightweight `OpenShardMeta` headers extracted across all authentic candidate frames.
/// * `max_batch_bytes` - Per-pass reassembled payload memory budget in bytes (`>= 1` enforced).
///
/// # Returns
/// `PlannedIsolatedGroups` partitioning frames into admitted plans, rejected IDs, incomplete-deferred IDs, and budget-deferred IDs.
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

/// Opens full slice payloads for an admitted shard group, evaluates up to
/// `MAX_DUPLICATE_INDEX_COMBINATIONS` (`32`) candidate combinations when duplicate `shard_index`
/// frames exist, verifies constant-time `whole_sha384`, and isolates any forged duplicate shards.
///
/// # Arguments
/// * `plan` - `AdmittedGroupPlan` containing candidate shard metadata grouped by `shard_index`.
/// * `open_fn` - Closure opening and authenticating a full `OpenShard` from a borrowed [`CloudSyncFrame`].
///
/// # Returns
/// `MaterializedGroupOutcome` carrying the verified `ReassembledGroup` (if found) alongside rejected and deferred object IDs.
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

/// Estimates the live in-memory footprint of a decoded [`PersonalSyncObject`] (serialized slice bytes
/// plus Rust struct overhead for decoded [`SyncRecord`]s and [`FileSyncManifest`]s).
///
/// # Arguments
/// * `raw_bytes` - Reassembled JSON byte length of the group before deserialization.
/// * `object` - Decoded [`PersonalSyncObject`] (`Delta` or `Checkpoint`).
///
/// # Returns
/// Estimated byte footprint counted against the per-pass reassembly memory budget.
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

/// Estimates the live in-memory footprint of a decoded [`SharedSyncObject`] (ciphertext bytes plus
/// hybrid post-quantum `recipient_grants` envelope overhead).
///
/// # Arguments
/// * `raw_bytes` - Reassembled JSON byte length of the shared-folder bundle.
/// * `object` - Decoded [`SharedSyncObject`].
///
/// # Returns
/// Estimated byte footprint counted against the per-pass reassembly memory budget.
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

/// Deserializes and validates a `SHA-384`-verified personal `ReassembledGroup` into a
/// [`PersonalSyncObject`], returning the group's `object_ids` on failure so only the bad group is rejected.
///
/// # Arguments
/// * `channel` - Active personal [`SyncChannelSecrets`] verifying `sync_epoch` and `object_bytes`.
/// * `group` - Verified `ReassembledGroup` (`kind` `0x02` or `0x03`).
///
/// # Returns
/// `Ok(PersonalSyncObject)` when JSON, `group_id`, `sync_epoch`, metadata, and record caps pass, or
/// `Err(object_ids)` listing the shard IDs to isolate as rejected.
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

/// Deserializes and validates a `SHA-384`-verified shared-folder `ReassembledGroup` into a
/// [`SharedSyncObject`], returning `Err(object_ids)` on schema or folder mismatch for fault isolation.
///
/// # Arguments
/// * `folder_id` - Expected shared folder [`Uuid`].
/// * `object_bytes` - Expected uniform blind-pool frame size.
/// * `group` - Verified `ReassembledGroup` (`kind` `0x05` or `0x06`).
///
/// # Returns
/// `Ok(SharedSyncObject)` when format version, `object_bytes`, `folder_id`, `key_epoch`, and grant caps pass,
/// or `Err(object_ids)` listing the shard IDs to reject.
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
///
/// # Arguments
/// * `channel` - Active personal [`SyncChannelSecrets`].
/// * `frames` - Slice of candidate [`CloudSyncFrame`]s read from `<data_dir>/<blind_channel_id>/`.
///
/// # Returns
/// [`PersonalBatchOpenOutput`] partitioning admitted objects, rejected frame IDs, and deferred frame IDs,
/// or [`VaultError::UpdateRequired`] / [`VaultError::AuthenticationFailed`] if `channel.object_bytes` is unsupported/invalid.
pub fn open_personal_objects_isolated(
    channel: &SyncChannelSecrets,
    frames: &[CloudSyncFrame],
) -> Result<PersonalBatchOpenOutput, VaultError> {
    open_personal_objects_isolated_with_budget(channel, frames, MAX_BATCH_REASSEMBLED_BYTES)
}

/// Decrypts and reassembles personal delta (`0x02`) and checkpoint (`0x03`) groups with per-shard
/// and per-group fault isolation, deferring additional complete groups once `max_batch_bytes` of
/// reassembled payloads have been admitted in this pass.
///
/// # Arguments
/// * `channel` - Active personal [`SyncChannelSecrets`].
/// * `frames` - Candidate [`CloudSyncFrame`]s to inspect and reassemble.
/// * `max_batch_bytes` - Per-pass reassembled memory budget in bytes (`>= 1` enforced, always admitting at least one complete group).
///
/// # Returns
/// [`PersonalBatchOpenOutput`] with admitted [`PersonalSyncObject`]s, rejected IDs, incomplete-deferred IDs, and budget-deferred IDs, or [`VaultError`].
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
///
/// # Arguments
/// * `channel` - Active personal [`SyncChannelSecrets`].
/// * `frames` - Strict-mode [`CloudSyncFrame`] slice where any tampered shard fails the entire call.
///
/// # Returns
/// Vector of complete [`PersonalSyncObject`]s (incomplete multi-shard groups are omitted cleanly),
/// or [`VaultError`] if any shard fails AEAD, `SHA-384`, JSON schema, or memory-budget checks.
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

/// Computes a zeroizing 48-byte `HMAC-SHA384` tag over concatenated `parts` under a 32-byte `key`.
///
/// # Arguments
/// * `key` - 32-byte HMAC key (such as [`cas_id_key`]).
/// * `parts` - Ordered message slices fed sequentially into the MAC state.
///
/// # Returns
/// `Zeroizing<[u8; 48]>` `HMAC-SHA384` digest, or [`VaultError::Crypto`] if MAC setup fails.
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
///
/// # Arguments
/// * `channel` - Active [`SyncChannelSecrets`] supplying `channel_root_secret` (stable across epoch rotations).
///
/// # Returns
/// `Zeroizing<[u8; 32]>` `cas_id_key` derived via `HKDF-SHA384`, or [`VaultError::Crypto`].
pub fn cas_id_key(channel: &SyncChannelSecrets) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    hkdf_sha384_32(
        channel.channel_root_secret.as_slice(),
        b"coyote:v1:cnsa2:sync-cas-id-salt",
        b"coyote:v1:cnsa2:sync-cas-id-key",
    )
}

/// Computes the 16-byte content-addressed filename ID for an attachment slice:
/// `HMAC-SHA384(cas_id_key, u32::le(object_bytes) || u32::le(raw_chunk.len()) || raw_chunk)[..16]`.
///
/// # Arguments
/// * `channel` - Active [`SyncChannelSecrets`] deriving `cas_id_key`.
/// * `object_bytes` - Uniform blind-pool object size bound into the MAC input.
/// * `raw_chunk` - Non-empty raw attachment slice (`1..=max_cas_chunk_bytes(object_bytes)`).
///
/// # Returns
/// Deterministic 16-byte content-addressed `blob_id`, or [`VaultError`] if `raw_chunk` or `object_bytes` is out of bounds.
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
///
/// # Arguments
/// * `channel` - Active [`SyncChannelSecrets`] deriving `cas_id_key`.
/// * `bytes` - Complete unchunked attachment plaintext bytes.
///
/// # Returns
/// 32-byte truncated `HMAC-SHA384` tag prefixed with `"coyote:v1:cnsa2:sync-cas-file"`, or [`VaultError`].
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
///
/// # Arguments
/// * `channel` - Active [`SyncChannelSecrets`] deriving `cas_id_key`.
/// * `manifest` - [`FileSyncManifest`] declaring `total_size`, `blob_ids`, and `file_hmac`.
/// * `bytes` - Reassembled attachment plaintext bytes to verify.
///
/// # Returns
/// `Ok(())` when `manifest` is valid, `bytes.len() == manifest.total_size`, and `file_hmac` matches
/// in constant time; otherwise [`VaultError::AuthenticationFailed`] / [`VaultError::UpdateRequired`].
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
///
/// # Arguments
/// * `channel` - Active [`SyncChannelSecrets`] supplying `channel_root_secret` and `object_bytes`.
/// * `raw_chunk` - Non-empty raw attachment slice (`<= max_cas_chunk_bytes(channel.object_bytes)`).
///
/// # Returns
/// [`SealedCasBlob`] pairing the deterministic 16-byte `blob_id` with its encrypted `512 KiB` [`CloudSyncFrame`], or [`VaultError`].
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
///
/// # Arguments
/// * `channel` - Active [`SyncChannelSecrets`] supplying `channel_root_secret` and `object_bytes`.
/// * `expected_blob_id` - Expected 16-byte content-addressed `blob_id` from a [`FileSyncManifest`].
/// * `frame` - Encrypted `0x04` [`CloudSyncFrame`] read from `<data_dir>/<blind_channel_id>/<blob_id>.bin`.
///
/// # Returns
/// `Zeroizing<Vec<u8>>` raw attachment chunk verified against `expected_blob_id` in constant time,
/// or [`VaultError::AuthenticationFailed`] / [`VaultError::UpdateRequired`].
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
///
/// # Arguments
/// * `channel` - Active [`SyncChannelSecrets`].
/// * `bytes` - Raw unchunked file attachment plaintext (`<= MAX_FILE_BYTES`).
///
/// # Returns
/// Ordered vector of [`SealedCasBlob`] objects (empty when `bytes` is empty), or [`VaultError`].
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
///
/// # Arguments
/// * `folder_id` - Shared folder [`Uuid`] bound into HKDF `info`.
/// * `epoch_one_anchor` - 48-byte `SHA-384` epoch-1 anchor of the shared folder's reverse hash chain.
/// * `object_bytes` - Power-of-two uniform blind-pool frame size.
///
/// # Returns
/// `Zeroizing<[u8; 32]>` outer discovery key protecting `0x05`/`0x06` shard envelopes (while inner
/// items remain encrypted under the epoch `FEK`), or [`VaultError`].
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
///
/// # Arguments
/// * `discovery_key` - 32-byte shared-folder outer discovery key from [`shared_channel_discovery_key`].
/// * `group_id` - 16-byte group identifier shared across all shards of this bundle.
/// * `bundle` - Authenticated [`crate::sharing::SharedFolderSyncBundle`] (`key_epoch > 0`, `<= MAX_FOLDER_MEMBERS + 1` grants).
/// * `checkpoint` - Selects `0x06` full-folder/revocation checkpoint when `true`, or `0x05` delta when `false`.
///
/// # Returns
/// Ordered vector of sharded [`CloudSyncFrame`]s of size `bundle.object_bytes`, or [`VaultError`].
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
///
/// # Arguments
/// * `discovery_key` - 32-byte shared-folder outer discovery key.
/// * `folder_id` - Expected shared folder [`Uuid`].
/// * `object_bytes` - Uniform blind-pool frame length (`524,288` in `v1`).
/// * `frames` - Candidate [`CloudSyncFrame`]s read from the shared folder's blind channel directory.
///
/// # Returns
/// [`SharedBatchOpenOutput`] partitioning admitted [`SharedSyncObject`]s (checkpoints first),
/// rejected frame IDs, and deferred frame IDs, or [`VaultError`].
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
///
/// # Arguments
/// * `discovery_key` - 32-byte shared-folder outer discovery key.
/// * `folder_id` - Expected shared folder [`Uuid`].
/// * `object_bytes` - Uniform blind-pool frame length.
/// * `frames` - Candidate [`CloudSyncFrame`]s to inspect and reassemble.
/// * `max_batch_bytes` - Per-pass reassembled memory budget in bytes (`>= 1` enforced).
///
/// # Returns
/// [`SharedBatchOpenOutput`] ensuring forged colliding `group_id` or duplicate-index shards never
/// suppress valid `0x06` revocation checkpoints or `0x05` deltas, or [`VaultError`].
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
///
/// # Arguments
/// * `discovery_key` - 32-byte shared-folder outer discovery key.
/// * `folder_id` - Expected shared folder [`Uuid`].
/// * `object_bytes` - Uniform blind-pool frame length (`524,288` in `v1`).
/// * `frames` - Strict-mode [`CloudSyncFrame`] slice where any tampered shard fails the call.
///
/// # Returns
/// Vector of complete [`SharedSyncObject`] bundles (omitting incomplete in-flight multi-shard groups),
/// or [`VaultError::AuthenticationFailed`] / [`VaultError::UpdateRequired`].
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
