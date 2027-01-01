// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Hybrid Logical Clocks (HLC), field-level CRDT conflict resolution, and blind sync wire types.
//!
//! Combines deterministic per-field HLC timestamps ([`FieldClocks`]) with tombstones, losing-password
//! history preservation, `ISO/IEC 7816-4` `4 KiB` bundle padding, and the uniform `512 KiB`
//! magic-free blind sync object framing re-exported from [`binary`].
//!
//! # Protocol & Security Invariants
//!
//! - **Bounded Remote HLC Validation ([`HlcClock`]):** Rejects peer timestamps drifting more than
//!   [`MAX_HLC_DRIFT_MS`] (`24` hours) ahead of local wall-clock time or carrying logical counters
//!   above [`MAX_REMOTE_HLC_LOGICAL`] (`65,535`), collapsing violations to
//!   [`VaultError::AuthenticationFailed`] so clock-poisoning peers cannot pin future LWW winners.
//! - **Deterministic Field-Level CRDT Merges ([`merge_crdt_records`]):** Resolves concurrent edits
//!   per field on `Real` and `File` items, preserves losing non-empty passwords inside
//!   `password_history`, honors `history_cleared_hlc` floors, unions `SharedFolder` member lists
//!   within matching key epochs, and breaks exact HLC ties via canonical JSON byte ordering.
//! - **Headless Zeroizing Memory Discipline:** Executes strictly in pure Rust with zero I/O or
//!   system-clock access (callers supply `now_wall_ms`), zeroizing decrypted [`SyncWirePayload`]
//!   batches, HKDF outputs, and temporary tie-breaker serializations on drop.

pub mod binary;
#[doc(inline)]
pub use binary::*;

use std::fmt::Write;

use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use hkdf::Hkdf;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::Sha384;
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    VaultError,
    envelope::{PasswordHistoryEntry, RecordKind, VaultRecord, normalize_password_history},
};

/// Maximum tolerated forward wall-clock drift (`24` hours = `86,400,000` ms) on remote HLC timestamps.
pub const MAX_HLC_DRIFT_MS: u64 = 86_400_000;
/// Maximum logical counter value (`65,535`) accepted on remote HLC timestamps before advancing `wall_ms`.
pub const MAX_REMOTE_HLC_LOGICAL: u32 = 65_535;
/// `ISO/IEC 7816-4` block padding quantum (`4,096` bytes) applied to inner shared-folder sync plaintexts.
pub const SYNC_PAD_BLOCK_SIZE: usize = 4096;
/// Maximum unpadded serialized plaintext size (`384 MiB`, aligned to `MAX_CHECKPOINT_BYTES`) permitted for a single sync wire bundle.
pub const MAX_SYNC_BUNDLE_PLAINTEXT_BYTES: usize = MAX_CHECKPOINT_BYTES;
/// Maximum `XChaCha20-Poly1305` ciphertext size (`384 MiB + 4 KiB + 16 B`) permitted for a padded sync bundle.
pub const MAX_SYNC_BUNDLE_CIPHERTEXT_BYTES: usize =
    MAX_SYNC_BUNDLE_PLAINTEXT_BYTES + SYNC_PAD_BLOCK_SIZE + 16;
/// Byte width (`32` bytes = `256` bits) of a blind sync channel directory identifier.
pub const SYNC_CHANNEL_ID_BYTES: usize = 32;

/// Opaque 32-byte blind directory identifier (`<64-lowercase-hex>`) for a shared-folder sync pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyncChannelId([u8; SYNC_CHANNEL_ID_BYTES]);

impl SyncChannelId {
    /// Formats the 32-byte sync channel identifier as a 64-character lowercase ASCII hexadecimal string.
    ///
    /// # Arguments
    /// * `self` - Channel identifier to format for `<data_dir>/<channel_id>/` directory naming.
    ///
    /// # Returns
    /// 64-character lowercase hexadecimal [`String`].
    pub fn to_hex(&self) -> String {
        let mut output = String::with_capacity(SYNC_CHANNEL_ID_BYTES * 2);
        for byte in self.0 {
            let _ = write!(output, "{byte:02x}");
        }
        output
    }

    /// Parses a 64-character ASCII hexadecimal string into a 32-byte [`SyncChannelId`].
    ///
    /// # Arguments
    /// * `text` - Candidate 64-character hexadecimal channel identifier string.
    ///
    /// # Returns
    /// Decoded [`SyncChannelId`], or [`VaultError::Serialization`] if `text` is not 64 valid ASCII hex digits.
    pub fn from_hex(text: &str) -> Result<Self, VaultError> {
        if text.len() != SYNC_CHANNEL_ID_BYTES * 2 || !text.is_ascii() {
            return Err(VaultError::Serialization);
        }
        let mut bytes = [0u8; SYNC_CHANNEL_ID_BYTES];
        let (pairs, _) = text.as_bytes().as_chunks::<2>();
        for (slot, pair) in bytes.iter_mut().zip(pairs) {
            let high = pair.first().and_then(|value| hex_nibble(*value));
            let low = pair.get(1).and_then(|value| hex_nibble(*value));
            let (Some(high), Some(low)) = (high, low) else {
                return Err(VaultError::Serialization);
            };
            *slot = (high << 4) | low;
        }
        Ok(Self(bytes))
    }
}

/// Converts a single ASCII hexadecimal byte (`0-9`, `a-f`, `A-F`) into its 4-bit numeric value.
///
/// # Arguments
/// * `value` - Raw ASCII byte to decode.
///
/// # Returns
/// `Some(0..=15)` when `value` is an ASCII hex digit, or `None` otherwise.
fn hex_nibble(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        b'A'..=b'F' => Some(value - b'A' + 10),
        _ => None,
    }
}

/// Derives a shared folder's blind channel directory identifier bound to `folder_id`, the
/// reverse hash-chain `epoch_one_anchor`, and `u32::le(object_bytes)` via `HKDF-SHA384`.
///
/// # Arguments
/// * `folder_id` - Unique shared folder UUID used as the HKDF salt.
/// * `epoch_one_anchor` - 48-byte `SHA-384` epoch-1 anchor of the shared folder's reverse hash chain.
/// * `object_bytes` - Uniform blind-pool object frame size in bytes (must pass [`is_valid_object_bytes_shape`]).
///
/// # Returns
/// Deterministic 32-byte [`SyncChannelId`], or [`VaultError`] if `object_bytes` is malformed or HKDF fails.
pub fn derive_shared_folder_sync_channel_id(
    folder_id: &Uuid,
    epoch_one_anchor: &[u8; 48],
    object_bytes: u32,
) -> Result<SyncChannelId, VaultError> {
    if !is_valid_object_bytes_shape(object_bytes) {
        return Err(VaultError::Serialization);
    }
    let hkdf = Hkdf::<Sha384>::new(Some(folder_id.as_bytes()), epoch_one_anchor);
    let mut info = Vec::with_capacity(52);
    info.extend_from_slice(b"coyote:v1:cnsa2:sync-channel-id:shared-folder-v1:");
    info.extend_from_slice(&object_bytes.to_le_bytes());
    let mut output = Zeroizing::new([0u8; SYNC_CHANNEL_ID_BYTES]);
    hkdf.expand(&info, output.as_mut_slice())
        .map_err(|_| VaultError::Crypto("sync channel ID expansion failed"))?;
    Ok(SyncChannelId(*output))
}

/// Per-field Hybrid Logical Clock vector enabling concurrent field-level CRDT merges on a [`VaultRecord`].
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
    #[serde(default, skip_serializing_if = "HlcTimestamp::is_zero")]
    pub totp: HlcTimestamp,
    #[serde(default, skip_serializing_if = "HlcTimestamp::is_zero")]
    pub details: HlcTimestamp,
    #[serde(default, skip_serializing_if = "HlcTimestamp::is_zero")]
    pub custom_fields: HlcTimestamp,
    #[serde(default, skip_serializing_if = "HlcTimestamp::is_zero")]
    pub organization: HlcTimestamp,
    #[serde(default, skip_serializing_if = "HlcTimestamp::is_zero")]
    pub trash: HlcTimestamp,
    #[serde(default, skip_serializing_if = "HlcTimestamp::is_zero")]
    pub step_up: HlcTimestamp,
    #[serde(default, skip_serializing_if = "HlcTimestamp::is_zero")]
    pub passkey: HlcTimestamp,
}

impl FieldClocks {
    /// Initializes every field clock slot to the identical HLC timestamp `ts`.
    ///
    /// # Arguments
    /// * `ts` - [`HlcTimestamp`] assigned uniformly across all tracked record fields.
    ///
    /// # Returns
    /// [`FieldClocks`] with every field set to `ts`.
    pub fn uniform(ts: HlcTimestamp) -> Self {
        Self {
            title: ts,
            username: ts,
            password: ts,
            url: ts,
            notes: ts,
            folder: ts,
            totp: ts,
            details: ts,
            custom_fields: ts,
            organization: ts,
            trash: ts,
            step_up: ts,
            passkey: ts,
        }
    }

    /// Computes the maximum [`HlcTimestamp`] across all 13 tracked field clocks.
    ///
    /// # Arguments
    /// * `self` - Field clock vector to inspect.
    ///
    /// # Returns
    /// Highest [`HlcTimestamp`] present in any field of `self`.
    pub fn max_clock(&self) -> HlcTimestamp {
        self.title
            .max(self.username)
            .max(self.password)
            .max(self.url)
            .max(self.notes)
            .max(self.folder)
            .max(self.totp)
            .max(self.details)
            .max(self.custom_fields)
            .max(self.organization)
            .max(self.trash)
            .max(self.step_up)
            .max(self.passkey)
    }

    /// Constructs the canonical baseline [`FieldClocks`] for `record` at timestamp `ts`, leaving
    /// unpopulated optional fields (`totp`, login `details`, `custom_fields`, `organization`, `trash`) at zero.
    ///
    /// # Arguments
    /// * `record` - [`VaultRecord`] whose populated fields determine non-zero baseline clocks.
    /// * `ts` - [`HlcTimestamp`] assigned to all active fields on `record`.
    ///
    /// # Returns
    /// Baseline [`FieldClocks`] matching `record`'s populated structure.
    pub fn baseline_for_record(record: &VaultRecord, ts: HlcTimestamp) -> Self {
        Self {
            title: ts,
            username: ts,
            password: ts,
            url: ts,
            notes: ts,
            folder: ts,
            totp: if record.totp.is_some() {
                ts
            } else {
                HlcTimestamp::default()
            },
            details: if !record.item_type.is_login() || record.details.is_some() {
                ts
            } else {
                HlcTimestamp::default()
            },
            custom_fields: if record.custom_fields.is_empty() {
                HlcTimestamp::default()
            } else {
                ts
            },
            organization: if record.kind == crate::envelope::RecordKind::Real
                && (record.favorite
                    || record.personal_folder_id.is_some()
                    || !record.tags.is_empty())
            {
                ts
            } else {
                HlcTimestamp::default()
            },
            trash: if matches!(record.kind, RecordKind::Real | RecordKind::File)
                && record.trashed_at_unix.is_some()
            {
                ts
            } else {
                HlcTimestamp::default()
            },
            step_up: if record.kind == RecordKind::Real && record.require_step_up {
                ts
            } else {
                HlcTimestamp::default()
            },
            passkey: if record.kind == RecordKind::Real && record.passkey.is_some() {
                ts
            } else {
                HlcTimestamp::default()
            },
        }
    }

    /// Materializes effective [`FieldClocks`] for `record`, backfilling any zero optional-field
    /// clocks from `record.hlc` when those fields are populated or synthesizing [`Self::baseline_for_record`].
    ///
    /// # Arguments
    /// * `record` - [`VaultRecord`] whose explicit `clocks` or record-level `hlc` are resolved.
    ///
    /// # Returns
    /// Complete [`FieldClocks`] ready for field-by-field CRDT comparison.
    pub fn for_record(record: &VaultRecord) -> Self {
        if let Some(mut clocks) = record.clocks {
            if record.totp.is_some() && clocks.totp.is_zero() {
                clocks.totp = record.hlc;
            }
            if (!record.item_type.is_login() || record.details.is_some())
                && clocks.details.is_zero()
            {
                clocks.details = record.hlc;
            }
            if !record.custom_fields.is_empty() && clocks.custom_fields.is_zero() {
                clocks.custom_fields = record.hlc;
            }
            if record.kind != crate::envelope::RecordKind::Real {
                clocks.organization = HlcTimestamp::default();
            } else if (record.favorite
                || record.personal_folder_id.is_some()
                || !record.tags.is_empty())
                && clocks.organization.is_zero()
            {
                clocks.organization = record.hlc;
            }
            if matches!(record.kind, RecordKind::Real | RecordKind::File)
                && record.trashed_at_unix.is_some()
                && clocks.trash.is_zero()
            {
                clocks.trash = record.hlc;
            }
            if record.kind != RecordKind::Real {
                clocks.step_up = HlcTimestamp::default();
                clocks.passkey = HlcTimestamp::default();
            } else {
                if record.require_step_up && clocks.step_up.is_zero() {
                    clocks.step_up = record.hlc;
                }
                if record.passkey.is_some() && clocks.passkey.is_zero() {
                    clocks.passkey = record.hlc;
                }
            }
            clocks
        } else {
            Self::baseline_for_record(record, record.hlc)
        }
    }

    /// Compresses `self` to `None` when it equals [`Self::baseline_for_record`] at `record_hlc`,
    /// avoiding redundant serialized field-clock JSON when all fields share the record timestamp.
    ///
    /// # Arguments
    /// * `self` - Candidate [`FieldClocks`] produced after an edit or CRDT merge.
    /// * `record` - Resulting [`VaultRecord`] whose active fields define the baseline shape.
    /// * `record_hlc` - Record-level [`HlcTimestamp`] compared against `self`.
    ///
    /// # Returns
    /// `None` if `self` is identical to the baseline at `record_hlc`, or `Some(self)` when fields diverged.
    pub fn into_normalized_option_for_record(
        self,
        record: &VaultRecord,
        record_hlc: HlcTimestamp,
    ) -> Option<Self> {
        if self == Self::baseline_for_record(record, record_hlc) {
            None
        } else {
            Some(self)
        }
    }
}

/// 20-byte Hybrid Logical Clock timestamp (`wall_ms: u64`, `logical: u32`, `node_id: u64`)
/// providing a total causal + lexicographical ordering across offline devices.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Zeroize)]
pub struct HlcTimestamp {
    pub wall_ms: u64,
    pub logical: u32,
    pub node_id: u64,
}

impl HlcTimestamp {
    /// Returns `true` when all three components (`wall_ms`, `logical`, `node_id`) are zero.
    ///
    /// # Arguments
    /// * `self` - Timestamp to test against `HlcTimestamp::default()`.
    ///
    /// # Returns
    /// `true` for the all-zero default timestamp; `false` otherwise.
    pub fn is_zero(&self) -> bool {
        *self == Self::default()
    }

    /// Encodes `(wall_ms, logical, node_id)` into a 20-byte big-endian array preserving lexicographical sort order.
    ///
    /// # Arguments
    /// * `self` - Timestamp to pack into big-endian wire bytes.
    ///
    /// # Returns
    /// 20-byte array (`wall_ms[8] || logical[4] || node_id[8]`).
    pub fn to_bytes(&self) -> [u8; 20] {
        let mut output = [0u8; 20];
        let (wall, rest) = output.split_at_mut(8);
        let (logical, node) = rest.split_at_mut(4);
        wall.copy_from_slice(&self.wall_ms.to_be_bytes());
        logical.copy_from_slice(&self.logical.to_be_bytes());
        node.copy_from_slice(&self.node_id.to_be_bytes());
        output
    }

    /// Decodes a 20-byte big-endian `(wall_ms, logical, node_id)` array back into an [`HlcTimestamp`].
    ///
    /// # Arguments
    /// * `bytes` - 20-byte big-endian wire representation produced by [`Self::to_bytes`].
    ///
    /// # Returns
    /// Reconstructed [`HlcTimestamp`].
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
    /// Serializes this 20-byte [`HlcTimestamp`] as unpadded standard Base64 text.
    ///
    /// # Arguments
    /// * `serializer` - Serde [`Serializer`] target.
    ///
    /// # Returns
    /// Serialized Base64 string token or `S::Error`.
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&STANDARD_NO_PAD.encode(self.to_bytes()))
    }
}

impl<'de> Deserialize<'de> for HlcTimestamp {
    /// Deserializes a length-bounded Base64 string (`20` decoded bytes) into an [`HlcTimestamp`].
    ///
    /// # Arguments
    /// * `deserializer` - Serde [`Deserializer`] source.
    ///
    /// # Returns
    /// Decoded [`HlcTimestamp`], or `D::Error` if Base64 syntax or decoded length (`!= 20`) is invalid.
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let encoded = crate::pqc::deserialize_bounded_base64_str(deserializer, 20)?;
        let decoded = crate::pqc::decode_base64_bounded(&encoded, 20)
            .map_err(|_| serde::de::Error::custom("invalid HLC Base64"))?;
        let bytes = <[u8; 20]>::try_from(decoded.as_slice())
            .map_err(|_| serde::de::Error::custom("invalid HLC length"))?;
        Ok(Self::from_bytes(&bytes))
    }
}

/// Stateful Hybrid Logical Clock generator with a random non-zero 64-bit session `node_id` and
/// drift-bounded remote timestamp observation.
#[derive(Clone)]
pub struct HlcClock {
    node_id: u64,
    last: HlcTimestamp,
}

impl HlcClock {
    /// Initializes a new [`HlcClock`] with a freshly sampled non-zero 64-bit CSPRNG `node_id`.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// Fresh [`HlcClock`] at `HlcTimestamp::default()`, or [`VaultError::Rng`] if CSPRNG sampling fails.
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

    /// Forks a sibling [`HlcClock`] (such as an isolated per-shared-folder clock) sharing `self.node_id`
    /// while resetting `last` to zero so shared-folder drift cannot skew the personal clock.
    ///
    /// # Arguments
    /// * `self` - Parent [`HlcClock`] whose `node_id` is inherited.
    ///
    /// # Returns
    /// Independent [`HlcClock`] carrying `self.node_id` and `last = HlcTimestamp::default()`.
    pub fn fork_with_same_node_id(&self) -> Self {
        Self {
            node_id: self.node_id,
            last: HlcTimestamp::default(),
        }
    }

    /// Returns the most recent [`HlcTimestamp`] observed or emitted by this clock.
    ///
    /// # Arguments
    /// * `self` - Clock state to inspect.
    ///
    /// # Returns
    /// Current high-water [`HlcTimestamp`].
    pub fn last(&self) -> HlcTimestamp {
        self.last
    }

    /// Advances `self.last` monotonically to `max(self.last, *ts)` for trusted locally persisted records.
    ///
    /// # Arguments
    /// * `ts` - Trusted local [`HlcTimestamp`] loaded from the vault database.
    ///
    /// # Returns
    /// `()` after updating `self.last`.
    pub fn observe_local(&mut self, ts: &HlcTimestamp) {
        self.last = self.last.max(*ts);
    }

    /// Advances the clock for a local mutation at `now_wall_ms`, rolling `logical` over into
    /// `wall_ms + 1` at [`MAX_REMOTE_HLC_LOGICAL`] while enforcing [`MAX_HLC_DRIFT_MS`].
    ///
    /// # Arguments
    /// * `now_wall_ms` - Current local Unix epoch wall-clock time in milliseconds.
    ///
    /// # Returns
    /// Strictly greater [`HlcTimestamp`] stamped with `self.node_id`, or [`VaultError::Crypto`] if
    /// integer overflow or the 24-hour drift ceiling is reached.
    pub fn tick(&mut self, now_wall_ms: u64) -> Result<HlcTimestamp, VaultError> {
        let mut wall_ms = now_wall_ms.max(self.last.wall_ms);
        let logical = if wall_ms == self.last.wall_ms {
            if self.last.logical >= MAX_REMOTE_HLC_LOGICAL {
                wall_ms = self
                    .last
                    .wall_ms
                    .checked_add(1)
                    .ok_or(VaultError::Crypto("HLC timestamp overflow"))?;
                if wall_ms > now_wall_ms.saturating_add(MAX_HLC_DRIFT_MS) {
                    return Err(VaultError::Crypto("HLC clock drift ceiling reached"));
                }
                0
            } else {
                self.last
                    .logical
                    .checked_add(1)
                    .ok_or(VaultError::Crypto("HLC logical counter overflow"))?
            }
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

    /// Validates an untrusted peer [`HlcTimestamp`] against `now_wall_ms + MAX_HLC_DRIFT_MS` and
    /// [`MAX_REMOTE_HLC_LOGICAL`] before advancing `self.last`.
    ///
    /// # Arguments
    /// * `remote` - Peer [`HlcTimestamp`] extracted from an incoming sync payload.
    /// * `now_wall_ms` - Current local Unix epoch wall-clock time in milliseconds.
    ///
    /// # Returns
    /// `Ok(())` when `remote` is within drift and logical bounds, or [`VaultError::AuthenticationFailed`]
    /// if `remote` exceeds the 24-hour forward drift ceiling or logical counter bound.
    pub fn validate_and_observe_remote(
        &mut self,
        remote: &HlcTimestamp,
        now_wall_ms: u64,
    ) -> Result<(), VaultError> {
        let max_wall_ms = now_wall_ms.saturating_add(MAX_HLC_DRIFT_MS);
        if remote.wall_ms > max_wall_ms
            || remote.logical > MAX_REMOTE_HLC_LOGICAL
            || (remote.wall_ms == max_wall_ms && remote.logical >= MAX_REMOTE_HLC_LOGICAL)
        {
            return Err(VaultError::AuthenticationFailed);
        }
        self.observe_local(remote);
        Ok(())
    }
}

/// Validates and observes every HLC timestamp embedded inside `record` (top-level `hlc`, all
/// [`FieldClocks`], `history_cleared_hlc`, `password_history`, and `file` parent/content clocks).
///
/// # Arguments
/// * `record` - Incoming peer [`VaultRecord`] to validate prior to CRDT merge.
/// * `clock` - Scoped [`HlcClock`] (personal or shared-folder) to advance upon valid timestamps.
/// * `now_wall_ms` - Current local Unix epoch wall-clock time in milliseconds.
///
/// # Returns
/// `Ok(())` when every timestamp on `record` passes drift/logical validation, or
/// [`VaultError::AuthenticationFailed`] on the first out-of-bounds timestamp.
pub fn validate_and_observe_record_hlcs(
    record: &VaultRecord,
    clock: &mut HlcClock,
    now_wall_ms: u64,
) -> Result<(), VaultError> {
    clock.validate_and_observe_remote(&record.hlc, now_wall_ms)?;
    if let Some(clocks) = &record.clocks {
        for ts in [
            &clocks.title,
            &clocks.username,
            &clocks.password,
            &clocks.url,
            &clocks.notes,
            &clocks.folder,
            &clocks.totp,
            &clocks.details,
            &clocks.custom_fields,
            &clocks.organization,
            &clocks.trash,
            &clocks.step_up,
            &clocks.passkey,
        ] {
            clock.validate_and_observe_remote(ts, now_wall_ms)?;
        }
    }
    clock.validate_and_observe_remote(&record.history_cleared_hlc, now_wall_ms)?;
    for entry in &record.password_history {
        clock.validate_and_observe_remote(&entry.replaced_hlc, now_wall_ms)?;
    }
    if let Some(file) = &record.file {
        clock.validate_and_observe_remote(&file.parent_hlc, now_wall_ms)?;
        clock.validate_and_observe_remote(&file.content_hlc, now_wall_ms)?;
    }
    Ok(())
}

/// Counts of inserted, merged, and unchanged records produced by an atomic CRDT merge transaction,
/// plus exact `O(|delta|)` active passkey RP changes for mobile RP-tag index maintenance.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SyncMergeReport {
    pub inserted: usize,
    pub merged: usize,
    pub unchanged: usize,
    pub added_active_passkey_rps: std::collections::BTreeSet<String>,
    pub removed_active_passkey: bool,
}

/// Decoded attachment payload (`file_id`, 48-byte `SHA-384`, and bounded Base64 bytes) carried in [`SyncWirePayload`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct SyncedFilePayload {
    #[zeroize(skip)]
    pub file_id: uuid::Uuid,
    #[serde(with = "crate::files::sha384_base64")]
    pub sha384: [u8; 48],
    #[serde(deserialize_with = "deserialize_file_data_base64")]
    pub data_base64: String,
}

/// Deserializes Base64-encoded file attachment bytes while enforcing `MAX_FILE_BYTES` (`12 MiB`) pre-allocation bounds.
///
/// # Arguments
/// * `deserializer` - Serde [`Deserializer`] reading the `data_base64` string field.
///
/// # Returns
/// Bounded Base64 [`String`], or `D::Error` if the encoded length exceeds `MAX_FILE_BYTES`.
fn deserialize_file_data_base64<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    let mut encoded =
        crate::pqc::deserialize_bounded_base64_str(deserializer, crate::files::MAX_FILE_BYTES)?;
    Ok(std::mem::take(&mut *encoded))
}

/// Decrypted record/file batch carried inside `SharedFolderSyncBundle` and local CRDT merges.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncWirePayload {
    #[serde(default)]
    pub device_metadata: SyncDeviceMetadata,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notices: Vec<SyncControlNotice>,
    pub records: Vec<(uuid::Uuid, VaultRecord)>,
    pub files: Vec<SyncedFilePayload>,
}

impl Drop for SyncWirePayload {
    /// Zeroizes device metadata, control notices, all [`VaultRecord`] plaintext fields, and
    /// Base64 file attachment buffers when [`SyncWirePayload`] leaves scope.
    ///
    /// # Arguments
    /// * `self` - Mutable [`SyncWirePayload`] being dropped.
    ///
    /// # Returns
    /// `()` after scrubbing all secret-bearing heap buffers.
    fn drop(&mut self) {
        self.device_metadata.zeroize();
        self.notices.zeroize();
        for (_, record) in &mut self.records {
            record.zeroize();
        }
        for file in &mut self.files {
            file.data_base64.zeroize();
        }
    }
}

/// Pads `plaintext` to a multiple of [`SYNC_PAD_BLOCK_SIZE`] (`4,096` bytes) using unambiguous
/// `ISO/IEC 7816-4` `0x80 || 0x00*` padding inside a zeroizing buffer.
///
/// # Arguments
/// * `plaintext` - Unpadded sync bundle bytes (`<= MAX_SYNC_BUNDLE_PLAINTEXT_BYTES`).
///
/// # Returns
/// `Zeroizing<Vec<u8>>` padded to `4 KiB` alignment, or [`VaultError::Serialization`] on size overflow.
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

/// Validates and strips `ISO/IEC 7816-4` `0x80 || 0x00*` `4 KiB` block padding from decrypted sync bytes.
///
/// # Arguments
/// * `padded` - Decrypted `4 KiB`-aligned buffer produced by [`pad_sync_bytes`].
///
/// # Returns
/// Borrowed unpadded plaintext slice `&padded[..marker_index]`, or [`VaultError::AuthenticationFailed`]
/// if alignment, length bounds, or the trailing `0x80` padding marker is invalid.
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

/// Compares two [`VaultRecord`]s for semantic equality while ignoring `revision`, `updated_at_unix`,
/// normalized `clocks` representation, and device-local `file.local_storage` block pointers.
///
/// # Arguments
/// * `left` - First [`VaultRecord`] to normalize and compare.
/// * `right` - Second [`VaultRecord`] to normalize and compare.
///
/// # Returns
/// `true` when both records represent identical user-visible state and causal field clocks; `false` otherwise.
fn same_semantic_state(left: &VaultRecord, right: &VaultRecord) -> bool {
    let mut left = left.clone();
    let mut right = right.clone();
    left.revision = 0;
    right.revision = 0;
    left.updated_at_unix = 0;
    right.updated_at_unix = 0;
    left.clocks = Some(FieldClocks::for_record(&left));
    right.clocks = Some(FieldClocks::for_record(&right));
    if let Some(file) = &mut left.file {
        file.local_storage = None;
    }
    if let Some(file) = &mut right.file {
        file.local_storage = None;
    }
    left == right
}

/// Selects the winning field value between `local` and `remote` by [`HlcTimestamp`], breaking
/// identical-clock ties deterministically using canonical `serde_json` byte ordering.
///
/// # Arguments
/// * `local` - Local field value candidate.
/// * `remote` - Remote field value candidate.
/// * `local_clock` - [`HlcTimestamp`] associated with `local`.
/// * `remote_clock` - [`HlcTimestamp`] associated with `remote`.
///
/// # Returns
/// `(local_won, winning_value, winning_clock)`, or [`VaultError::Serialization`] if tie-break serialization fails.
fn choose_field<T>(
    local: &T,
    remote: &T,
    local_clock: HlcTimestamp,
    remote_clock: HlcTimestamp,
) -> Result<(bool, T, HlcTimestamp), VaultError>
where
    T: Clone + PartialEq + Serialize,
{
    match local_clock.cmp(&remote_clock) {
        std::cmp::Ordering::Greater => Ok((true, local.clone(), local_clock)),
        std::cmp::Ordering::Less => Ok((false, remote.clone(), remote_clock)),
        std::cmp::Ordering::Equal => {
            if local == remote {
                return Ok((true, local.clone(), local_clock));
            }
            let local_bytes =
                Zeroizing::new(serde_json::to_vec(local).map_err(|_| VaultError::Serialization)?);
            let remote_bytes =
                Zeroizing::new(serde_json::to_vec(remote).map_err(|_| VaultError::Serialization)?);
            if local_bytes.as_slice() >= remote_bytes.as_slice() {
                Ok((true, local.clone(), local_clock))
            } else {
                Ok((false, remote.clone(), remote_clock))
            }
        }
    }
}

/// Merges `local` and `remote` [`VaultRecord`]s deterministically according to Coyote's per-kind
/// CRDT rules (field-level LWW for `Real`/`File`, tombstone dominance over older live records,
/// epoch-aware member union for `SharedFolder`, and record-level LWW for `PersonalFolder`/`IntegrationSettings`).
///
/// # Arguments
/// * `local` - Existing [`VaultRecord`] stored on this device.
/// * `remote` - Incoming [`VaultRecord`] decoded from a personal or shared-folder sync payload.
///
/// # Returns
/// Converged [`VaultRecord`] with `file.local_storage` cleared, or [`VaultError::AuthenticationFailed`]
/// if incompatible [`RecordKind`]s collide under the same UUID.
pub fn merge_crdt_records(
    local: &VaultRecord,
    remote: &VaultRecord,
) -> Result<VaultRecord, VaultError> {
    if local == remote {
        let mut identical = local.clone();
        if let Some(file) = &mut identical.file {
            file.local_storage = None;
        }
        return Ok(identical);
    }
    match (local.kind, remote.kind) {
        (RecordKind::Real, RecordKind::Real) => merge_real_records(local, remote),
        (RecordKind::File, RecordKind::File) => merge_file_records(local, remote),
        (RecordKind::Tombstone, RecordKind::Tombstone) => {
            let mut merged = local.scrubbed_tombstone(local.hlc.max(remote.hlc));
            merged.revision = local.revision.max(remote.revision);
            merged.updated_at_unix = local.updated_at_unix.max(remote.updated_at_unix);
            merged.folder_id = local.folder_id.or(remote.folder_id);
            Ok(merged)
        }
        (
            RecordKind::Real
            | RecordKind::File
            | RecordKind::PersonalFolder
            | RecordKind::GuardianPass,
            RecordKind::Tombstone,
        ) => merge_real_tombstone(local, remote),
        (
            RecordKind::Tombstone,
            RecordKind::Real
            | RecordKind::File
            | RecordKind::PersonalFolder
            | RecordKind::GuardianPass,
        ) => merge_real_tombstone(remote, local),
        (RecordKind::SharedFolder, RecordKind::SharedFolder) => {
            merge_shared_folder_records(local, remote)
        }
        (RecordKind::EmergencyPolicy, RecordKind::EmergencyPolicy) => {
            merge_emergency_policy_records(local, remote)
        }
        (RecordKind::GuardianPass, RecordKind::GuardianPass) => {
            merge_guardian_pass_records(local, remote)
        }
        (RecordKind::PersonalFolder, RecordKind::PersonalFolder)
        | (RecordKind::IntegrationSettings, RecordKind::IntegrationSettings) => {
            merge_personal_folder_records(local, remote)
        }
        _ => Err(VaultError::AuthenticationFailed),
    }
}

/// Merges two [`RecordKind::EmergencyPolicy`] singleton records by monotonic `(policy_epoch, hlc, revision)`
/// ordering with zeroizing canonical JSON byte tie-breaking.
///
/// # Arguments
/// * `local` - Local `EmergencyPolicy` [`VaultRecord`].
/// * `remote` - Remote `EmergencyPolicy` [`VaultRecord`].
///
/// # Returns
/// Winning [`VaultRecord`], or [`VaultError::AuthenticationFailed`] / [`VaultError::Serialization`].
fn merge_emergency_policy_records(
    local: &VaultRecord,
    remote: &VaultRecord,
) -> Result<VaultRecord, VaultError> {
    let local_policy = local
        .emergency_policy
        .as_ref()
        .ok_or(VaultError::AuthenticationFailed)?;
    let remote_policy = remote
        .emergency_policy
        .as_ref()
        .ok_or(VaultError::AuthenticationFailed)?;
    match local_policy
        .policy_epoch
        .cmp(&remote_policy.policy_epoch)
        .then_with(|| local.hlc.cmp(&remote.hlc))
        .then_with(|| local.revision.cmp(&remote.revision))
    {
        std::cmp::Ordering::Greater => Ok(local.clone()),
        std::cmp::Ordering::Less => Ok(remote.clone()),
        std::cmp::Ordering::Equal => {
            let left =
                Zeroizing::new(serde_json::to_vec(local).map_err(|_| VaultError::Serialization)?);
            let right =
                Zeroizing::new(serde_json::to_vec(remote).map_err(|_| VaultError::Serialization)?);
            if left.as_slice() >= right.as_slice() {
                Ok(local.clone())
            } else {
                Ok(remote.clone())
            }
        }
    }
}

/// Merges two [`RecordKind::GuardianPass`] records by monotonic `(policy_epoch, hlc, revision)`
/// ordering (with zeroizing canonical JSON byte tie-breaking), ensuring offline paired-device claim
/// edits at an older `policy_epoch` can never roll back an upgraded waiting period or threshold.
///
/// # Arguments
/// * `local` - Local `GuardianPass` [`VaultRecord`].
/// * `remote` - Remote `GuardianPass` [`VaultRecord`].
///
/// # Returns
/// Winning [`VaultRecord`], or [`VaultError::AuthenticationFailed`] / [`VaultError::Serialization`].
fn merge_guardian_pass_records(
    local: &VaultRecord,
    remote: &VaultRecord,
) -> Result<VaultRecord, VaultError> {
    let local_pass = local
        .guardian_pass
        .as_ref()
        .ok_or(VaultError::AuthenticationFailed)?;
    let remote_pass = remote
        .guardian_pass
        .as_ref()
        .ok_or(VaultError::AuthenticationFailed)?;
    local_pass
        .validate()
        .map_err(|_| VaultError::AuthenticationFailed)?;
    remote_pass
        .validate()
        .map_err(|_| VaultError::AuthenticationFailed)?;
    if local_pass.relationship_id != remote_pass.relationship_id {
        return Err(VaultError::AuthenticationFailed);
    }
    match local_pass
        .policy_epoch
        .cmp(&remote_pass.policy_epoch)
        .then_with(|| local.hlc.cmp(&remote.hlc))
        .then_with(|| local.revision.cmp(&remote.revision))
    {
        std::cmp::Ordering::Greater => Ok(local.clone()),
        std::cmp::Ordering::Less => Ok(remote.clone()),
        std::cmp::Ordering::Equal => {
            let left =
                Zeroizing::new(serde_json::to_vec(local).map_err(|_| VaultError::Serialization)?);
            let right =
                Zeroizing::new(serde_json::to_vec(remote).map_err(|_| VaultError::Serialization)?);
            if left.as_slice() >= right.as_slice() {
                Ok(local.clone())
            } else {
                Ok(remote.clone())
            }
        }
    }
}

/// Merges two `PersonalFolder` or `IntegrationSettings` records using `(hlc, revision)` LWW with
/// zeroizing canonical JSON byte tie-breaking.
///
/// # Arguments
/// * `local` - Local `PersonalFolder` or `IntegrationSettings` [`VaultRecord`].
/// * `remote` - Remote `PersonalFolder` or `IntegrationSettings` [`VaultRecord`].
///
/// # Returns
/// Winning [`VaultRecord`], or [`VaultError::Serialization`] if tie-breaker serialization fails.
fn merge_personal_folder_records(
    local: &VaultRecord,
    remote: &VaultRecord,
) -> Result<VaultRecord, VaultError> {
    match local
        .hlc
        .cmp(&remote.hlc)
        .then_with(|| local.revision.cmp(&remote.revision))
    {
        std::cmp::Ordering::Greater => Ok(local.clone()),
        std::cmp::Ordering::Less => Ok(remote.clone()),
        std::cmp::Ordering::Equal => {
            let left =
                Zeroizing::new(serde_json::to_vec(local).map_err(|_| VaultError::Serialization)?);
            let right =
                Zeroizing::new(serde_json::to_vec(remote).map_err(|_| VaultError::Serialization)?);
            if left.as_slice() >= right.as_slice() {
                Ok(local.clone())
            } else {
                Ok(remote.clone())
            }
        }
    }
}

/// Merges two `SharedFolder` metadata records, preferring higher `key_epoch` unconditionally and
/// unioning concurrent member additions (`<= MAX_FOLDER_MEMBERS`) when both sides share the same
/// owner, `epoch_anchor`, and constant-time-verified `fek_base64`.
///
/// # Arguments
/// * `local` - Local `SharedFolder` [`VaultRecord`].
/// * `remote` - Remote `SharedFolder` [`VaultRecord`].
///
/// # Returns
/// Merged `SharedFolder` [`VaultRecord`], or [`VaultError`] if metadata is missing, member cap is exceeded, or revision overflows.
fn merge_shared_folder_records(
    local: &VaultRecord,
    remote: &VaultRecord,
) -> Result<VaultRecord, VaultError> {
    let local_meta = local
        .shared_folder
        .as_ref()
        .ok_or(VaultError::AuthenticationFailed)?;
    let remote_meta = remote
        .shared_folder
        .as_ref()
        .ok_or(VaultError::AuthenticationFailed)?;
    if local_meta.key_epoch > remote_meta.key_epoch {
        return Ok(local.clone());
    }
    if local_meta.key_epoch < remote_meta.key_epoch {
        return Ok(remote.clone());
    }
    let ordering = local_meta
        .grant_seq
        .cmp(&remote_meta.grant_seq)
        .then_with(|| local.hlc.cmp(&remote.hlc))
        .then_with(|| local.revision.cmp(&remote.revision));
    let primary_is_local = match ordering {
        std::cmp::Ordering::Greater => true,
        std::cmp::Ordering::Less => false,
        std::cmp::Ordering::Equal => {
            let left =
                Zeroizing::new(serde_json::to_vec(local).map_err(|_| VaultError::Serialization)?);
            let right =
                Zeroizing::new(serde_json::to_vec(remote).map_err(|_| VaultError::Serialization)?);
            left.as_slice() >= right.as_slice()
        }
    };
    let (primary, primary_meta, secondary_meta) = if primary_is_local {
        (local, local_meta, remote_meta)
    } else {
        (remote, remote_meta, local_meta)
    };
    let same_epoch_secret = primary_meta.owner_fingerprint == secondary_meta.owner_fingerprint
        && primary_meta.epoch_anchor == secondary_meta.epoch_anchor
        && bool::from(
            primary_meta
                .fek_base64
                .as_bytes()
                .ct_eq(secondary_meta.fek_base64.as_bytes()),
        );
    if !same_epoch_secret {
        return Ok(primary.clone());
    }
    let has_new_members = secondary_meta.members.iter().any(|secondary_member| {
        primary_meta
            .members
            .iter()
            .all(|primary_member| primary_member.fingerprint != secondary_member.fingerprint)
    });
    if !has_new_members {
        return Ok(primary.clone());
    }
    let mut by_fingerprint =
        std::collections::BTreeMap::<String, crate::sharing::FolderMember>::new();
    for member in secondary_meta.members.iter().chain(&primary_meta.members) {
        by_fingerprint.insert(member.fingerprint.clone(), member.clone());
    }
    if by_fingerprint.len() > crate::sharing::MAX_FOLDER_MEMBERS {
        return Err(VaultError::Crypto("folder member limit reached"));
    }
    let mut combined_members = Vec::with_capacity(by_fingerprint.len());
    if let Some(owner) = by_fingerprint.remove(&primary_meta.owner_fingerprint) {
        combined_members.push(owner);
    }
    combined_members.extend(by_fingerprint.into_values());
    let mut merged = primary.clone();
    merged.updated_at_unix = local.updated_at_unix.max(remote.updated_at_unix);
    merged.revision = local
        .revision
        .max(remote.revision)
        .checked_add(1)
        .ok_or(VaultError::Crypto("item revision overflow"))?;
    let mut meta = merged
        .shared_folder
        .take()
        .ok_or(VaultError::AuthenticationFailed)?;
    meta.grant_seq = local_meta.grant_seq.max(remote_meta.grant_seq);
    meta.members = combined_members;
    meta.required_upgrade_object_bytes = local_meta
        .required_upgrade_object_bytes
        .max(remote_meta.required_upgrade_object_bytes);
    merged.shared_folder = Some(meta);
    Ok(merged)
}

/// Resolves a live (`Real`, `File`, or `PersonalFolder`) record against a `Tombstone`, scrubbing
/// all secret fields when `tombstone.hlc >= real.max_hlc()` and preserving the live record otherwise.
///
/// # Arguments
/// * `real` - Live `Real`, `File`, or `PersonalFolder` [`VaultRecord`].
/// * `tombstone` - `Tombstone` [`VaultRecord`] competing for the same item UUID.
///
/// # Returns
/// Scrubbed tombstone [`VaultRecord`] if deletion occurred at or after all live field edits, or cloned `real` otherwise.
fn merge_real_tombstone(
    real: &VaultRecord,
    tombstone: &VaultRecord,
) -> Result<VaultRecord, VaultError> {
    if matches!(
        real.kind,
        RecordKind::PersonalFolder | RecordKind::GuardianPass
    ) && tombstone.folder_id.is_some()
    {
        return Err(VaultError::AuthenticationFailed);
    }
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

/// Merges two `RecordKind::Real` vault items field-by-field via [`FieldClocks`], clearing
/// `personal_folder_id` when moved into a shared `folder_id` and recording any displaced non-empty
/// password into normalized `password_history` above `history_cleared_hlc`.
///
/// # Arguments
/// * `local` - Local `Real` [`VaultRecord`].
/// * `remote` - Remote `Real` [`VaultRecord`].
///
/// # Returns
/// Field-merged `Real` [`VaultRecord`] with normalized [`FieldClocks`] and incremented `revision`
/// when semantic state changed, or [`VaultError`] on serialization/overflow errors.
fn merge_real_records(
    local: &VaultRecord,
    remote: &VaultRecord,
) -> Result<VaultRecord, VaultError> {
    let local_clocks = FieldClocks::for_record(local);
    let remote_clocks = FieldClocks::for_record(remote);
    let local_totp_clock = local_clocks.totp;
    let remote_totp_clock = remote_clocks.totp;
    let local_details_clock = local_clocks.details;
    let remote_details_clock = remote_clocks.details;
    let local_custom_clock = local_clocks.custom_fields;
    let remote_custom_clock = remote_clocks.custom_fields;
    let (_, title, title_clock) = choose_field(
        &local.title,
        &remote.title,
        local_clocks.title,
        remote_clocks.title,
    )?;
    let (_, username, username_clock) = choose_field(
        &local.username,
        &remote.username,
        local_clocks.username,
        remote_clocks.username,
    )?;
    let (local_password_won, password, password_clock) = choose_field(
        &local.password,
        &remote.password,
        local_clocks.password,
        remote_clocks.password,
    )?;
    let (_, totp, totp_clock) = choose_field(
        &local.totp,
        &remote.totp,
        local_totp_clock,
        remote_totp_clock,
    )?;
    let (_, (item_type, details), details_clock) = choose_field(
        &(local.item_type, local.details.clone()),
        &(remote.item_type, remote.details.clone()),
        local_details_clock,
        remote_details_clock,
    )?;
    let (_, custom_fields, custom_fields_clock) = choose_field(
        &local.custom_fields,
        &remote.custom_fields,
        local_custom_clock,
        remote_custom_clock,
    )?;
    let (_, url, url_clock) =
        choose_field(&local.url, &remote.url, local_clocks.url, remote_clocks.url)?;
    let (_, notes, notes_clock) = choose_field(
        &local.notes,
        &remote.notes,
        local_clocks.notes,
        remote_clocks.notes,
    )?;
    let (_, folder_id, folder_clock) = choose_field(
        &local.folder_id,
        &remote.folder_id,
        local_clocks.folder,
        remote_clocks.folder,
    )?;
    let (_, (favorite, mut personal_folder_id, tags), organization_clock) = choose_field(
        &(local.favorite, local.personal_folder_id, local.tags.clone()),
        &(
            remote.favorite,
            remote.personal_folder_id,
            remote.tags.clone(),
        ),
        local_clocks.organization,
        remote_clocks.organization,
    )?;
    if folder_id.is_some() {
        personal_folder_id = None;
    }
    let (_, trashed_at_unix, trash_clock) = choose_field(
        &local.trashed_at_unix,
        &remote.trashed_at_unix,
        local_clocks.trash,
        remote_clocks.trash,
    )?;
    let (_, require_step_up, step_up_clock) = choose_field(
        &local.require_step_up,
        &remote.require_step_up,
        local_clocks.step_up,
        remote_clocks.step_up,
    )?;
    let (_, passkey, passkey_clock) = choose_field(
        &local.passkey,
        &remote.passkey,
        local_clocks.passkey,
        remote_clocks.passkey,
    )?;
    let winning = FieldClocks {
        title: title_clock,
        username: username_clock,
        password: password_clock,
        url: url_clock,
        notes: notes_clock,
        folder: folder_clock,
        totp: totp_clock,
        details: details_clock,
        custom_fields: custom_fields_clock,
        organization: organization_clock,
        trash: trash_clock,
        step_up: step_up_clock,
        passkey: passkey_clock,
    };
    let cleared_floor = local.history_cleared_hlc.max(remote.history_cleared_hlc);
    let mut history = local.password_history.clone();
    history.extend(remote.password_history.clone());
    if local.password != remote.password {
        let (losing_password, losing_clock) = if local_password_won {
            (&remote.password, remote_clocks.password)
        } else {
            (&local.password, local_clocks.password)
        };
        if !losing_password.is_empty()
            && losing_password != &password
            && !history.iter().any(|entry| {
                entry.password == *losing_password && entry.replaced_hlc >= losing_clock
            })
        {
            history.push(PasswordHistoryEntry {
                password: losing_password.clone(),
                replaced_at_unix: local.updated_at_unix.max(remote.updated_at_unix),
                replaced_hlc: losing_clock,
            });
        }
    }
    history.retain(|entry| cleared_floor.is_zero() || entry.replaced_hlc > cleared_floor);
    let history = normalize_password_history(history);
    let hlc = winning.max_clock().max(cleared_floor);
    let mut merged = local.clone();
    merged.title = title;
    merged.username = username;
    merged.password = password;
    merged.item_type = item_type;
    merged.totp = totp;
    merged.details = details;
    merged.custom_fields = custom_fields;
    merged.password_history = history;
    merged.history_cleared_hlc = cleared_floor;
    merged.url = url;
    merged.notes = notes;
    merged.folder_id = folder_id;
    merged.favorite = favorite;
    merged.personal_folder_id = personal_folder_id;
    merged.tags = tags;
    merged.trashed_at_unix = trashed_at_unix;
    merged.require_step_up = require_step_up;
    merged.passkey = if merged.item_type == crate::envelope::ItemType::Login {
        passkey
    } else {
        None
    };
    merged.updated_at_unix = local.updated_at_unix.max(remote.updated_at_unix);
    merged.hlc = merged.max_hlc().max(hlc);
    merged.clocks = winning.into_normalized_option_for_record(&merged, merged.hlc);
    merged.revision = if same_semantic_state(&merged, local) || same_semantic_state(&merged, remote)
    {
        local.revision.max(remote.revision)
    } else {
        local
            .revision
            .max(remote.revision)
            .checked_add(1)
            .ok_or(VaultError::Crypto("item revision overflow"))?
    };
    Ok(merged)
}

/// Merges two `RecordKind::File` attachment metadata records, coupling `(folder_id, parent_id)`
/// container moves atomically under `max(clocks.folder, file.parent_hlc)`, selecting file content
/// (`byte_len`, `sha384`) by `content_hlc` with `sha384` byte tie-breaking, and clearing `local_storage`.
///
/// # Arguments
/// * `local` - Local `File` [`VaultRecord`].
/// * `remote` - Remote `File` [`VaultRecord`].
///
/// # Returns
/// Converged `File` [`VaultRecord`] with `file.local_storage = None`, or
/// [`VaultError::AuthenticationFailed`] if `file` metadata is missing on either side.
fn merge_file_records(
    local: &VaultRecord,
    remote: &VaultRecord,
) -> Result<VaultRecord, VaultError> {
    let local_file = local
        .file
        .as_ref()
        .ok_or(VaultError::AuthenticationFailed)?;
    let remote_file = remote
        .file
        .as_ref()
        .ok_or(VaultError::AuthenticationFailed)?;
    let local_clocks = FieldClocks::for_record(local);
    let remote_clocks = FieldClocks::for_record(remote);
    let (_, title, title_clock) = choose_field(
        &local.title,
        &remote.title,
        local_clocks.title,
        remote_clocks.title,
    )?;
    let (_, username, username_clock) = choose_field(
        &local.username,
        &remote.username,
        local_clocks.username,
        remote_clocks.username,
    )?;
    let (_, notes, notes_clock) = choose_field(
        &local.notes,
        &remote.notes,
        local_clocks.notes,
        remote_clocks.notes,
    )?;
    let local_container_clock = local_clocks.folder.max(local_file.parent_hlc);
    let remote_container_clock = remote_clocks.folder.max(remote_file.parent_hlc);
    let (_, (folder_id, parent_id), container_clock) = choose_field(
        &(local.folder_id, local_file.parent_id),
        &(remote.folder_id, remote_file.parent_id),
        local_container_clock,
        remote_container_clock,
    )?;
    let (folder_clock, parent_hlc) =
        if local.folder_id == remote.folder_id && local_file.parent_id == remote_file.parent_id {
            (
                local_clocks.folder.max(remote_clocks.folder),
                local_file.parent_hlc.max(remote_file.parent_hlc),
            )
        } else {
            (container_clock, container_clock)
        };
    let (_, trashed_at_unix, trash_clock) = choose_field(
        &local.trashed_at_unix,
        &remote.trashed_at_unix,
        local_clocks.trash,
        remote_clocks.trash,
    )?;
    let winning_clocks = FieldClocks {
        title: title_clock,
        username: username_clock,
        password: choose_field(
            &local.password,
            &remote.password,
            local_clocks.password,
            remote_clocks.password,
        )?
        .2,
        url: choose_field(&local.url, &remote.url, local_clocks.url, remote_clocks.url)?.2,
        notes: notes_clock,
        folder: folder_clock,
        totp: local_clocks.totp.max(remote_clocks.totp),
        details: local_clocks.details.max(remote_clocks.details),
        custom_fields: local_clocks.custom_fields.max(remote_clocks.custom_fields),
        organization: HlcTimestamp::default(),
        trash: trash_clock,
        step_up: HlcTimestamp::default(),
        passkey: HlcTimestamp::default(),
    };
    let (byte_len, sha384, content_hlc) = match local_file.content_hlc.cmp(&remote_file.content_hlc)
    {
        std::cmp::Ordering::Greater => (
            local_file.byte_len,
            local_file.sha384,
            local_file.content_hlc,
        ),
        std::cmp::Ordering::Less => (
            remote_file.byte_len,
            remote_file.sha384,
            remote_file.content_hlc,
        ),
        std::cmp::Ordering::Equal => {
            if local_file.sha384.as_slice() >= remote_file.sha384.as_slice() {
                (
                    local_file.byte_len,
                    local_file.sha384,
                    local_file.content_hlc,
                )
            } else {
                (
                    remote_file.byte_len,
                    remote_file.sha384,
                    remote_file.content_hlc,
                )
            }
        }
    };
    let final_hlc = winning_clocks.max_clock().max(parent_hlc).max(content_hlc);
    let mut merged = local.clone();
    merged.title = title;
    merged.username = username;
    merged.notes = notes;
    merged.folder_id = folder_id;
    merged.trashed_at_unix = trashed_at_unix;
    merged.updated_at_unix = local.updated_at_unix.max(remote.updated_at_unix);
    merged.hlc = final_hlc;
    merged.clocks = winning_clocks.into_normalized_option_for_record(&merged, final_hlc);
    merged.file = Some(crate::files::FileMeta {
        parent_id,
        parent_hlc,
        byte_len,
        sha384,
        content_hlc,
        local_storage: None,
    });
    merged.revision = if same_semantic_state(&merged, local) || same_semantic_state(&merged, remote)
    {
        local.revision.max(remote.revision)
    } else {
        local
            .revision
            .max(remote.revision)
            .checked_add(1)
            .ok_or(VaultError::Crypto("file revision overflow"))?
    };
    Ok(merged)
}
