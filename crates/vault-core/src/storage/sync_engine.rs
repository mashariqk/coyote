// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Vault-level personal sync engine, Setup Capsule lifecycle, and batched CRDT delta/checkpoint I/O.
//!
//! Every Coyote vault initializes `DEK`-encrypted [`CloudSyncState`] inside `SlotsManifest` at
//! creation (`capsule_seq = 1`), leaving zero unsynced vault states. Item, folder, and attachment
//! mutations mark record UUIDs in `dirty_record_ids`, batching multi-item operations (imports,
//! trash purges, and folder deletions) into bounded `0x02` delta groups.
//!
//! # Architecture & Security Invariants
//!
//! - **Headless Cache / Blind-Pool Separation:** Operates purely over SQLite transactions and
//!   in-memory [`CloudSyncFrame`] buffers; the daemon (`coyoted`) writes uniform `512 KiB` `.bin`
//!   files to `<data_dir>/<blind_channel_id>/` and calls commit receipts (`commit_sync_delta`,
//!   `commit_sync_checkpoint`, `commit_pending_sync_capsule`) only after atomic renames succeed.
//! - **Independent Local `DEK` Bootstrap:** [`Vault::create_from_bootstrap_capsule`] authenticates
//!   the two-layer Setup Capsule (`0x01`) under `recovery_seed` + `master_password` and mints a
//!   brand-new device-local SQLite `DEK` and 512-bit Device Key slot while preserving the shared
//!   `hybrid_identity_seed` and `sealed_capsule_box`.
//! - **Fault-Isolated & Memory-Bounded Ingestion:** [`Vault::merge_sync_frames_isolated`] applies
//!   complete `0x03` checkpoints before `0x02` deltas in HLC order within bounded memory passes,
//!   records non-matching/chaff object IDs in `ignored_object_ids` so repeat scans skip header I/O,
//!   tracks device-minted decoy chaff in `local_chaff_ids`, and fails outbound writes closed with
//!   [`VaultError::UpdateRequired`] when future `object_bytes` upgrade notices are observed.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use secrecy::{ExposeSecret, SecretString};
use sha2::{Digest, Sha384};
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use super::{
    Vault, cleanup_vault_files, create_vault_file, current_unix_time, local_file_blocks,
    read_record_optional,
};
use crate::{
    VaultError,
    crypto::KdfParams,
    envelope::RecordKind,
    files::MAX_FILE_BYTES,
    memory::{LockedHybridSeed, LockedKey},
    pqc::derive_public_key_from_seed,
    sync::{
        BootstrapKdfProfile, BootstrapPayload, CloudSyncFrame, CloudSyncMergeReport,
        CloudSyncState, FileSyncManifest, MAX_APPLIED_OP_IDS, PendingSyncCapsule,
        PersonalSyncObject, SYNC_OBJECT_BYTES_V1, SealedCasBlob, SyncChannelSecrets,
        SyncCheckpointExport, SyncCheckpointPayload, SyncCommitToken, SyncControlNotice,
        SyncDeltaExport, SyncDeltaPayload, SyncDeviceMetadata, SyncRecord, SyncWirePayload,
        SyncedFilePayload, blind_channel_id, derive_sync_root_key, ensure_supported_object_bytes,
        is_valid_object_bytes_shape, max_cas_chunk_bytes,
        open_bootstrap_capsule_at_channel_with_bytes, open_cas_blob, open_personal_objects,
        random_object_id, seal_capsule_box, seal_capsule_object_with_bytes, seal_cas_blob,
        seal_cas_chunks, seal_checkpoint_owned, seal_delta_op, validate_and_observe_record_hlcs,
        verify_cas_file_hmac,
    },
};

/// Local slot parameters used when bootstrapping a fresh device cache from a Setup Capsule.
pub struct BootstrapOptions<'a> {
    pub kdf_params: KdfParams,
    pub keyfile_factor: &'a LockedKey,
    pub profile: BootstrapKdfProfile,
}

/// Output of fault-isolated personal blind-pool merge (`merge_sync_frames_isolated`).
#[derive(Debug, Default)]
pub struct CloudSyncIsolatedMergeReport {
    pub report: CloudSyncMergeReport,
    pub rejected_object_ids: Vec<[u8; 16]>,
    pub deferred_object_ids: Vec<[u8; 16]>,
}

/// Snapshot of dirty personal vault records and CAS slices extracted quickly under `Session`'s
/// mutex so CPU-heavy JSON serialization, `SHA-384` hashing, and `512 KiB` AEAD shard sealing can
/// execute outside `Session`'s mutex under `sync_lock`.
pub struct PreparedSyncDelta {
    channel: SyncChannelSecrets,
    op_id: [u8; 16],
    emitted_hlc: crate::sync::HlcTimestamp,
    candidate_ids: BTreeSet<Uuid>,
    records: Vec<SyncRecord>,
    files: Vec<FileSyncManifest>,
    blobs: Vec<SealedCasBlob>,
    record_hlcs: BTreeMap<Uuid, crate::sync::HlcTimestamp>,
}

impl Drop for PreparedSyncDelta {
    /// Zeroizes channel secrets, operation identifiers, and all decrypted [`SyncRecord`] and
    /// [`FileSyncManifest`] payloads if a prepared delta batch is dropped before sealing.
    ///
    /// # Arguments
    /// * `self` - Mutable [`PreparedSyncDelta`] leaving scope.
    ///
    /// # Returns
    /// `()` after scrubbing all secret-bearing fields.
    fn drop(&mut self) {
        self.channel.zeroize();
        self.op_id.zeroize();
        self.emitted_hlc.zeroize();
        for entry in &mut self.records {
            entry.record.zeroize();
        }
        for entry in &mut self.files {
            entry.record.zeroize();
        }
    }
}

impl PreparedSyncDelta {
    /// Serializes, hashes, and seals this prepared delta snapshot into `<= 32 MiB` `0x02`
    /// [`CloudSyncFrame`]s (adaptively halving the batch if serialized JSON exceeds
    /// [`crate::sync::MAX_DELTA_OP_BYTES`]) without holding `Vault` or `Session` locks.
    ///
    /// # Arguments
    /// * `self` - Owned [`PreparedSyncDelta`] snapshot captured by [`Vault::prepare_sync_delta_batch`].
    ///
    /// # Returns
    /// [`SyncDeltaExport`] ready to write to `<data_dir>/<blind_channel_id>/` and commit via
    /// [`Vault::commit_sync_delta`], or [`VaultError`] if sealing a single record still exceeds frame limits.
    pub fn seal(mut self) -> Result<SyncDeltaExport, VaultError> {
        let mut records = std::mem::take(&mut self.records);
        let mut files = std::mem::take(&mut self.files);
        let mut blobs = std::mem::take(&mut self.blobs);
        let all_hlcs = std::mem::take(&mut self.record_hlcs);
        let mut candidate_vec: Vec<Uuid> = self.candidate_ids.iter().copied().collect();
        let mut batch_len = candidate_vec.len().max(1);
        loop {
            let active_ids: BTreeSet<Uuid> = candidate_vec
                .get(..batch_len)
                .ok_or(VaultError::Serialization)?
                .iter()
                .copied()
                .collect();
            let sub_records: Vec<SyncRecord> = if batch_len == candidate_vec.len() {
                records.clone()
            } else {
                records
                    .iter()
                    .filter(|entry| active_ids.contains(&entry.id))
                    .cloned()
                    .collect()
            };
            let sub_files: Vec<FileSyncManifest> = if batch_len == candidate_vec.len() {
                files.clone()
            } else {
                files
                    .iter()
                    .filter(|entry| active_ids.contains(&entry.file_id))
                    .cloned()
                    .collect()
            };
            let payload = SyncDeltaPayload {
                op_id: self.op_id,
                sync_epoch: self.channel.sync_epoch,
                emitted_hlc: self.emitted_hlc,
                device_metadata: SyncDeviceMetadata::default(),
                notices: Vec::new(),
                records: sub_records,
                files: sub_files,
            };
            match seal_delta_op(&self.channel, &payload) {
                Ok(frames) => {
                    for entry in &mut records {
                        entry.record.zeroize();
                    }
                    for entry in &mut files {
                        entry.record.zeroize();
                    }
                    let referenced_blobs: BTreeSet<[u8; 16]> = payload
                        .files
                        .iter()
                        .flat_map(|manifest| manifest.blob_ids.iter().copied())
                        .collect();
                    blobs.retain(|blob| referenced_blobs.contains(&blob.frame.id));
                    let object_ids = frames.iter().map(|frame| frame.id).collect();
                    let mut token_hlcs = BTreeMap::new();
                    for id in &active_ids {
                        let hlc = all_hlcs.get(id).copied().unwrap_or_default();
                        token_hlcs.insert(*id, hlc);
                    }
                    candidate_vec.clear();
                    return Ok(SyncDeltaExport {
                        token: SyncCommitToken {
                            frame_id: payload.op_id,
                            object_ids,
                            record_hlcs: token_hlcs,
                        },
                        frames,
                        blobs,
                    });
                }
                Err(_) if batch_len > 1 => {
                    batch_len /= 2;
                }
                Err(error) => {
                    for entry in &mut records {
                        entry.record.zeroize();
                    }
                    for entry in &mut files {
                        entry.record.zeroize();
                    }
                    return Err(error);
                }
            }
        }
    }
}

struct BootstrapContext<'a> {
    recovery_seed: &'a LockedKey,
    kdf_params: KdfParams,
    keyfile_factor: &'a LockedKey,
    capsule_object_id: [u8; 16],
    capsule_seq: u64,
    sealed_capsule_box: &'a Zeroizing<Vec<u8>>,
}

const TOMBSTONE_RETENTION_SECS: i64 = 90 * 86_400;
const MIN_TEST_M_COST_KIB: u32 = crate::crypto::MIN_TEST_M_COST_KIB;
type BlobFrames = BTreeMap<[u8; 16], CloudSyncFrame>;
type ExportRecordParts = (
    Vec<SyncRecord>,
    Vec<FileSyncManifest>,
    Vec<SealedCasBlob>,
    BTreeMap<Uuid, crate::sync::HlcTimestamp>,
);

/// Maximum queued dirty record IDs tracked across multi-batch outbound delta drains.
pub(super) const MAX_DIRTY_RECORD_IDS: usize = crate::sync::MAX_UNION_DIRTY_RECORDS;
const MAX_TRACKED_CAS_FILES: usize = 65_536;
const MAX_CAS_BLOBS_PER_FILE: usize = 256;

/// Computes deterministic 16-byte content-addressed `0x04` slice IDs across `bytes` for `channel.object_bytes`.
///
/// # Arguments
/// * `channel` - Active [`SyncChannelSecrets`] supplying `channel_root_secret` and `object_bytes`.
/// * `bytes` - Raw attachment bytes to split into `max_cas_chunk_bytes(channel.object_bytes)` slices.
///
/// # Returns
/// Ordered vector of 16-byte `HMAC-SHA384` CAS slice IDs (empty when `bytes` is empty), or
/// [`VaultError`] if `channel.object_bytes` is unsupported/invalid.
pub(super) fn cas_blob_ids_for_bytes(
    channel: &SyncChannelSecrets,
    bytes: &[u8],
) -> Result<Vec<[u8; 16]>, VaultError> {
    let chunk_cap = max_cas_chunk_bytes(channel.object_bytes);
    if chunk_cap == 0 {
        return Err(VaultError::Serialization);
    }
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::with_capacity(bytes.len().div_ceil(chunk_cap));
    for chunk in bytes.chunks(chunk_cap) {
        out.push(crate::sync::cas_blob_id(
            channel,
            channel.object_bytes,
            chunk,
        )?);
    }
    Ok(out)
}

/// Validates structural invariants, collection cardinality caps, Setup Capsule sequence/length
/// bounds, and 64-hex channel directory names on a persisted [`CloudSyncState`].
///
/// # Arguments
/// * `state` - Candidate [`CloudSyncState`] loaded from or about to be stored into `SlotsManifest`.
///
/// # Returns
/// `Ok(())` when every field satisfies structural and size invariants, or
/// [`VaultError::AuthenticationFailed`] if any bound or channel invariant is violated.
pub(super) fn validate_sync_state(state: &CloudSyncState) -> Result<(), VaultError> {
    let mut packed_file_blob_bytes = 0usize;
    for blobs in state.file_cas_blobs.values() {
        if blobs.len() > MAX_CAS_BLOBS_PER_FILE {
            return Err(VaultError::AuthenticationFailed);
        }
        let entry_bytes = blobs
            .len()
            .checked_mul(16)
            .and_then(|n| n.checked_add(18))
            .ok_or(VaultError::AuthenticationFailed)?;
        packed_file_blob_bytes = packed_file_blob_bytes
            .checked_add(entry_bytes)
            .ok_or(VaultError::AuthenticationFailed)?;
    }
    if !crate::sync::SUPPORTED_OBJECT_BYTES.contains(&state.channel.object_bytes) {
        return Err(VaultError::AuthenticationFailed);
    }
    let pending_chunk_cap = max_cas_chunk_bytes(state.channel.object_bytes);
    if pending_chunk_cap == 0 {
        return Err(VaultError::AuthenticationFailed);
    }
    let mut packed_pending_file_bytes = 0usize;
    for (file_id, pending) in &state.pending_file_manifests {
        let expected_blobs = if pending.total_size == 0 {
            0
        } else {
            (pending.total_size as usize).div_ceil(pending_chunk_cap)
        };
        if pending.file_id != *file_id
            || pending.total_size as usize > MAX_FILE_BYTES
            || pending.blob_ids.len() > MAX_CAS_BLOBS_PER_FILE
            || pending.blob_ids.len() != expected_blobs
        {
            return Err(VaultError::AuthenticationFailed);
        }
        let entry_bytes = pending
            .blob_ids
            .len()
            .checked_mul(16)
            .and_then(|n| n.checked_add(122))
            .ok_or(VaultError::AuthenticationFailed)?;
        packed_pending_file_bytes = packed_pending_file_bytes
            .checked_add(entry_bytes)
            .ok_or(VaultError::AuthenticationFailed)?;
    }
    if packed_file_blob_bytes > crate::sync::MAX_PACKED_FILE_BLOBS_BYTES
        || packed_pending_file_bytes > crate::sync::MAX_PACKED_PENDING_FILE_MANIFESTS_BYTES
        || state.dirty_record_ids.len() > MAX_DIRTY_RECORD_IDS
        || state.applied_op_ids.len() > MAX_APPLIED_OP_IDS
        || state.ignored_object_ids.len() > MAX_APPLIED_OP_IDS
        || state.pending_file_manifests.len() > MAX_TRACKED_CAS_FILES
        || state.file_cas_blobs.len() > MAX_TRACKED_CAS_FILES
        || state.channel.sync_epoch == 0
        || state.capsule_seq == 0
        || state.sealed_capsule_box.is_empty()
        || state.sealed_capsule_box.len() > crate::sync::MAX_SEALED_CAPSULE_BOX_BYTES
        || state.pending_capsule.as_ref().is_some_and(|capsule| {
            capsule.sequence == 0
                || capsule.bytes.len() != state.channel.object_bytes as usize
                || capsule.sealed_capsule_box.is_empty()
                || capsule.sealed_capsule_box.len() > crate::sync::MAX_SEALED_CAPSULE_BOX_BYTES
        })
        || state
            .required_upgrade_object_bytes
            .is_some_and(|bytes| !is_valid_object_bytes_shape(bytes))
        || state.local_chaff_ids.len() > MAX_LOCAL_CHAFF_CHANNELS
        || state.local_chaff_ids.iter().any(|(channel, ids)| {
            ids.len() > MAX_LOCAL_CHAFF_PER_CHANNEL || !is_channel_hex(channel)
        })
        || state.ignored_shared_object_ids.len() > MAX_LOCAL_CHAFF_CHANNELS
        || state.ignored_shared_object_ids.iter().any(|(scope, ids)| {
            ids.len() > MAX_LOCAL_CHAFF_PER_CHANNEL || !is_shared_ignore_scope(scope)
        })
        || state.dirty_shared_records.len() > super::MAX_INDEX_SHARED_FOLDERS
        || state
            .dirty_shared_records
            .values()
            .any(|ids| ids.is_empty() || ids.len() > MAX_DIRTY_RECORD_IDS)
        || state
            .dirty_shared_records
            .values()
            .map(BTreeSet::len)
            .try_fold(0usize, usize::checked_add)
            .is_none_or(|sum| sum > MAX_DIRTY_RECORD_IDS)
        || state.full_shared_checkpoint_folders.len() > super::MAX_INDEX_SHARED_FOLDERS
        || state.pending_recovery_rotation.as_ref().is_some_and(|rot| {
            !is_channel_hex(&rot.previous_channel_id)
                || !is_channel_hex(&rot.new_channel_id)
                || rot.previous_channel_id == rot.new_channel_id
                || state
                    .channel
                    .blind_channel_id_hex()
                    .map_or(true, |active| active != rot.new_channel_id)
        })
        || state.emergency_recovery.as_ref().is_some_and(|emg| {
            emg.policy_epoch == 0
                || emg.total_guardians == 0
                || (emg.total_guardians as usize) > crate::emergency::MAX_EMERGENCY_GUARDIANS
                || emg.threshold == 0
                || emg.threshold > emg.total_guardians
                || !crate::emergency::is_allowed_cooldown_hours(emg.cooldown_hours)
                || bool::from(emg.locator_key.as_slice().ct_eq(&[0u8; 32]))
                || emg.capsule_object_id == [0u8; 16]
                || state
                    .retired_emergency_capsule_ids
                    .contains(&emg.capsule_object_id)
                || emg
                    .pending_emergency_capsule
                    .as_ref()
                    .is_some_and(|pending| {
                        pending.policy_epoch == 0
                            || pending.object_id == [0u8; 16]
                            || pending.bytes.len() != state.channel.object_bytes as usize
                            || state
                                .retired_emergency_capsule_ids
                                .contains(&pending.object_id)
                    })
        })
        || state.retired_emergency_capsule_ids.len() > MAX_RETIRED_EMERGENCY_CAPSULES
        || state.retired_emergency_capsule_ids.contains(&[0u8; 16])
    {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(())
}

/// Upper bound on retired `0x07` Emergency Capsule IDs queued for mandatory `<data_dir>` unlink.
pub(super) const MAX_RETIRED_EMERGENCY_CAPSULES: usize = 512;

/// Marks a superseded or disabled `0x07` Emergency Capsule `object_id` for mandatory
/// `<data_dir>/<channel_hex>/` unlink prior to pool quantization (removing it from
/// `local_chaff_ids` so it can never be retained on disk as decoy chaff).
///
/// # Arguments
/// * `state` - Mutable [`CloudSyncState`] being updated in a SQLite write transaction.
/// * `channel_hex` - Active 64-character lowercase hex personal channel directory name.
/// * `id` - 16-byte `.bin` object ID of the retired `0x07` Emergency Capsule.
///
/// # Returns
/// `()` after updating `retired_emergency_capsule_ids`, `ignored_object_ids`, and `local_chaff_ids`.
pub(super) fn retire_emergency_capsule_id(
    state: &mut CloudSyncState,
    channel_hex: &str,
    id: [u8; 16],
) {
    if id == [0u8; 16] {
        return;
    }
    if state.emergency_recovery.as_ref().is_some_and(|emg| {
        emg.capsule_object_id == id
            || emg
                .pending_emergency_capsule
                .as_ref()
                .is_some_and(|pending| pending.object_id == id)
    }) {
        return;
    }
    if !state.applied_op_ids.contains(&id) {
        state.ignored_object_ids.insert(id);
        prune_sync_caches(state);
    }
    if let Some(chaff) = state.local_chaff_ids.get_mut(channel_hex) {
        chaff.remove(&id);
        if chaff.is_empty() {
            state.local_chaff_ids.remove(channel_hex);
        }
    }
    while state.retired_emergency_capsule_ids.len() >= MAX_RETIRED_EMERGENCY_CAPSULES
        && !state.retired_emergency_capsule_ids.contains(&id)
    {
        let Some(first) = state.retired_emergency_capsule_ids.first().copied() else {
            break;
        };
        state.retired_emergency_capsule_ids.remove(&first);
    }
    state.retired_emergency_capsule_ids.insert(id);
}

/// Upper bound on distinct channel directories (personal + shared folders) tracked for chaff.
const MAX_LOCAL_CHAFF_CHANNELS: usize = 256;
/// Upper bound on locally-minted chaff IDs remembered per channel. Forgetting an ID is always
/// safe: the object is merely preserved (never trimmed) instead of being deleted.
const MAX_LOCAL_CHAFF_PER_CHANNEL: usize = 512;

/// Returns `true` for a canonical 64-character lowercase hex channel directory name.
///
/// # Arguments
/// * `channel` - Candidate blind channel directory string to validate.
///
/// # Returns
/// `true` when `channel` consists of exactly 64 lowercase ASCII hex digits (`0-9`, `a-f`); `false` otherwise.
pub(super) fn is_channel_hex(channel: &str) -> bool {
    channel.len() == 64
        && channel
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Validates a shared-folder ignore-cache scope key (`<64-hex-channel>` or `<64-hex-channel>:<decimal-epoch>`).
///
/// # Arguments
/// * `scope` - Shared-folder ignore map key to check.
///
/// # Returns
/// `true` when `scope` is either a valid 64-hex channel ID or `<64-hex-channel>:<1..=20 ASCII digits>`; `false` otherwise.
fn is_shared_ignore_scope(scope: &str) -> bool {
    if is_channel_hex(scope) {
        return true;
    }
    let Some((channel, epoch)) = scope.split_once(':') else {
        return false;
    };
    is_channel_hex(channel)
        && !epoch.is_empty()
        && epoch.len() <= 20
        && epoch.bytes().all(|byte| byte.is_ascii_digit())
}

/// Samples a fresh 16-byte CSPRNG group identifier for an outbound delta or checkpoint batch.
///
/// # Arguments
/// * None.
///
/// # Returns
/// 16-byte random identifier via [`random_object_id`], or [`VaultError::Rng`] on CSPRNG failure.
fn random_frame_id() -> Result<[u8; 16], VaultError> {
    random_object_id()
}

/// Trims `set` down to [`MAX_APPLIED_OP_IDS`] (`65,536`) entries by evicting lexicographically smallest IDs.
///
/// # Arguments
/// * `set` - Mutable `BTreeSet<[u8; 16]>` tracking applied or ignored 16-byte object/group IDs.
///
/// # Returns
/// `()` after ensuring `set.len() <= MAX_APPLIED_OP_IDS`.
fn prune_bounded_set(set: &mut BTreeSet<[u8; 16]>) {
    while set.len() > MAX_APPLIED_OP_IDS {
        let Some(first) = set.first().copied() else {
            break;
        };
        set.remove(&first);
    }
}

/// Enforces [`MAX_APPLIED_OP_IDS`] cardinality caps on both `applied_op_ids` and `ignored_object_ids`.
///
/// # Arguments
/// * `state` - Mutable [`CloudSyncState`] whose sliding-window ID caches are pruned prior to persistence.
///
/// # Returns
/// `()` after bounding both caches in place.
fn prune_sync_caches(state: &mut CloudSyncState) {
    prune_bounded_set(&mut state.applied_op_ids);
    prune_bounded_set(&mut state.ignored_object_ids);
}

/// Builds the mandatory initial [`CloudSyncState`] and `512 KiB` Setup Capsule (`sequence = 1`)
/// whenever a brand-new vault is created or its `CYQ1` Recovery Kit is rotated.
///
/// # Arguments
/// * `recovery_seed` - Page-locked 32-byte `CYQ1` recovery seed anchoring `sync_root_key` and `<blind_channel_id>`.
/// * `hybrid_seed` - Page-locked 96-byte hybrid `X25519 + ML-KEM-1024` identity seed sealed inside the Setup Capsule.
/// * `master_password` - Human Master Password binding the inner `sealed_capsule_box` via Argon2id.
/// * `profile` - Argon2id cost profile ([`BootstrapKdfProfile::Production`] or [`BootstrapKdfProfile::Testing`]).
///
/// # Returns
/// Initialized [`CloudSyncState`] carrying a staged `sequence = 1` [`PendingSyncCapsule`], or [`VaultError`] on KDF/RNG failure.
pub(super) fn initial_sync_state(
    recovery_seed: &LockedKey,
    hybrid_seed: &LockedHybridSeed,
    master_password: &SecretString,
    profile: BootstrapKdfProfile,
) -> Result<CloudSyncState, VaultError> {
    let channel = SyncChannelSecrets::from_recovery_seed(recovery_seed.expose())?;
    let now = current_unix_time()?;
    let object_id = random_object_id()?;
    let payload = BootstrapPayload {
        format_revision: 1,
        object_bytes: channel.object_bytes,
        sync_epoch: channel.sync_epoch,
        channel_root_secret: *channel.channel_root_secret,
        epoch_key: *channel.epoch_key,
        recovery_seed: *recovery_seed.expose(),
        hybrid_identity_seed: *hybrid_seed.expose(),
        channel_created_at_unix: now,
        capsule_updated_at_unix: now,
    };
    let sealed_capsule_box = seal_capsule_box(
        master_password.expose_secret().as_bytes(),
        &channel.sync_root_key,
        &payload,
        profile,
    )?;
    let frame = seal_capsule_object_with_bytes(
        &channel.sync_root_key,
        channel.object_bytes,
        &sealed_capsule_box,
        1,
        &object_id,
    )?;
    let pending_capsule = PendingSyncCapsule {
        sequence: 1,
        object_id,
        previous_object_id: None,
        bytes: frame.bytes,
        sealed_capsule_box: sealed_capsule_box.clone(),
    };
    Ok(CloudSyncState {
        channel,
        dirty_record_ids: BTreeSet::new(),
        applied_op_ids: BTreeSet::new(),
        ignored_object_ids: BTreeSet::new(),
        applied_delta_groups: 0,
        pending_file_manifests: BTreeMap::new(),
        capsule_seq: 1,
        capsule_object_id: object_id,
        sealed_capsule_box,
        pending_capsule: Some(pending_capsule),
        last_checkpoint_hlc: crate::sync::HlcTimestamp::default(),
        channel_created_at_unix: now,
        required_upgrade_object_bytes: None,
        local_chaff_ids: BTreeMap::new(),
        file_cas_blobs: BTreeMap::new(),
        ignored_shared_object_ids: BTreeMap::new(),
        pending_recovery_rotation: None,
        dirty_shared_records: BTreeMap::new(),
        full_shared_checkpoint_folders: BTreeSet::new(),
        emergency_recovery: None,
        retired_emergency_capsule_ids: BTreeSet::new(),
    })
}

/// Computes the monotonic next Setup Capsule `sequence` number and the on-disk `previous_object_id`
/// to supersede once the new capsule is flushed.
///
/// # Arguments
/// * `state` - Current [`CloudSyncState`] containing `capsule_seq`, `capsule_object_id`, and any staged `pending_capsule`.
///
/// # Returns
/// `(next_sequence, previous_object_id)`, or [`VaultError::Crypto`] if `u64` sequence numbers are exhausted.
fn next_capsule_sequence_and_previous(
    state: &CloudSyncState,
) -> Result<(u64, Option<[u8; 16]>), VaultError> {
    let base_seq = state
        .pending_capsule
        .as_ref()
        .map_or(state.capsule_seq, |pending| {
            pending.sequence.max(state.capsule_seq)
        });
    let sequence = base_seq
        .checked_add(1)
        .ok_or(VaultError::Crypto("sync capsule sequence exhausted"))?;
    let previous = state
        .pending_capsule
        .as_ref()
        .map_or(Some(state.capsule_object_id), |pending| {
            pending.previous_object_id
        });
    Ok((sequence, previous))
}

/// Re-encrypts the inner `sealed_capsule_box` under a rotated Master Password while preserving the
/// existing `recovery_seed`, blind channel directory, and printed `CYQ1` Recovery Kit.
///
/// # Arguments
/// * `vault` - Unlocked [`Vault`] providing the `hybrid_identity_seed`.
/// * `state` - Active [`CloudSyncState`] supplying channel secrets, epoch, and sequence state.
/// * `recovery_seed` - Page-locked 32-byte `CYQ1` recovery seed preserved across password rotation.
/// * `master_password` - Newly rotated Master Password binding the re-keyed `sealed_capsule_box`.
/// * `profile` - Argon2id cost profile selected for capsule sealing.
///
/// # Returns
/// Staged [`PendingSyncCapsule`] (`capsule_seq + 1`), or [`VaultError::UpdateRequired`] / [`VaultError`] if paused or sealing fails.
fn build_rekeyed_capsule(
    vault: &Vault,
    state: &CloudSyncState,
    recovery_seed: &LockedKey,
    master_password: &SecretString,
    profile: BootstrapKdfProfile,
) -> Result<PendingSyncCapsule, VaultError> {
    if let Some(required_object_bytes) = state.required_upgrade_object_bytes {
        return Err(VaultError::UpdateRequired {
            required_object_bytes,
        });
    }
    ensure_supported_object_bytes(state.channel.object_bytes)?;
    let (sequence, previous_object_id) = next_capsule_sequence_and_previous(state)?;
    let object_id = random_object_id()?;
    let payload = BootstrapPayload {
        format_revision: 1,
        object_bytes: state.channel.object_bytes,
        sync_epoch: state.channel.sync_epoch,
        channel_root_secret: *state.channel.channel_root_secret,
        epoch_key: *state.channel.epoch_key,
        recovery_seed: *recovery_seed.expose(),
        hybrid_identity_seed: *vault.hybrid_seed.expose(),
        channel_created_at_unix: state.channel_created_at_unix,
        capsule_updated_at_unix: current_unix_time()?,
    };
    let sealed_capsule_box = seal_capsule_box(
        master_password.expose_secret().as_bytes(),
        &state.channel.sync_root_key,
        &payload,
        profile,
    )?;
    let frame = seal_capsule_object_with_bytes(
        &state.channel.sync_root_key,
        state.channel.object_bytes,
        &sealed_capsule_box,
        sequence,
        &object_id,
    )?;
    Ok(PendingSyncCapsule {
        sequence,
        object_id,
        previous_object_id,
        bytes: frame.bytes,
        sealed_capsule_box,
    })
}

/// Verifies that outbound personal sync writes are not paused by an unfulfilled upgrade notice and
/// that `state.channel.object_bytes` is supported by this Coyote release.
///
/// # Arguments
/// * `state` - Active [`CloudSyncState`] checked before exporting deltas, checkpoints, or capsule compactions.
///
/// # Returns
/// `Ok(())` when writable, [`VaultError::UpdateRequired`] if an upgrade pause is active or
/// `object_bytes` exceeds `SUPPORTED_OBJECT_BYTES`, or [`VaultError::AuthenticationFailed`] on malformed size.
fn check_outbound_channel_writable(state: &CloudSyncState) -> Result<(), VaultError> {
    if let Some(required_object_bytes) = state.required_upgrade_object_bytes {
        return Err(VaultError::UpdateRequired {
            required_object_bytes,
        });
    }
    ensure_supported_object_bytes(state.channel.object_bytes)
}

/// Evaluates all [`SyncControlNotice`] entries carried in an authenticated delta or checkpoint,
/// tracking the largest valid unsupported future `object_bytes` requirement.
///
/// # Arguments
/// * `notices` - Slice of [`SyncControlNotice`] items decoded from a peer sync payload.
///
/// # Returns
/// `Ok(None)` when all notices are supported in `v1`, `Ok(Some(max_required_object_bytes))` when a
/// valid future block-size cutover is announced, or [`VaultError::AuthenticationFailed`] if any notice is malformed.
fn inspect_notices(notices: &[SyncControlNotice]) -> Result<Option<u32>, VaultError> {
    let mut required_upgrade: Option<u32> = None;
    for notice in notices {
        match notice.validate_supported() {
            Ok(()) => {}
            Err(VaultError::UpdateRequired {
                required_object_bytes,
            }) => {
                required_upgrade = Some(required_upgrade.map_or(required_object_bytes, |prev| {
                    prev.max(required_object_bytes)
                }));
            }
            Err(other) => return Err(other),
        }
    }
    Ok(required_upgrade)
}

/// Borrowed `<old_channel>` frames and metadata passed to [`Vault::bootstrap_and_prepare_emergency_cutover`].
pub struct EmergencyCutoverInputs<'a> {
    /// Authenticated [`BootstrapPayload`] unsealed from `<old_channel>`'s `0x07` capsule.
    pub payload: &'a BootstrapPayload,
    /// Personal `0x02`/`0x03` frames read from `<data_dir>/<old_channel>/`.
    pub personal_frames: &'a [CloudSyncFrame],
    /// `0x04` CAS attachment slice frames read from `<data_dir>/<old_channel>/`.
    pub blob_frames: &'a BlobFrames,
    /// Shared-folder bundles read from `<data_dir>/<shared_channel_id>/`.
    pub shared_bundles: &'a [crate::sharing::SharedFolderSyncBundle],
    /// `relationship_id` of the consumed `0x07` Emergency Capsule.
    pub recovered_relationship_id: Uuid,
    /// `policy_epoch` of the consumed `0x07` Emergency Capsule.
    pub recovered_policy_epoch: u64,
}

impl Vault {
    /// Returns `(true, capsule_flush_pending)` for this vault's mandatory sync channel.
    ///
    /// # Arguments
    /// * `self` - Unlocked [`Vault`] handle.
    ///
    /// # Returns
    /// `(true, has_pending_capsule)` indicating sync is active and whether a staged Setup Capsule
    /// still needs to be written to `data_dir`, or [`VaultError`] if `SlotsManifest` verification fails.
    pub fn sync_status(&self) -> Result<(bool, bool), VaultError> {
        self.with_verified_manifest(|manifest| {
            (true, manifest.sync_state.pending_capsule.is_some())
        })
    }

    /// Loads and authenticates the vault's [`CloudSyncState`] from `SlotsManifest`.
    ///
    /// # Arguments
    /// * `self` - Unlocked [`Vault`] handle.
    ///
    /// # Returns
    /// Authenticated [`CloudSyncState`], or [`VaultError`] on SQLite or AEAD failure.
    pub fn sync_state(&self) -> Result<CloudSyncState, VaultError> {
        let state = self.with_verified_manifest_and_emergency_secret(
            |manifest, _seed, channel, emg_loc| {
                let mut cloned = (*manifest.sync_state).clone();
                cloned.channel = channel.clone();
                if let (Some(emg), Some(loc)) = (cloned.emergency_recovery.as_mut(), emg_loc) {
                    emg.locator_key.copy_from_slice(loc);
                }
                cloned
            },
        )?;
        validate_sync_state(&state)?;
        Ok(state)
    }

    /// Returns the 64-char lowercase hex blind directory name `<blind_channel_id>`.
    ///
    /// # Arguments
    /// * `self` - Unlocked [`Vault`] handle.
    ///
    /// # Returns
    /// 64-character lowercase hexadecimal blind channel directory name, or [`VaultError`] if loading sync state fails.
    pub fn sync_channel_id_hex(&self) -> Result<String, VaultError> {
        self.with_verified_manifest_and_secrets(|_manifest, _seed, channel| {
            channel.blind_channel_id_hex()
        })?
    }

    /// Returns the 32-char lowercase hex `<object_id>` of the active Setup Capsule `.bin` file.
    ///
    /// # Arguments
    /// * `self` - Unlocked [`Vault`] handle.
    ///
    /// # Returns
    /// 32-character lowercase hexadecimal filename stem for the active Setup Capsule, or [`VaultError`].
    pub fn sync_capsule_file_id_hex(&self) -> Result<String, VaultError> {
        self.with_verified_manifest(|manifest| {
            crate::sync::hex_lower(&manifest.sync_state.capsule_object_id)
        })
    }

    /// Returns the set of applied delta/checkpoint group and shard IDs.
    ///
    /// # Arguments
    /// * `self` - Unlocked [`Vault`] handle.
    ///
    /// # Returns
    /// Cloned `BTreeSet<[u8; 16]>` of already-applied operation group and shard IDs, or [`VaultError`].
    pub fn sync_applied_op_ids(&self) -> Result<BTreeSet<[u8; 16]>, VaultError> {
        self.with_verified_manifest(|manifest| manifest.sync_state.applied_op_ids.clone())
    }

    /// Returns cached 16-byte object IDs whose 64-byte headers failed `epoch_key` op/checkpoint
    /// locator decryption (identifying them as CAS slices or decoy chaff for the active epoch).
    ///
    /// # Arguments
    /// * `self` - Unlocked [`Vault`] handle.
    ///
    /// # Returns
    /// Cloned `BTreeSet<[u8; 16]>` of known non-operation object IDs on the personal channel, or [`VaultError`].
    pub fn sync_ignored_object_ids(&self) -> Result<BTreeSet<[u8; 16]>, VaultError> {
        self.with_verified_manifest(|manifest| manifest.sync_state.ignored_object_ids.clone())
    }

    /// Persists newly discovered non-operation `.bin` object IDs into `ignored_object_ids` so
    /// subsequent background watcher scans skip even reading their 64-byte header prefixes.
    ///
    /// # Arguments
    /// * `ids` - Slice of 16-byte `.bin` object IDs whose personal shard locator probe returned `None` or was rejected.
    ///
    /// # Returns
    /// `Ok(())` after durably updating and pruning `ignored_object_ids` (no-op if `ids` adds nothing new), or [`VaultError`].
    pub fn record_sync_ignored_object_ids(&mut self, ids: &[[u8; 16]]) -> Result<(), VaultError> {
        if ids.is_empty() {
            return Ok(());
        }
        self.mutate_slots_manifest_conditional(|_tx, _keys, manifest| {
            let state = &mut *manifest.sync_state;
            let mut changed = false;
            for id in ids {
                if !state.applied_op_ids.contains(id) && state.ignored_object_ids.insert(*id) {
                    changed = true;
                }
            }
            if changed {
                prune_sync_caches(state);
            }
            Ok((changed, ()))
        })
    }

    /// Returns cached 16-byte object IDs ignored for a shared-folder channel or `<channel>:<epoch>` scope.
    ///
    /// # Arguments
    /// * `scope_key` - 64-hex shared channel ID or `<64-hex-channel>:<epoch>` key.
    ///
    /// # Returns
    /// Cloned `BTreeSet<[u8; 16]>` of cached non-matching `.bin` object IDs (empty if unseen), or [`VaultError`].
    pub fn sync_ignored_shared_object_ids(
        &self,
        scope_key: &str,
    ) -> Result<BTreeSet<[u8; 16]>, VaultError> {
        self.with_verified_manifest(|manifest| {
            manifest
                .sync_state
                .ignored_shared_object_ids
                .get(scope_key)
                .cloned()
                .unwrap_or_default()
        })
    }

    /// Persists non-matching `.bin` object IDs for a shared-folder channel or `<channel>:<epoch>`
    /// scope so uniform `512 KiB` first-touch scans read chaff/irrelevant objects at most once.
    ///
    /// # Arguments
    /// * `scope_key` - Validated `<64-hex-channel>` or `<64-hex-channel>:<epoch>` ignore scope.
    /// * `ids` - Slice of 16-byte object IDs to record in the bounded per-scope cache.
    ///
    /// # Returns
    /// `Ok(())` once persisted, or [`VaultError::Serialization`] / [`VaultError`] if `scope_key` is invalid or SQLite fails.
    pub fn record_sync_ignored_shared_object_ids(
        &mut self,
        scope_key: &str,
        ids: &[[u8; 16]],
    ) -> Result<(), VaultError> {
        if ids.is_empty() {
            return Ok(());
        }
        if !is_shared_ignore_scope(scope_key) {
            return Err(VaultError::Serialization);
        }
        self.mutate_slots_manifest_conditional(|_tx, _keys, manifest| {
            let state = &mut *manifest.sync_state;
            if let Some(existing) = state.ignored_shared_object_ids.get(scope_key)
                && ids.iter().all(|id| existing.contains(id))
            {
                return Ok((false, ()));
            }
            let entry = state
                .ignored_shared_object_ids
                .entry(scope_key.to_owned())
                .or_default();
            let mut changed = false;
            for id in ids {
                if entry.contains(id) {
                    continue;
                }
                if entry.len() >= MAX_LOCAL_CHAFF_PER_CHANNEL {
                    let Some(first) = entry.first().copied() else {
                        break;
                    };
                    entry.remove(&first);
                }
                if entry.insert(*id) {
                    changed = true;
                }
            }
            if !changed {
                return Ok((false, ()));
            }
            while state.ignored_shared_object_ids.len() > MAX_LOCAL_CHAFF_CHANNELS {
                let Some(oldest) = state
                    .ignored_shared_object_ids
                    .keys()
                    .find(|key| key.as_str() != scope_key)
                    .cloned()
                else {
                    break;
                };
                state.ignored_shared_object_ids.remove(&oldest);
            }
            Ok((true, ()))
        })
    }

    /// Returns the decoy chaff object IDs this device minted for `channel_hex` (see
    /// [`CloudSyncState::local_chaff_ids`]). Only these IDs may ever be trimmed by pool maintenance.
    ///
    /// # Arguments
    /// * `channel_hex` - 64-character lowercase hexadecimal blind channel directory name.
    ///
    /// # Returns
    /// Cloned `BTreeSet<[u8; 16]>` of locally minted decoy chaff IDs for `channel_hex` (empty if none), or [`VaultError`].
    pub fn sync_local_chaff_ids(
        &self,
        channel_hex: &str,
    ) -> Result<BTreeSet<[u8; 16]>, VaultError> {
        self.with_verified_manifest(|manifest| {
            manifest
                .sync_state
                .local_chaff_ids
                .get(channel_hex)
                .cloned()
                .unwrap_or_default()
        })
    }

    /// Records chaff this device just `created` and forgets chaff it just `removed` for
    /// `channel_hex`, persisting the result inside the `DEK`-encrypted `CloudSyncState`. For the
    /// personal channel, newly minted chaff is also added to `ignored_object_ids` so background
    /// scans never re-read its header.
    ///
    /// Bounded by `MAX_LOCAL_CHAFF_PER_CHANNEL` / `MAX_LOCAL_CHAFF_CHANNELS`; overflowing IDs are
    /// simply forgotten, which can only ever cause an object to be *kept*, never deleted.
    ///
    /// # Arguments
    /// * `channel_hex` - 64-character lowercase hexadecimal blind channel directory name.
    /// * `created` - Newly written 16-byte decoy chaff `.bin` IDs minted by this device.
    /// * `removed` - Locally owned 16-byte decoy chaff `.bin` IDs unlinked during quantization or churn.
    ///
    /// # Returns
    /// `Ok(())` once `local_chaff_ids` (and personal `ignored_object_ids`) are updated, or
    /// [`VaultError::Serialization`] / [`VaultError`] if `channel_hex` is malformed or SQLite fails.
    pub fn record_sync_pool_maintenance(
        &mut self,
        channel_hex: &str,
        created: &[[u8; 16]],
        removed: &[[u8; 16]],
    ) -> Result<(), VaultError> {
        if created.is_empty() && removed.is_empty() {
            return Ok(());
        }
        if !is_channel_hex(channel_hex) {
            return Err(VaultError::Serialization);
        }
        self.mutate_slots_manifest_conditional(|_tx, _keys, manifest| {
            let state = &mut *manifest.sync_state;
            if state.channel.blind_channel_id_hex()? == channel_hex {
                for id in removed {
                    state.retired_emergency_capsule_ids.remove(id);
                }
                for id in created {
                    if !state.applied_op_ids.contains(id) {
                        state.ignored_object_ids.insert(*id);
                    }
                }
                prune_sync_caches(state);
            }
            let entry = state
                .local_chaff_ids
                .entry(channel_hex.to_owned())
                .or_default();
            for id in removed {
                entry.remove(id);
            }
            for id in created {
                if entry.len() >= MAX_LOCAL_CHAFF_PER_CHANNEL {
                    break;
                }
                entry.insert(*id);
            }
            if entry.is_empty() {
                state.local_chaff_ids.remove(channel_hex);
            }
            // Evict other channels (never the one being updated) if the bound is exceeded.
            while state.local_chaff_ids.len() > MAX_LOCAL_CHAFF_CHANNELS {
                let Some(oldest) = state
                    .local_chaff_ids
                    .keys()
                    .find(|key| key.as_str() != channel_hex)
                    .cloned()
                else {
                    break;
                };
                state.local_chaff_ids.remove(&oldest);
            }
            Ok((true, ()))
        })
    }

    /// Returns retired `0x07` Emergency Capsule `.bin` object IDs awaiting mandatory unlink from
    /// `<data_dir>/<blind_channel_id>/`.
    ///
    /// # Arguments
    /// * `self` - Unlocked [`Vault`] handle.
    ///
    /// # Returns
    /// Ordered `Vec<[u8; 16]>` of retired `0x07` object IDs on the active personal channel, or [`VaultError`].
    pub fn retired_emergency_capsule_ids(&self) -> Result<Vec<[u8; 16]>, VaultError> {
        self.with_verified_manifest(|manifest| {
            manifest
                .sync_state
                .retired_emergency_capsule_ids
                .iter()
                .copied()
                .collect()
        })
    }

    /// Acknowledges that `removed_ids` (`0x07` retired Emergency Capsules) have been unlinked (or
    /// verified absent) from `<data_dir>/<channel_hex>/`, clearing them from
    /// `retired_emergency_capsule_ids` and `local_chaff_ids`.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked [`Vault`] handle.
    /// * `channel_hex` - 64-character lowercase hex personal channel directory name verified against active state.
    /// * `removed_ids` - Slice of 16-byte retired `0x07` object IDs confirmed absent on disk.
    ///
    /// # Returns
    /// `Ok(())` once acknowledged in SQLite (no-op when `removed_ids` is empty or channel moved), or [`VaultError`].
    pub fn acknowledge_retired_emergency_capsules(
        &mut self,
        channel_hex: &str,
        removed_ids: &[[u8; 16]],
    ) -> Result<(), VaultError> {
        if removed_ids.is_empty() {
            return Ok(());
        }
        if !is_channel_hex(channel_hex) {
            return Err(VaultError::Serialization);
        }
        self.mutate_slots_manifest_conditional(|_tx, _keys, manifest| {
            let state = &mut *manifest.sync_state;
            if state.channel.blind_channel_id_hex()? != channel_hex {
                return Ok((false, ()));
            }
            let mut changed = false;
            for id in removed_ids {
                if state.retired_emergency_capsule_ids.remove(id) {
                    changed = true;
                }
                if let Some(chaff) = state.local_chaff_ids.get_mut(channel_hex)
                    && chaff.remove(id)
                {
                    changed = true;
                }
            }
            if state
                .local_chaff_ids
                .get(channel_hex)
                .is_some_and(BTreeSet::is_empty)
            {
                state.local_chaff_ids.remove(channel_hex);
            }
            Ok((changed, ()))
        })
    }

    /// Forgets every locally-minted chaff ID for a channel directory that no longer exists (for
    /// example the superseded `<old_channel>/` purged by `RotateRecoveryKit`).
    ///
    /// # Arguments
    /// * `channel_hex` - 64-character lowercase hexadecimal channel directory whose chaff tracking entry is removed.
    ///
    /// # Returns
    /// `Ok(())` after removing `channel_hex` from `local_chaff_ids` (no-op when absent), or [`VaultError`].
    pub fn forget_sync_local_chaff_channel(&mut self, channel_hex: &str) -> Result<(), VaultError> {
        self.mutate_slots_manifest_conditional(|_tx, _keys, manifest| {
            let changed = manifest
                .sync_state
                .local_chaff_ids
                .remove(channel_hex)
                .is_some();
            Ok((changed, ()))
        })
    }

    /// Returns the count of delta groups applied since the last checkpoint compaction.
    ///
    /// # Arguments
    /// * `self` - Unlocked [`Vault`] handle.
    ///
    /// # Returns
    /// Number of `0x02` delta groups committed or merged since the most recent `0x03` checkpoint, or [`VaultError`].
    pub fn sync_applied_delta_count(&self) -> Result<u32, VaultError> {
        self.with_verified_manifest(|manifest| manifest.sync_state.applied_delta_groups)
    }

    /// Returns `Some(required_object_bytes)` if outbound sync writes are paused awaiting an update.
    ///
    /// # Arguments
    /// * `self` - Unlocked [`Vault`] handle.
    ///
    /// # Returns
    /// `Ok(Some(bytes))` when a newer Coyote release is required before writing to the sync pool,
    /// `Ok(None)` when normal `v1` sync writes are active, or [`VaultError`].
    pub fn required_sync_upgrade_bytes(&self) -> Result<Option<u32>, VaultError> {
        self.with_verified_manifest(|manifest| manifest.sync_state.required_upgrade_object_bytes)
    }

    /// Persists a channel upgrade pause so outbound writes fail closed with [`VaultError::UpdateRequired`].
    ///
    /// # Arguments
    /// * `required_object_bytes` - Power-of-two future `object_bytes` frame size (`[512 KiB, 64 MiB]`) required by the channel.
    ///
    /// # Returns
    /// `Ok(())` once the maximum required upgrade size is recorded in `CloudSyncState`, or
    /// [`VaultError::AuthenticationFailed`] if `required_object_bytes` is not a valid power-of-two frame shape.
    pub fn pause_sync_for_upgrade(&mut self, required_object_bytes: u32) -> Result<(), VaultError> {
        if !is_valid_object_bytes_shape(required_object_bytes) {
            return Err(VaultError::AuthenticationFailed);
        }
        self.mutate_slots_manifest_conditional(|_tx, _keys, manifest| {
            let state = &mut *manifest.sync_state;
            let next = state
                .required_upgrade_object_bytes
                .map_or(required_object_bytes, |prev| {
                    prev.max(required_object_bytes)
                });
            if state.required_upgrade_object_bytes == Some(next) {
                return Ok((false, ()));
            }
            state.required_upgrade_object_bytes = Some(next);
            Ok((true, ()))
        })
    }

    /// Returns CAS `blob_id`s still needed to materialize incomplete synced file attachments.
    ///
    /// # Arguments
    /// * `self` - Unlocked [`Vault`] handle.
    ///
    /// # Returns
    /// `BTreeSet<[u8; 16]>` of content-addressed `0x04` slice IDs referenced by `pending_file_manifests`, or [`VaultError`].
    pub fn sync_pending_blob_ids(&self) -> Result<BTreeSet<[u8; 16]>, VaultError> {
        self.with_verified_manifest(|manifest| {
            let mut ids = BTreeSet::new();
            for fm in manifest.sync_state.pending_file_manifests.values() {
                ids.extend(fm.blob_ids.iter().copied());
            }
            ids
        })
    }

    /// Returns all known structured `.bin` object IDs for the personal sync pool (active and
    /// pending Setup Capsules, applied delta/checkpoint shards, and referenced CAS attachment
    /// slices) in `O(1)` from `DEK`-encrypted `CloudSyncState` without scanning `vault_items` or
    /// `vault_blocks`.
    ///
    /// # Arguments
    /// * `self` - Unlocked, pool-verified [`Vault`] handle.
    ///
    /// # Returns
    /// `BTreeSet<[u8; 16]>` containing every non-chaff personal `.bin` object ID known to this device, or [`VaultError`].
    pub fn sync_structured_object_ids(&self) -> Result<BTreeSet<[u8; 16]>, VaultError> {
        self.ensure_pool_verified()?;
        self.with_verified_manifest(|manifest| {
            let state = &manifest.sync_state;
            let mut ids = state.applied_op_ids.clone();
            ids.insert(state.capsule_object_id);
            if let Some(pending) = &state.pending_capsule {
                ids.insert(pending.object_id);
            }
            if let Some(emg) = &state.emergency_recovery {
                ids.insert(emg.capsule_object_id);
                if let Some(pending_emg) = &emg.pending_emergency_capsule {
                    ids.insert(pending_emg.object_id);
                }
            }
            for fm in state.pending_file_manifests.values() {
                ids.extend(fm.blob_ids.iter().copied());
            }
            for blob_ids in state.file_cas_blobs.values() {
                ids.extend(blob_ids.iter().copied());
            }
            ids
        })
    }

    /// Computes a domain-separated `SHA-384` fingerprint of this device's private SQLite `DEK`
    /// (used in tests to verify each paired device generates an independent local `DEK`).
    ///
    /// # Arguments
    /// * `self` - Unlocked [`Vault`] handle whose local `DEK` is hashed.
    ///
    /// # Returns
    /// 48-byte `SHA-384` digest prefixed with `"coyote:v1:cnsa2:sync-local-dek-fingerprint"`.
    pub fn local_dek_fingerprint(&self) -> [u8; 48] {
        let mut hasher = Sha384::new();
        hasher.update(b"coyote:v1:cnsa2:sync-local-dek-fingerprint");
        hasher.update(self.dek.expose());
        let digest = hasher.finalize();
        let mut output = [0u8; 48];
        output.copy_from_slice(&digest);
        output
    }

    /// Rebuilds a fresh private local SQLite cache from a Data Folder's Setup Capsule (`0x01`)
    /// using production Argon2id parameters.
    ///
    /// # Arguments
    /// * `vault_path` - Destination filesystem path for the new private `.vault` SQLite cache file.
    /// * `master_password` - UTF-8 Master Password bytes authenticating the inner `sealed_capsule_box`.
    /// * `recovery_seed` - Page-locked 32-byte `CYQ1` recovery seed authenticating the outer Setup Capsule.
    /// * `capsule` - `512 KiB` Setup Capsule [`CloudSyncFrame`] read from `<data_dir>/<blind_channel_id>/`.
    /// * `kdf_params` - Local Argon2id parameters for the newly enrolled primary human + Device Key slot.
    /// * `keyfile_factor` - Page-locked 32-byte factor derived from this device's permanent 64-byte `.key` file.
    ///
    /// # Returns
    /// Unlocked [`Vault`] initialized with a fresh local `DEK` and shared post-quantum identity, or [`VaultError`].
    pub fn create_from_bootstrap_capsule(
        vault_path: &Path,
        master_password: &[u8],
        recovery_seed: &LockedKey,
        capsule: &CloudSyncFrame,
        kdf_params: KdfParams,
        keyfile_factor: &LockedKey,
    ) -> Result<Vault, VaultError> {
        Self::create_from_bootstrap_capsule_with_profile(
            vault_path,
            master_password,
            recovery_seed,
            capsule,
            BootstrapOptions {
                kdf_params,
                keyfile_factor,
                profile: BootstrapKdfProfile::Production,
            },
        )
    }

    /// Authenticates `capsule` under `recovery_seed` + `master_password` and initializes a new
    /// local SQLite cache with a brand-new local `DEK` and 512-bit Device Key slot.
    ///
    /// # Arguments
    /// * `vault_path` - Destination filesystem path for the new `.vault` SQLite cache (must not already exist).
    /// * `master_password` - UTF-8 Master Password bytes authenticating `sealed_capsule_box`.
    /// * `recovery_seed` - Page-locked 32-byte `CYQ1` recovery seed verified in constant time against the opened capsule.
    /// * `capsule` - Setup Capsule [`CloudSyncFrame`] read from the Vault Data Folder.
    /// * `options` - [`BootstrapOptions`] bundling local slot `kdf_params`, `keyfile_factor`, and KDF profile.
    ///
    /// # Returns
    /// Newly initialized and unlocked [`Vault`], [`VaultError::UpdateRequired`] if `capsule` uses a
    /// larger future `object_bytes`, or [`VaultError::AuthenticationFailed`] if password/seed/AEAD verification fails.
    pub fn create_from_bootstrap_capsule_with_profile(
        vault_path: &Path,
        master_password: &[u8],
        recovery_seed: &LockedKey,
        capsule: &CloudSyncFrame,
        options: BootstrapOptions<'_>,
    ) -> Result<Vault, VaultError> {
        let sync_root = derive_sync_root_key(recovery_seed.expose())?;
        let candidate_bytes = u32::try_from(capsule.bytes.len())
            .ok()
            .filter(|bytes| is_valid_object_bytes_shape(*bytes))
            .unwrap_or(SYNC_OBJECT_BYTES_V1);
        let expected_channel = blind_channel_id(&sync_root, candidate_bytes)
            .map_err(|_| VaultError::AuthenticationFailed)?;
        let opened = open_bootstrap_capsule_at_channel_with_bytes(
            master_password,
            &sync_root,
            &expected_channel,
            candidate_bytes,
            capsule,
        )?;
        if !bool::from(
            opened
                .payload
                .recovery_seed
                .as_slice()
                .ct_eq(recovery_seed.expose().as_slice()),
        ) {
            return Err(VaultError::AuthenticationFailed);
        }
        Self::initialize_from_bootstrap(
            vault_path,
            master_password,
            &sync_root,
            &opened.payload,
            BootstrapContext {
                recovery_seed,
                kdf_params: options.kdf_params,
                keyfile_factor: options.keyfile_factor,
                capsule_object_id: capsule.id,
                capsule_seq: opened.capsule_seq,
                sealed_capsule_box: &opened.sealed_capsule_box,
            },
        )
    }

    /// Initializes a clean local `.vault` cache from an authenticated `0x07` Emergency Capsule
    /// [`BootstrapPayload`] under a newly chosen `new_master_password` and permanent 512-bit
    /// `keyfile_factor` prior to ingesting `<old_channel>` frames and cutting over to `<new_channel>`.
    ///
    /// # Arguments
    /// * `vault_path` - Destination filesystem path for the new private `.vault` SQLite cache.
    /// * `new_master_password` - UTF-8 bytes of the newly chosen Master Password.
    /// * `payload` - Authenticated [`BootstrapPayload`] unwrapped from the `0x07` Emergency Capsule.
    /// * `options` - [`BootstrapOptions`] bundling local slot `kdf_params`, `keyfile_factor`, and KDF profile.
    ///
    /// # Returns
    /// Unlocked [`Vault`] temporarily anchored to `<old_channel>` for sync ingestion prior to immediate cutover,
    /// or [`VaultError`] on validation, KDF, or SQLite failure.
    pub fn create_from_emergency_bootstrap(
        vault_path: &Path,
        new_master_password: &[u8],
        payload: &BootstrapPayload,
        options: BootstrapOptions<'_>,
    ) -> Result<Vault, VaultError> {
        payload.validate()?;
        let mut seed_arr = Zeroizing::new(payload.recovery_seed);
        let recovery_seed = LockedKey::from_mut_array(&mut seed_arr)?;
        let sync_root = derive_sync_root_key(recovery_seed.expose())?;
        let capsule_object_id = random_object_id()?;
        let sealed_capsule_box =
            seal_capsule_box(new_master_password, &sync_root, payload, options.profile)?;
        Self::initialize_from_bootstrap(
            vault_path,
            new_master_password,
            &sync_root,
            payload,
            BootstrapContext {
                recovery_seed: &recovery_seed,
                kdf_params: options.kdf_params,
                keyfile_factor: options.keyfile_factor,
                capsule_object_id,
                capsule_seq: 1,
                sealed_capsule_box: &sealed_capsule_box,
            },
        )
    }

    /// Clears any unmaterialized `pending_file_manifests` entries whose `0x04` CAS attachment
    /// slices were missing or corrupt in `<old_channel>` during emergency recovery cutover so
    /// partial cloud attachment uploads never block disaster recovery of vault credentials.
    ///
    /// # Arguments
    /// * `&mut self` - Mutable unlocked [`Vault`] handle prior to `prepare_recovery_kit_rotation_for_cutover`.
    ///
    /// # Returns
    /// Count of dropped incomplete pending file manifests (`0` when all attachments materialized), or [`VaultError`].
    pub fn clear_unmaterialized_pending_files_for_emergency_cutover(
        &mut self,
    ) -> Result<usize, VaultError> {
        self.tombstone_unmaterialized_pending_files_for_cutover()
    }

    /// Rebuilds a local `.vault` cache from a recovered [`BootstrapPayload`], ingests personal
    /// `0x02`/`0x03` frames, `0x04` CAS attachment slices, and `0x05`/`0x06` shared-folder bundles,
    /// and prepares a two-phase `RotateRecoveryKit` cutover (`<new_channel_id>`, new `recovery_seed`,
    /// new `0x01` Setup Capsule under `new_master_password`, full `0x03` checkpoint, and refreshed
    /// `0x07` Emergency Capsule when the hydrated policy matches `(recovered_relationship_id, >= recovered_policy_epoch)`).
    ///
    /// # Arguments
    /// * `vault_path` - Destination filesystem path for the new private `.vault` SQLite cache.
    /// * `new_master_password` - Newly chosen Master Password (`SecretString`).
    /// * `inputs` - [`EmergencyCutoverInputs`] holding `<old_channel>` frames and `(recovered_relationship_id, recovered_policy_epoch)`.
    /// * `options` - [`BootstrapOptions`] supplying `kdf_params`, `keyfile_factor`, and cutover `profile`.
    ///
    /// # Returns
    /// Tuple `(Vault, super::PreparedRecoveryKitRotation, CloudSyncIsolatedMergeReport)` ready for
    /// Stage-2 `<new_channel>` disk publication and `commit_recovery_kit_rotation`, cleaning up
    /// `vault_path` automatically if any step fails.
    pub fn bootstrap_and_prepare_emergency_cutover(
        vault_path: &Path,
        new_master_password: &SecretString,
        inputs: EmergencyCutoverInputs<'_>,
        options: BootstrapOptions<'_>,
    ) -> Result<
        (
            Vault,
            super::PreparedRecoveryKitRotation,
            CloudSyncIsolatedMergeReport,
        ),
        VaultError,
    > {
        let profile = options.profile;
        let keyfile_factor = options.keyfile_factor;
        let transient_options = BootstrapOptions {
            kdf_params: options.kdf_params,
            keyfile_factor: options.keyfile_factor,
            profile: BootstrapKdfProfile::Testing,
        };
        let mut vault = Self::create_from_emergency_bootstrap(
            vault_path,
            new_master_password.expose_secret().as_bytes(),
            inputs.payload,
            transient_options,
        )?;
        let step = (|| -> Result<
            (
                super::PreparedRecoveryKitRotation,
                CloudSyncIsolatedMergeReport,
            ),
            VaultError,
        > {
            let merge_report = vault
                .merge_sync_frames_isolated(inputs.personal_frames, inputs.blob_frames)?;
            let has_empty_pending = vault
                .sync_state()?
                .pending_file_manifests
                .values()
                .any(|manifest| manifest.total_size == 0);
            if !inputs.blob_frames.is_empty() || has_empty_pending {
                let _ = vault.retry_pending_files_isolated(inputs.blob_frames)?;
            }
            let mut ordered_bundles: Vec<&crate::sharing::SharedFolderSyncBundle> =
                inputs.shared_bundles.iter().collect();
            ordered_bundles.sort_by_key(|b| (b.recipient_grants.is_empty(), b.key_epoch));
            for bundle in ordered_bundles {
                match vault.merge_shared_folder_bundle(bundle) {
                    Ok(_)
                    | Err(VaultError::AuthenticationFailed)
                    | Err(VaultError::UpdateRequired { .. })
                    | Err(VaultError::Crypto(_)) => {}
                    Err(other) => return Err(other),
                }
            }
            let _ = vault.clear_unmaterialized_pending_files_for_emergency_cutover()?;
            let _ = inputs
                .recovered_policy_epoch
                .checked_add(1)
                .ok_or(VaultError::Crypto("emergency policy epoch overflow"))?;
            let prepared = vault.prepare_recovery_kit_rotation_for_cutover(
                super::UnlockFactors {
                    master_password: new_master_password,
                    keyfile_factor,
                    hardware_provider: None,
                    target_slot_id: None,
                },
                profile,
                Some((
                    inputs.recovered_relationship_id,
                    inputs.recovered_policy_epoch,
                )),
            )?;
            Ok((prepared, merge_report))
        })();
        match step {
            Ok((prepared, merge_report)) => Ok((vault, prepared, merge_report)),
            Err(err) => {
                drop(vault);
                cleanup_vault_files(vault_path);
                Err(err)
            }
        }
    }

    /// Creates the local `.vault` SQLite cache file from an authenticated [`BootstrapPayload`],
    /// verifying derived hybrid public-key equivalence and cleaning up partial files on failure.
    ///
    /// # Arguments
    /// * `vault_path` - Target path for the new private `.vault` SQLite database.
    /// * `master_password` - Verified UTF-8 Master Password bytes enrolling the local `"primary"` unlock slot.
    /// * `sync_root` - 32-byte `sync_root_key` derived from `recovery_seed`.
    /// * `payload` - Decrypted and validated [`BootstrapPayload`] from the Setup Capsule.
    /// * `context` - `BootstrapContext` carrying local slot factors, capsule sequence, and `sealed_capsule_box`.
    ///
    /// # Returns
    /// Unlocked [`Vault`] bound to the bootstrapped sync channel and hybrid identity, or [`VaultError`].
    fn initialize_from_bootstrap(
        vault_path: &Path,
        master_password: &[u8],
        sync_root: &[u8; 32],
        payload: &BootstrapPayload,
        context: BootstrapContext<'_>,
    ) -> Result<Vault, VaultError> {
        payload.validate()?;
        let BootstrapContext {
            recovery_seed,
            kdf_params,
            keyfile_factor,
            capsule_object_id,
            capsule_seq,
            sealed_capsule_box,
        } = context;
        if vault_path.symlink_metadata().is_ok() {
            return Err(VaultError::Crypto("vault path already exists"));
        }
        let password_text =
            std::str::from_utf8(master_password).map_err(|_| VaultError::AuthenticationFailed)?;
        let password = SecretString::from(password_text.to_owned());
        let mut identity_seed = Zeroizing::new(payload.hybrid_identity_seed);
        let hybrid_seed = LockedHybridSeed::from_mut_array(&mut identity_seed)?;
        let expected_public = derive_public_key_from_seed(&hybrid_seed);
        let state = CloudSyncState {
            channel: SyncChannelSecrets {
                sync_root_key: Zeroizing::new(*sync_root),
                channel_root_secret: Zeroizing::new(payload.channel_root_secret),
                sync_epoch: payload.sync_epoch,
                object_bytes: payload.object_bytes,
                epoch_key: Zeroizing::new(payload.epoch_key),
            },
            dirty_record_ids: BTreeSet::new(),
            applied_op_ids: BTreeSet::new(),
            ignored_object_ids: BTreeSet::new(),
            applied_delta_groups: 0,
            pending_file_manifests: BTreeMap::new(),
            capsule_seq,
            capsule_object_id,
            sealed_capsule_box: sealed_capsule_box.clone(),
            pending_capsule: None,
            last_checkpoint_hlc: crate::sync::HlcTimestamp::default(),
            channel_created_at_unix: payload.channel_created_at_unix,
            required_upgrade_object_bytes: None,
            local_chaff_ids: BTreeMap::new(),
            file_cas_blobs: BTreeMap::new(),
            ignored_shared_object_ids: BTreeMap::new(),
            pending_recovery_rotation: None,
            dirty_shared_records: BTreeMap::new(),
            full_shared_checkpoint_folders: BTreeSet::new(),
            emergency_recovery: None,
            retired_emergency_capsule_ids: BTreeSet::new(),
        };
        create_vault_file(vault_path)?;
        let result = super::initialize_with_identity(
            vault_path,
            &super::NewSlotEnrollment {
                label: "primary".into(),
                master_password: &password,
                keyfile_factor,
                yubikey: None,
                kdf_params,
            },
            hybrid_seed,
            state,
            {
                let mut seed = Zeroizing::new(*recovery_seed.expose());
                LockedKey::from_mut_array(&mut seed)?
            },
        );
        if result.is_err() {
            cleanup_vault_files(vault_path);
        }
        let vault = result?;
        if vault.public_key() != &expected_public {
            return Err(VaultError::AuthenticationFailed);
        }
        Ok(vault)
    }

    /// Collects records, file manifests, and sealed `0x04` CAS attachment slices for the vault's
    /// active personal sync channel after verifying outbound writability.
    ///
    /// # Arguments
    /// * `selected` - Optional subset of dirty record UUIDs (`None` scans all live + retained tombstone records for a checkpoint).
    /// * `checkpoint` - When `true`, prunes tombstones older than `TOMBSTONE_RETENTION_SECS` (`90` days).
    /// * `existing_blobs` - Optional set of 16-byte CAS `blob_id`s already present on disk to skip re-sealing.
    ///
    /// # Returns
    /// `(records, file_manifests, sealed_blobs, record_max_hlcs)`, or [`VaultError`] if paused or record validation fails.
    fn collect_export_records(
        &mut self,
        selected: Option<&BTreeSet<Uuid>>,
        checkpoint: bool,
        existing_blobs: Option<&BTreeSet<[u8; 16]>>,
    ) -> Result<ExportRecordParts, VaultError> {
        let state = self.sync_state()?;
        check_outbound_channel_writable(&state)?;
        self.collect_export_records_for_channel(
            &state.channel,
            selected,
            checkpoint,
            existing_blobs,
        )
    }

    /// Reads, validates, and packages selected or full-vault records and CAS file slices encrypted
    /// under `channel` (supporting both routine exports and new-channel recovery-kit rotation checkpoints).
    ///
    /// # Arguments
    /// * `channel` - Target [`SyncChannelSecrets`] used to derive CAS slice IDs, file HMACs, and encrypted `0x04` blobs.
    /// * `selected` - Optional set of specific record UUIDs to read (`None` performs a full verified vault scan).
    /// * `checkpoint` - Whether to omit expired tombstones older than 90 days.
    /// * `existing_blobs` - Optional set of on-disk CAS slice IDs to deduplicate instead of re-encrypting.
    ///
    /// # Returns
    /// `ExportRecordParts` tuple `(sync_records, file_manifests, sealed_cas_blobs, record_hlc_map)`, or [`VaultError`].
    pub(super) fn collect_export_records_for_channel(
        &self,
        channel: &SyncChannelSecrets,
        selected: Option<&BTreeSet<Uuid>>,
        checkpoint: bool,
        existing_blobs: Option<&BTreeSet<[u8; 16]>>,
    ) -> Result<ExportRecordParts, VaultError> {
        ensure_supported_object_bytes(channel.object_bytes)?;
        let chunk_cap = max_cas_chunk_bytes(channel.object_bytes);
        let candidate_records = if let Some(selected_ids) = selected {
            self.ensure_pool_verified()?;
            let mut rows = Vec::with_capacity(selected_ids.len());
            for id in selected_ids {
                let Some(record) = read_record_optional(&self.conn, &self.subkeys.record_key, id)?
                else {
                    continue;
                };
                if record.kind == RecordKind::Chaff {
                    return Err(VaultError::AuthenticationFailed);
                }
                super::validate_wire_record(id, &record)?;
                rows.push((*id, record));
            }
            rows
        } else {
            super::scan_items_filtered_inner(&self.conn, self.key_ring(), true)?.into_records()
        };
        let active_pending =
            self.with_verified_manifest_and_secrets(|manifest, _seed, active_ch| {
                if manifest.sync_state.pending_file_manifests.is_empty() {
                    return None;
                }
                let same_channel = bool::from(
                    active_ch
                        .channel_root_secret
                        .as_slice()
                        .ct_eq(channel.channel_root_secret.as_slice()),
                ) && bool::from(
                    active_ch
                        .epoch_key
                        .as_slice()
                        .ct_eq(channel.epoch_key.as_slice()),
                ) && active_ch.sync_epoch == channel.sync_epoch
                    && active_ch.object_bytes == channel.object_bytes;
                same_channel.then(|| manifest.sync_state.pending_file_manifests.clone())
            })?;
        let cutoff = current_unix_time()?.saturating_sub(TOMBSTONE_RETENTION_SECS);
        let mut records = Vec::new();
        let mut files = Vec::new();
        let mut blobs = Vec::new();
        let mut token_records = BTreeMap::new();
        for (id, mut record) in candidate_records {
            if checkpoint && record.kind == RecordKind::Tombstone && record.updated_at_unix < cutoff
            {
                record.zeroize();
                continue;
            }
            token_records.insert(id, record.max_hlc());
            if record.kind == RecordKind::File {
                let meta = record
                    .file
                    .as_ref()
                    .ok_or(VaultError::AuthenticationFailed)?;
                if meta.local_storage.is_none()
                    && let Some(pending_map) = active_pending.as_ref()
                    && let Some(pending_fm) = pending_map.get(&id)
                    && pending_fm.total_size == meta.byte_len
                    && pending_fm.content_hlc == meta.content_hlc
                    && bool::from(pending_fm.sha384.ct_eq(&meta.sha384))
                {
                    let total_size = pending_fm.total_size;
                    let blob_ids = pending_fm.blob_ids.clone();
                    let file_hmac = pending_fm.file_hmac;
                    files.push(FileSyncManifest {
                        file_id: id,
                        record,
                        total_size,
                        blob_ids,
                        file_hmac,
                    });
                    continue;
                }
                let bytes = local_file_blocks(&self.conn, &self.subkeys.attachment_key, &id, meta)?;
                let manifest = FileSyncManifest::from_bytes(id, record, channel, &bytes)?;
                if let Some(existing) = existing_blobs {
                    for (chunk, expected_id) in bytes.chunks(chunk_cap).zip(&manifest.blob_ids) {
                        if existing.contains(expected_id) {
                            continue;
                        }
                        let blob = seal_cas_blob(channel, chunk)?;
                        if !bool::from(blob.blob_id.ct_eq(expected_id)) {
                            return Err(VaultError::AuthenticationFailed);
                        }
                        blobs.push(blob);
                    }
                } else {
                    blobs.extend(seal_cas_chunks(channel, &bytes)?);
                }
                files.push(manifest);
            } else {
                records.push(SyncRecord { id, record });
            }
        }
        Ok((records, files, blobs, token_records))
    }

    /// Prepares a dirty record snapshot for outbound `0x02` delta sealing while holding `Vault`
    /// only for fast primary-key SQLite reads (cleaning up vanished dirty IDs if needed), allowing
    /// [`PreparedSyncDelta::seal`] and disk writes to run outside `Session`'s mutex.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked [`Vault`] session handle.
    ///
    /// # Returns
    /// `Ok(Some(PreparedSyncDelta))` when dirty records remain to flush, `Ok(None)` when clean,
    /// or [`VaultError::UpdateRequired`] / [`VaultError`].
    pub fn prepare_sync_delta_batch(&mut self) -> Result<Option<PreparedSyncDelta>, VaultError> {
        let state = self.sync_state()?;
        check_outbound_channel_writable(&state)?;
        if state.dirty_record_ids.is_empty() {
            return Ok(None);
        }
        let dirty_vec = state.dirty_record_ids.iter().copied().collect::<Vec<_>>();
        let mut batch_len = dirty_vec.len().min(crate::sync::MAX_SYNC_RECORDS_PER_FRAME);
        while batch_len >= 1 {
            let candidate_ids = dirty_vec
                .get(..batch_len)
                .ok_or(VaultError::Serialization)?
                .iter()
                .copied()
                .collect::<BTreeSet<_>>();
            let (mut records, mut files, blobs, record_hlcs) =
                self.collect_export_records(Some(&candidate_ids), false, None)?;
            if record_hlcs.is_empty() {
                if batch_len == dirty_vec.len() {
                    self.mutate_slots_manifest_conditional(|_tx, _keys, manifest| {
                        let mut changed = false;
                        for vanished in &candidate_ids {
                            if manifest.sync_state.dirty_record_ids.remove(vanished) {
                                changed = true;
                            }
                        }
                        Ok((changed, ()))
                    })?;
                    return Ok(None);
                }
                batch_len = dirty_vec.len();
                continue;
            }
            if records.len().saturating_add(files.len()) > crate::sync::MAX_SYNC_RECORDS_PER_FRAME
                && batch_len > 1
            {
                for entry in &mut records {
                    entry.record.zeroize();
                }
                for entry in &mut files {
                    entry.record.zeroize();
                }
                batch_len /= 2;
                continue;
            }
            return Ok(Some(PreparedSyncDelta {
                channel: state.channel.clone(),
                op_id: random_frame_id()?,
                emitted_hlc: self.next_hlc_tick_scoped(None)?,
                candidate_ids,
                records,
                files,
                blobs,
                record_hlcs,
            }));
        }
        Ok(None)
    }

    /// Collects and seals the next outbound `0x02` delta batch from `dirty_record_ids`.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked [`Vault`] session handle.
    ///
    /// # Returns
    /// `Ok(Some(SyncDeltaExport))` when dirty records remain to flush, `Ok(None)` when `dirty_record_ids`
    /// is empty (or only referenced vanished records), or [`VaultError::UpdateRequired`] / [`VaultError`].
    pub fn export_sync_delta(&mut self) -> Result<Option<SyncDeltaExport>, VaultError> {
        self.prepare_sync_delta_batch()?
            .map(PreparedSyncDelta::seal)
            .transpose()
    }

    /// Exports a full-state `0x03` checkpoint recording `superseded_group_ids`.
    ///
    /// # Arguments
    /// * `superseded_group_ids` - Slice of 16-byte delta/checkpoint group and shard IDs compacted by this checkpoint.
    ///
    /// # Returns
    /// [`SyncCheckpointExport`] containing all sharded `0x03` frames and sealed `0x04` CAS blobs, or [`VaultError`].
    pub fn export_sync_checkpoint(
        &mut self,
        superseded_group_ids: &[[u8; 16]],
    ) -> Result<SyncCheckpointExport, VaultError> {
        self.export_sync_checkpoint_skipping_blobs(superseded_group_ids, &BTreeSet::new())
            .map(|(export, _)| export)
    }

    /// Exports a full-state `0x03` checkpoint while skipping CAS slices already present on disk
    /// (preserving content-addressed deduplication across compactions).
    ///
    /// # Arguments
    /// * `superseded_group_ids` - Slice of 16-byte delta/checkpoint IDs superseded by this full-state snapshot.
    /// * `existing_blobs` - Set of 16-byte CAS `blob_id`s already verified on disk in `<data_dir>/<blind_channel_id>/`.
    ///
    /// # Returns
    /// `(SyncCheckpointExport, referenced_blob_ids)` so pool compaction retains every live attachment slice, or [`VaultError`].
    pub fn export_sync_checkpoint_skipping_blobs(
        &mut self,
        superseded_group_ids: &[[u8; 16]],
        existing_blobs: &BTreeSet<[u8; 16]>,
    ) -> Result<(SyncCheckpointExport, BTreeSet<[u8; 16]>), VaultError> {
        let state = self.sync_state()?;
        check_outbound_channel_writable(&state)?;
        let (records, files, blobs, record_hlcs) =
            self.collect_export_records(None, true, Some(existing_blobs))?;
        let referenced_blob_ids = files
            .iter()
            .flat_map(|manifest| manifest.blob_ids.iter().copied())
            .collect();
        let covered = records
            .iter()
            .map(|entry| entry.record.max_hlc())
            .chain(files.iter().map(|entry| entry.record.max_hlc()))
            .max()
            .unwrap_or_default()
            .max(state.last_checkpoint_hlc);
        let checkpoint_id = random_frame_id()?;
        let payload = SyncCheckpointPayload {
            checkpoint_id,
            sync_epoch: state.channel.sync_epoch,
            covered_up_to_hlc: covered,
            superseded_group_ids: superseded_group_ids.to_vec(),
            device_metadata: SyncDeviceMetadata::default(),
            notices: Vec::new(),
            records,
            files,
        };
        let frames = seal_checkpoint_owned(&state.channel, payload)?;
        let object_ids = frames.iter().map(|frame| frame.id).collect();
        let export = SyncCheckpointExport {
            token: SyncCommitToken {
                frame_id: checkpoint_id,
                object_ids,
                record_hlcs,
            },
            covered_up_to_hlc: covered,
            frames,
            blobs,
            superseded_group_ids: superseded_group_ids.to_vec(),
        };
        Ok((export, referenced_blob_ids))
    }

    /// Updates `CloudSyncState` inside an immediate SQLite transaction once exported delta or
    /// checkpoint `.bin` shards have been durably written to `data_dir`, clearing `dirty_record_ids`
    /// only for records whose `max_hlc()` did not advance concurrently since export.
    ///
    /// # Arguments
    /// * `token` - [`SyncCommitToken`] identifying the exported group ID, shard object IDs, and per-record HLC snapshots.
    /// * `superseded` - Additional 16-byte IDs superseded by a checkpoint compaction (`&[]` for delta commits).
    /// * `checkpoint_hlc` - `Some(covered_up_to_hlc)` when committing a `0x03` checkpoint (resetting `applied_delta_groups`), or `None` for a `0x02` delta.
    ///
    /// # Returns
    /// `Ok(())` once `SlotsManifest` is committed and WAL-checkpointed, or [`VaultError`].
    fn commit_exported_state(
        &mut self,
        token: &SyncCommitToken,
        superseded: &[[u8; 16]],
        checkpoint_hlc: Option<crate::sync::HlcTimestamp>,
    ) -> Result<(), VaultError> {
        self.mutate_slots_manifest_conditional(|transaction, keys, manifest| {
            let state = &mut *manifest.sync_state;
            for (id, hlc) in &token.record_hlcs {
                let unchanged = read_record_optional(transaction, keys.record(), id)?
                    .is_none_or(|record| record.max_hlc() == *hlc);
                if unchanged {
                    state.dirty_record_ids.remove(id);
                }
            }
            state.applied_op_ids.extend(superseded.iter().copied());
            state.applied_op_ids.insert(token.frame_id);
            state
                .applied_op_ids
                .extend(token.object_ids.iter().copied());
            if let Some(hlc) = checkpoint_hlc {
                state.last_checkpoint_hlc = state.last_checkpoint_hlc.max(hlc);
                state.applied_delta_groups = 0;
            } else {
                state.applied_delta_groups = state.applied_delta_groups.saturating_add(1);
            }
            prune_sync_caches(state);
            Ok((true, ()))
        })
    }

    /// Clears exported dirty flags after delta shards have been durably renamed into `data_dir`.
    ///
    /// # Arguments
    /// * `token` - [`SyncCommitToken`] returned by [`Self::export_sync_delta`].
    ///
    /// # Returns
    /// `Ok(())` once dirty flags and `applied_op_ids` are durably persisted, or [`VaultError`].
    pub fn commit_sync_delta(&mut self, token: &SyncCommitToken) -> Result<(), VaultError> {
        self.commit_exported_state(token, &[], None)
    }

    /// Clears exported dirty flags and resets `applied_delta_groups` after a checkpoint commit.
    ///
    /// # Arguments
    /// * `export` - [`SyncCheckpointExport`] whose shards and CAS slices landed in `data_dir`.
    ///
    /// # Returns
    /// `Ok(())` once checkpoint HLC, superseded IDs, and cleared dirty flags are committed, or [`VaultError`].
    pub fn commit_sync_checkpoint(
        &mut self,
        export: &SyncCheckpointExport,
    ) -> Result<(), VaultError> {
        self.commit_exported_state(
            &export.token,
            &export.superseded_group_ids,
            Some(export.covered_up_to_hlc),
        )
    }

    /// Validates incoming sync records and file manifests, decrypts and reassembles any complete
    /// `0x04` CAS attachment slices (verifying constant-time `file_hmac`), and defers attachments
    /// whose CAS `.bin` slices are still in flight.
    ///
    /// # Arguments
    /// * `channel` - Active [`SyncChannelSecrets`] authenticating `0x04` CAS slices and file HMACs.
    /// * `records` - Non-file [`SyncRecord`] entries decoded from a delta or checkpoint.
    /// * `files` - [`FileSyncManifest`] entries decoded from a delta or checkpoint.
    /// * `blob_frames` - Map of available on-disk `0x04` [`CloudSyncFrame`]s keyed by 16-byte `blob_id`.
    ///
    /// # Returns
    /// `(SyncWirePayload, deferred_file_manifests, newly_imported_file_count)`, or
    /// [`VaultError::AuthenticationFailed`] if any record, duplicate ID, chunk length, or HMAC is invalid.
    fn prepare_wire(
        &self,
        channel: &SyncChannelSecrets,
        records: Vec<SyncRecord>,
        files: Vec<FileSyncManifest>,
        blob_frames: &BlobFrames,
    ) -> Result<(SyncWirePayload, Vec<FileSyncManifest>, usize), VaultError> {
        let chunk_cap = max_cas_chunk_bytes(channel.object_bytes);
        let mut unique = BTreeSet::new();
        for entry in &records {
            if entry.record.kind == RecordKind::File
                || entry.record.kind == RecordKind::Chaff
                || entry.record.revision == 0
                || !unique.insert(entry.id)
            {
                return Err(VaultError::AuthenticationFailed);
            }
            super::validate_wire_record(&entry.id, &entry.record)?;
        }
        let mut wire_records = records
            .into_iter()
            .map(|entry| (entry.id, entry.record.clone()))
            .collect::<Vec<_>>();
        let mut decoded_files = Vec::new();
        let mut pending = Vec::new();
        let mut imported_files = 0usize;
        for manifest in files {
            manifest.validate_for_object_bytes(channel.object_bytes)?;
            if !unique.insert(manifest.file_id) {
                return Err(VaultError::AuthenticationFailed);
            }
            let meta = manifest
                .record
                .file
                .as_ref()
                .ok_or(VaultError::AuthenticationFailed)?;
            if meta.sha384.is_empty() || meta.byte_len != manifest.total_size {
                return Err(VaultError::AuthenticationFailed);
            }
            super::validate_wire_record(&manifest.file_id, &manifest.record)?;
            let local_ready =
                read_record_optional(&self.conn, &self.subkeys.record_key, &manifest.file_id)?
                    .is_some_and(|local| {
                        local.kind == RecordKind::File
                            && local.file.as_ref().is_some_and(|local_meta| {
                                local_meta.local_storage.is_some()
                                    && local_meta.content_hlc == meta.content_hlc
                                    && bool::from(local_meta.sha384.ct_eq(&meta.sha384))
                            })
                    });
            if local_ready {
                wire_records.push((manifest.file_id, manifest.record.clone()));
                continue;
            }
            let available = manifest
                .blob_ids
                .iter()
                .all(|id| blob_frames.contains_key(id));
            if !available {
                pending.push(manifest.clone());
                wire_records.push((manifest.file_id, manifest.record.clone()));
                continue;
            }
            let mut bytes = Zeroizing::new(Vec::with_capacity(manifest.total_size as usize));
            for expected_id in &manifest.blob_ids {
                let frame = blob_frames
                    .get(expected_id)
                    .ok_or(VaultError::AuthenticationFailed)?;
                let chunk = open_cas_blob(channel, expected_id, frame)?;
                if bytes
                    .len()
                    .checked_add(chunk.len())
                    .is_none_or(|length| length > MAX_FILE_BYTES)
                {
                    return Err(VaultError::AuthenticationFailed);
                }
                let expected_len =
                    if bytes.len().saturating_add(chunk_cap) < manifest.total_size as usize {
                        chunk_cap
                    } else {
                        (manifest.total_size as usize).saturating_sub(bytes.len())
                    };
                if chunk.len() != expected_len {
                    return Err(VaultError::AuthenticationFailed);
                }
                bytes.extend_from_slice(&chunk);
            }
            verify_cas_file_hmac(channel, &manifest, &bytes)?;
            decoded_files.push(SyncedFilePayload {
                file_id: manifest.file_id,
                sha384: meta.sha384,
                data_base64: STANDARD_NO_PAD.encode(bytes.as_slice()),
            });
            wire_records.push((manifest.file_id, manifest.record.clone()));
            imported_files = imported_files.saturating_add(1);
        }
        Ok((
            SyncWirePayload {
                device_metadata: SyncDeviceMetadata::default(),
                notices: Vec::new(),
                records: wire_records,
                files: decoded_files,
            },
            pending,
            imported_files,
        ))
    }

    /// Validates remote HLC drift across personal and per-shared-folder clocks, atomically CRDT-merges
    /// a prepared batch into SQLite, and reconciles touched and deferred file manifests against the
    /// committed CRDT winners.
    ///
    /// # Arguments
    /// * `channel` - Active [`SyncChannelSecrets`] for `prepare_wire` CAS slice decryption.
    /// * `records` - Incoming [`SyncRecord`] entries from a single checkpoint or delta group.
    /// * `files` - Incoming [`FileSyncManifest`] entries from the same group (or pending retry queue).
    /// * `blob_frames` - Available `0x04` CAS slice frames keyed by 16-byte `blob_id`.
    ///
    /// # Returns
    /// `(CloudSyncMergeReport, touched_record_ids, pending_file_manifests)`, or [`VaultError`] if
    /// pool verification, HLC drift validation, CAS authentication, or SQLite merge fails.
    fn merge_prepared_payload(
        &mut self,
        channel: &SyncChannelSecrets,
        records: Vec<SyncRecord>,
        files: Vec<FileSyncManifest>,
        blob_frames: &BlobFrames,
    ) -> Result<(CloudSyncMergeReport, Vec<Uuid>, Vec<FileSyncManifest>), VaultError> {
        self.ensure_pool_verified()?;
        let (wire, mut pending, _) = self.prepare_wire(channel, records, files, blob_frames)?;
        let mut personal_clock = self.clock.borrow().clone();
        let mut folder_clocks = self.folder_clocks.borrow().clone();
        let now = super::current_wall_ms()?;
        for (_, record) in &wire.records {
            if let Some(folder_id) = record.folder_id {
                let base = personal_clock.fork_with_same_node_id();
                let clock = folder_clocks.entry(folder_id).or_insert(base);
                validate_and_observe_record_hlcs(record, clock, now)?;
            } else {
                validate_and_observe_record_hlcs(record, &mut personal_clock, now)?;
            }
        }
        let touched_ids = wire.records.iter().map(|(id, _)| *id).collect::<Vec<_>>();
        let decoded_candidates = wire
            .files
            .iter()
            .map(|entry| (entry.file_id, entry.sha384))
            .collect::<Vec<_>>();
        let report = self.merge_records_atomic(wire, None, personal_clock, folder_clocks, true)?;
        let mut imported_files = 0usize;
        for (file_id, sha384) in &decoded_candidates {
            if read_record_optional(&self.conn, &self.subkeys.record_key, file_id)?.is_some_and(
                |committed| {
                    committed.kind == super::RecordKind::File
                        && committed.file.as_ref().is_some_and(|meta| {
                            meta.local_storage.is_some() && bool::from(meta.sha384.ct_eq(sha384))
                        })
                },
            ) {
                imported_files = imported_files.saturating_add(1);
            }
        }
        let mut filtered_pending = Vec::with_capacity(pending.len());
        for fm in pending.drain(..) {
            let keep = if let Some(fm_meta) = fm.record.file.as_ref()
                && let Some(committed) =
                    read_record_optional(&self.conn, &self.subkeys.record_key, &fm.file_id)?
            {
                committed.kind == super::RecordKind::File
                    && committed.file.as_ref().is_some_and(|meta| {
                        meta.local_storage.is_none()
                            && meta.content_hlc == fm_meta.content_hlc
                            && meta.byte_len == fm_meta.byte_len
                            && bool::from(meta.sha384.ct_eq(&fm_meta.sha384))
                    })
            } else {
                false
            };
            if keep {
                filtered_pending.push(fm);
            }
        }
        Ok((
            CloudSyncMergeReport {
                inserted: report.inserted,
                merged: report.merged,
                unchanged: report.unchanged,
                imported_files,
                pending_files: filtered_pending.len(),
                applied_frames: 0,
                added_active_passkey_rps: report.added_active_passkey_rps,
                removed_active_passkey: report.removed_active_passkey,
            },
            touched_ids,
            filtered_pending,
        ))
    }

    /// Persists post-merge bookkeeping (`applied_op_ids`, CRDT-reconciled `pending_file_manifests`,
    /// `applied_delta_groups`, `last_checkpoint_hlc`, and any `required_upgrade_object_bytes`) inside `SlotsManifest`.
    ///
    /// # Arguments
    /// * `touched_ids` - Record UUIDs evaluated during `merge_prepared_payload` whose committed state reconciles `pending_file_manifests`.
    /// * `pending` - [`FileSyncManifest`] entries whose winning CRDT file version still awaits `0x04` CAS slices on disk.
    /// * `applied` - Optional `(group_id, shard_object_ids)` of the newly merged delta or checkpoint group.
    /// * `checkpoint_hlc` - `Some(covered_up_to_hlc)` when a `0x03` checkpoint was applied; `None` otherwise.
    /// * `superseded` - 16-byte group/object IDs marked superseded by an applied checkpoint.
    /// * `required_upgrade_bytes` - Optional future `object_bytes` upgrade requirement announced by control notices.
    ///
    /// # Returns
    /// `Ok(())` once `CloudSyncState` is durably updated and WAL-checkpointed, or [`VaultError`].
    fn record_pending_changes(
        &mut self,
        touched_ids: &[Uuid],
        pending: Vec<FileSyncManifest>,
        applied: Option<([u8; 16], Vec<[u8; 16]>)>,
        checkpoint_hlc: Option<crate::sync::HlcTimestamp>,
        superseded: &[[u8; 16]],
        required_upgrade_bytes: Option<u32>,
    ) -> Result<(), VaultError> {
        self.mutate_slots_manifest_conditional(|tx, keys, manifest| {
            let state = &mut *manifest.sync_state;
            state.applied_op_ids.extend(superseded.iter().copied());
            for id in touched_ids {
                match read_record_optional(tx, keys.record(), id)? {
                    Some(committed) if committed.kind == super::RecordKind::File => {
                        if let Some(committed_meta) = committed.file.as_ref()
                            && committed_meta.local_storage.is_none()
                        {
                            let stale_existing =
                                state
                                    .pending_file_manifests
                                    .get(id)
                                    .is_some_and(|existing| {
                                        existing.content_hlc != committed_meta.content_hlc
                                            || existing.total_size != committed_meta.byte_len
                                            || !bool::from(
                                                existing.sha384.ct_eq(&committed_meta.sha384),
                                            )
                                    });
                            if stale_existing {
                                state.pending_file_manifests.remove(id);
                            }
                        } else {
                            state.pending_file_manifests.remove(id);
                        }
                    }
                    _ => {
                        state.pending_file_manifests.remove(id);
                    }
                }
            }
            for fm in pending {
                let matches_committed = if let Some(fm_meta) = fm.record.file.as_ref()
                    && let Some(committed) = read_record_optional(tx, keys.record(), &fm.file_id)?
                {
                    committed.kind == super::RecordKind::File
                        && committed.file.as_ref().is_some_and(|committed_meta| {
                            committed_meta.local_storage.is_none()
                                && committed_meta.content_hlc == fm_meta.content_hlc
                                && committed_meta.byte_len == fm_meta.byte_len
                                && bool::from(committed_meta.sha384.ct_eq(&fm_meta.sha384))
                        })
                } else {
                    false
                };
                if matches_committed {
                    let compact = crate::sync::PendingFileManifest::from_wire(&fm)?;
                    state.pending_file_manifests.insert(fm.file_id, compact);
                }
            }
            if let Some((group_id, object_ids)) = applied {
                state.applied_op_ids.insert(group_id);
                state.applied_op_ids.extend(object_ids);
                if checkpoint_hlc.is_some() {
                    state.applied_delta_groups = 0;
                } else {
                    state.applied_delta_groups = state.applied_delta_groups.saturating_add(1);
                }
            }
            if let Some(hlc) = checkpoint_hlc {
                state.last_checkpoint_hlc = state.last_checkpoint_hlc.max(hlc);
            }
            if let Some(next_bytes) = required_upgrade_bytes {
                state.required_upgrade_object_bytes = Some(
                    state
                        .required_upgrade_object_bytes
                        .map_or(next_bytes, |prev| prev.max(next_bytes)),
                );
            }
            prune_sync_caches(state);
            Ok((true, ()))
        })
    }

    /// Decrypts, reassembles, and merges complete personal checkpoints and deltas in HLC order
    /// with per-shard and per-group fault isolation and bounded [`crate::sync::MAX_BATCH_REASSEMBLED_BYTES`]
    /// passes so malformed/poisoned frames, partial in-flight multi-shard groups, and large sync
    /// backlogs never block valid peer updates or exhaust memory.
    ///
    /// # Arguments
    /// * `frames` - Candidate `0x02`/`0x03` [`CloudSyncFrame`]s read from `<data_dir>/<blind_channel_id>/`.
    /// * `blob_frames` - Available `0x04` CAS attachment slice frames keyed by 16-byte `blob_id`.
    ///
    /// # Returns
    /// `CloudSyncIsolatedMergeReport` detailing merged counts plus rejected and incomplete-deferred
    /// object IDs, or [`VaultError::UpdateRequired`] / [`VaultError`] on channel upgrade cutover or SQLite error.
    pub fn merge_sync_frames_isolated(
        &mut self,
        frames: &[CloudSyncFrame],
        blob_frames: &BlobFrames,
    ) -> Result<CloudSyncIsolatedMergeReport, VaultError> {
        self.merge_sync_frames_isolated_with_budget(
            frames,
            blob_frames,
            crate::sync::MAX_BATCH_REASSEMBLED_BYTES,
        )
    }

    /// Returns `true` strictly when `payload` passes pool, wire, CAS-slice/HMAC/SHA-384, HLC-drift,
    /// cross-kind parent, and local CRDT-compatibility checks and contains at least one
    /// non-`SharedFolder` record or attachment whose `folder_id` is not yet present in SQLite (so
    /// malformed or poisoned `.bin` deltas always fall through to immediate rejection).
    ///
    /// # Arguments
    /// * `self` - Unlocked [`Vault`] handle providing `runtime_index`, clocks, and SQLite lookups.
    /// * `channel` - Active [`SyncChannelSecrets`] authenticating `0x04` CAS slices and file HMACs.
    /// * `payload` - Decoded [`crate::sync::SyncDeltaPayload`] candidate inspected prior to merge.
    /// * `blob_frames` - Available `0x04` CAS slice frames keyed by 16-byte `blob_id`.
    ///
    /// # Returns
    /// `true` if `payload` is fully valid apart from an unhydrated `RecordKind::SharedFolder`;
    /// `false` if no shared folder is missing or if `payload` fails any validation check.
    fn delta_missing_shared_folder(
        &self,
        channel: &SyncChannelSecrets,
        payload: &crate::sync::SyncDeltaPayload,
        blob_frames: &BlobFrames,
    ) -> bool {
        let batch_shared = payload
            .records
            .iter()
            .filter(|entry| entry.record.kind == RecordKind::SharedFolder)
            .map(|entry| entry.id)
            .collect::<BTreeSet<_>>();
        let has_candidate_unknown_shared = {
            let known_shared = &self.runtime_index.borrow().shared_folder_ids;
            let rec_unknown = payload.records.iter().any(|entry| {
                entry.record.kind != RecordKind::SharedFolder
                    && entry.record.folder_id.is_some_and(|fid| {
                        !known_shared.contains(&fid) && !batch_shared.contains(&fid)
                    })
            });
            let file_unknown = payload.files.iter().any(|fm| {
                fm.record
                    .folder_id
                    .is_some_and(|fid| !known_shared.contains(&fid) && !batch_shared.contains(&fid))
            });
            rec_unknown || file_unknown
        };
        if !has_candidate_unknown_shared {
            return false;
        }
        if self.ensure_pool_verified().is_err() {
            return false;
        }
        let Ok((wire, _, _)) = self.prepare_wire(
            channel,
            payload.records.clone(),
            payload.files.clone(),
            blob_frames,
        ) else {
            return false;
        };
        if super::decode_wire_files(&wire, true).is_err() {
            return false;
        }
        let Ok(now) = super::current_wall_ms() else {
            return false;
        };
        let mut personal_clock = self.clock.borrow().clone();
        let mut folder_clocks = self.folder_clocks.borrow().clone();
        for (_, record) in &wire.records {
            let hlc_res = if let Some(folder_id) = record.folder_id {
                let base = personal_clock.fork_with_same_node_id();
                let clock = folder_clocks.entry(folder_id).or_insert(base);
                validate_and_observe_record_hlcs(record, clock, now)
            } else {
                validate_and_observe_record_hlcs(record, &mut personal_clock, now)
            };
            if hlc_res.is_err() {
                return false;
            }
        }
        let Ok(saw_missing_shared) = super::validate_incoming_parent_relations_with_mode(
            &self.conn,
            &self.subkeys.record_key,
            &wire.records,
            None,
            true,
        ) else {
            return false;
        };
        if !saw_missing_shared {
            return false;
        }
        {
            let rt_index = self.runtime_index.borrow();
            let self_short_fp = self.public_key.short_fingerprint();
            let mut new_guardian_passes = 0usize;
            for (id, record) in &wire.records {
                if record.kind == RecordKind::GuardianPass {
                    let Some(pass) = record.guardian_pass.as_ref() else {
                        return false;
                    };
                    let expected_id = crate::emergency::derive_guardian_pass_id(
                        &pass.relationship_id,
                        &self.public_key,
                    );
                    if *id != expected_id || pass.guardian_fingerprint != self_short_fp {
                        return false;
                    }
                    if !rt_index.guardian_pass_ids.contains(id) {
                        new_guardian_passes = new_guardian_passes.saturating_add(1);
                        if rt_index
                            .guardian_pass_ids
                            .len()
                            .saturating_add(new_guardian_passes)
                            > super::MAX_INDEX_GUARDIAN_PASSES
                        {
                            return false;
                        }
                    }
                }
                if rt_index.guardian_pass_ids.contains(id)
                    && (!matches!(
                        record.kind,
                        RecordKind::GuardianPass | RecordKind::Tombstone
                    ) || record.folder_id.is_some())
                {
                    return false;
                }
                if (rt_index.personal_folder_members.contains_key(id)
                    || rt_index.unresolved_personal_folder_members.contains_key(id))
                    && (!matches!(
                        record.kind,
                        RecordKind::PersonalFolder | RecordKind::Tombstone
                    ) || record.folder_id.is_some())
                {
                    return false;
                }
                if rt_index.files_by_parent.contains_key(id)
                    && !matches!(record.kind, RecordKind::Real | RecordKind::Tombstone)
                {
                    return false;
                }
                if record.kind != RecordKind::SharedFolder
                    && let Some(fid) = record.folder_id
                    && (rt_index.personal_folder_members.contains_key(&fid)
                        || rt_index
                            .unresolved_personal_folder_members
                            .contains_key(&fid)
                        || rt_index.files_by_parent.contains_key(&fid)
                        || rt_index.personal_folder_ids.contains(&fid)
                        || rt_index.file_parents.contains_key(&fid)
                        || rt_index.trashed_record_ids.contains(&fid)
                        || rt_index.guardian_pass_ids.contains(&fid))
                {
                    return false;
                }
                if let Some(pfid) = record.personal_folder_id
                    && (rt_index.files_by_parent.contains_key(&pfid)
                        || rt_index.shared_folder_ids.contains(&pfid)
                        || rt_index.file_parents.contains_key(&pfid)
                        || rt_index.trashed_record_ids.contains(&pfid)
                        || rt_index.guardian_pass_ids.contains(&pfid))
                {
                    return false;
                }
                if record.kind == RecordKind::File
                    && let Some(pid) = record.file.as_ref().and_then(|meta| meta.parent_id)
                    && (rt_index.personal_folder_members.contains_key(&pid)
                        || rt_index
                            .unresolved_personal_folder_members
                            .contains_key(&pid)
                        || rt_index.personal_folder_ids.contains(&pid)
                        || rt_index.shared_folder_ids.contains(&pid)
                        || rt_index.file_parents.contains_key(&pid)
                        || rt_index.guardian_pass_ids.contains(&pid))
                {
                    return false;
                }
            }
        }
        for (id, record) in &wire.records {
            match read_record_optional(&self.conn, &self.subkeys.record_key, id) {
                Ok(None) => {}
                Ok(Some(local)) => {
                    if local.kind == RecordKind::Chaff
                        || crate::sync::merge_crdt_records(&local, record).is_err()
                    {
                        return false;
                    }
                }
                Err(_) => return false,
            }
        }
        true
    }

    /// Fault-isolated personal sync merge using an explicit per-pass decoded byte budget.
    ///
    /// # Arguments
    /// * `frames` - Candidate `0x02`/`0x03` [`CloudSyncFrame`]s to decrypt, reassemble, and merge in passes.
    /// * `blob_frames` - Available `0x04` CAS attachment slice frames keyed by 16-byte `blob_id`.
    /// * `max_batch_bytes` - Per-pass reassembled memory budget in bytes (`>= 1` enforced internally).
    ///
    /// # Returns
    /// `CloudSyncIsolatedMergeReport` once all budget-deferred passes complete (persisting rejected
    /// IDs into `ignored_object_ids`), or [`VaultError::UpdateRequired`] / [`VaultError`].
    pub fn merge_sync_frames_isolated_with_budget(
        &mut self,
        frames: &[CloudSyncFrame],
        blob_frames: &BlobFrames,
        max_batch_bytes: usize,
    ) -> Result<CloudSyncIsolatedMergeReport, VaultError> {
        let initial_state = self.sync_state()?;
        if let Some(required_object_bytes) = initial_state.required_upgrade_object_bytes {
            return Err(VaultError::UpdateRequired {
                required_object_bytes,
            });
        }
        ensure_supported_object_bytes(initial_state.channel.object_bytes)?;
        let channel = initial_state.channel.clone();
        let frame_lookup = frames
            .iter()
            .filter(|frame| !initial_state.applied_op_ids.contains(&frame.id))
            .map(|frame| (frame.id, frame.clone()))
            .collect::<BTreeMap<_, _>>();
        let mut unopened_frames = frames
            .iter()
            .filter(|frame| !initial_state.applied_op_ids.contains(&frame.id))
            .cloned()
            .collect::<Vec<_>>();
        let mut total = CloudSyncMergeReport::default();
        let mut rejected_object_ids = Vec::new();
        let mut incomplete_deferred_ids = BTreeSet::new();
        let mut required_upgrade: Option<u32> = None;

        while !unopened_frames.is_empty() {
            let shared_folders_before_round = self.runtime_index.borrow().shared_folder_ids.len();
            let mut folder_deferred_round_ids = BTreeSet::new();

            while !unopened_frames.is_empty() {
                let current_len = unopened_frames.len();
                let state = self.sync_state()?;
                let batch = crate::sync::open_personal_objects_isolated_with_budget(
                    &channel,
                    &unopened_frames,
                    max_batch_bytes,
                )?;
                rejected_object_ids.extend(batch.rejected_object_ids);
                let budget_deferred = batch
                    .budget_deferred_object_ids
                    .iter()
                    .copied()
                    .collect::<BTreeSet<_>>();
                for deferred_id in batch.deferred_object_ids {
                    if !budget_deferred.contains(&deferred_id) {
                        incomplete_deferred_ids.insert(deferred_id);
                    }
                }
                let mut checkpoints = Vec::new();
                let mut deltas = Vec::new();
                for object in batch.objects {
                    match object {
                        PersonalSyncObject::Checkpoint {
                            object_ids,
                            payload,
                        } => {
                            if !state.applied_op_ids.contains(&payload.checkpoint_id) {
                                checkpoints.push((object_ids, payload));
                            }
                        }
                        PersonalSyncObject::Delta {
                            object_ids,
                            payload,
                        } => {
                            if !state.applied_op_ids.contains(&payload.op_id) {
                                deltas.push((object_ids, payload));
                            }
                        }
                    }
                }
                checkpoints.sort_by_key(|(_, payload)| payload.covered_up_to_hlc);
                deltas.sort_by_key(|(_, payload)| payload.emitted_hlc);
                for (object_ids, mut payload) in checkpoints {
                    let notice_req = match inspect_notices(&payload.notices) {
                        Ok(req) => req,
                        Err(_) => {
                            rejected_object_ids.extend(object_ids);
                            continue;
                        }
                    };
                    let group_id = payload.checkpoint_id;
                    let covered = payload.covered_up_to_hlc;
                    let superseded = std::mem::take(&mut payload.superseded_group_ids);
                    let records = std::mem::take(&mut payload.records);
                    let files = std::mem::take(&mut payload.files);
                    match self.merge_prepared_payload(&channel, records, files, blob_frames) {
                        Ok((mut report, completed, pending)) => {
                            if let Some(req) = notice_req {
                                required_upgrade =
                                    Some(required_upgrade.map_or(req, |prev| prev.max(req)));
                            }
                            report.applied_frames = 1;
                            self.record_pending_changes(
                                &completed,
                                pending,
                                Some((group_id, object_ids)),
                                Some(covered),
                                &superseded,
                                required_upgrade,
                            )?;
                            accumulate(&mut total, report);
                        }
                        Err(_) => {
                            rejected_object_ids.extend(object_ids);
                        }
                    }
                }

                let mut pending_deltas = deltas;
                loop {
                    let mut next_round = Vec::new();
                    let mut made_progress = false;
                    for (object_ids, mut payload) in pending_deltas {
                        let notice_req = match inspect_notices(&payload.notices) {
                            Ok(req) => req,
                            Err(_) => {
                                rejected_object_ids.extend(object_ids);
                                continue;
                            }
                        };
                        if self.delta_missing_shared_folder(&channel, &payload, blob_frames) {
                            next_round.push((object_ids, payload));
                            continue;
                        }
                        let group_id = payload.op_id;
                        let records = std::mem::take(&mut payload.records);
                        let files = std::mem::take(&mut payload.files);
                        match self.merge_prepared_payload(&channel, records, files, blob_frames) {
                            Ok((mut report, completed, pending)) => {
                                if let Some(req) = notice_req {
                                    required_upgrade =
                                        Some(required_upgrade.map_or(req, |prev| prev.max(req)));
                                }
                                report.applied_frames = 1;
                                self.record_pending_changes(
                                    &completed,
                                    pending,
                                    Some((group_id, object_ids)),
                                    None,
                                    &[],
                                    required_upgrade,
                                )?;
                                accumulate(&mut total, report);
                                made_progress = true;
                            }
                            Err(_) => {
                                rejected_object_ids.extend(object_ids);
                            }
                        }
                    }
                    if !made_progress || next_round.is_empty() {
                        for (object_ids, _) in next_round {
                            folder_deferred_round_ids.extend(object_ids);
                        }
                        break;
                    }
                    pending_deltas = next_round;
                }

                if budget_deferred.is_empty() {
                    break;
                }
                let updated_state = self.sync_state()?;
                unopened_frames.retain(|frame| {
                    budget_deferred.contains(&frame.id)
                        && !updated_state.applied_op_ids.contains(&frame.id)
                });
                if unopened_frames.len() >= current_len {
                    incomplete_deferred_ids.extend(unopened_frames.iter().map(|frame| frame.id));
                    break;
                }
            }

            if folder_deferred_round_ids.is_empty() {
                break;
            }
            if self.runtime_index.borrow().shared_folder_ids.len() > shared_folders_before_round {
                let updated_state = self.sync_state()?;
                unopened_frames = folder_deferred_round_ids
                    .into_iter()
                    .filter(|id| !updated_state.applied_op_ids.contains(id))
                    .filter_map(|id| frame_lookup.get(&id).cloned())
                    .collect();
            } else {
                incomplete_deferred_ids.extend(folder_deferred_round_ids);
                break;
            }
        }

        if !rejected_object_ids.is_empty() {
            self.record_sync_ignored_object_ids(&rejected_object_ids)?;
        }
        let has_ready_pending = self.with_verified_manifest(|m| {
            m.sync_state
                .pending_file_manifests
                .values()
                .any(|pf| pf.blob_ids.iter().all(|id| blob_frames.contains_key(id)))
        })?;
        if total.applied_frames == 0 || has_ready_pending {
            let (retry, _saw_corrupt_cas) = self.retry_pending_files_isolated(blob_frames)?;
            accumulate(&mut total, retry);
        }
        total.pending_files =
            self.with_verified_manifest(|m| m.sync_state.pending_file_manifests.len())?;
        if let Some(required_object_bytes) = required_upgrade {
            return Err(VaultError::UpdateRequired {
                required_object_bytes,
            });
        }
        let deferred_object_ids = incomplete_deferred_ids.into_iter().collect::<Vec<_>>();
        Ok(CloudSyncIsolatedMergeReport {
            report: total,
            rejected_object_ids,
            deferred_object_ids,
        })
    }

    /// Decrypts, reassembles, and merges complete personal checkpoints and deltas in HLC order.
    ///
    /// Incomplete shard groups are deferred without error so in-flight cloud sync downloads finish
    /// cleanly on the next tick. If a `ChannelUpgradeNotice` announces a larger future `object_bytes`,
    /// valid `v1` records in the frame are merged, outbound writes are paused, and
    /// [`VaultError::UpdateRequired`] is returned.
    ///
    /// # Arguments
    /// * `frames` - Strict-mode `0x02`/`0x03` [`CloudSyncFrame`] batch where any tampered shard aborts the call.
    /// * `blob_frames` - Available `0x04` CAS attachment slice frames keyed by 16-byte `blob_id`.
    ///
    /// # Returns
    /// Aggregated [`CloudSyncMergeReport`], or [`VaultError::AuthenticationFailed`] / [`VaultError::UpdateRequired`] / [`VaultError`].
    pub fn merge_sync_frames(
        &mut self,
        frames: &[CloudSyncFrame],
        blob_frames: &BlobFrames,
    ) -> Result<CloudSyncMergeReport, VaultError> {
        let state = self.sync_state()?;
        if let Some(required_object_bytes) = state.required_upgrade_object_bytes {
            return Err(VaultError::UpdateRequired {
                required_object_bytes,
            });
        }
        ensure_supported_object_bytes(state.channel.object_bytes)?;
        let channel = state.channel.clone();
        let unapplied = frames
            .iter()
            .filter(|frame| !state.applied_op_ids.contains(&frame.id))
            .cloned()
            .collect::<Vec<_>>();
        let mut checkpoints = Vec::new();
        let mut deltas = Vec::new();
        for object in open_personal_objects(&channel, &unapplied)? {
            match object {
                PersonalSyncObject::Checkpoint {
                    object_ids,
                    payload,
                } => {
                    if !state.applied_op_ids.contains(&payload.checkpoint_id) {
                        checkpoints.push((object_ids, payload));
                    }
                }
                PersonalSyncObject::Delta {
                    object_ids,
                    payload,
                } => {
                    if !state.applied_op_ids.contains(&payload.op_id) {
                        deltas.push((object_ids, payload));
                    }
                }
            }
        }
        checkpoints.sort_by_key(|(_, payload)| payload.covered_up_to_hlc);
        deltas.sort_by_key(|(_, payload)| payload.emitted_hlc);
        let mut total = CloudSyncMergeReport::default();
        let mut required_upgrade: Option<u32> = None;
        for (object_ids, mut payload) in checkpoints {
            if let Some(req) = inspect_notices(&payload.notices)? {
                required_upgrade = Some(required_upgrade.map_or(req, |prev| prev.max(req)));
            }
            let group_id = payload.checkpoint_id;
            let covered = payload.covered_up_to_hlc;
            let superseded = std::mem::take(&mut payload.superseded_group_ids);
            let records = std::mem::take(&mut payload.records);
            let files = std::mem::take(&mut payload.files);
            let (mut report, completed, pending) =
                self.merge_prepared_payload(&channel, records, files, blob_frames)?;
            report.applied_frames = 1;
            self.record_pending_changes(
                &completed,
                pending,
                Some((group_id, object_ids)),
                Some(covered),
                &superseded,
                required_upgrade,
            )?;
            accumulate(&mut total, report);
        }
        let mut pending_deltas = deltas;
        loop {
            let mut next_round = Vec::new();
            let mut made_progress = false;
            for (object_ids, mut payload) in pending_deltas {
                let notice_req = inspect_notices(&payload.notices)?;
                if self.delta_missing_shared_folder(&channel, &payload, blob_frames) {
                    next_round.push((object_ids, payload));
                    continue;
                }
                if let Some(req) = notice_req {
                    required_upgrade = Some(required_upgrade.map_or(req, |prev| prev.max(req)));
                }
                let group_id = payload.op_id;
                let records = std::mem::take(&mut payload.records);
                let files = std::mem::take(&mut payload.files);
                let (mut report, completed, pending) =
                    self.merge_prepared_payload(&channel, records, files, blob_frames)?;
                report.applied_frames = 1;
                self.record_pending_changes(
                    &completed,
                    pending,
                    Some((group_id, object_ids)),
                    None,
                    &[],
                    required_upgrade,
                )?;
                accumulate(&mut total, report);
                made_progress = true;
            }
            if !made_progress || next_round.is_empty() {
                break;
            }
            pending_deltas = next_round;
        }
        let has_ready_pending = self.with_verified_manifest(|m| {
            m.sync_state
                .pending_file_manifests
                .values()
                .any(|pf| pf.blob_ids.iter().all(|id| blob_frames.contains_key(id)))
        })?;
        if total.applied_frames == 0 || has_ready_pending {
            let retry = self.retry_pending_files(blob_frames)?;
            accumulate(&mut total, retry);
        }
        total.pending_files =
            self.with_verified_manifest(|m| m.sync_state.pending_file_manifests.len())?;
        if let Some(required_object_bytes) = required_upgrade {
            return Err(VaultError::UpdateRequired {
                required_object_bytes,
            });
        }
        Ok(total)
    }

    /// Verifies that every `0x04` CAS slice referenced by `manifest` is present in `blob_frames`,
    /// decrypts cleanly under `channel`, matches the expected chunk size, and satisfies both the
    /// channel CAS file HMAC and `SHA-384` content digest.
    ///
    /// # Arguments
    /// * `channel` - Active [`SyncChannelSecrets`] authenticating `0x04` CAS slices and file HMACs.
    /// * `manifest` - Candidate [`FileSyncManifest`] awaiting local block materialization.
    /// * `blob_frames` - Available `0x04` CAS slice frames keyed by 16-byte `blob_id`.
    ///
    /// # Returns
    /// `true` when all CAS slices authenticate and match `manifest`; `false` if any slice is
    /// missing, corrupted, or fails HMAC/`SHA-384` verification.
    fn cas_manifest_slices_valid(
        channel: &SyncChannelSecrets,
        manifest: &FileSyncManifest,
        blob_frames: &BlobFrames,
    ) -> bool {
        let Some(meta) = manifest.record.file.as_ref() else {
            return false;
        };
        if meta.sha384.is_empty()
            || meta.byte_len != manifest.total_size
            || (manifest.total_size as usize) > MAX_FILE_BYTES
        {
            return false;
        }
        let chunk_cap = max_cas_chunk_bytes(channel.object_bytes);
        if chunk_cap == 0 {
            return false;
        }
        let mut bytes = Zeroizing::new(Vec::with_capacity(manifest.total_size as usize));
        for expected_id in &manifest.blob_ids {
            let Some(frame) = blob_frames.get(expected_id) else {
                return false;
            };
            let Ok(chunk) = open_cas_blob(channel, expected_id, frame) else {
                return false;
            };
            if bytes
                .len()
                .checked_add(chunk.len())
                .is_none_or(|length| length > MAX_FILE_BYTES)
            {
                return false;
            }
            let expected_len =
                if bytes.len().saturating_add(chunk_cap) < manifest.total_size as usize {
                    chunk_cap
                } else {
                    (manifest.total_size as usize).saturating_sub(bytes.len())
                };
            if chunk.len() != expected_len {
                return false;
            }
            bytes.extend_from_slice(&chunk);
        }
        if verify_cas_file_hmac(channel, manifest, &bytes).is_err() {
            return false;
        }
        let digest = sha2::Sha384::digest(bytes.as_slice());
        bool::from(digest.as_slice().ct_eq(&meta.sha384))
    }

    /// Retries materializing any attachments whose CAS `.bin` slices arrived after their manifest
    /// (strict mode: fails closed if an available CAS slice fails authentication).
    ///
    /// # Arguments
    /// * `blob_frames` - Newly available `0x04` CAS attachment slice frames keyed by 16-byte `blob_id`.
    ///
    /// # Returns
    /// [`CloudSyncMergeReport`] reflecting newly imported attachments and remaining pending files, or [`VaultError`].
    pub fn retry_pending_files(
        &mut self,
        blob_frames: &BlobFrames,
    ) -> Result<CloudSyncMergeReport, VaultError> {
        self.retry_pending_files_inner(blob_frames, false)
            .map(|(report, _)| report)
    }

    /// Retries materializing any ready attachments whose CAS `.bin` slices arrived after their
    /// manifest with per-file fault isolation so a corrupted CAS `.bin` slice on disk does not
    /// block valid sibling attachments or abort `sync_pool`.
    ///
    /// # Arguments
    /// * `blob_frames` - Newly available `0x04` CAS attachment slice frames keyed by 16-byte `blob_id`.
    ///
    /// # Returns
    /// `(CloudSyncMergeReport, saw_invalid_cas)` reporting materialized counts and whether any
    /// available CAS slice failed authentication, or [`VaultError`] on local SQLite error.
    pub fn retry_pending_files_isolated(
        &mut self,
        blob_frames: &BlobFrames,
    ) -> Result<(CloudSyncMergeReport, bool), VaultError> {
        self.retry_pending_files_inner(blob_frames, true)
    }

    /// Shared implementation backing [`Self::retry_pending_files`] and [`Self::retry_pending_files_isolated`],
    /// skipping unready manifests without opening SQLite write transactions.
    ///
    /// # Arguments
    /// * `blob_frames` - Available `0x04` CAS attachment slice frames keyed by 16-byte `blob_id`.
    /// * `isolate_corrupt_cas` - When `true`, skips individual manifests whose CAS slices fail verification instead of aborting.
    ///
    /// # Returns
    /// `(CloudSyncMergeReport, saw_invalid_cas)` or [`VaultError`].
    fn retry_pending_files_inner(
        &mut self,
        blob_frames: &BlobFrames,
        isolate_corrupt_cas: bool,
    ) -> Result<(CloudSyncMergeReport, bool), VaultError> {
        let state = self.sync_state()?;
        if state.pending_file_manifests.is_empty() {
            return Ok((CloudSyncMergeReport::default(), false));
        }
        let mut ready_files = Vec::new();
        let mut stale_ids = Vec::new();
        let mut still_waiting = 0usize;
        let mut saw_invalid_cas = false;
        for pf in state.pending_file_manifests.values() {
            let valid_committed =
                read_record_optional(&self.conn, &self.subkeys.record_key, &pf.file_id)?.filter(
                    |committed| {
                        committed.kind == super::RecordKind::File
                            && committed.file.as_ref().is_some_and(|meta| {
                                meta.local_storage.is_none()
                                    && meta.byte_len == pf.total_size
                                    && meta.content_hlc == pf.content_hlc
                                    && bool::from(meta.sha384.ct_eq(&pf.sha384))
                            })
                    },
                );
            let Some(record) = valid_committed else {
                stale_ids.push(pf.file_id);
                continue;
            };
            if !pf.blob_ids.iter().all(|id| blob_frames.contains_key(id)) {
                still_waiting = still_waiting.saturating_add(1);
                continue;
            }
            let candidate = FileSyncManifest {
                file_id: pf.file_id,
                record,
                total_size: pf.total_size,
                blob_ids: pf.blob_ids.clone(),
                file_hmac: pf.file_hmac,
            };
            if isolate_corrupt_cas
                && !Self::cas_manifest_slices_valid(&state.channel, &candidate, blob_frames)
            {
                saw_invalid_cas = true;
                still_waiting = still_waiting.saturating_add(1);
                continue;
            }
            ready_files.push(candidate);
        }
        if ready_files.is_empty() {
            if !stale_ids.is_empty() {
                self.record_pending_changes(&stale_ids, Vec::new(), None, None, &[], None)?;
            }
            return Ok((
                CloudSyncMergeReport {
                    pending_files: still_waiting,
                    ..CloudSyncMergeReport::default()
                },
                saw_invalid_cas,
            ));
        }
        let (mut report, mut completed, pending) =
            self.merge_prepared_payload(&state.channel, Vec::new(), ready_files, blob_frames)?;
        completed.extend(stale_ids);
        self.record_pending_changes(&completed, pending, None, None, &[], None)?;
        report.pending_files =
            self.with_verified_manifest(|m| m.sync_state.pending_file_manifests.len())?;
        Ok((report, saw_invalid_cas))
    }

    /// Returns any staged Setup Capsule awaiting flush to `<data_dir>/<blind_channel_id>/`.
    ///
    /// # Arguments
    /// * `self` - Unlocked [`Vault`] handle.
    ///
    /// # Returns
    /// `Ok(Some(PendingSyncCapsule))` when a newly created or rotated Setup Capsule has not yet been
    /// acknowledged on disk, `Ok(None)` otherwise, or [`VaultError`].
    pub fn pending_sync_capsule(&self) -> Result<Option<PendingSyncCapsule>, VaultError> {
        self.with_verified_manifest(|manifest| manifest.sync_state.pending_capsule.clone())
    }

    /// Re-wraps the cached `sealed_capsule_box` into a brand-new `512 KiB` `.bin` frame
    /// (`capsule_seq + 1`, fresh random `object_id`, fresh outer salt, fresh body nonce, fresh
    /// CSPRNG tail padding) without prompting for the Master Password.
    ///
    /// # Arguments
    /// * `self` - Unlocked [`Vault`] handle whose cached `sealed_capsule_box` is re-wrapped.
    ///
    /// # Returns
    /// Fresh [`PendingSyncCapsule`] ready to write during background pool compaction, or [`VaultError`].
    pub fn prepare_sync_capsule_compaction(&self) -> Result<PendingSyncCapsule, VaultError> {
        let state = self.sync_state()?;
        check_outbound_channel_writable(&state)?;
        if state.sealed_capsule_box.is_empty() {
            return Err(VaultError::AuthenticationFailed);
        }
        let (sequence, previous_object_id) = next_capsule_sequence_and_previous(&state)?;
        let object_id = random_object_id()?;
        let frame = seal_capsule_object_with_bytes(
            &state.channel.sync_root_key,
            state.channel.object_bytes,
            &state.sealed_capsule_box,
            sequence,
            &object_id,
        )?;
        Ok(PendingSyncCapsule {
            sequence,
            object_id,
            previous_object_id,
            bytes: frame.bytes,
            sealed_capsule_box: state.sealed_capsule_box.clone(),
        })
    }

    /// Marks `committed` durable in SQLite once the new Setup Capsule `.bin` file is on disk.
    ///
    /// # Arguments
    /// * `committed` - [`PendingSyncCapsule`] whose `.bin` file has been synced and renamed into `data_dir`.
    ///
    /// # Returns
    /// `Ok(())` once `capsule_seq` and `capsule_object_id` are updated and `pending_capsule` is cleared, or [`VaultError`].
    pub fn commit_pending_sync_capsule(
        &mut self,
        committed: &PendingSyncCapsule,
    ) -> Result<(), VaultError> {
        self.commit_pending_sync_capsule_inner(committed, false, None)
    }

    /// Marks `committed` durable in SQLite during on-disk Setup Capsule rotation, atomically
    /// demoting `previous_id` into `local_chaff_ids` before the superseded `.bin` file is unlinked.
    ///
    /// # Arguments
    /// * `committed` - Newly flushed [`PendingSyncCapsule`] now active on disk.
    /// * `previous_id` - Optional explicit 16-byte object ID of the superseded capsule to demote into `local_chaff_ids`.
    ///
    /// # Returns
    /// `Ok(())` once the new capsule and demoted chaff bookkeeping commit atomically, or [`VaultError`].
    pub fn commit_rotated_sync_capsule(
        &mut self,
        committed: &PendingSyncCapsule,
        previous_id: Option<[u8; 16]>,
    ) -> Result<(), VaultError> {
        self.commit_pending_sync_capsule_inner(committed, true, previous_id)
    }

    /// Verifies constant-time equivalence of `committed` against either `state.pending_capsule` or
    /// `state.sealed_capsule_box` (`base_seq + 1`), updates active capsule pointers, and optionally
    /// demotes the superseded capsule ID into `local_chaff_ids` and `ignored_object_ids`.
    ///
    /// # Arguments
    /// * `committed` - [`PendingSyncCapsule`] being promoted to active status.
    /// * `record_superseded_as_local_chaff` - Whether to track the displaced capsule object ID as locally removable chaff.
    /// * `explicit_previous_id` - Optional caller-supplied displaced capsule ID overriding `committed.previous_object_id`.
    ///
    /// # Returns
    /// `Ok(())` after committing `SlotsManifest`, or [`VaultError::AuthenticationFailed`] / [`VaultError`] on mismatch.
    fn commit_pending_sync_capsule_inner(
        &mut self,
        committed: &PendingSyncCapsule,
        record_superseded_as_local_chaff: bool,
        explicit_previous_id: Option<[u8; 16]>,
    ) -> Result<(), VaultError> {
        self.mutate_slots_manifest_conditional(|_tx, _keys, manifest| {
            let state = &mut *manifest.sync_state;
            if committed.sequence == 0
                || committed.bytes.len() != state.channel.object_bytes as usize
                || committed.sealed_capsule_box.is_empty()
            {
                return Err(VaultError::AuthenticationFailed);
            }
            let base_seq = state
                .pending_capsule
                .as_ref()
                .map_or(state.capsule_seq, |pending| {
                    pending.sequence.max(state.capsule_seq)
                });
            if let Some(pending) = state.pending_capsule.as_ref()
                && committed.sequence == pending.sequence
            {
                if pending.object_id != committed.object_id
                    || !bool::from(pending.bytes.as_slice().ct_eq(committed.bytes.as_slice()))
                    || !bool::from(
                        pending
                            .sealed_capsule_box
                            .as_slice()
                            .ct_eq(committed.sealed_capsule_box.as_slice()),
                    )
                {
                    return Err(VaultError::AuthenticationFailed);
                }
            } else if committed.sequence != base_seq.checked_add(1).unwrap_or(0)
                || !bool::from(
                    state
                        .sealed_capsule_box
                        .as_slice()
                        .ct_eq(committed.sealed_capsule_box.as_slice()),
                )
            {
                return Err(VaultError::AuthenticationFailed);
            }
            let superseded_previous = explicit_previous_id
                .or(committed.previous_object_id)
                .or(Some(state.capsule_object_id))
                .filter(|prev| *prev != committed.object_id);
            state.capsule_seq = committed.sequence;
            state.capsule_object_id = committed.object_id;
            state.sealed_capsule_box = committed.sealed_capsule_box.clone();
            state.pending_capsule = None;
            if record_superseded_as_local_chaff {
                let active_channel = state.channel.blind_channel_id_hex()?;
                if let Some(chaff_set) = state.local_chaff_ids.get_mut(&active_channel) {
                    chaff_set.remove(&committed.object_id);
                    if chaff_set.is_empty() {
                        state.local_chaff_ids.remove(&active_channel);
                    }
                }
                if let Some(prev_id) = superseded_previous {
                    if !state.applied_op_ids.contains(&prev_id) {
                        state.ignored_object_ids.insert(prev_id);
                    }
                    prune_sync_caches(state);
                    let chaff_set = state
                        .local_chaff_ids
                        .entry(active_channel.clone())
                        .or_default();
                    if !chaff_set.contains(&prev_id)
                        && chaff_set.len() >= MAX_LOCAL_CHAFF_PER_CHANNEL
                        && let Some(oldest) = chaff_set.first().copied()
                    {
                        chaff_set.remove(&oldest);
                    }
                    chaff_set.insert(prev_id);
                    while state.local_chaff_ids.len() > MAX_LOCAL_CHAFF_CHANNELS {
                        let Some(oldest_channel) = state
                            .local_chaff_ids
                            .keys()
                            .find(|key| key.as_str() != active_channel)
                            .cloned()
                        else {
                            break;
                        };
                        state.local_chaff_ids.remove(&oldest_channel);
                    }
                }
            }
            Ok((true, ()))
        })
    }
}

/// Saturatingly adds per-group merge counters from `report` into `total`.
///
/// # Arguments
/// * `total` - Running [`CloudSyncMergeReport`] accumulator updated in place.
/// * `report` - Single-group [`CloudSyncMergeReport`] to fold into `total`.
///
/// # Returns
/// `()` after updating `total`.
fn accumulate(total: &mut CloudSyncMergeReport, report: CloudSyncMergeReport) {
    total.inserted = total.inserted.saturating_add(report.inserted);
    total.merged = total.merged.saturating_add(report.merged);
    total.unchanged = total.unchanged.saturating_add(report.unchanged);
    total.imported_files = total.imported_files.saturating_add(report.imported_files);
    total.pending_files = total.pending_files.saturating_add(report.pending_files);
    total.applied_frames = total.applied_frames.saturating_add(report.applied_frames);
    total
        .added_active_passkey_rps
        .extend(report.added_active_passkey_rps);
    total.removed_active_passkey |= report.removed_active_passkey;
}

/// Maps local slot [`KdfParams`] to the matching [`BootstrapKdfProfile`] so test-cost vaults keep
/// `19 MiB` capsule KDF costs during password/recovery rotation while all other vaults use `256 MiB` production costs.
///
/// # Arguments
/// * `params` - Local unlock slot [`KdfParams`] used to detect test vs. production memory cost.
///
/// # Returns
/// [`BootstrapKdfProfile::Testing`] when `params.m_cost_kib == MIN_TEST_M_COST_KIB`, otherwise [`BootstrapKdfProfile::Production`].
pub(super) fn rotation_profile(params: &KdfParams) -> BootstrapKdfProfile {
    if params.m_cost_kib == MIN_TEST_M_COST_KIB {
        BootstrapKdfProfile::Testing
    } else {
        BootstrapKdfProfile::Production
    }
}

/// Loads `vault`'s active [`CloudSyncState`] and builds a Master-Password-rekeyed [`PendingSyncCapsule`]
/// (`capsule_seq + 1`) preserving the existing `CYQ1` `recovery_seed` and blind sync channel.
///
/// # Arguments
/// * `vault` - Unlocked [`Vault`] undergoing Master Password rotation.
/// * `master_password` - New Master Password used to re-seal `sealed_capsule_box`.
/// * `profile` - [`BootstrapKdfProfile`] governing Argon2id costs on the new `sealed_capsule_box`.
///
/// # Returns
/// `(current_sync_state, rekeyed_pending_capsule)` ready to stage inside `SlotsManifest`, or [`VaultError`].
pub(super) fn seal_rotation_capsule(
    vault: &Vault,
    master_password: &SecretString,
    profile: BootstrapKdfProfile,
) -> Result<(CloudSyncState, PendingSyncCapsule), VaultError> {
    let state = vault.sync_state()?;
    let recovery_seed = vault.recovery_seed()?;
    let pending = build_rekeyed_capsule(vault, &state, &recovery_seed, master_password, profile)?;
    Ok((state, pending))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bootstrap_preserves_identity_and_sealed_capsule_box() -> Result<(), VaultError> {
        let directory = tempfile::TempDir::new().map_err(VaultError::Io)?;
        let master_password = SecretString::from("bootstrap test password");
        let factor = LockedKey::generate()?;
        let mut vault = Vault::init_with_enrollment(
            &directory.path().join("source.vault"),
            super::super::NewSlotEnrollment {
                label: "primary".into(),
                master_password: &master_password,
                keyfile_factor: &factor,
                yubikey: None,
                kdf_params: KdfParams::new_for_testing()?,
            },
        )?;
        let initial_pending = vault
            .pending_sync_capsule()?
            .ok_or(VaultError::Crypto("missing initial pending capsule"))?;
        vault.commit_pending_sync_capsule(&initial_pending)?;
        let initial_frame = CloudSyncFrame {
            id: initial_pending.object_id,
            bytes: initial_pending.bytes,
        };
        let recovery_seed = vault.recovery_seed()?;
        let sync_root = derive_sync_root_key(recovery_seed.expose())?;
        let initial = crate::sync::open_bootstrap_capsule(
            master_password.expose_secret().as_bytes(),
            &sync_root,
            &initial_frame,
        )
        .map_err(|_| VaultError::Crypto("initial bootstrap capsule stage"))?;
        let pending = vault.prepare_sync_capsule_compaction()?;
        if pending.sealed_capsule_box.as_slice() != initial.sealed_capsule_box.as_slice() {
            return Err(VaultError::Crypto("persisted sealed box stage"));
        }
        let _ = crate::sync::open_sealed_capsule_box(
            master_password.expose_secret().as_bytes(),
            &sync_root,
            &pending.sealed_capsule_box,
        )
        .map_err(|_| VaultError::Crypto("sealed box authentication stage"))?;
        let capsule = CloudSyncFrame {
            id: pending.object_id,
            bytes: pending.bytes.clone(),
        };
        let opened = crate::sync::open_bootstrap_capsule(
            master_password.expose_secret().as_bytes(),
            &sync_root,
            &capsule,
        )
        .map_err(|_| VaultError::Crypto("bootstrap capsule open stage"))?;
        let mut identity = Zeroizing::new(opened.payload.hybrid_identity_seed);
        let identity = LockedHybridSeed::from_mut_array(&mut identity)?;
        let expected_public = derive_public_key_from_seed(&identity);
        let recovered = Vault::initialize_from_bootstrap(
            &directory.path().join("recovered.vault"),
            master_password.expose_secret().as_bytes(),
            &sync_root,
            &opened.payload,
            BootstrapContext {
                recovery_seed: &recovery_seed,
                kdf_params: KdfParams::new_for_testing()?,
                keyfile_factor: &factor,
                capsule_object_id: capsule.id,
                capsule_seq: opened.capsule_seq,
                sealed_capsule_box: &opened.sealed_capsule_box,
            },
        )
        .map_err(|_| VaultError::Crypto("bootstrap local initialization stage"))?;
        if recovered.public_key() != &expected_public {
            return Err(VaultError::Crypto("bootstrap public identity stage"));
        }
        Ok(())
    }
}
