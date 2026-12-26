// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Vault-level personal sync engine, Setup Capsule lifecycle, and batched CRDT delta/checkpoint I/O.
//!
//! Every Coyote vault initializes [`CloudSyncState`] at creation (zero unsynced states). Item,
//! folder, and file mutations mark record UUIDs dirty inside `SlotsManifest.sync_state`, batching
//! multi-item operations (imports, trash purges, folder deletions) into a single `0x02` delta group.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use rusqlite::{Connection, TransactionBehavior};
use secrecy::{ExposeSecret, SecretString};
use sha2::{Digest, Sha384};
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use super::{
    Vault, cleanup_vault_files, commit_tx, create_vault_file, current_unix_time, local_file_blocks,
    read_record_optional, read_slots, refresh_slots_manifest, verify_slots_manifest,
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
        seal_cas_chunks, seal_checkpoint, seal_delta_op, validate_and_observe_record_hlcs,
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
pub(super) const MAX_DIRTY_RECORD_IDS: usize = crate::sync::MAX_CHECKPOINT_RECORDS;
const MAX_TRACKED_CAS_FILES: usize = 65_536;
const MAX_CAS_BLOBS_PER_FILE: usize = 256;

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

pub(super) fn validate_sync_state(state: &CloudSyncState) -> Result<(), VaultError> {
    if state.dirty_record_ids.len() > MAX_DIRTY_RECORD_IDS
        || state.applied_op_ids.len() > MAX_APPLIED_OP_IDS
        || state.ignored_object_ids.len() > MAX_APPLIED_OP_IDS
        || state.pending_file_manifests.len() > MAX_TRACKED_CAS_FILES
        || state.file_cas_blobs.len() > MAX_TRACKED_CAS_FILES
        || state
            .file_cas_blobs
            .values()
            .any(|blobs| blobs.len() > MAX_CAS_BLOBS_PER_FILE)
        || state.channel.sync_epoch == 0
        || !is_valid_object_bytes_shape(state.channel.object_bytes)
        || state.capsule_seq == 0
        || state.sealed_capsule_box.is_empty()
        || state.pending_capsule.as_ref().is_some_and(|capsule| {
            capsule.sequence == 0
                || capsule.bytes.len() != state.channel.object_bytes as usize
                || capsule.sealed_capsule_box.is_empty()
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
        || state.pending_recovery_rotation.as_ref().is_some_and(|rot| {
            !is_channel_hex(&rot.previous_channel_id)
                || !is_channel_hex(&rot.new_channel_id)
                || rot.previous_channel_id == rot.new_channel_id
                || state
                    .channel
                    .blind_channel_id_hex()
                    .map_or(true, |active| active != rot.new_channel_id)
        })
    {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(())
}

/// Upper bound on distinct channel directories (personal + shared folders) tracked for chaff.
const MAX_LOCAL_CHAFF_CHANNELS: usize = 256;
/// Upper bound on locally-minted chaff IDs remembered per channel. Forgetting an ID is always
/// safe: the object is merely preserved (never trimmed) instead of being deleted.
const MAX_LOCAL_CHAFF_PER_CHANNEL: usize = 512;

/// Returns `true` for a canonical 64-character lowercase hex channel directory name.
pub(super) fn is_channel_hex(channel: &str) -> bool {
    channel.len() == 64
        && channel
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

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

fn load_sync_state(conn: &Connection, dek: &LockedKey) -> Result<CloudSyncState, VaultError> {
    let header = super::read_header(conn)?;
    let slots = read_slots(conn)?;
    let manifest = verify_slots_manifest(dek, &header, &slots)?;
    let state = (*manifest.sync_state).clone();
    validate_sync_state(&state)?;
    Ok(state)
}

fn store_sync_state(
    conn: &Connection,
    dek: &LockedKey,
    state: CloudSyncState,
) -> Result<(), VaultError> {
    validate_sync_state(&state)?;
    let header = super::read_header(conn)?;
    let slots = read_slots(conn)?;
    let mut manifest = verify_slots_manifest(dek, &header, &slots)?;
    *manifest.sync_state = state;
    refresh_slots_manifest(conn, dek, &header.identity_commitment(), &manifest)
}

fn random_frame_id() -> Result<[u8; 16], VaultError> {
    random_object_id()
}

fn prune_bounded_set(set: &mut BTreeSet<[u8; 16]>) {
    while set.len() > MAX_APPLIED_OP_IDS {
        let Some(first) = set.first().copied() else {
            break;
        };
        set.remove(&first);
    }
}

fn prune_sync_caches(state: &mut CloudSyncState) {
    prune_bounded_set(&mut state.applied_op_ids);
    prune_bounded_set(&mut state.ignored_object_ids);
}

/// Builds the mandatory initial [`CloudSyncState`] and `512 KiB` Setup Capsule (`sequence = 1`)
/// whenever a brand-new vault is created or its `CYQ1` Recovery Kit is rotated.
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
    })
}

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

fn check_outbound_channel_writable(state: &CloudSyncState) -> Result<(), VaultError> {
    if let Some(required_object_bytes) = state.required_upgrade_object_bytes {
        return Err(VaultError::UpdateRequired {
            required_object_bytes,
        });
    }
    ensure_supported_object_bytes(state.channel.object_bytes)
}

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

impl Vault {
    /// Returns `(true, capsule_flush_pending)` for this vault's mandatory sync channel.
    pub fn sync_status(&self) -> Result<(bool, bool), VaultError> {
        let state = load_sync_state(&self.conn, &self.dek)?;
        Ok((true, state.pending_capsule.is_some()))
    }

    /// Loads and authenticates the vault's [`CloudSyncState`] from `SlotsManifest`.
    pub fn sync_state(&self) -> Result<CloudSyncState, VaultError> {
        load_sync_state(&self.conn, &self.dek)
    }

    /// Returns the 64-char lowercase hex blind directory name `<blind_channel_id>`.
    pub fn sync_channel_id_hex(&self) -> Result<String, VaultError> {
        self.sync_state()?.channel.blind_channel_id_hex()
    }

    /// Returns the 32-char lowercase hex `<object_id>` of the active Setup Capsule `.bin` file.
    pub fn sync_capsule_file_id_hex(&self) -> Result<String, VaultError> {
        Ok(crate::sync::hex_lower(
            &self.sync_state()?.capsule_object_id,
        ))
    }

    /// Returns the set of applied delta/checkpoint group and shard IDs.
    pub fn sync_applied_op_ids(&self) -> Result<BTreeSet<[u8; 16]>, VaultError> {
        Ok(self.sync_state()?.applied_op_ids.clone())
    }

    /// Returns cached 16-byte object IDs whose 64-byte headers failed `epoch_key` op/checkpoint
    /// locator decryption (identifying them as CAS slices or decoy chaff for the active epoch).
    pub fn sync_ignored_object_ids(&self) -> Result<BTreeSet<[u8; 16]>, VaultError> {
        Ok(self.sync_state()?.ignored_object_ids.clone())
    }

    /// Persists newly discovered non-operation `.bin` object IDs into `ignored_object_ids` so
    /// subsequent background watcher scans skip even reading their 64-byte header prefixes.
    pub fn record_sync_ignored_object_ids(&mut self, ids: &[[u8; 16]]) -> Result<(), VaultError> {
        if ids.is_empty() {
            return Ok(());
        }
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut state = load_sync_state(&transaction, &self.dek)?;
        let mut changed = false;
        for id in ids {
            if !state.applied_op_ids.contains(id) && state.ignored_object_ids.insert(*id) {
                changed = true;
            }
        }
        if !changed {
            return Ok(());
        }
        prune_sync_caches(&mut state);
        store_sync_state(&transaction, &self.dek, state)?;
        commit_tx(transaction, &self.db_path)?;
        self.checkpoint_post_commit();
        Ok(())
    }

    /// Returns cached 16-byte object IDs ignored for a shared-folder channel or `<channel>:<epoch>` scope.
    pub fn sync_ignored_shared_object_ids(
        &self,
        scope_key: &str,
    ) -> Result<BTreeSet<[u8; 16]>, VaultError> {
        Ok(self
            .sync_state()?
            .ignored_shared_object_ids
            .get(scope_key)
            .cloned()
            .unwrap_or_default())
    }

    /// Persists non-matching `.bin` object IDs for a shared-folder channel or `<channel>:<epoch>`
    /// scope so uniform `512 KiB` first-touch scans read chaff/irrelevant objects at most once.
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
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut state = load_sync_state(&transaction, &self.dek)?;
        let entry = state
            .ignored_shared_object_ids
            .entry(scope_key.to_owned())
            .or_default();
        let mut changed = false;
        for id in ids {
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
            return Ok(());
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
        store_sync_state(&transaction, &self.dek, state)?;
        commit_tx(transaction, &self.db_path)?;
        self.checkpoint_post_commit();
        Ok(())
    }

    /// Returns the decoy chaff object IDs this device minted for `channel_hex` (see
    /// [`CloudSyncState::local_chaff_ids`]). Only these IDs may ever be trimmed by pool maintenance.
    pub fn sync_local_chaff_ids(
        &self,
        channel_hex: &str,
    ) -> Result<BTreeSet<[u8; 16]>, VaultError> {
        Ok(self
            .sync_state()?
            .local_chaff_ids
            .get(channel_hex)
            .cloned()
            .unwrap_or_default())
    }

    /// Records chaff this device just `created` and forgets chaff it just `removed` for
    /// `channel_hex`, persisting the result inside the `DEK`-encrypted `CloudSyncState`. For the
    /// personal channel, newly minted chaff is also added to `ignored_object_ids` so background
    /// scans never re-read its header.
    ///
    /// Bounded by `MAX_LOCAL_CHAFF_PER_CHANNEL` / `MAX_LOCAL_CHAFF_CHANNELS`; overflowing IDs are
    /// simply forgotten, which can only ever cause an object to be *kept*, never deleted.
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
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut state = load_sync_state(&transaction, &self.dek)?;
        if state.channel.blind_channel_id_hex()? == channel_hex {
            for id in created {
                if !state.applied_op_ids.contains(id) {
                    state.ignored_object_ids.insert(*id);
                }
            }
            prune_sync_caches(&mut state);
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
        store_sync_state(&transaction, &self.dek, state)?;
        commit_tx(transaction, &self.db_path)?;
        self.checkpoint_post_commit();
        Ok(())
    }

    /// Forgets every locally-minted chaff ID for a channel directory that no longer exists (for
    /// example the superseded `<old_channel>/` purged by `RotateRecoveryKit`).
    pub fn forget_sync_local_chaff_channel(&mut self, channel_hex: &str) -> Result<(), VaultError> {
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut state = load_sync_state(&transaction, &self.dek)?;
        if state.local_chaff_ids.remove(channel_hex).is_none() {
            return Ok(());
        }
        store_sync_state(&transaction, &self.dek, state)?;
        commit_tx(transaction, &self.db_path)?;
        self.checkpoint_post_commit();
        Ok(())
    }

    /// Returns the count of delta groups applied since the last checkpoint compaction.
    pub fn sync_applied_delta_count(&self) -> Result<u32, VaultError> {
        Ok(self.sync_state()?.applied_delta_groups)
    }

    /// Returns `Some(required_object_bytes)` if outbound sync writes are paused awaiting an update.
    pub fn required_sync_upgrade_bytes(&self) -> Result<Option<u32>, VaultError> {
        Ok(self.sync_state()?.required_upgrade_object_bytes)
    }

    /// Persists a channel upgrade pause so outbound writes fail closed with [`VaultError::UpdateRequired`].
    pub fn pause_sync_for_upgrade(&mut self, required_object_bytes: u32) -> Result<(), VaultError> {
        if !is_valid_object_bytes_shape(required_object_bytes) {
            return Err(VaultError::AuthenticationFailed);
        }
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut state = load_sync_state(&transaction, &self.dek)?;
        let next = state
            .required_upgrade_object_bytes
            .map_or(required_object_bytes, |prev| {
                prev.max(required_object_bytes)
            });
        if state.required_upgrade_object_bytes == Some(next) {
            return Ok(());
        }
        state.required_upgrade_object_bytes = Some(next);
        store_sync_state(&transaction, &self.dek, state)?;
        commit_tx(transaction, &self.db_path)?;
        self.checkpoint_post_commit();
        Ok(())
    }

    /// Returns CAS `blob_id`s still needed to materialize incomplete synced file attachments.
    pub fn sync_pending_blob_ids(&self) -> Result<BTreeSet<[u8; 16]>, VaultError> {
        let state = self.sync_state()?;
        let mut ids = BTreeSet::new();
        for manifest in state.pending_file_manifests.values() {
            ids.extend(manifest.blob_ids.iter().copied());
        }
        Ok(ids)
    }

    /// Returns all known structured `.bin` object IDs for the personal sync pool (active and
    /// pending Setup Capsules, applied delta/checkpoint shards, and referenced CAS attachment
    /// slices) in `O(1)` from `DEK`-encrypted `CloudSyncState` without scanning `vault_items` or
    /// `vault_blocks`.
    pub fn sync_structured_object_ids(&self) -> Result<BTreeSet<[u8; 16]>, VaultError> {
        self.ensure_pool_verified()?;
        let state = self.sync_state()?;
        let mut ids = state.applied_op_ids.clone();
        ids.insert(state.capsule_object_id);
        if let Some(pending) = &state.pending_capsule {
            ids.insert(pending.object_id);
        }
        for manifest in state.pending_file_manifests.values() {
            ids.extend(manifest.blob_ids.iter().copied());
        }
        for blob_ids in state.file_cas_blobs.values() {
            ids.extend(blob_ids.iter().copied());
        }
        Ok(ids)
    }

    /// Computes a domain-separated `SHA-384` fingerprint of this device's private SQLite `DEK`
    /// (used in tests to verify each paired device generates an independent local `DEK`).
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
            super::scan_items_filtered_inner(&self.conn, self.key_ring(), true)?.records
        };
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

    /// Exports pending dirty records and attachments into a bounded `0x02` delta group,
    /// adaptively splitting oversized imports across multiple valid delta batches when needed.
    pub fn export_sync_delta(&mut self) -> Result<Option<SyncDeltaExport>, VaultError> {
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
            let (records, files, blobs, record_hlcs) =
                self.collect_export_records(Some(&candidate_ids), false, None)?;
            if record_hlcs.is_empty() {
                if batch_len == dirty_vec.len() {
                    let transaction = self
                        .conn
                        .transaction_with_behavior(TransactionBehavior::Immediate)?;
                    let mut latest = load_sync_state(&transaction, &self.dek)?;
                    for vanished in &candidate_ids {
                        latest.dirty_record_ids.remove(vanished);
                    }
                    store_sync_state(&transaction, &self.dek, latest)?;
                    commit_tx(transaction, &self.db_path)?;
                    self.checkpoint_post_commit();
                    return Ok(None);
                }
                batch_len = dirty_vec.len();
                continue;
            }
            if records.len().saturating_add(files.len()) > crate::sync::MAX_SYNC_RECORDS_PER_FRAME
                && batch_len > 1
            {
                batch_len /= 2;
                continue;
            }
            let payload = SyncDeltaPayload {
                op_id: random_frame_id()?,
                sync_epoch: state.channel.sync_epoch,
                emitted_hlc: self.next_hlc_tick_scoped(None)?,
                device_metadata: SyncDeviceMetadata::default(),
                notices: Vec::new(),
                records,
                files,
            };
            match seal_delta_op(&state.channel, &payload) {
                Ok(frames) => {
                    let object_ids = frames.iter().map(|frame| frame.id).collect();
                    let mut token_hlcs = record_hlcs;
                    for candidate in &candidate_ids {
                        token_hlcs.entry(*candidate).or_default();
                    }
                    return Ok(Some(SyncDeltaExport {
                        token: SyncCommitToken {
                            frame_id: payload.op_id,
                            object_ids,
                            record_hlcs: token_hlcs,
                        },
                        frames,
                        blobs,
                    }));
                }
                Err(_) if batch_len > 1 => {
                    batch_len /= 2;
                }
                Err(error) => return Err(error),
            }
        }
        Ok(None)
    }

    /// Exports a full-state `0x03` checkpoint recording `superseded_group_ids`.
    pub fn export_sync_checkpoint(
        &mut self,
        superseded_group_ids: &[[u8; 16]],
    ) -> Result<SyncCheckpointExport, VaultError> {
        self.export_sync_checkpoint_skipping_blobs(superseded_group_ids, &BTreeSet::new())
            .map(|(export, _)| export)
    }

    /// Exports a full-state `0x03` checkpoint while skipping CAS slices already present on disk
    /// (preserving content-addressed deduplication across compactions).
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
        let payload = SyncCheckpointPayload {
            checkpoint_id: random_frame_id()?,
            sync_epoch: state.channel.sync_epoch,
            covered_up_to_hlc: covered,
            superseded_group_ids: superseded_group_ids.to_vec(),
            device_metadata: SyncDeviceMetadata::default(),
            notices: Vec::new(),
            records,
            files,
        };
        let frames = seal_checkpoint(&state.channel, &payload)?;
        let object_ids = frames.iter().map(|frame| frame.id).collect();
        let export = SyncCheckpointExport {
            token: SyncCommitToken {
                frame_id: payload.checkpoint_id,
                object_ids,
                record_hlcs,
            },
            covered_up_to_hlc: payload.covered_up_to_hlc,
            frames,
            blobs,
            superseded_group_ids: superseded_group_ids.to_vec(),
        };
        Ok((export, referenced_blob_ids))
    }

    fn commit_exported_state(
        &mut self,
        token: &SyncCommitToken,
        superseded: &[[u8; 16]],
        checkpoint_hlc: Option<crate::sync::HlcTimestamp>,
    ) -> Result<(), VaultError> {
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut state = load_sync_state(&transaction, &self.dek)?;
        for (id, hlc) in &token.record_hlcs {
            let unchanged = read_record_optional(&transaction, &self.subkeys.record_key, id)?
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
        prune_sync_caches(&mut state);
        store_sync_state(&transaction, &self.dek, state)?;
        commit_tx(transaction, &self.db_path)?;
        self.checkpoint_post_commit();
        Ok(())
    }

    /// Clears exported dirty flags after delta shards have been durably renamed into `data_dir`.
    pub fn commit_sync_delta(&mut self, token: &SyncCommitToken) -> Result<(), VaultError> {
        self.commit_exported_state(token, &[], None)
    }

    /// Clears exported dirty flags and resets `applied_delta_groups` after a checkpoint commit.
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
                                    && local_meta.sha384 == meta.sha384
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

    fn merge_prepared_payload(
        &mut self,
        channel: &SyncChannelSecrets,
        records: Vec<SyncRecord>,
        files: Vec<FileSyncManifest>,
        blob_frames: &BlobFrames,
    ) -> Result<(CloudSyncMergeReport, Vec<Uuid>, Vec<FileSyncManifest>), VaultError> {
        self.ensure_pool_verified()?;
        let (wire, pending, imported_files) =
            self.prepare_wire(channel, records, files, blob_frames)?;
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
        let completed = wire
            .records
            .iter()
            .filter(|(id, record)| {
                record.kind == RecordKind::File
                    && !pending.iter().any(|manifest| &manifest.file_id == id)
            })
            .map(|(id, _)| *id)
            .collect::<Vec<_>>();
        let report = self.merge_records_atomic(wire, None, personal_clock, folder_clocks, true)?;
        Ok((
            CloudSyncMergeReport {
                inserted: report.inserted,
                merged: report.merged,
                unchanged: report.unchanged,
                imported_files,
                pending_files: pending.len(),
                applied_frames: 0,
            },
            completed,
            pending,
        ))
    }

    fn record_pending_changes(
        &mut self,
        completed: &[Uuid],
        pending: Vec<FileSyncManifest>,
        applied: Option<([u8; 16], Vec<[u8; 16]>)>,
        checkpoint_hlc: Option<crate::sync::HlcTimestamp>,
        superseded: &[[u8; 16]],
        required_upgrade_bytes: Option<u32>,
    ) -> Result<(), VaultError> {
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut state = load_sync_state(&transaction, &self.dek)?;
        state.applied_op_ids.extend(superseded.iter().copied());
        for id in completed {
            state.pending_file_manifests.remove(id);
        }
        for manifest in pending {
            state
                .pending_file_manifests
                .insert(manifest.file_id, manifest);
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
        prune_sync_caches(&mut state);
        store_sync_state(&transaction, &self.dek, state)?;
        commit_tx(transaction, &self.db_path)?;
        self.checkpoint_post_commit();
        Ok(())
    }

    /// Decrypts, reassembles, and merges complete personal checkpoints and deltas in HLC order
    /// with per-shard and per-group fault isolation and bounded [`crate::sync::MAX_BATCH_REASSEMBLED_BYTES`]
    /// passes so malformed/poisoned frames, partial in-flight multi-shard groups, and large sync
    /// backlogs never block valid peer updates or exhaust memory.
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

    /// Fault-isolated personal sync merge using an explicit per-pass decoded byte budget.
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
        let mut remaining = frames
            .iter()
            .filter(|frame| !initial_state.applied_op_ids.contains(&frame.id))
            .cloned()
            .collect::<Vec<_>>();
        let mut total = CloudSyncMergeReport::default();
        let mut rejected_object_ids = Vec::new();
        let mut incomplete_deferred_ids = BTreeSet::new();
        let mut required_upgrade: Option<u32> = None;

        while !remaining.is_empty() {
            let current_len = remaining.len();
            let state = self.sync_state()?;
            let batch = crate::sync::open_personal_objects_isolated_with_budget(
                &channel,
                &remaining,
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
            for (object_ids, mut payload) in deltas {
                let notice_req = match inspect_notices(&payload.notices) {
                    Ok(req) => req,
                    Err(_) => {
                        rejected_object_ids.extend(object_ids);
                        continue;
                    }
                };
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
                    }
                    Err(_) => {
                        rejected_object_ids.extend(object_ids);
                    }
                }
            }
            if budget_deferred.is_empty() {
                break;
            }
            let updated_state = self.sync_state()?;
            remaining.retain(|frame| {
                budget_deferred.contains(&frame.id)
                    && !updated_state.applied_op_ids.contains(&frame.id)
            });
            if remaining.len() >= current_len {
                incomplete_deferred_ids.extend(remaining.iter().map(|frame| frame.id));
                break;
            }
        }

        if !rejected_object_ids.is_empty() {
            self.record_sync_ignored_object_ids(&rejected_object_ids)?;
        }
        if let Some(required_object_bytes) = required_upgrade {
            return Err(VaultError::UpdateRequired {
                required_object_bytes,
            });
        }
        let deferred_object_ids = incomplete_deferred_ids.into_iter().collect::<Vec<_>>();
        if total.applied_frames == 0 {
            let retry = self.retry_pending_files(blob_frames)?;
            return Ok(CloudSyncIsolatedMergeReport {
                report: retry,
                rejected_object_ids,
                deferred_object_ids,
            });
        }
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
        for (object_ids, mut payload) in deltas {
            if let Some(req) = inspect_notices(&payload.notices)? {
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
        }
        if let Some(required_object_bytes) = required_upgrade {
            return Err(VaultError::UpdateRequired {
                required_object_bytes,
            });
        }
        if total.applied_frames == 0 {
            return self.retry_pending_files(blob_frames);
        }
        Ok(total)
    }

    /// Retries materializing any attachments whose CAS `.bin` slices arrived after their manifest.
    pub fn retry_pending_files(
        &mut self,
        blob_frames: &BlobFrames,
    ) -> Result<CloudSyncMergeReport, VaultError> {
        let state = self.sync_state()?;
        if state.pending_file_manifests.is_empty() {
            return Ok(CloudSyncMergeReport::default());
        }
        let files = state.pending_file_manifests.values().cloned().collect();
        let records = Vec::new();
        let (report, completed, pending) =
            self.merge_prepared_payload(&state.channel, records, files, blob_frames)?;
        self.record_pending_changes(&completed, pending, None, None, &[], None)?;
        Ok(report)
    }

    /// Returns any staged Setup Capsule awaiting flush to `<data_dir>/<blind_channel_id>/`.
    pub fn pending_sync_capsule(&self) -> Result<Option<PendingSyncCapsule>, VaultError> {
        Ok(self.sync_state()?.pending_capsule.clone())
    }

    /// Re-wraps the cached `sealed_capsule_box` into a brand-new `512 KiB` `.bin` frame
    /// (`capsule_seq + 1`, fresh random `object_id`, fresh outer salt, fresh body nonce, fresh
    /// CSPRNG tail padding) without prompting for the Master Password.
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
    pub fn commit_pending_sync_capsule(
        &mut self,
        committed: &PendingSyncCapsule,
    ) -> Result<(), VaultError> {
        self.commit_pending_sync_capsule_inner(committed, false, None)
    }

    /// Marks `committed` durable in SQLite during on-disk Setup Capsule rotation, atomically
    /// demoting `previous_id` into `local_chaff_ids` before the superseded `.bin` file is unlinked.
    pub fn commit_rotated_sync_capsule(
        &mut self,
        committed: &PendingSyncCapsule,
        previous_id: Option<[u8; 16]>,
    ) -> Result<(), VaultError> {
        self.commit_pending_sync_capsule_inner(committed, true, previous_id)
    }

    fn commit_pending_sync_capsule_inner(
        &mut self,
        committed: &PendingSyncCapsule,
        record_superseded_as_local_chaff: bool,
        explicit_previous_id: Option<[u8; 16]>,
    ) -> Result<(), VaultError> {
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut state = load_sync_state(&transaction, &self.dek)?;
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
                prune_sync_caches(&mut state);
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
        store_sync_state(&transaction, &self.dek, state)?;
        commit_tx(transaction, &self.db_path)?;
        self.checkpoint_post_commit();
        Ok(())
    }
}

fn accumulate(total: &mut CloudSyncMergeReport, report: CloudSyncMergeReport) {
    total.inserted = total.inserted.saturating_add(report.inserted);
    total.merged = total.merged.saturating_add(report.merged);
    total.unchanged = total.unchanged.saturating_add(report.unchanged);
    total.imported_files = total.imported_files.saturating_add(report.imported_files);
    total.pending_files = total.pending_files.saturating_add(report.pending_files);
    total.applied_frames = total.applied_frames.saturating_add(report.applied_frames);
}

pub(super) fn rotation_profile(params: &KdfParams) -> BootstrapKdfProfile {
    if params.m_cost_kib == MIN_TEST_M_COST_KIB {
        BootstrapKdfProfile::Testing
    } else {
        BootstrapKdfProfile::Production
    }
}

pub(super) fn seal_rotation_capsule(
    vault: &Vault,
    master_password: &SecretString,
    profile: BootstrapKdfProfile,
) -> Result<(CloudSyncState, PendingSyncCapsule), VaultError> {
    let state = load_sync_state(&vault.conn, &vault.dek)?;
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
