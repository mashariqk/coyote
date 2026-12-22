// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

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
    UnlockFactors, Vault, checkpoint, cleanup_vault_files, create_vault_file, current_unix_time,
    local_file_blocks, read_record_optional, read_slots, refresh_slots_manifest,
    scan_items_filtered, verify_slots_manifest,
};
use crate::{
    VaultError,
    crypto::KdfParams,
    envelope::RecordKind,
    files::MAX_FILE_BYTES,
    memory::LockedKey,
    pqc::derive_public_key_from_seed,
    sync::{
        BootstrapKdfProfile, BootstrapPayload, CAS_CHUNK_BYTES, CloudSyncFrame,
        CloudSyncMergeReport, CloudSyncState, FileSyncManifest, MAX_APPLIED_OP_IDS,
        PendingSyncCapsule, PersonalSyncObject, SealedCasBlob, SyncChannelSecrets,
        SyncCheckpointExport, SyncCheckpointPayload, SyncCommitToken, SyncDeltaExport,
        SyncDeltaPayload, SyncRecord, SyncWirePayload, SyncedFilePayload, open_bootstrap_capsule,
        open_cas_blob, open_personal_objects, random_object_id, seal_capsule_box,
        seal_capsule_object, seal_cas_blob, seal_cas_chunks, seal_checkpoint, seal_delta_op,
        validate_and_observe_record_hlcs, verify_cas_file_hmac,
    },
};

pub struct BootstrapOptions<'a> {
    pub kdf_params: KdfParams,
    pub keyfile_factor: &'a LockedKey,
    pub profile: BootstrapKdfProfile,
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

fn load_sync_state(
    conn: &Connection,
    dek: &LockedKey,
) -> Result<Option<CloudSyncState>, VaultError> {
    let header = super::read_header(conn)?;
    let slots = read_slots(conn)?;
    let mut manifest = verify_slots_manifest(dek, &header, &slots)?;
    let state = manifest.sync_state.take().map(|state| *state);
    if let Some(state) = &state
        && (state.dirty_record_ids.len() > crate::sync::MAX_SYNC_RECORDS_PER_FRAME
            || state.applied_op_ids.len() > MAX_APPLIED_OP_IDS
            || state.pending_file_manifests.len() > crate::sync::MAX_SYNC_RECORDS_PER_FRAME
            || state
                .channel
                .as_ref()
                .is_some_and(|channel| channel.sync_epoch == 0 || state.capsule_seq == 0)
            || (state.channel.is_some() && state.sealed_capsule_box.is_empty())
            || state.pending_capsule.as_ref().is_some_and(|capsule| {
                capsule.sequence == 0 || capsule.bytes.len() != crate::sync::SYNC_OBJECT_BYTES
            }))
    {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(state)
}

fn store_sync_state(
    conn: &Connection,
    dek: &LockedKey,
    state: CloudSyncState,
) -> Result<(), VaultError> {
    let header = super::read_header(conn)?;
    let slots = read_slots(conn)?;
    let mut manifest = verify_slots_manifest(dek, &header, &slots)?;
    manifest.sync_state = Some(Box::new(state));
    refresh_slots_manifest(conn, dek, &header.identity_commitment(), &manifest)
}

pub(super) fn mark_dirty(conn: &Connection, dek: &LockedKey, id: &Uuid) -> Result<(), VaultError> {
    let Some(mut state) = load_sync_state(conn, dek)? else {
        return Ok(());
    };
    if state.channel.is_some() && state.dirty_record_ids.insert(*id) {
        store_sync_state(conn, dek, state)?;
    }
    Ok(())
}

fn random_frame_id() -> Result<[u8; 16], VaultError> {
    random_object_id()
}

fn prune_applied(state: &mut CloudSyncState) {
    while state.applied_op_ids.len() > MAX_APPLIED_OP_IDS {
        let Some(first) = state.applied_op_ids.first().copied() else {
            break;
        };
        state.applied_op_ids.remove(&first);
    }
}

pub(super) fn empty_sync_state(recovery_seed: &LockedKey) -> Result<CloudSyncState, VaultError> {
    Ok(CloudSyncState {
        channel: Some(SyncChannelSecrets::from_recovery_seed(
            recovery_seed.expose(),
        )?),
        dirty_record_ids: BTreeSet::new(),
        applied_op_ids: BTreeSet::new(),
        pending_file_manifests: BTreeMap::new(),
        capsule_seq: 0,
        capsule_object_id: [0u8; 16],
        sealed_capsule_box: Zeroizing::new(Vec::new()),
        pending_capsule: None,
        last_checkpoint_hlc: crate::sync::HlcTimestamp::default(),
        channel_created_at_unix: current_unix_time()?,
    })
}

fn new_capsule(
    vault: &Vault,
    state: &CloudSyncState,
    recovery_seed: &LockedKey,
    master_password: &SecretString,
    profile: BootstrapKdfProfile,
) -> Result<PendingSyncCapsule, VaultError> {
    let channel = state
        .channel
        .as_ref()
        .ok_or(VaultError::Crypto("cloud sync has not been initialized"))?;
    let sequence = state
        .capsule_seq
        .checked_add(1)
        .ok_or(VaultError::Crypto("sync capsule sequence exhausted"))?;
    let object_id = random_object_id()?;
    let payload = BootstrapPayload {
        format_revision: 1,
        sync_epoch: channel.sync_epoch,
        channel_root_secret: *channel.channel_root_secret,
        epoch_key: *channel.epoch_key,
        recovery_seed: *recovery_seed.expose(),
        hybrid_identity_seed: *vault.hybrid_seed.expose(),
        channel_created_at_unix: state.channel_created_at_unix,
        capsule_updated_at_unix: current_unix_time()?,
    };
    let sealed_capsule_box = seal_capsule_box(
        master_password.expose_secret().as_bytes(),
        &channel.sync_root_key,
        &payload,
        profile,
    )?;
    let frame = seal_capsule_object(
        &channel.sync_root_key,
        &sealed_capsule_box,
        sequence,
        &object_id,
    )?;
    Ok(PendingSyncCapsule {
        sequence,
        object_id,
        bytes: frame.bytes,
        sealed_capsule_box,
    })
}

fn copy_password(factors: &UnlockFactors<'_>) -> SecretString {
    SecretString::from(factors.master_password.expose_secret().to_owned())
}

impl Vault {
    pub fn sync_status(&self) -> Result<(bool, bool), VaultError> {
        Ok(
            load_sync_state(&self.conn, &self.dek)?.map_or((false, false), |state| {
                (state.channel.is_some(), state.pending_capsule.is_some())
            }),
        )
    }

    pub fn sync_state(&self) -> Result<CloudSyncState, VaultError> {
        load_sync_state(&self.conn, &self.dek)?
            .ok_or(VaultError::Crypto("cloud sync has not been initialized"))
    }

    pub fn sync_channel_id_hex(&self) -> Result<String, VaultError> {
        self.sync_state()?
            .channel
            .as_ref()
            .ok_or(VaultError::Crypto("cloud sync has not been initialized"))?
            .blind_channel_id_hex()
    }

    pub fn sync_capsule_file_id_hex(&self) -> Result<String, VaultError> {
        Ok(crate::sync::hex_lower(
            &self.sync_state()?.capsule_object_id,
        ))
    }

    pub fn sync_applied_op_ids(&self) -> Result<BTreeSet<[u8; 16]>, VaultError> {
        Ok(self.sync_state()?.applied_op_ids.clone())
    }

    pub fn sync_pending_blob_ids(&self) -> Result<BTreeSet<[u8; 16]>, VaultError> {
        let state = self.sync_state()?;
        let mut ids = BTreeSet::new();
        for manifest in state.pending_file_manifests.values() {
            ids.extend(manifest.blob_ids.iter().copied());
        }
        Ok(ids)
    }

    pub fn local_dek_fingerprint(&self) -> [u8; 48] {
        let mut hasher = Sha384::new();
        hasher.update(b"coyote:v1:cnsa2:sync-local-dek-fingerprint");
        hasher.update(self.dek.expose());
        let digest = hasher.finalize();
        let mut output = [0u8; 48];
        output.copy_from_slice(&digest);
        output
    }

    pub fn init_sync(
        &mut self,
        current_slot_verification: UnlockFactors<'_>,
    ) -> Result<CloudSyncFrame, VaultError> {
        self.init_sync_with_profile(current_slot_verification, BootstrapKdfProfile::Production)
    }

    pub fn init_sync_with_profile(
        &mut self,
        current_slot_verification: UnlockFactors<'_>,
        profile: BootstrapKdfProfile,
    ) -> Result<CloudSyncFrame, VaultError> {
        let password = copy_password(&current_slot_verification);
        self.reverify_current_slot(current_slot_verification)?;
        if load_sync_state(&self.conn, &self.dek)?.is_some() {
            return Err(VaultError::Crypto("cloud sync is already initialized"));
        }
        let recovery_seed = self.recovery_seed()?;
        let mut state = empty_sync_state(&recovery_seed)?;
        let scanned = scan_items_filtered(&self.conn, &self.dek, None, true)?;
        for (id, _) in scanned.records {
            state.dirty_record_ids.insert(id);
        }
        let capsule = new_capsule(self, &state, &recovery_seed, &password, profile)?;
        let object_id = capsule.object_id;
        state.capsule_seq = capsule.sequence;
        state.capsule_object_id = capsule.object_id;
        state.sealed_capsule_box = capsule.sealed_capsule_box.clone();
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        store_sync_state(&transaction, &self.dek, state)?;
        transaction.commit()?;
        checkpoint(&self.conn)?;
        Ok(CloudSyncFrame {
            id: object_id,
            bytes: capsule.bytes,
        })
    }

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

    pub fn create_from_bootstrap_capsule_with_profile(
        vault_path: &Path,
        master_password: &[u8],
        recovery_seed: &LockedKey,
        capsule: &CloudSyncFrame,
        options: BootstrapOptions<'_>,
    ) -> Result<Vault, VaultError> {
        let sync_root = crate::sync::hkdf_sha384_32(
            recovery_seed.expose(),
            &[],
            b"coyote:v1:cnsa2:sync-root-key",
        )?;
        let opened = open_bootstrap_capsule(master_password, &sync_root, capsule)?;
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
        let hybrid_seed = crate::memory::LockedHybridSeed::from_mut_array(&mut identity_seed)?;
        let expected_public = derive_public_key_from_seed(&hybrid_seed);
        let state = CloudSyncState {
            channel: Some(SyncChannelSecrets {
                sync_root_key: Zeroizing::new(*sync_root),
                channel_root_secret: Zeroizing::new(payload.channel_root_secret),
                sync_epoch: payload.sync_epoch,
                epoch_key: Zeroizing::new(payload.epoch_key),
            }),
            dirty_record_ids: BTreeSet::new(),
            applied_op_ids: BTreeSet::new(),
            pending_file_manifests: BTreeMap::new(),
            capsule_seq,
            capsule_object_id,
            sealed_capsule_box: sealed_capsule_box.clone(),
            pending_capsule: None,
            last_checkpoint_hlc: crate::sync::HlcTimestamp::default(),
            channel_created_at_unix: payload.channel_created_at_unix,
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
            Some(state),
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
        let channel = state
            .channel
            .as_ref()
            .ok_or(VaultError::Crypto("cloud sync has not been initialized"))?;
        let scanned = scan_items_filtered(&self.conn, &self.dek, None, true)?;
        let cutoff = current_unix_time()?.saturating_sub(TOMBSTONE_RETENTION_SECS);
        let mut records = Vec::new();
        let mut files = Vec::new();
        let mut blobs = Vec::new();
        let mut token_records = BTreeMap::new();
        for (id, mut record) in scanned.records {
            if selected.is_some_and(|selected| !selected.contains(&id))
                || (checkpoint
                    && record.kind == RecordKind::Tombstone
                    && record.updated_at_unix < cutoff)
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
                let bytes = local_file_blocks(&self.conn, &id, meta)?;
                let manifest = FileSyncManifest::from_bytes(id, record, channel, &bytes)?;
                if let Some(existing) = existing_blobs {
                    for (chunk, expected_id) in
                        bytes.chunks(CAS_CHUNK_BYTES).zip(&manifest.blob_ids)
                    {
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

    pub fn export_sync_delta(&mut self) -> Result<Option<SyncDeltaExport>, VaultError> {
        let state = self.sync_state()?;
        if state.dirty_record_ids.is_empty() {
            return Ok(None);
        }
        let (records, files, blobs, record_hlcs) =
            self.collect_export_records(Some(&state.dirty_record_ids), false, None)?;
        if record_hlcs.is_empty() {
            return Ok(None);
        }
        let channel = state
            .channel
            .as_ref()
            .ok_or(VaultError::AuthenticationFailed)?;
        let payload = SyncDeltaPayload {
            op_id: random_frame_id()?,
            sync_epoch: channel.sync_epoch,
            emitted_hlc: self.next_hlc_tick_scoped(None)?,
            records,
            files,
        };
        let frames = seal_delta_op(channel, &payload)?;
        let object_ids = frames.iter().map(|frame| frame.id).collect();
        Ok(Some(SyncDeltaExport {
            token: SyncCommitToken {
                frame_id: payload.op_id,
                object_ids,
                record_hlcs,
            },
            frames,
            blobs,
        }))
    }

    pub fn export_sync_checkpoint(
        &mut self,
        superseded_op_ids: &[[u8; 16]],
    ) -> Result<SyncCheckpointExport, VaultError> {
        self.export_sync_checkpoint_skipping_blobs(superseded_op_ids, &BTreeSet::new())
            .map(|(export, _)| export)
    }

    pub fn export_sync_checkpoint_skipping_blobs(
        &mut self,
        superseded_op_ids: &[[u8; 16]],
        existing_blobs: &BTreeSet<[u8; 16]>,
    ) -> Result<(SyncCheckpointExport, BTreeSet<[u8; 16]>), VaultError> {
        let state = self.sync_state()?;
        let (records, files, blobs, record_hlcs) =
            self.collect_export_records(None, true, Some(existing_blobs))?;
        let referenced_blob_ids = files
            .iter()
            .flat_map(|manifest| manifest.blob_ids.iter().copied())
            .collect();
        let channel = state
            .channel
            .as_ref()
            .ok_or(VaultError::AuthenticationFailed)?;
        let covered = records
            .iter()
            .map(|entry| entry.record.max_hlc())
            .chain(files.iter().map(|entry| entry.record.max_hlc()))
            .max()
            .unwrap_or_default()
            .max(state.last_checkpoint_hlc);
        let payload = SyncCheckpointPayload {
            checkpoint_id: random_frame_id()?,
            sync_epoch: channel.sync_epoch,
            covered_up_to_hlc: covered,
            superseded_op_ids: superseded_op_ids.to_vec(),
            records,
            files,
        };
        let frames = seal_checkpoint(channel, &payload)?;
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
            superseded_op_ids: superseded_op_ids.to_vec(),
        };
        Ok((export, referenced_blob_ids))
    }

    fn commit_exported_state(
        &mut self,
        token: &SyncCommitToken,
        superseded: &[[u8; 16]],
        checkpoint_hlc: Option<crate::sync::HlcTimestamp>,
    ) -> Result<(), VaultError> {
        let mut state = self.sync_state()?;
        for (id, hlc) in &token.record_hlcs {
            let unchanged = read_record_optional(&self.conn, &self.dek, id)?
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
        }
        prune_applied(&mut state);
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        store_sync_state(&transaction, &self.dek, state)?;
        transaction.commit()?;
        checkpoint(&self.conn)?;
        Ok(())
    }

    pub fn commit_sync_delta(&mut self, token: &SyncCommitToken) -> Result<(), VaultError> {
        self.commit_exported_state(token, &[], None)
    }

    pub fn commit_sync_checkpoint(
        &mut self,
        export: &SyncCheckpointExport,
    ) -> Result<(), VaultError> {
        self.commit_exported_state(
            &export.token,
            &export.superseded_op_ids,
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
            manifest.validate()?;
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
            let local_ready = read_record_optional(&self.conn, &self.dek, &manifest.file_id)?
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
                    if bytes.len().saturating_add(CAS_CHUNK_BYTES) < manifest.total_size as usize {
                        CAS_CHUNK_BYTES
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
        let (wire, pending, imported_files) =
            self.prepare_wire(channel, records, files, blob_frames)?;
        let mut personal_clock = self.clock.clone();
        let mut folder_clocks = self.folder_clocks.clone();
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
    ) -> Result<(), VaultError> {
        let mut state = self.sync_state()?;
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
        }
        if let Some(hlc) = checkpoint_hlc {
            state.last_checkpoint_hlc = state.last_checkpoint_hlc.max(hlc);
        }
        prune_applied(&mut state);
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        store_sync_state(&transaction, &self.dek, state)?;
        transaction.commit()?;
        checkpoint(&self.conn)?;
        Ok(())
    }

    pub fn merge_sync_frames(
        &mut self,
        frames: &[CloudSyncFrame],
        blob_frames: &BlobFrames,
    ) -> Result<CloudSyncMergeReport, VaultError> {
        let state = self.sync_state()?;
        let channel = state
            .channel
            .as_ref()
            .ok_or(VaultError::AuthenticationFailed)?;
        let unapplied = frames
            .iter()
            .filter(|frame| !state.applied_op_ids.contains(&frame.id))
            .cloned()
            .collect::<Vec<_>>();
        let mut checkpoints = Vec::new();
        let mut deltas = Vec::new();
        for object in open_personal_objects(channel, &unapplied)? {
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
        for (object_ids, mut payload) in checkpoints {
            let group_id = payload.checkpoint_id;
            let covered = payload.covered_up_to_hlc;
            let superseded = std::mem::take(&mut payload.superseded_op_ids);
            let records = std::mem::take(&mut payload.records);
            let files = std::mem::take(&mut payload.files);
            let (mut report, completed, pending) =
                self.merge_prepared_payload(channel, records, files, blob_frames)?;
            report.applied_frames = 1;
            self.record_pending_changes(
                &completed,
                pending,
                Some((group_id, object_ids)),
                Some(covered),
                &superseded,
            )?;
            accumulate(&mut total, report);
        }
        for (object_ids, mut payload) in deltas {
            let group_id = payload.op_id;
            let records = std::mem::take(&mut payload.records);
            let files = std::mem::take(&mut payload.files);
            let (mut report, completed, pending) =
                self.merge_prepared_payload(channel, records, files, blob_frames)?;
            report.applied_frames = 1;
            self.record_pending_changes(
                &completed,
                pending,
                Some((group_id, object_ids)),
                None,
                &[],
            )?;
            accumulate(&mut total, report);
        }
        if total.applied_frames == 0 {
            return self.retry_pending_files(blob_frames);
        }
        Ok(total)
    }

    pub fn retry_pending_files(
        &mut self,
        blob_frames: &BlobFrames,
    ) -> Result<CloudSyncMergeReport, VaultError> {
        let state = self.sync_state()?;
        if state.pending_file_manifests.is_empty() {
            return Ok(CloudSyncMergeReport::default());
        }
        let channel = state
            .channel
            .as_ref()
            .ok_or(VaultError::AuthenticationFailed)?;
        let files = state.pending_file_manifests.values().cloned().collect();
        let records = Vec::new();
        let (report, completed, pending) =
            self.merge_prepared_payload(channel, records, files, blob_frames)?;
        self.record_pending_changes(&completed, pending, None, None, &[])?;
        Ok(report)
    }

    pub fn pending_sync_capsule(&self) -> Result<Option<PendingSyncCapsule>, VaultError> {
        Ok(self.sync_state()?.pending_capsule.clone())
    }

    pub fn prepare_sync_capsule_compaction(&self) -> Result<PendingSyncCapsule, VaultError> {
        let state = self.sync_state()?;
        let channel = state
            .channel
            .as_ref()
            .ok_or(VaultError::AuthenticationFailed)?;
        if state.sealed_capsule_box.is_empty() {
            return Err(VaultError::AuthenticationFailed);
        }
        let sequence = state
            .capsule_seq
            .checked_add(1)
            .ok_or(VaultError::Crypto("sync capsule sequence exhausted"))?;
        let object_id = random_object_id()?;
        let frame = seal_capsule_object(
            &channel.sync_root_key,
            &state.sealed_capsule_box,
            sequence,
            &object_id,
        )?;
        Ok(PendingSyncCapsule {
            sequence,
            object_id,
            bytes: frame.bytes,
            sealed_capsule_box: state.sealed_capsule_box.clone(),
        })
    }

    pub fn commit_pending_sync_capsule(
        &mut self,
        committed: &PendingSyncCapsule,
    ) -> Result<(), VaultError> {
        let mut state = self.sync_state()?;
        if let Some(pending) = state.pending_capsule.as_ref()
            && (pending.sequence != committed.sequence
                || pending.object_id != committed.object_id
                || !bool::from(pending.bytes.as_slice().ct_eq(committed.bytes.as_slice()))
                || !bool::from(
                    pending
                        .sealed_capsule_box
                        .as_slice()
                        .ct_eq(committed.sealed_capsule_box.as_slice()),
                ))
        {
            return Err(VaultError::AuthenticationFailed);
        }
        if committed.sequence != state.capsule_seq.checked_add(1).unwrap_or(0)
            || committed.bytes.len() != crate::sync::SYNC_OBJECT_BYTES
        {
            return Err(VaultError::AuthenticationFailed);
        }
        state.capsule_seq = committed.sequence;
        state.capsule_object_id = committed.object_id;
        state.sealed_capsule_box = committed.sealed_capsule_box.clone();
        state.pending_capsule = None;
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        store_sync_state(&transaction, &self.dek, state)?;
        transaction.commit()?;
        checkpoint(&self.conn)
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

pub(super) fn new_recovery_capsule(
    vault: &Vault,
    state: &CloudSyncState,
    recovery_seed: &LockedKey,
    master_password: &SecretString,
    profile: BootstrapKdfProfile,
) -> Result<PendingSyncCapsule, VaultError> {
    new_capsule(vault, state, recovery_seed, master_password, profile)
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
) -> Result<Option<PendingSyncCapsule>, VaultError> {
    let Some(state) = load_sync_state(&vault.conn, &vault.dek)? else {
        return Ok(None);
    };
    if state.channel.is_none() {
        return Ok(None);
    }
    let recovery_seed = vault.recovery_seed()?;
    new_capsule(vault, &state, &recovery_seed, master_password, profile).map(Some)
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
        let initial_frame = vault.init_sync_with_profile(
            UnlockFactors {
                master_password: &master_password,
                keyfile_factor: &factor,
                hardware_provider: None,
                target_slot_id: Some(vault.unlocked_via_slot_id()),
            },
            BootstrapKdfProfile::Testing,
        )?;
        let recovery_seed = vault.recovery_seed()?;
        let sync_root = crate::sync::hkdf_sha384_32(
            recovery_seed.expose(),
            &[],
            b"coyote:v1:cnsa2:sync-root-key",
        )?;
        let initial = open_bootstrap_capsule(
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
        let opened = open_bootstrap_capsule(
            master_password.expose_secret().as_bytes(),
            &sync_root,
            &capsule,
        )
        .map_err(|_| VaultError::Crypto("bootstrap capsule open stage"))?;
        let mut identity = Zeroizing::new(opened.payload.hybrid_identity_seed);
        let identity = crate::memory::LockedHybridSeed::from_mut_array(&mut identity)?;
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
