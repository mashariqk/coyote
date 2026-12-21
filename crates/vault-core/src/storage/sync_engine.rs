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
    generate_uuid, local_file_blocks, read_header, read_record_optional, read_slots,
    refresh_slots_manifest, scan_items_filtered, try_unlock_slots, verify_slots_manifest,
};
use crate::{
    VaultError,
    crypto::KdfParams,
    envelope::RecordKind,
    files::MAX_FILE_BYTES,
    keyfile::{derive_keyfile_slices_factor, generate_keyfile_bytes},
    memory::LockedKey,
    pqc::derive_public_key_from_seed,
    sync::{
        BootstrapKdfProfile, BootstrapPayload, CAS_CHUNK_BYTES, CloudSyncFrame,
        CloudSyncMergeReport, CloudSyncState, FileSyncManifest, MAX_APPLIED_OP_IDS, SealedCasBlob,
        SyncChannelSecrets, SyncCheckpointExport, SyncCheckpointPayload, SyncCommitToken,
        SyncDeltaExport, SyncDeltaPayload, SyncRecord, SyncWirePayload, SyncedFilePayload,
        decode_sync_recovery_key, encode_sync_recovery_key, identity_recovery_seed,
        identity_seed_from_recovery, open_bootstrap_capsule_with_profile, open_cas_blob,
        open_checkpoint, open_delta_op, seal_bootstrap_capsule_with_profile, seal_cas_blob,
        seal_cas_chunks, seal_checkpoint, seal_delta_op, validate_and_observe_record_hlcs,
        verify_cas_file_hmac,
    },
};

const TOMBSTONE_RETENTION_SECS: i64 = 90 * 86_400;
const MIN_TEST_M_COST_KIB: u32 = crate::crypto::MIN_TEST_M_COST_KIB;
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
    let header = read_header(conn)?;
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
                .is_some_and(|channel| channel.sync_epoch == 0))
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
    let header = read_header(conn)?;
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
    Ok(*generate_uuid()?.as_bytes())
}

fn prune_applied(state: &mut CloudSyncState) {
    while state.applied_op_ids.len() > MAX_APPLIED_OP_IDS {
        let Some(first) = state.applied_op_ids.first().copied() else {
            break;
        };
        state.applied_op_ids.remove(&first);
    }
}

fn capsule_for_state(
    vault: &Vault,
    state: &CloudSyncState,
    master_password: &[u8],
    profile: BootstrapKdfProfile,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let channel = state
        .channel
        .as_ref()
        .ok_or(VaultError::Crypto("cloud sync has not been initialized"))?;
    let identity = identity_recovery_seed(&vault.hybrid_seed)?;
    let payload = BootstrapPayload {
        format_revision: 2,
        sync_epoch: channel.sync_epoch,
        channel_root_secret: *channel.channel_root_secret,
        epoch_key: *channel.epoch_key,
        hybrid_identity_seed: *identity,
        channel_created_at_unix: state.channel_created_at_unix,
        capsule_updated_at_unix: current_unix_time()?,
    };
    seal_bootstrap_capsule_with_profile(
        master_password,
        &channel.sync_recovery_key,
        &payload,
        profile,
    )
}

impl Vault {
    pub fn sync_status(&self) -> Result<(bool, bool), VaultError> {
        Ok(
            load_sync_state(&self.conn, &self.dek)?.map_or((false, false), |state| {
                (state.channel.is_some(), state.capsule_rekey_pending)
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
            .clone()
            .map(|channel| channel.blind_channel_id_hex())
            .ok_or(VaultError::Crypto("cloud sync has not been initialized"))
    }

    pub fn sync_capsule_file_id_hex(&self) -> Result<String, VaultError> {
        self.sync_state()?
            .channel
            .clone()
            .map(|channel| crate::sync::hex_lower(&channel.capsule_file_id()))
            .ok_or(VaultError::Crypto("cloud sync has not been initialized"))
    }

    pub fn sync_applied_op_ids(&self) -> Result<BTreeSet<[u8; 16]>, VaultError> {
        Ok(self.sync_state()?.applied_op_ids.clone())
    }

    pub fn sync_pending_blob_ids(&self) -> Result<BTreeSet<[u8; 32]>, VaultError> {
        let state = self.sync_state()?;
        let mut ids = BTreeSet::new();
        for manifest in state.pending_file_manifests.values() {
            ids.extend(manifest.blob_ids.iter().copied());
        }
        Ok(ids)
    }

    pub fn local_dek_fingerprint(&self) -> [u8; 48] {
        let mut hasher = Sha384::new();
        hasher.update(b"coyote.sync.local-dek-fingerprint.v1");
        hasher.update(self.dek.expose());
        let digest = hasher.finalize();
        let mut output = [0u8; 48];
        output.copy_from_slice(&digest);
        output
    }

    fn verify_human_password(
        &self,
        master_password: &[u8],
        keyfile_factor: Option<&LockedKey>,
    ) -> Result<(), VaultError> {
        let password = SecretString::from(
            std::str::from_utf8(master_password)
                .map_err(|_| VaultError::AuthenticationFailed)?
                .to_owned(),
        );
        if password.expose_secret().is_empty() {
            return Err(VaultError::AuthenticationFailed);
        }
        let header = read_header(&self.conn)?;
        let slots = read_slots(&self.conn)?;
        let manifest = verify_slots_manifest(&self.dek, &header, &slots)?;
        let mut candidates = slots
            .iter()
            .filter(|slot| {
                manifest
                    .slots
                    .iter()
                    .find(|metadata| metadata.slot_id == slot.slot_id)
                    .is_some_and(|metadata| !metadata.label.starts_with("biometric:"))
            })
            .collect::<Vec<_>>();
        candidates.sort_by_key(|slot| slot.slot_id != self.unlocked_via_slot_id);
        for slot in candidates {
            let factors = UnlockFactors {
                master_password: &password,
                keyfile_factor,
                hardware_provider: None,
                target_slot_id: Some(slot.slot_id),
            };
            if let Ok((_, dek)) = try_unlock_slots(
                std::slice::from_ref(slot),
                &header.identity_commitment(),
                &factors,
                None,
            ) && bool::from(dek.expose().ct_eq(self.dek.expose()))
            {
                return Ok(());
            }
        }
        Err(VaultError::AuthenticationFailed)
    }

    pub fn init_sync(&mut self, master_password: &[u8]) -> Result<(String, Vec<u8>), VaultError> {
        self.init_sync_with_profile(master_password, BootstrapKdfProfile::Production)
    }

    pub fn init_sync_with_profile(
        &mut self,
        master_password: &[u8],
        profile: BootstrapKdfProfile,
    ) -> Result<(String, Vec<u8>), VaultError> {
        self.init_sync_with_keyfile_and_profile(master_password, None, profile)
    }

    pub fn init_sync_with_keyfile_and_profile(
        &mut self,
        master_password: &[u8],
        keyfile_factor: Option<&LockedKey>,
        profile: BootstrapKdfProfile,
    ) -> Result<(String, Vec<u8>), VaultError> {
        self.verify_human_password(master_password, keyfile_factor)?;
        if let Some(state) = load_sync_state(&self.conn, &self.dek)?
            && let Some(channel) = &state.channel
        {
            let capsule = capsule_for_state(self, &state, master_password, profile)?;
            let recovery_key = encode_sync_recovery_key(&channel.sync_recovery_key);
            return Ok((recovery_key, capsule.to_vec()));
        }
        let mut state = CloudSyncState {
            channel: Some(SyncChannelSecrets::generate()?),
            dirty_record_ids: BTreeSet::new(),
            applied_op_ids: BTreeSet::new(),
            pending_file_manifests: BTreeMap::new(),
            capsule_rekey_pending: false,
            pending_capsule: None,
            last_checkpoint_hlc: crate::sync::HlcTimestamp::default(),
            channel_created_at_unix: current_unix_time()?,
        };
        let scanned = scan_items_filtered(&self.conn, &self.dek, None, true)?;
        for (id, _) in scanned.records {
            state.dirty_record_ids.insert(id);
        }
        let capsule = capsule_for_state(self, &state, master_password, profile)?;
        let recovery_key = encode_sync_recovery_key(
            &state
                .channel
                .as_ref()
                .ok_or(VaultError::AuthenticationFailed)?
                .sync_recovery_key,
        );
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        store_sync_state(&transaction, &self.dek, state)?;
        transaction.commit()?;
        checkpoint(&self.conn)?;
        Ok((recovery_key, capsule.to_vec()))
    }

    pub fn export_sync_recovery_key(
        &self,
        master_password: &[u8],
    ) -> Result<(String, u64), VaultError> {
        self.export_sync_recovery_key_with_keyfile(master_password, None)
    }

    pub fn export_sync_recovery_key_with_keyfile(
        &self,
        master_password: &[u8],
        keyfile_factor: Option<&LockedKey>,
    ) -> Result<(String, u64), VaultError> {
        self.verify_human_password(master_password, keyfile_factor)?;
        let state = self.sync_state()?;
        let channel = state
            .channel
            .as_ref()
            .ok_or(VaultError::Crypto("cloud sync has not been initialized"))?;
        Ok((
            encode_sync_recovery_key(&channel.sync_recovery_key),
            channel.sync_epoch,
        ))
    }

    pub fn create_from_bootstrap_capsule(
        vault_path: &Path,
        master_password: &[u8],
        recovery_key: &str,
        capsule: &[u8],
        kdf_params: KdfParams,
    ) -> Result<Vault, VaultError> {
        Self::create_from_bootstrap_capsule_with_profile(
            vault_path,
            master_password,
            recovery_key,
            capsule,
            kdf_params,
            BootstrapKdfProfile::Production,
        )
    }

    pub fn create_from_bootstrap_capsule_with_profile(
        vault_path: &Path,
        master_password: &[u8],
        recovery_key: &str,
        capsule: &[u8],
        kdf_params: KdfParams,
        profile: BootstrapKdfProfile,
    ) -> Result<Vault, VaultError> {
        let recovery = decode_sync_recovery_key(recovery_key)?;
        let payload =
            open_bootstrap_capsule_with_profile(master_password, &recovery, capsule, profile)?;
        if vault_path.symlink_metadata().is_ok() {
            return Err(VaultError::Crypto("vault path already exists"));
        }
        let keyfile_path = vault_path.with_extension("key");
        if keyfile_path.symlink_metadata().is_ok() {
            return Err(VaultError::Crypto("bootstrap keyfile path already exists"));
        }
        let keyfile_bytes = generate_keyfile_bytes()?;
        let keyfile = derive_keyfile_slices_factor(&[keyfile_bytes.as_bytes()])?;
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let write_result = options.open(&keyfile_path).and_then(|mut file| {
            std::io::Write::write_all(&mut file, keyfile_bytes.as_bytes())?;
            file.sync_all()
        });
        if let Err(error) = write_result {
            let _ = std::fs::remove_file(&keyfile_path);
            return Err(VaultError::Io(error));
        }
        let result = Self::initialize_from_bootstrap(
            vault_path,
            master_password,
            &recovery,
            &payload,
            kdf_params,
            Some(&keyfile),
        );
        if result.is_err() {
            let _ = std::fs::remove_file(&keyfile_path);
        }
        result
    }

    pub fn create_from_bootstrap_capsule_with_keyfile(
        vault_path: &Path,
        master_password: &[u8],
        recovery_key: &str,
        capsule: &[u8],
        kdf_params: KdfParams,
        profile: BootstrapKdfProfile,
        keyfile_factor: Option<&LockedKey>,
    ) -> Result<Vault, VaultError> {
        let recovery = decode_sync_recovery_key(recovery_key)?;
        let payload =
            open_bootstrap_capsule_with_profile(master_password, &recovery, capsule, profile)?;
        Self::initialize_from_bootstrap(
            vault_path,
            master_password,
            &recovery,
            &payload,
            kdf_params,
            keyfile_factor,
        )
    }

    fn initialize_from_bootstrap(
        vault_path: &Path,
        master_password: &[u8],
        recovery: &[u8; 32],
        payload: &BootstrapPayload,
        kdf_params: KdfParams,
        keyfile_factor: Option<&LockedKey>,
    ) -> Result<Vault, VaultError> {
        if vault_path.symlink_metadata().is_ok() {
            return Err(VaultError::Crypto("vault path already exists"));
        }
        let password_text =
            std::str::from_utf8(master_password).map_err(|_| VaultError::AuthenticationFailed)?;
        let password = SecretString::from(password_text.to_owned());
        let hybrid_seed = identity_seed_from_recovery(&payload.hybrid_identity_seed)?;
        let expected_public = derive_public_key_from_seed(&hybrid_seed);
        let state = CloudSyncState {
            channel: Some(SyncChannelSecrets {
                sync_recovery_key: Zeroizing::new(*recovery),
                channel_root_secret: Zeroizing::new(payload.channel_root_secret),
                sync_epoch: payload.sync_epoch,
                epoch_key: Zeroizing::new(payload.epoch_key),
            }),
            dirty_record_ids: BTreeSet::new(),
            applied_op_ids: BTreeSet::new(),
            pending_file_manifests: BTreeMap::new(),
            capsule_rekey_pending: false,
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
        existing_blobs: Option<&BTreeSet<[u8; 32]>>,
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
        let frame = seal_delta_op(channel, &payload)?;
        Ok(Some(SyncDeltaExport {
            token: SyncCommitToken {
                frame_id: payload.op_id,
                record_hlcs,
            },
            frame,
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
        existing_blobs: &BTreeSet<[u8; 32]>,
    ) -> Result<(SyncCheckpointExport, BTreeSet<[u8; 32]>), VaultError> {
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
        let frame = seal_checkpoint(channel, &payload)?;
        let export = SyncCheckpointExport {
            token: SyncCommitToken {
                frame_id: payload.checkpoint_id,
                record_hlcs,
            },
            covered_up_to_hlc: payload.covered_up_to_hlc,
            frame,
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
        blob_frames: &BTreeMap<[u8; 32], Zeroizing<Vec<u8>>>,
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
        blob_frames: &BTreeMap<[u8; 32], Zeroizing<Vec<u8>>>,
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
        applied: Option<[u8; 16]>,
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
        if let Some(id) = applied {
            state.applied_op_ids.insert(id);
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
        blob_frames: &BTreeMap<[u8; 32], Zeroizing<Vec<u8>>>,
    ) -> Result<CloudSyncMergeReport, VaultError> {
        let state = self.sync_state()?;
        let channel = state
            .channel
            .as_ref()
            .ok_or(VaultError::AuthenticationFailed)?;
        let mut checkpoints = Vec::new();
        let mut deltas = Vec::new();
        for frame in frames {
            if state.applied_op_ids.contains(&frame.id) {
                continue;
            }
            if let Ok(payload) = open_checkpoint(channel, &frame.id, &frame.bytes) {
                checkpoints.push((frame.id, payload));
            } else if let Ok(payload) = open_delta_op(channel, &frame.id, &frame.bytes) {
                deltas.push((frame.id, payload));
            } else {
                return Err(VaultError::AuthenticationFailed);
            }
        }
        checkpoints.sort_by_key(|(_, payload)| payload.covered_up_to_hlc);
        deltas.sort_by_key(|(_, payload)| payload.emitted_hlc);
        let mut total = CloudSyncMergeReport::default();
        for (id, mut payload) in checkpoints {
            let covered = payload.covered_up_to_hlc;
            let superseded = std::mem::take(&mut payload.superseded_op_ids);
            let records = std::mem::take(&mut payload.records);
            let files = std::mem::take(&mut payload.files);
            let (mut report, completed, pending) =
                self.merge_prepared_payload(channel, records, files, blob_frames)?;
            report.applied_frames = 1;
            self.record_pending_changes(&completed, pending, Some(id), Some(covered), &superseded)?;
            accumulate(&mut total, report);
        }
        for (id, mut payload) in deltas {
            let records = std::mem::take(&mut payload.records);
            let files = std::mem::take(&mut payload.files);
            let (mut report, completed, pending) =
                self.merge_prepared_payload(channel, records, files, blob_frames)?;
            report.applied_frames = 1;
            self.record_pending_changes(&completed, pending, Some(id), None, &[])?;
            accumulate(&mut total, report);
        }
        if total.applied_frames == 0 {
            return self.retry_pending_files(blob_frames);
        }
        Ok(total)
    }

    pub fn retry_pending_files(
        &mut self,
        blob_frames: &BTreeMap<[u8; 32], Zeroizing<Vec<u8>>>,
    ) -> Result<CloudSyncMergeReport, VaultError> {
        let state = self.sync_state()?;
        if state.pending_file_manifests.is_empty() {
            return Ok(CloudSyncMergeReport::default());
        }
        let channel = state
            .channel
            .as_ref()
            .ok_or(VaultError::AuthenticationFailed)?;
        let files = state
            .pending_file_manifests
            .values()
            .cloned()
            .collect::<Vec<_>>();
        let records = Vec::new();
        let (report, completed, pending) =
            self.merge_prepared_payload(channel, records, files, blob_frames)?;
        self.record_pending_changes(&completed, pending, None, None, &[])?;
        Ok(report)
    }

    pub fn rotate_sync_channel(
        &mut self,
        master_password: &[u8],
        profile: BootstrapKdfProfile,
    ) -> Result<(String, Vec<u8>), VaultError> {
        self.rotate_sync_channel_with_keyfile(master_password, None, profile)
    }

    pub fn rotate_sync_channel_with_keyfile(
        &mut self,
        master_password: &[u8],
        keyfile_factor: Option<&LockedKey>,
        profile: BootstrapKdfProfile,
    ) -> Result<(String, Vec<u8>), VaultError> {
        self.verify_human_password(master_password, keyfile_factor)?;
        let previous = self.sync_state()?;
        if !previous.pending_file_manifests.is_empty() {
            return Err(VaultError::Crypto(
                "finish pending attachment sync before rotating the channel",
            ));
        }
        let mut state = CloudSyncState {
            channel: Some(SyncChannelSecrets::generate()?),
            dirty_record_ids: BTreeSet::new(),
            applied_op_ids: BTreeSet::new(),
            pending_file_manifests: BTreeMap::new(),
            capsule_rekey_pending: false,
            pending_capsule: None,
            last_checkpoint_hlc: crate::sync::HlcTimestamp::default(),
            channel_created_at_unix: current_unix_time()?,
        };
        let scanned = scan_items_filtered(&self.conn, &self.dek, None, true)?;
        for (id, _) in scanned.records {
            state.dirty_record_ids.insert(id);
        }
        let capsule = capsule_for_state(self, &state, master_password, profile)?;
        let recovery = encode_sync_recovery_key(
            &state
                .channel
                .as_ref()
                .ok_or(VaultError::AuthenticationFailed)?
                .sync_recovery_key,
        );
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        store_sync_state(&transaction, &self.dek, state)?;
        transaction.commit()?;
        checkpoint(&self.conn)?;
        Ok((recovery, capsule.to_vec()))
    }

    pub fn pending_sync_capsule(&self) -> Result<Option<Zeroizing<Vec<u8>>>, VaultError> {
        Ok(self.sync_state()?.pending_capsule.clone())
    }

    pub fn set_sync_capsule_rekey_pending(&mut self, pending: bool) -> Result<(), VaultError> {
        let mut state = self.sync_state()?;
        state.capsule_rekey_pending = pending;
        if !pending {
            state.pending_capsule = None;
        }
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        store_sync_state(&transaction, &self.dek, state)?;
        transaction.commit()?;
        checkpoint(&self.conn)?;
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
    master_password: &[u8],
    profile: BootstrapKdfProfile,
) -> Result<Option<Zeroizing<Vec<u8>>>, VaultError> {
    let Some(state) = load_sync_state(&vault.conn, &vault.dek)? else {
        return Ok(None);
    };
    if state.channel.is_none() {
        return Ok(None);
    }
    capsule_for_state(vault, &state, master_password, profile).map(Some)
}
