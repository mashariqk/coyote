// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! `CYQ1` recovery-kit rotation, `SlotsManifest` verified accessors, security posture,
//! synced integration settings, and Trusted Contact Emergency Recovery persistence (`ADR-036`).
//!
//! Enforces `O(1)` `locator_key` pinning, `emergency_policy` / `guardian_pass` isolation, and cutover fast-skip.

use super::*;

impl Vault {
    /// Unwraps and returns the vault's 256-bit `recovery_seed` from `DEK`-authenticated
    /// `SlotsManifest` inside a page-isolated [`LockedKey`], zeroizing transient stack copies.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    ///
    /// # Returns
    /// Page-locked [`LockedKey`] holding the 32-byte `recovery_seed`, or [`VaultError`] if manifest
    /// authentication or page locking fails.
    pub fn recovery_seed(&self) -> Result<LockedKey, VaultError> {
        crate::failpoints::check(
            &self.db_path,
            crate::failpoints::CoreFailpoint::BeforeRecoverySeedUnwrap,
        )?;
        let mut seed = self.with_verified_manifest_and_secrets(|_manifest, seed, _channel| {
            Zeroizing::new(*seed)
        })?;
        LockedKey::from_mut_array(&mut seed)
    }

    /// Re-verifies an enrolled unlock slot against `current_slot_verification` before unwrapping and
    /// encoding the vault's 32-byte `recovery_seed` into an immutable 37-byte `CYQ1` [`RecoveryQrBundle`].
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    /// * `current_slot_verification` - Live step-up unlock factors verified against `vault_key_slots`.
    ///
    /// # Returns
    /// Encoded [`RecoveryQrBundle`] containing the `CYQ1` recovery code and QR representation, or
    /// [`VaultError::AuthenticationFailed`] if step-up verification fails.
    pub fn export_recovery_qr(
        &self,
        current_slot_verification: UnlockFactors<'_>,
    ) -> Result<RecoveryQrBundle, VaultError> {
        self.reverify_current_slot(current_slot_verification)?;
        let recovery_seed = self.recovery_seed()?;
        seal_recovery_seed(&recovery_seed)
    }

    /// Prepares a two-phase `CYQ1` Recovery Kit rotation purely in memory without modifying SQLite.
    ///
    /// Callers write and fsync the returned `capsule`, `checkpoint`, and quantized decoy chaff
    /// into `<data_dir>/<new_channel_id_hex>/` while leaving `<old_channel_id_hex>/` untouched,
    /// then call [`Self::commit_recovery_kit_rotation`].
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `current_slot_verification` - Human step-up unlock factors whose Master Password also binds the new Setup Capsule.
    /// * `profile` - Argon2id bootstrap KDF cost profile for sealing the new blind-pool Setup Capsule.
    ///
    /// # Returns
    /// Staged [`PreparedRecoveryKitRotation`] containing the new `CYQ1` kit, channel IDs, Setup
    /// Capsule frame, and full initial checkpoint export, or [`VaultError`] on auth or crypto failure.
    pub fn prepare_recovery_kit_rotation(
        &mut self,
        current_slot_verification: UnlockFactors<'_>,
        profile: crate::sync::BootstrapKdfProfile,
    ) -> Result<PreparedRecoveryKitRotation, VaultError> {
        self.prepare_recovery_kit_rotation_for_cutover(current_slot_verification, profile, None)
    }

    /// Prepares a two-phase `CYQ1` Recovery Kit rotation purely in memory without modifying SQLite,
    /// optionally validating `(recovered_relationship_id, recovered_policy_epoch)` during emergency
    /// recovery cutover so stale or cloud-withheld `0x02` policy deltas never resurrect revoked
    /// contacts or downgraded thresholds/cooldowns.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `current_slot_verification` - Human step-up unlock factors whose Master Password binds the new `0x01` Setup Capsule.
    /// * `profile` - Argon2id bootstrap KDF cost profile for sealing the new Setup Capsule.
    /// * `emergency_cutover_source` - Optional `(recovered_relationship_id, recovered_policy_epoch)` of the consumed `0x07` capsule.
    ///
    /// # Returns
    /// Staged [`PreparedRecoveryKitRotation`] containing the new `CYQ1` kit, channel IDs, `0x01`
    /// Setup Capsule, `0x03` initial checkpoint, and optional refreshed `0x07` Emergency Capsule.
    pub fn prepare_recovery_kit_rotation_for_cutover(
        &mut self,
        current_slot_verification: UnlockFactors<'_>,
        profile: crate::sync::BootstrapKdfProfile,
        emergency_cutover_source: Option<(Uuid, u64)>,
    ) -> Result<PreparedRecoveryKitRotation, VaultError> {
        let master_password = SecretString::from(
            current_slot_verification
                .master_password
                .expose_secret()
                .to_owned(),
        );
        self.reverify_current_slot(current_slot_verification)?;
        let header = read_header(&self.conn)?;
        let slots = read_slots(&self.conn)?;
        let manifest = verify_slots_manifest(&self.dek, &header, &slots)?;
        if !manifest.sync_state.pending_file_manifests.is_empty() {
            return Err(VaultError::Crypto(
                "cannot rotate recovery kit while synced file downloads are incomplete",
            ));
        }
        let old_channel_id_hex = manifest.sync_state.channel.blind_channel_id_hex()?;
        let recovery_seed = LockedKey::generate()?;
        let recovery_qr = seal_recovery_seed(&recovery_seed)?;
        let mut state = sync_engine::initial_sync_state(
            &recovery_seed,
            &self.hybrid_seed,
            &master_password,
            profile,
        )?;
        let new_channel_id_hex = state.channel.blind_channel_id_hex()?;
        state.local_chaff_ids = manifest.sync_state.local_chaff_ids.clone();
        state.ignored_shared_object_ids = manifest.sync_state.ignored_shared_object_ids.clone();
        state.dirty_shared_records = manifest.sync_state.dirty_shared_records.clone();
        state.full_shared_checkpoint_folders =
            manifest.sync_state.full_shared_checkpoint_folders.clone();
        let pending = state
            .pending_capsule
            .as_ref()
            .ok_or(VaultError::AuthenticationFailed)?;
        let capsule = crate::sync::CloudSyncFrame {
            id: pending.object_id,
            bytes: pending.bytes.clone(),
        };
        let (mut records, files, blobs, mut record_hlcs) = self
            .collect_export_records_for_channel(
                &state.channel,
                None,
                true,
                Some(&std::collections::BTreeSet::new()),
            )?;
        let mut emergency_capsule = None;
        let mut staged_emergency_policy_record = None;
        let existing_policy_row = read_record_optional(
            &self.conn,
            &self.subkeys.record_key,
            &EMERGENCY_POLICY_RECORD_ID,
        )?;
        let mut expected_emergency_policy_stamp = None;
        let validated_existing_policy = if let Some(ref row) = existing_policy_row {
            if row.kind != RecordKind::EmergencyPolicy {
                return Err(VaultError::AuthenticationFailed);
            }
            let pol = row
                .emergency_policy
                .as_ref()
                .ok_or(VaultError::AuthenticationFailed)?;
            pol.validate()?;
            expected_emergency_policy_stamp = Some((row.revision, row.max_hlc(), pol.policy_epoch));
            Some((row, pol))
        } else {
            None
        };

        let cutover_mismatch = emergency_cutover_source.and_then(|(rec_rel_id, rec_epoch)| {
            let matches_recovered = validated_existing_policy.is_some_and(|(_, pol)| {
                pol.active && pol.relationship_id == rec_rel_id && pol.policy_epoch >= rec_epoch
            });
            if matches_recovered {
                None
            } else {
                Some((rec_rel_id, rec_epoch))
            }
        });

        if let Some((rec_rel_id, rec_epoch)) = cutover_mismatch {
            // Hydrated delta stream lacked a current active policy matching the consumed `0x07`
            // capsule (e.g., disabled, reconfigured to a newer epoch whose `0x02` delta was withheld
            // or not yet synced, or mismatched relationship). Never resurrect stale/revoked contacts!
            let base_epoch =
                rec_epoch.max(validated_existing_policy.map_or(0, |(_, pol)| pol.policy_epoch));
            let next_epoch = base_epoch
                .checked_add(1)
                .ok_or(VaultError::Crypto("emergency policy epoch overflow"))?;
            let owner_name = validated_existing_policy
                .map(|(_, pol)| pol.owner_display_name.clone())
                .unwrap_or_default();
            let disabled_policy = EmergencyPolicyRecord {
                active: false,
                relationship_id: rec_rel_id,
                owner_display_name: owner_name,
                policy_epoch: next_epoch,
                threshold: crate::emergency::DEFAULT_EMERGENCY_THRESHOLD,
                cooldown_hours: crate::emergency::DEFAULT_COOLDOWN_HOURS,
                verification_question: None,
                locator_key: Zeroizing::new([0u8; 32]),
                capsule_object_id: [0u8; 16],
                guardians: Vec::new(),
            };
            disabled_policy.validate()?;
            let mut staged_clock = self.clock.borrow().clone();
            if let Some((row, _)) = validated_existing_policy {
                staged_clock.observe_local(&row.max_hlc());
            }
            let tick = staged_clock.tick(current_wall_ms()?)?;
            let (next_rev, updated_at) = match validated_existing_policy {
                Some((row, _)) => (
                    row.revision
                        .checked_add(1)
                        .ok_or(VaultError::Crypto("emergency policy revision overflow"))?,
                    state.channel_created_at_unix.max(row.updated_at_unix),
                ),
                None => (1, state.channel_created_at_unix),
            };
            let disabled_row = VaultRecord {
                kind: RecordKind::EmergencyPolicy,
                revision: next_rev,
                title: String::new(),
                username: String::new(),
                password: String::new(),
                item_type: ItemType::Login,
                totp: None,
                details: None,
                custom_fields: Vec::new(),
                password_history: Vec::new(),
                history_cleared_hlc: HlcTimestamp::default(),
                url: None,
                notes: None,
                updated_at_unix: updated_at,
                folder_id: None,
                favorite: false,
                personal_folder_id: None,
                tags: Vec::new(),
                trashed_at_unix: None,
                require_step_up: false,
                hlc: tick,
                clocks: None,
                shared_folder: None,
                file: None,
                integration_settings: None,
                emergency_policy: Some(disabled_policy),
                guardian_pass: None,
                passkey: None,
            };
            record_hlcs.insert(EMERGENCY_POLICY_RECORD_ID, disabled_row.max_hlc());
            if let Some(slot) = records
                .iter_mut()
                .find(|entry| entry.id == EMERGENCY_POLICY_RECORD_ID)
            {
                slot.record = disabled_row.clone();
            } else {
                records.push(crate::sync::SyncRecord {
                    id: EMERGENCY_POLICY_RECORD_ID,
                    record: disabled_row.clone(),
                });
            }
            state.emergency_recovery = None;
            staged_emergency_policy_record = Some(disabled_row);
        } else if let Some((existing_policy_row, existing_policy)) = validated_existing_policy
            && existing_policy.active
        {
            let guardian_pks = existing_policy.validated_guardian_public_keys()?;
            if guardian_pks.iter().any(|pk| pk == self.public_key()) {
                return Err(VaultError::Crypto(
                    "emergency policy cannot include owner public key as guardian",
                ));
            }
            let mut next_epoch = existing_policy
                .policy_epoch
                .checked_add(1)
                .ok_or(VaultError::Crypto("emergency policy epoch overflow"))?;
            if let Some((_, rec_epoch)) = emergency_cutover_source {
                let min_next = rec_epoch
                    .checked_add(1)
                    .ok_or(VaultError::Crypto("emergency policy epoch overflow"))?;
                next_epoch = next_epoch.max(min_next);
            }
            let new_bootstrap = crate::sync::BootstrapPayload {
                format_revision: 1,
                object_bytes: state.channel.object_bytes,
                sync_epoch: state.channel.sync_epoch,
                channel_root_secret: *state.channel.channel_root_secret,
                epoch_key: *state.channel.epoch_key,
                recovery_seed: *recovery_seed.expose(),
                hybrid_identity_seed: *self.hybrid_seed.expose(),
                channel_created_at_unix: state.channel_created_at_unix,
                capsule_updated_at_unix: state.channel_created_at_unix,
            };
            let emg_body = build_emergency_capsule_body(
                existing_policy.relationship_id,
                next_epoch,
                existing_policy.threshold,
                existing_policy.cooldown_hours,
                &guardian_pks,
                &new_bootstrap,
            )?;
            let emg_object_id = crate::sync::random_object_id()?;
            let emg_frame = seal_emergency_capsule_object(
                &existing_policy.locator_key,
                &emg_body,
                &emg_object_id,
            )?;
            let total_guardians = u8::try_from(guardian_pks.len())
                .map_err(|_| VaultError::Crypto("invalid guardian count"))?;
            let mut updated_policy = existing_policy.clone();
            updated_policy.policy_epoch = next_epoch;
            updated_policy.capsule_object_id = emg_object_id;
            updated_policy.validate()?;
            let mut staged_clock = self.clock.borrow().clone();
            staged_clock.observe_local(&existing_policy_row.max_hlc());
            let tick = staged_clock.tick(current_wall_ms()?)?;
            let next_rev = existing_policy_row
                .revision
                .checked_add(1)
                .ok_or(VaultError::Crypto("emergency policy revision overflow"))?;
            let updated_row = VaultRecord {
                kind: RecordKind::EmergencyPolicy,
                revision: next_rev,
                title: String::new(),
                username: String::new(),
                password: String::new(),
                item_type: ItemType::Login,
                totp: None,
                details: None,
                custom_fields: Vec::new(),
                password_history: Vec::new(),
                history_cleared_hlc: HlcTimestamp::default(),
                url: None,
                notes: None,
                updated_at_unix: state
                    .channel_created_at_unix
                    .max(existing_policy_row.updated_at_unix),
                folder_id: None,
                favorite: false,
                personal_folder_id: None,
                tags: Vec::new(),
                trashed_at_unix: None,
                require_step_up: false,
                hlc: tick,
                clocks: None,
                shared_folder: None,
                file: None,
                integration_settings: None,
                emergency_policy: Some(updated_policy.clone()),
                guardian_pass: None,
                passkey: None,
            };
            record_hlcs.insert(EMERGENCY_POLICY_RECORD_ID, updated_row.max_hlc());
            if let Some(slot) = records
                .iter_mut()
                .find(|entry| entry.id == EMERGENCY_POLICY_RECORD_ID)
            {
                slot.record = updated_row.clone();
            } else {
                records.push(crate::sync::SyncRecord {
                    id: EMERGENCY_POLICY_RECORD_ID,
                    record: updated_row.clone(),
                });
            }
            state.ignored_object_ids.insert(emg_object_id);
            state.emergency_recovery = Some(crate::sync::CloudEmergencyState {
                relationship_id: updated_policy.relationship_id,
                policy_epoch: next_epoch,
                threshold: updated_policy.threshold,
                total_guardians,
                cooldown_hours: updated_policy.cooldown_hours,
                locator_key: updated_policy.locator_key.clone(),
                capsule_object_id: emg_object_id,
                pending_emergency_capsule: None,
            });
            emergency_capsule = Some(emg_frame);
            staged_emergency_policy_record = Some(updated_row);
        }
        for file_manifest in &files {
            state
                .file_cas_blobs
                .insert(file_manifest.file_id, file_manifest.blob_ids.clone());
        }
        let covered = records
            .iter()
            .map(|entry| entry.record.max_hlc())
            .chain(files.iter().map(|entry| entry.record.max_hlc()))
            .max()
            .unwrap_or_default()
            .max(manifest.sync_state.last_checkpoint_hlc);
        let checkpoint_id = crate::sync::random_object_id()?;
        let payload = crate::sync::SyncCheckpointPayload {
            checkpoint_id,
            sync_epoch: state.channel.sync_epoch,
            covered_up_to_hlc: covered,
            superseded_group_ids: Vec::new(),
            device_metadata: SyncDeviceMetadata::default(),
            notices: Vec::new(),
            records,
            files,
        };
        let frames = crate::sync::seal_checkpoint_owned(&state.channel, payload)?;
        let object_ids: Vec<[u8; 16]> = frames.iter().map(|frame| frame.id).collect();
        state.applied_op_ids.insert(checkpoint_id);
        state.applied_op_ids.extend(object_ids.iter().copied());
        state.last_checkpoint_hlc = covered;
        state.dirty_record_ids.clear();
        state.applied_delta_groups = 0;
        if old_channel_id_hex != new_channel_id_hex {
            state.pending_recovery_rotation = Some(crate::sync::PendingRecoveryRotation {
                previous_channel_id: old_channel_id_hex.clone(),
                new_channel_id: new_channel_id_hex.clone(),
                rotated_at_unix: state.channel_created_at_unix,
                acknowledged: false,
            });
        }
        let checkpoint = crate::sync::SyncCheckpointExport {
            token: crate::sync::SyncCommitToken {
                frame_id: checkpoint_id,
                object_ids,
                record_hlcs,
            },
            covered_up_to_hlc: covered,
            frames,
            blobs,
            superseded_group_ids: Vec::new(),
        };
        let channel_secrets = state.channel.clone();
        Ok(PreparedRecoveryKitRotation {
            recovery_qr,
            old_channel_id_hex,
            new_channel_id_hex,
            capsule,
            checkpoint,
            emergency_capsule,
            channel_secrets,
            recovery_seed,
            staged_sync_state: state,
            staged_emergency_policy_record,
            expected_emergency_policy_stamp,
        })
    }

    /// Atomically commits a published [`PreparedRecoveryKitRotation`] into `SlotsManifest` under
    /// `BEGIN IMMEDIATE` once the new blind-pool channel is complete and fsynced on disk, then
    /// unconditionally flushes `PRAGMA wal_checkpoint(TRUNCATE)`.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `prepared` - In-memory rotation bundle returned by [`Self::prepare_recovery_kit_rotation`].
    /// * `published_new_chaff_ids` - Object IDs of decoy `.bin` chaff files written into `<data_dir>/<new_channel_id_hex>/`.
    ///
    /// # Returns
    /// Committed [`RecoveryQrBundle`] for user display/acknowledgment, or [`VaultError`] if the
    /// active blind channel changed concurrently or SQLite commit fails.
    pub fn commit_recovery_kit_rotation(
        &mut self,
        mut prepared: PreparedRecoveryKitRotation,
        published_new_chaff_ids: &[[u8; 16]],
    ) -> Result<RecoveryQrBundle, VaultError> {
        prepared.staged_sync_state.pending_capsule = None;
        let recovery_qr = prepared.recovery_qr;
        let old_channel_id_hex = prepared.old_channel_id_hex;
        let new_channel_id_hex = prepared.new_channel_id_hex;
        let recovery_seed = prepared.recovery_seed;
        let exported_hlcs = std::mem::take(&mut prepared.checkpoint.token.record_hlcs);
        let mut staged_sync_state = prepared.staged_sync_state;
        let staged_emergency_policy_record = prepared.staged_emergency_policy_record;
        let expected_emergency_policy_stamp = prepared.expected_emergency_policy_stamp;
        let staged_policy_hlc = staged_emergency_policy_record
            .as_ref()
            .map(VaultRecord::max_hlc);
        if !published_new_chaff_ids.is_empty() {
            let entry = staged_sync_state
                .local_chaff_ids
                .entry(new_channel_id_hex.clone())
                .or_default();
            for id in published_new_chaff_ids {
                if !staged_sync_state.applied_op_ids.contains(id) {
                    staged_sync_state.ignored_object_ids.insert(*id);
                }
                if entry.len() < 512 {
                    entry.insert(*id);
                }
            }
        }
        self.ensure_blocks_verified_if_needed()?;
        let mutation_probe = self.take_mutation_cache_probe_without_epoch();
        let keys = VaultKeyRing {
            dek: &self.dek,
            subkeys: &self.subkeys,
        };
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (header, slots, mut manifest, mut next_index) = load_cached_transaction_state(
            &transaction,
            &self.dek,
            &self.runtime_index,
            mutation_probe,
        )?;
        if manifest.sync_state.channel.blind_channel_id_hex()? != old_channel_id_hex {
            return Err(VaultError::Crypto(
                "sync channel changed concurrently during recovery kit rotation",
            ));
        }
        let live_existing_policy_row =
            read_record_optional(&transaction, keys.record(), &EMERGENCY_POLICY_RECORD_ID)?;
        let live_policy_stamp = match &live_existing_policy_row {
            Some(row) => {
                if row.kind != RecordKind::EmergencyPolicy {
                    return Err(VaultError::AuthenticationFailed);
                }
                let pol = row
                    .emergency_policy
                    .as_ref()
                    .ok_or(VaultError::AuthenticationFailed)?;
                Some((row.revision, row.max_hlc(), pol.policy_epoch))
            }
            None => None,
        };
        if live_policy_stamp != expected_emergency_policy_stamp {
            return Err(VaultError::Crypto(
                "emergency policy changed concurrently during recovery kit rotation",
            ));
        }
        staged_sync_state
            .file_cas_blobs
            .retain(|fid, _| manifest.sync_state.file_cas_blobs.contains_key(fid));
        for dirty_id in &manifest.sync_state.dirty_record_ids {
            if let Some(live_rec) = read_record_optional(&transaction, keys.record(), dirty_id)?
                && exported_hlcs.get(dirty_id) != Some(&live_rec.max_hlc())
            {
                staged_sync_state.dirty_record_ids.insert(*dirty_id);
                if live_rec.kind == RecordKind::File
                    && let Some(meta) = live_rec.file.as_ref()
                    && meta.local_storage.is_some()
                {
                    let raw_bytes =
                        local_file_blocks(&transaction, keys.attachment(), dirty_id, meta)?;
                    let cas_ids = sync_engine::cas_blob_ids_for_bytes(
                        &staged_sync_state.channel,
                        &raw_bytes,
                    )?;
                    staged_sync_state.file_cas_blobs.insert(*dirty_id, cas_ids);
                } else {
                    staged_sync_state.file_cas_blobs.remove(dirty_id);
                }
            }
        }
        staged_sync_state.dirty_shared_records = manifest.sync_state.dirty_shared_records.clone();
        staged_sync_state.full_shared_checkpoint_folders =
            manifest.sync_state.full_shared_checkpoint_folders.clone();
        staged_sync_state.ignored_shared_object_ids =
            manifest.sync_state.ignored_shared_object_ids.clone();
        for (ch_hex, ids) in &manifest.sync_state.local_chaff_ids {
            if staged_sync_state.local_chaff_ids.len() >= 256
                && !staged_sync_state.local_chaff_ids.contains_key(ch_hex)
            {
                continue;
            }
            let target = staged_sync_state
                .local_chaff_ids
                .entry(ch_hex.clone())
                .or_default();
            for id in ids {
                if target.len() < 512 {
                    target.insert(*id);
                }
            }
        }
        while staged_sync_state.local_chaff_ids.len() > 256 {
            let Some(oldest) = staged_sync_state
                .local_chaff_ids
                .keys()
                .find(|key| {
                    key.as_str() != new_channel_id_hex.as_str()
                        && key.as_str() != old_channel_id_hex.as_str()
                })
                .cloned()
            else {
                break;
            };
            staged_sync_state.local_chaff_ids.remove(&oldest);
        }
        if let Some(policy_record) = staged_emergency_policy_record.as_ref() {
            if live_existing_policy_row.is_some() {
                remove_random_chaff(&transaction, &mut next_index.chaff_entries, 2)?;
                let existing_chaff_count = next_index.chaff_entries.len();
                insert_fresh_chaff(&transaction, keys, &mut next_index.chaff_entries, 2)?;
                write_record_row(
                    &transaction,
                    keys,
                    &EMERGENCY_POLICY_RECORD_ID,
                    policy_record,
                    true,
                )?;
                next_index.apply_record_transition(
                    EMERGENCY_POLICY_RECORD_ID,
                    live_existing_policy_row.as_ref(),
                    Some(policy_record),
                )?;
                churn_existing_chaff(
                    &transaction,
                    keys,
                    &mut next_index.chaff_entries,
                    existing_chaff_count,
                    1,
                )?;
            } else {
                let need_expand = next_index.chaff_entries.len() <= MIN_CHAFF_RESERVE;
                remove_random_chaff(&transaction, &mut next_index.chaff_entries, 2)?;
                let existing_chaff_count = next_index.chaff_entries.len();
                if need_expand {
                    insert_fresh_chaff(
                        &transaction,
                        keys,
                        &mut next_index.chaff_entries,
                        CHAFF_BUCKET_QUANTUM,
                    )?;
                }
                write_record_row(
                    &transaction,
                    keys,
                    &EMERGENCY_POLICY_RECORD_ID,
                    policy_record,
                    false,
                )?;
                next_index.apply_record_transition(
                    EMERGENCY_POLICY_RECORD_ID,
                    None,
                    Some(policy_record),
                )?;
                insert_fresh_chaff(&transaction, keys, &mut next_index.chaff_entries, 1)?;
                churn_existing_chaff(
                    &transaction,
                    keys,
                    &mut next_index.chaff_entries,
                    existing_chaff_count,
                    2,
                )?;
            }
            staged_sync_state
                .dirty_record_ids
                .remove(&EMERGENCY_POLICY_RECORD_ID);
        }
        manifest.recovery_seed = *recovery_seed.expose();
        *manifest.sync_state = staged_sync_state;
        let stamp = commit_transaction_manifest_stamped(
            &transaction,
            &self.dek,
            (&header, &slots),
            &mut manifest,
            &next_index,
            (&[], &[]),
        )?;
        let tx_dv = commit_tx_with_dv(transaction, &self.db_path)?;
        self.finish_local_mutation_with_manifest_scoped(next_index, stamp, manifest, tx_dv, false)?;
        if let Some(policy_hlc) = staged_policy_hlc {
            self.clock.borrow_mut().observe_local(&policy_hlc);
        }
        self.flush_deferred_wal_checkpoint();
        Ok(recovery_qr)
    }

    /// Returns any committed recovery-kit rotation awaiting acknowledgment and old-channel purge,
    /// allowing recovery of the new `CYQ1` kit after an interrupted IPC response or crash.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    ///
    /// # Returns
    /// `Ok(Some((PendingRecoveryRotation, RecoveryQrBundle)))` when a rotation is pending, or
    /// `Ok(None)` when no recovery-kit rotation is in flight.
    pub fn pending_recovery_rotation(
        &self,
    ) -> Result<Option<(crate::sync::PendingRecoveryRotation, RecoveryQrBundle)>, VaultError> {
        let snapshot = self.with_verified_manifest_and_secrets(|manifest, seed, _channel| {
            manifest
                .sync_state
                .pending_recovery_rotation
                .clone()
                .map(|pending| (pending, Zeroizing::new(*seed)))
        })?;
        let Some((pending, mut seed)) = snapshot else {
            return Ok(None);
        };
        let locked_seed = LockedKey::from_mut_array(&mut seed)?;
        let qr = seal_recovery_seed(&locked_seed)?;
        Ok(Some((pending, qr)))
    }

    /// Marks a committed recovery-kit rotation as acknowledged by the client so background sync
    /// can retry purging `<previous_channel_id>/` if immediate directory removal failed, without
    /// clearing `pending_recovery_rotation` until `purge_channel` actually succeeds.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    ///
    /// # Returns
    /// `Ok(Some(PendingRecoveryRotation))` with `acknowledged = true` when a pending rotation
    /// exists, `Ok(None)` otherwise, or [`VaultError`] on manifest verification or commit failure.
    pub fn acknowledge_pending_recovery_rotation(
        &mut self,
    ) -> Result<Option<crate::sync::PendingRecoveryRotation>, VaultError> {
        self.mutate_slots_manifest_conditional(|_tx, _keys, manifest| {
            let Some(mut pending) = manifest.sync_state.pending_recovery_rotation.clone() else {
                return Ok((false, None));
            };
            if !pending.acknowledged {
                pending.acknowledged = true;
                manifest.sync_state.pending_recovery_rotation = Some(pending.clone());
                return Ok((true, Some(pending)));
            }
            Ok((false, Some(pending)))
        })
    }

    /// Finalizes a two-phase recovery-kit rotation after the user acknowledges the new `CYQ1` kit
    /// and the superseded channel directory has been purged, removing stale `local_chaff_ids`
    /// entries inside `BEGIN IMMEDIATE`.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `purged_old_channel_hex` - Optional hex blind-channel ID whose local chaff tracking set should also be pruned.
    ///
    /// # Returns
    /// `Ok(())` once `pending_recovery_rotation` and old-channel chaff IDs are cleared from
    /// `SlotsManifest`, or [`VaultError`] on SQLite/manifest failure.
    pub fn clear_pending_recovery_rotation(
        &mut self,
        purged_old_channel_hex: Option<&str>,
    ) -> Result<(), VaultError> {
        self.mutate_slots_manifest_conditional(|_tx, _keys, manifest| {
            let mut changed = false;
            if let Some(old_hex) = purged_old_channel_hex
                && manifest
                    .sync_state
                    .local_chaff_ids
                    .remove(old_hex)
                    .is_some()
            {
                changed = true;
            }
            if let Some(pending) = manifest.sync_state.pending_recovery_rotation.take() {
                let _ = manifest
                    .sync_state
                    .local_chaff_ids
                    .remove(&pending.previous_channel_id);
                changed = true;
            }
            Ok((changed, ()))
        })
    }
}

impl Vault {
    /// Borrows the verified [`SlotsManifest`] in `O(1)` from `self.manifest_cache` when SQLite's
    /// `PRAGMA data_version` and header `(salt, nonce, slots_sha384)` match, or decrypts and
    /// populates `self.manifest_cache` on cold/external-write misses.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    /// * `f` - Closure projecting non-secret or cloned fields from the verified [`SlotsManifest`].
    ///
    /// # Returns
    /// Projected value `R`, or [`VaultError::AuthenticationFailed`] if `SlotsManifest` verification fails.
    pub(super) fn with_verified_manifest<R>(
        &self,
        f: impl FnOnce(&SlotsManifest) -> R,
    ) -> Result<R, VaultError> {
        self.with_verified_manifest_and_secrets(|manifest, _seed, _channel| f(manifest))
    }

    /// Borrows the verified [`SlotsManifest`] alongside transient stack-reconstructed
    /// `(recovery_seed, SyncChannelSecrets)` from `CachedManifestState`'s page-locked
    /// `LockedBuffer<128>`, reading `0` SQLite overflow BLOB pages on warm hits and keeping root
    /// secrets out of swappable heap memory.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    /// * `f` - Non-reentrant projection closure receiving `(&SlotsManifest, &[u8; 32], &SyncChannelSecrets)`.
    ///
    /// # Returns
    /// Output `R` returned by `f`, or [`VaultError::AuthenticationFailed`] on header/manifest tampering.
    pub(super) fn with_verified_manifest_and_secrets<R>(
        &self,
        f: impl FnOnce(&SlotsManifest, &[u8; 32], &crate::sync::SyncChannelSecrets) -> R,
    ) -> Result<R, VaultError> {
        self.with_verified_manifest_and_slots(
            |manifest, seed, channel, _emg_loc, _commitment, _slots| f(manifest, seed, channel),
        )
    }

    /// Borrows the verified [`SlotsManifest`] alongside transient stack-reconstructed
    /// `(recovery_seed, SyncChannelSecrets, Option<emergency_locator_key>)` from
    /// `CachedManifestState`'s page-locked `LockedBuffer<160>`.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    /// * `f` - Non-reentrant projection closure receiving `(&SlotsManifest, &[u8; 32], &SyncChannelSecrets, Option<&[u8; 32]>)`.
    ///
    /// # Returns
    /// Output `R` returned by `f`, or [`VaultError::AuthenticationFailed`] on header/manifest tampering.
    pub(super) fn with_verified_manifest_and_emergency_secret<R>(
        &self,
        f: impl FnOnce(
            &SlotsManifest,
            &[u8; 32],
            &crate::sync::SyncChannelSecrets,
            Option<&[u8; 32]>,
        ) -> R,
    ) -> Result<R, VaultError> {
        self.with_verified_manifest_and_slots(
            |manifest, seed, channel, emg_loc, _commitment, _slots| {
                f(manifest, seed, channel, emg_loc)
            },
        )
    }

    /// Borrows the verified [`SlotsManifest`], transient stack-reconstructed root secrets, and the
    /// exact verified `(identity_commitment, &[KeySlot])` snapshot whose `slots_sha384` matched
    /// `CachedManifestState` (or `verify_slots_manifest`), reading `0` SQLite overflow BLOB pages
    /// on warm hits and eliminating any autocommit TOCTOU between manifest and slot-stamp reads.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    /// * `f` - Non-reentrant projection closure receiving `(&SlotsManifest, &[u8; 32], &SyncChannelSecrets, Option<&[u8; 32]>, [u8; 48], &[KeySlot])`.
    ///
    /// # Returns
    /// Output `R` returned by `f`, or [`VaultError::AuthenticationFailed`] on header/manifest tampering.
    pub(super) fn with_verified_manifest_and_slots<R>(
        &self,
        f: impl FnOnce(
            &SlotsManifest,
            &[u8; 32],
            &crate::sync::SyncChannelSecrets,
            Option<&[u8; 32]>,
            [u8; 48],
            &[KeySlot],
        ) -> R,
    ) -> Result<R, VaultError> {
        let current_dv = sqlite_data_version(&self.conn)?;
        let stamps = read_verified_header_manifest_stamps(&self.conn, &self.identity_commitment)?;
        let slots = read_slots(&self.conn)?;
        let slots_hash = slots_sha384(&slots);
        {
            let guard = self.manifest_cache.borrow();
            if let Some(cached) = guard.as_ref()
                && cached.data_version == current_dv
                && bool::from(cached.identity_commitment.ct_eq(&self.identity_commitment))
                && cached.manifest_salt == stamps.slots_manifest_salt
                && cached.manifest_nonce == stamps.slots_manifest_nonce
                && cached.slots_hash == slots_hash
            {
                let (seed, channel) = cached.root_secrets();
                let emg_loc = cached.emergency_locator_key();
                return Ok(f(
                    &cached.scrubbed_manifest,
                    &seed,
                    &channel,
                    emg_loc.as_deref(),
                    self.identity_commitment,
                    &slots,
                ));
            }
        }
        let header = read_header(&self.conn)?;
        let header_commitment = header.identity_commitment();
        if !bool::from(header_commitment.ct_eq(&self.identity_commitment)) {
            return Err(VaultError::AuthenticationFailed);
        }
        let manifest = verify_slots_manifest(&self.dek, &header, &slots)?;
        *self.manifest_cache.borrow_mut() = None;
        let cached = CachedManifestState::new(
            current_dv,
            header_commitment,
            header.slots_manifest.salt,
            header.slots_manifest.nonce,
            slots_hash,
            manifest,
        )?;
        let (seed, channel) = cached.root_secrets();
        let emg_loc = cached.emergency_locator_key();
        let out = f(
            &cached.scrubbed_manifest,
            &seed,
            &channel,
            emg_loc.as_deref(),
            header_commitment,
            &slots,
        );
        *self.manifest_cache.borrow_mut() = Some(cached);
        Ok(out)
    }

    /// Reads `(is_empty, last_breach_audit_at_unix, breach_cache_mutation_epoch)` from the verified
    /// `SlotsManifest` in `O(1)` without cloning `PersistedBreachEntry` vectors or decrypting `vault_items`.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    ///
    /// # Returns
    /// Tuple `(breach_cache_is_empty, last_breach_audit_at_unix, breach_cache_mutation_epoch)`, or
    /// [`VaultError::AuthenticationFailed`] if `SlotsManifest` fails verification.
    pub fn breach_cache_meta(&self) -> Result<(bool, Option<i64>, u64), VaultError> {
        let epoch = self.breach_cache_mutation_epoch.get();
        self.with_verified_manifest(|manifest| {
            (
                manifest.security_state.breach_cache.is_empty(),
                manifest.security_state.last_breach_audit_at_unix,
                epoch,
            )
        })
    }

    /// Checks in `O(1)` whether `SlotsManifest.sync_state` has unpushed personal or shared-folder
    /// dirty records, full shared-folder checkpoints, or an uncommitted `pending_capsule` awaiting
    /// blind-pool publication.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    ///
    /// # Returns
    /// `Ok(true)` when outbound personal or shared-folder sync work is pending in SQLite,
    /// `Ok(false)` when clean, or [`VaultError`] if `SlotsManifest` verification fails.
    pub fn has_pending_outbound_sync(&self) -> Result<bool, VaultError> {
        self.with_verified_manifest(|manifest| {
            !manifest.sync_state.dirty_record_ids.is_empty()
                || manifest.sync_state.pending_capsule.is_some()
                || manifest
                    .sync_state
                    .emergency_recovery
                    .as_ref()
                    .is_some_and(|emg| emg.pending_emergency_capsule.is_some())
                || !manifest.sync_state.retired_emergency_capsule_ids.is_empty()
                || !manifest.sync_state.dirty_shared_records.is_empty()
                || !manifest
                    .sync_state
                    .full_shared_checkpoint_folders
                    .is_empty()
        })
    }

    /// Snapshots all pending shared-folder outbound push work (`0x05` delta sets and `0x06` full
    /// checkpoint markers) persisted inside `DEK`-encrypted `CloudSyncState` in `O(|dirty_folders|)`.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    ///
    /// # Returns
    /// Ordered `Vec<PendingSharedFolderPush>` covering every shared folder with pending outbound sync
    /// work, or [`VaultError`] if `SlotsManifest` verification fails.
    pub fn pending_shared_folder_pushes(
        &self,
    ) -> Result<Vec<crate::sync::PendingSharedFolderPush>, VaultError> {
        self.with_verified_manifest(|manifest| {
            let mut folder_ids = std::collections::BTreeSet::new();
            folder_ids.extend(manifest.sync_state.dirty_shared_records.keys().copied());
            folder_ids.extend(
                manifest
                    .sync_state
                    .full_shared_checkpoint_folders
                    .iter()
                    .copied(),
            );
            let mut out = Vec::with_capacity(folder_ids.len());
            for folder_id in folder_ids {
                let full_checkpoint = manifest
                    .sync_state
                    .full_shared_checkpoint_folders
                    .contains(&folder_id);
                let dirty_record_ids = manifest
                    .sync_state
                    .dirty_shared_records
                    .get(&folder_id)
                    .cloned()
                    .unwrap_or_default();
                if full_checkpoint || !dirty_record_ids.is_empty() {
                    out.push(crate::sync::PendingSharedFolderPush {
                        folder_id,
                        full_checkpoint,
                        dirty_record_ids,
                    });
                }
            }
            out
        })
    }

    /// Persists a `0x06` full shared-folder checkpoint marker for `folder_id` inside `CloudSyncState`
    /// (for example, after adopting incoming peer shared-folder merges that require checkpoint convergence).
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `folder_id` - Shared-folder [`Uuid`] requiring an outbound `0x06` checkpoint push.
    ///
    /// # Returns
    /// `Ok(())` once committed in `SlotsManifest` (or no-op if `folder_id` is already marked or not a
    /// live shared folder), or [`VaultError`] on validation/SQLite failure.
    pub fn mark_shared_folder_full_checkpoint_needed(
        &mut self,
        folder_id: &Uuid,
    ) -> Result<(), VaultError> {
        self.mutate_slots_manifest_conditional(|_tx, _keys, manifest| {
            let shared_folder_ids = decode_uuid_set_base64(
                &manifest.runtime_index.shared_folder_ids_base64,
                MAX_INDEX_SHARED_FOLDERS,
            )?;
            let changed = shared_folder_ids.contains(folder_id)
                && manifest
                    .sync_state
                    .full_shared_checkpoint_folders
                    .insert(*folder_id);
            Ok((changed, ()))
        })
    }

    /// Atomically acknowledges a completed shared-folder blind-pool push inside `BEGIN IMMEDIATE`,
    /// clearing only `dirty_shared_records` and `full_shared_checkpoint_folders` entries whose causal
    /// HLC timestamps, member roster, and folder revision were not modified concurrently mid-push.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `receipt` - [`crate::sync::SharedFolderPushReceipt`] captured when exporting the pushed bundle.
    ///
    /// # Returns
    /// `Ok(())` once acknowledged dirty markers are pruned in `SlotsManifest`, or [`VaultError`] on failure.
    pub fn commit_shared_folder_push(
        &mut self,
        receipt: &crate::sync::SharedFolderPushReceipt,
    ) -> Result<(), VaultError> {
        self.mutate_slots_manifest(|transaction, keys, manifest| {
            let shared_folder_ids = decode_uuid_set_base64(
                &manifest.runtime_index.shared_folder_ids_base64,
                MAX_INDEX_SHARED_FOLDERS,
            )?;
            if !shared_folder_ids.contains(&receipt.folder_id) {
                manifest
                    .sync_state
                    .dirty_shared_records
                    .remove(&receipt.folder_id);
                manifest
                    .sync_state
                    .full_shared_checkpoint_folders
                    .remove(&receipt.folder_id);
                sync_engine::validate_sync_state(&manifest.sync_state)?;
                return Ok(());
            }
            if receipt.pushed_full_checkpoint {
                if let Some(dirty_set) = manifest
                    .sync_state
                    .dirty_shared_records
                    .get(&receipt.folder_id)
                    .cloned()
                {
                    let mut remaining = dirty_set;
                    for id in remaining.clone() {
                        let unchanged = match receipt.exported_record_hlcs.get(&id) {
                            Some(exported_hlc) => {
                                read_record_optional(transaction, keys.record(), &id)?.is_none_or(
                                    |rec| {
                                        rec.folder_id != Some(receipt.folder_id)
                                            || rec.max_hlc() == *exported_hlc
                                    },
                                )
                            }
                            None => read_record_optional(transaction, keys.record(), &id)?
                                .is_none_or(|rec| rec.folder_id != Some(receipt.folder_id)),
                        };
                        if unchanged {
                            remaining.remove(&id);
                        }
                    }
                    if remaining.is_empty() {
                        manifest
                            .sync_state
                            .dirty_shared_records
                            .remove(&receipt.folder_id);
                    } else {
                        manifest
                            .sync_state
                            .dirty_shared_records
                            .insert(receipt.folder_id, remaining);
                    }
                }
                let folder_unchanged =
                    read_record_optional(transaction, keys.record(), &receipt.folder_id)?
                        .is_some_and(|folder| {
                            folder.kind == RecordKind::SharedFolder
                                && folder.revision == receipt.folder_revision
                                && folder.max_hlc() == receipt.folder_hlc
                        });
                let current_members = manifest
                    .runtime_index
                    .shared_folder_members_base64
                    .get(&receipt.folder_id)
                    .map(|encoded| decode_uuid_set_base64(encoded, MAX_INDEX_SHARED_MEMBERS))
                    .transpose()?
                    .unwrap_or_default();
                let no_remaining_dirty = !manifest
                    .sync_state
                    .dirty_shared_records
                    .contains_key(&receipt.folder_id);
                if folder_unchanged
                    && current_members == receipt.exported_member_ids
                    && no_remaining_dirty
                {
                    manifest
                        .sync_state
                        .full_shared_checkpoint_folders
                        .remove(&receipt.folder_id);
                }
            } else if let Some(mut remaining) = manifest
                .sync_state
                .dirty_shared_records
                .remove(&receipt.folder_id)
            {
                for id in &receipt.requested_delta_ids {
                    let unchanged = match receipt.exported_record_hlcs.get(id) {
                        Some(exported_hlc) => read_record_optional(transaction, keys.record(), id)?
                            .is_none_or(|rec| {
                                rec.folder_id != Some(receipt.folder_id)
                                    || rec.max_hlc() == *exported_hlc
                            }),
                        None => read_record_optional(transaction, keys.record(), id)?
                            .is_none_or(|rec| rec.folder_id != Some(receipt.folder_id)),
                    };
                    if unchanged {
                        remaining.remove(id);
                    }
                }
                if !remaining.is_empty() {
                    manifest
                        .sync_state
                        .dirty_shared_records
                        .insert(receipt.folder_id, remaining);
                }
            }
            sync_engine::validate_sync_state(&manifest.sync_state)?;
            Ok(())
        })
    }

    /// Borrows the verified [`crate::lookout::VaultSecurityState`] in place without cloning its
    /// `262,144`-entry `breach_cache` vector, populating `manifest_cache` on cold misses and reading
    /// only inline Page-1 header stamps on warm hits.
    ///
    /// Note: `f` executes while holding an immutable borrow of `manifest_cache`; callers must
    /// extract any needed projection data and return before invoking other [`Vault`] methods.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    /// * `f` - Non-reentrant fallible projection closure borrowing `&VaultSecurityState`.
    ///
    /// # Returns
    /// Output `R` returned by `f`, or [`VaultError`] if `SlotsManifest` verification or `f` fails.
    pub fn project_with_security_state<R>(
        &self,
        f: impl FnOnce(&crate::lookout::VaultSecurityState) -> Result<R, VaultError>,
    ) -> Result<R, VaultError> {
        self.with_verified_manifest(|manifest| f(&manifest.security_state))?
    }

    /// Reads the `DEK`-encrypted [`crate::lookout::VaultSecurityState`] from `SlotsManifest`,
    /// reusing and populating the verified in-memory `manifest_cache` when SQLite's
    /// `PRAGMA data_version` and header salt/nonce are unchanged.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    ///
    /// # Returns
    /// Cloned [`crate::lookout::VaultSecurityState`], or [`VaultError::AuthenticationFailed`] if
    /// `vault_header`, `vault_key_slots`, or `SlotsManifest` fails authentication.
    pub fn security_state(&self) -> Result<crate::lookout::VaultSecurityState, VaultError> {
        self.with_verified_manifest(|manifest| manifest.security_state.clone())
    }

    /// Conditionally mutates `SlotsManifest` inside a `BEGIN IMMEDIATE` transaction, reusing the
    /// warm `manifest_cache` via verified inline Page-1 header stamps (`0` overflow-page reads on
    /// warm hits). When `mutate` returns `Ok((false, out))`, restores `manifest_cache` without
    /// writing to SQLite; when `Ok((true, out))`, validates, re-seals, commits, and synchronizes
    /// `manifest_cache` and `runtime_index` at the committed `tx_dv`.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `mutate` - Fallible closure receiving `(&Transaction, VaultKeyRing, &mut SlotsManifest)` and returning `(changed, R)`.
    ///
    /// # Returns
    /// Output `R` returned by `mutate`, or [`VaultError`] on validation or SQLite failure.
    pub(super) fn mutate_slots_manifest_conditional<R>(
        &mut self,
        mutate: impl FnOnce(
            &Transaction<'_>,
            VaultKeyRing<'_>,
            &mut SlotsManifest,
        ) -> Result<(bool, R), VaultError>,
    ) -> Result<R, VaultError> {
        let runtime_index_was_dv = self.index_data_version.get();
        let prior_cache = self.manifest_cache.borrow_mut().take();
        let keys = VaultKeyRing::new(&self.dek, &self.subkeys);
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let tx_dv = sqlite_data_version(&transaction)?;
        let stamps = read_verified_header_manifest_stamps(&transaction, &self.identity_commitment)?;
        let slots = read_slots(&transaction)?;
        let slots_hash = slots_sha384(&slots);
        let (identity_commitment, mut manifest, cache_salt_nonce) = if let Some(cached) =
            prior_cache
            && cached.data_version == tx_dv
            && bool::from(cached.identity_commitment.ct_eq(&self.identity_commitment))
            && cached.manifest_salt == stamps.slots_manifest_salt
            && cached.manifest_nonce == stamps.slots_manifest_nonce
            && cached.slots_hash == slots_hash
        {
            let salt_nonce = (cached.manifest_salt, cached.manifest_nonce);
            (
                self.identity_commitment,
                cached.into_hydrated_manifest(),
                salt_nonce,
            )
        } else {
            let header = read_header(&transaction)?;
            let header_commitment = header.identity_commitment();
            if !bool::from(header_commitment.ct_eq(&self.identity_commitment)) {
                return Err(VaultError::AuthenticationFailed);
            }
            let manifest = verify_slots_manifest(&self.dek, &header, &slots)?;
            (
                header_commitment,
                manifest,
                (header.slots_manifest.salt, header.slots_manifest.nonce),
            )
        };
        let (changed, result) = mutate(&transaction, keys, &mut manifest)?;
        if !changed {
            let refreshed_index = if runtime_index_was_dv != Some(tx_dv) {
                Some(InMemoryRuntimeIndex::from_persisted(
                    &manifest.runtime_index,
                )?)
            } else {
                None
            };
            drop(transaction);
            if sqlite_data_version(&self.conn).ok() == Some(tx_dv) {
                if let Some(loaded) = refreshed_index {
                    self.observe_index_hlc_floors(&loaded);
                    *self.runtime_index.borrow_mut() = loaded;
                }
                *self.manifest_cache.borrow_mut() = Some(CachedManifestState::new(
                    tx_dv,
                    identity_commitment,
                    cache_salt_nonce.0,
                    cache_salt_nonce.1,
                    slots_hash,
                    manifest,
                )?);
                self.index_data_version.set(Some(tx_dv));
            } else {
                *self.manifest_cache.borrow_mut() = None;
                *self.blocks_cache.borrow_mut() = None;
                self.index_data_version.set(None);
                self.items_verified_version.set(None);
                self.blocks_verified_version.set(None);
            }
            return Ok(result);
        }
        sync_engine::validate_sync_state(&manifest.sync_state)?;
        manifest.security_state.validate()?;
        let refreshed_index = if runtime_index_was_dv != Some(tx_dv) {
            Some(InMemoryRuntimeIndex::from_persisted(
                &manifest.runtime_index,
            )?)
        } else {
            None
        };
        let wrapped = wrap_slots_manifest(
            &self.dek,
            FORMAT_VERSION,
            &manifest,
            &identity_commitment,
            &slots_hash,
        )?;
        let updated = transaction.execute(
            "UPDATE vault_header
             SET slots_manifest_salt = ?1, slots_manifest_nonce = ?2, wrapped_slots_manifest = ?3
             WHERE id = 1",
            params![
                wrapped.salt.as_slice(),
                wrapped.nonce.as_slice(),
                wrapped.ciphertext
            ],
        )?;
        if updated != 1 {
            return Err(VaultError::AuthenticationFailed);
        }
        let stamp = (wrapped.salt, wrapped.nonce, slots_hash);
        let committed_dv = commit_tx_with_dv(transaction, &self.db_path)?;
        self.checkpoint_post_commit();
        if sqlite_data_version(&self.conn).ok() == Some(committed_dv) {
            if let Some(loaded) = refreshed_index {
                self.observe_index_hlc_floors(&loaded);
                *self.runtime_index.borrow_mut() = loaded;
            }
            *self.manifest_cache.borrow_mut() = Some(CachedManifestState::new(
                committed_dv,
                identity_commitment,
                stamp.0,
                stamp.1,
                stamp.2,
                manifest,
            )?);
            self.index_data_version.set(Some(committed_dv));
        } else {
            *self.manifest_cache.borrow_mut() = None;
            *self.blocks_cache.borrow_mut() = None;
            self.index_data_version.set(None);
            self.items_verified_version.set(None);
            self.blocks_verified_version.set(None);
        }
        Ok(result)
    }

    /// Atomically mutates `SlotsManifest` inside a `BEGIN IMMEDIATE` transaction, reusing the warm
    /// in-memory `manifest_cache` via inline Page-1 header stamp probes (`0` `wrapped_slots_manifest`
    /// overflow-page reads on warm hits), re-wrapping under a fresh single-use subkey, and refreshing
    /// `self.manifest_cache` post-commit.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `mutate` - Fallible closure receiving `(&Transaction, VaultKeyRing, &mut SlotsManifest)`.
    ///
    /// # Returns
    /// Output `R` returned by `mutate` once committed, or [`VaultError`] on validation/SQLite failure.
    pub(super) fn mutate_slots_manifest<R>(
        &mut self,
        mutate: impl FnOnce(
            &Transaction<'_>,
            VaultKeyRing<'_>,
            &mut SlotsManifest,
        ) -> Result<R, VaultError>,
    ) -> Result<R, VaultError> {
        self.mutate_slots_manifest_conditional(|tx, keys, manifest| {
            mutate(tx, keys, manifest).map(|out| (true, out))
        })
    }

    /// Atomically mutates `SlotsManifest.security_state` inside a `BEGIN IMMEDIATE` transaction,
    /// validates the updated posture, seals `SlotsManifest` under a fresh single-use subkey, and
    /// updates `self.manifest_cache` with the newly committed `(salt, nonce, slots_hash, data_version)`
    /// stamp so subsequent same-connection operations remain coherent.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `mutate` - Fallible closure updating `VaultSecurityState` in place.
    ///
    /// # Returns
    /// Output `R` returned by `mutate` once committed, or [`VaultError`] on validation/SQLite failure.
    pub(super) fn mutate_security_state<R>(
        &mut self,
        mutate: impl FnOnce(&mut crate::lookout::VaultSecurityState) -> Result<R, VaultError>,
    ) -> Result<R, VaultError> {
        self.mutate_slots_manifest(|_tx, _keys, manifest| mutate(&mut manifest.security_state))
    }

    /// Snoozes the 6-month Lookout checkup nudge for `30` days (`LOOKOUT_SNOOZE_INTERVAL_SECS`)
    /// inside `DEK`-encrypted `SlotsManifest`.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `now_unix` - Current Unix epoch timestamp in seconds from which the 30-day snooze is computed.
    ///
    /// # Returns
    /// `i64` Unix timestamp (`lookout_nudge_snoozed_until_unix`) when the snooze expires, or
    /// [`VaultError`] on manifest update failure.
    pub fn snooze_lookout_nudge(&mut self, now_unix: i64) -> Result<i64, VaultError> {
        let until = now_unix.saturating_add(crate::lookout::LOOKOUT_SNOOZE_INTERVAL_SECS);
        self.mutate_security_state(|state| {
            state.lookout_nudge_snoozed_until_unix = Some(until);
            Ok(until)
        })
    }

    /// Stamps `last_master_password_auth_unix` inside `DEK`-encrypted `SlotsManifest` after human
    /// `Master Password + 512-bit .key` verification succeeds, returning the next `due_at_unix`.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `now_unix` - Current Unix epoch timestamp in seconds of the verified human authentication.
    ///
    /// # Returns
    /// Next `i64` Unix epoch deadline at which periodic Master Password re-entry becomes due, or
    /// [`VaultError`] on SQLite/manifest commit failure.
    pub fn record_master_password_verified(&mut self, now_unix: i64) -> Result<i64, VaultError> {
        self.mutate_security_state(|state| {
            state.last_master_password_auth_unix = Some(now_unix);
            Ok(state.master_password_due_at_unix())
        })
    }

    /// Updates the periodic Master Password cadence (`7` days or `30` days) inside `SlotsManifest`,
    /// returning the updated `due_at_unix`.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `cadence_secs` - Requested re-verification interval in seconds (validated against allowed cadence tiers).
    ///
    /// # Returns
    /// Recomputed `i64` Unix epoch `due_at_unix` timestamp, or [`VaultError::Crypto`] if
    /// `cadence_secs` is not an allowed cadence duration.
    pub fn set_master_password_cadence(&mut self, cadence_secs: u64) -> Result<i64, VaultError> {
        let validated = crate::lookout::validate_master_password_cadence_secs(cadence_secs)?;
        self.mutate_security_state(|state| {
            state.master_password_cadence_secs = validated;
            Ok(state.master_password_due_at_unix())
        })
    }

    /// Decrypts the singleton [`IntegrationSettingsRecord`] transiently without retaining raw API
    /// keys in `Vault` memory. Returns [`IntegrationSettingsRecord::default()`] when unconfigured.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    ///
    /// # Returns
    /// Validated [`IntegrationSettingsRecord`] (which zeroizes on drop), or
    /// [`VaultError::AuthenticationFailed`] if the singleton row is corrupted or has the wrong kind.
    pub fn integration_settings(&self) -> Result<IntegrationSettingsRecord, VaultError> {
        self.ensure_pool_verified()?;
        let Some(record) = read_record_optional(
            &self.conn,
            &self.subkeys.record_key,
            &INTEGRATION_SETTINGS_RECORD_ID,
        )?
        else {
            return Ok(IntegrationSettingsRecord::default());
        };
        if record.kind != RecordKind::IntegrationSettings {
            return Err(VaultError::AuthenticationFailed);
        }
        let settings = record
            .integration_settings
            .clone()
            .ok_or(VaultError::AuthenticationFailed)?;
        settings.validate()?;
        Ok(settings)
    }

    /// Validates, 512-byte-pads, encrypts under row-kind-bound AAD, and marks dirty the singleton
    /// [`IntegrationSettingsRecord`] for blind-pool synchronization across devices.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `settings` - Validated breach/alias provider configuration and API credentials to store.
    ///
    /// # Returns
    /// Monotonic `u64` revision of the persisted singleton integration settings record, or
    /// [`VaultError`] if validation or SQLite commit fails.
    pub fn set_integration_settings(
        &mut self,
        settings: IntegrationSettingsRecord,
    ) -> Result<u64, VaultError> {
        settings.validate()?;
        self.ensure_pool_verified()?;
        let existing = read_record_optional(
            &self.conn,
            &self.subkeys.record_key,
            &INTEGRATION_SETTINGS_RECORD_ID,
        )?;
        let tick = self.next_hlc_tick_scoped(None)?;
        let now = current_unix_time()?;
        let (revision, hlc, updated_at_unix, is_update) = match &existing {
            Some(prev) => {
                if prev.kind != RecordKind::IntegrationSettings {
                    return Err(VaultError::AuthenticationFailed);
                }
                let next_rev = prev
                    .revision
                    .checked_add(1)
                    .ok_or(VaultError::Crypto("integration settings revision overflow"))?;
                (
                    next_rev,
                    prev.max_hlc().max(tick),
                    now.max(prev.updated_at_unix),
                    true,
                )
            }
            None => (1, tick, now, false),
        };
        let record = VaultRecord {
            kind: RecordKind::IntegrationSettings,
            revision,
            title: String::new(),
            username: String::new(),
            password: String::new(),
            item_type: ItemType::Login,
            totp: None,
            details: None,
            custom_fields: Vec::new(),
            password_history: Vec::new(),
            history_cleared_hlc: HlcTimestamp::default(),
            url: None,
            notes: None,
            updated_at_unix,
            folder_id: None,
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            trashed_at_unix: None,
            require_step_up: false,
            hlc,
            clocks: None,
            shared_folder: None,
            file: None,
            integration_settings: Some(settings),
            emergency_policy: None,
            guardian_pass: None,
            passkey: None,
        };
        if is_update {
            self.update_covered(&INTEGRATION_SETTINGS_RECORD_ID, &record)?;
        } else {
            self.insert_covered(INTEGRATION_SETTINGS_RECORD_ID, &record)?;
        }
        Ok(revision)
    }

    /// Reads and validates the singleton [`EmergencyPolicyRecord`] (`"system:emergency-policy:v1"`)
    /// in `O(1)` via a single SQLite primary-key point lookup.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    ///
    /// # Returns
    /// `Ok(Some(EmergencyPolicyRecord))` if configured (active or disabled), `Ok(None)` if never
    /// configured, or [`VaultError::AuthenticationFailed`] if the singleton row is tampered.
    pub fn emergency_policy(&self) -> Result<Option<EmergencyPolicyRecord>, VaultError> {
        self.ensure_pool_verified()?;
        let Some(record) = read_record_optional(
            &self.conn,
            &self.subkeys.record_key,
            &EMERGENCY_POLICY_RECORD_ID,
        )?
        else {
            return Ok(None);
        };
        if record.kind != RecordKind::EmergencyPolicy {
            return Err(VaultError::AuthenticationFailed);
        }
        let policy = record
            .emergency_policy
            .clone()
            .ok_or(VaultError::AuthenticationFailed)?;
        policy
            .validate()
            .map_err(|_| VaultError::AuthenticationFailed)?;
        Ok(Some(policy))
    }

    /// Re-verifies human step-up `UnlockFactors`, validates `spec` (rejecting self-enrollment and
    /// duplicate guardian public keys), seals a `524,288`-byte `0x07` Emergency Capsule and
    /// per-guardian `CYGI1-...` invite tokens, and atomically commits [`EmergencyPolicyRecord`] +
    /// [`crate::sync::CloudEmergencyState`] without invalidating warm `100k` item summary caches.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `current_slot_verification` - Live human step-up unlock factors verified against `vault_key_slots`.
    /// * `spec` - Desired [`EmergencyPolicySpec`] (`threshold`, `cooldown_hours`, `guardians`, etc.).
    /// * `now_unix` - Current Unix epoch timestamp in seconds supplied by the caller.
    ///
    /// # Returns
    /// [`ConfiguredEmergencyRecovery`] carrying the committed policy, `CYGI1` invite tokens, and
    /// `0x07` [`crate::sync::CloudSyncFrame`] staged for `<data_dir>` publication, or [`VaultError`].
    pub fn configure_emergency_recovery(
        &mut self,
        current_slot_verification: UnlockFactors<'_>,
        spec: EmergencyPolicySpec,
        now_unix: i64,
    ) -> Result<ConfiguredEmergencyRecovery, VaultError> {
        self.reverify_current_slot(current_slot_verification)?;
        let owner_name = spec.owner_display_name.trim().to_owned();
        let question = spec
            .verification_question
            .map(|q| q.trim().to_owned())
            .filter(|q| !q.is_empty());
        if spec.guardians.is_empty()
            || spec.guardians.len() > MAX_EMERGENCY_GUARDIANS
            || !is_allowed_cooldown_hours(spec.cooldown_hours)
            || !crate::envelope::valid_text(
                &owner_name,
                MAX_EMERGENCY_DISPLAY_NAME_CHARS,
                false,
                false,
            )
            || question.as_deref().is_some_and(|q| {
                !crate::envelope::valid_text(q, MAX_EMERGENCY_QUESTION_CHARS, false, false)
            })
        {
            return Err(VaultError::Crypto(
                "invalid emergency recovery policy parameters",
            ));
        }
        let total_guardians = u8::try_from(spec.guardians.len())
            .map_err(|_| VaultError::Crypto("invalid guardian count"))?;
        if spec.threshold == 0 || spec.threshold > total_guardians {
            return Err(VaultError::Crypto("invalid emergency recovery threshold"));
        }
        let sync_snapshot = self.sync_state()?;
        if let Some(required_object_bytes) = sync_snapshot.required_upgrade_object_bytes {
            return Err(VaultError::UpdateRequired {
                required_object_bytes,
            });
        }
        let owner_fp = self.public_key().short_fingerprint();
        let mut seen_fp = std::collections::BTreeSet::new();
        let mut enrolled_guardians = Vec::with_capacity(spec.guardians.len());
        let mut guardian_pks = Vec::with_capacity(spec.guardians.len());
        for (idx, input) in spec.guardians.into_iter().enumerate() {
            let label = input.label.trim().to_owned();
            if !crate::envelope::valid_text(&label, MAX_EMERGENCY_DISPLAY_NAME_CHARS, false, false)
            {
                return Err(VaultError::Crypto("invalid trusted contact label"));
            }
            if input.public_key_bundle.max_supported_object_bytes
                < sync_snapshot.channel.object_bytes
            {
                return Err(VaultError::Crypto(
                    "trusted contact key bundle does not support vault object size",
                ));
            }
            let pk = input.public_key_bundle.to_public_key()?;
            let fp = pk.short_fingerprint();
            if pk == *self.public_key() || fp == owner_fp {
                return Err(VaultError::Crypto(
                    "cannot enroll your own vault as a trusted contact",
                ));
            }
            if !seen_fp.insert(fp.clone()) {
                return Err(VaultError::Crypto(
                    "duplicate trusted contact public key fingerprint",
                ));
            }
            let guardian_index = u8::try_from(idx.saturating_add(1))
                .map_err(|_| VaultError::Crypto("invalid guardian index"))?;
            enrolled_guardians.push(EnrolledGuardianMeta {
                guardian_index,
                label,
                fingerprint: fp,
                public_key_bundle: RecipientKeyBundle::from_public_key(&pk),
            });
            guardian_pks.push(pk);
        }

        self.ensure_blocks_verified_if_needed()?;
        let tick = self.next_hlc_tick_scoped(None)?;
        let mutation_probe = self.take_mutation_cache_probe_without_epoch();
        let keys = VaultKeyRing {
            dek: &self.dek,
            subkeys: &self.subkeys,
        };
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (header, slots, mut manifest, mut next_index) = load_cached_transaction_state(
            &transaction,
            &self.dek,
            &self.runtime_index,
            mutation_probe,
        )?;
        let existing_row =
            read_record_optional(&transaction, keys.record(), &EMERGENCY_POLICY_RECORD_ID)?;
        let existing_policy = match &existing_row {
            Some(row) => {
                if row.kind != RecordKind::EmergencyPolicy {
                    return Err(VaultError::AuthenticationFailed);
                }
                let pol = row
                    .emergency_policy
                    .as_ref()
                    .ok_or(VaultError::AuthenticationFailed)?;
                pol.validate()
                    .map_err(|_| VaultError::AuthenticationFailed)?;
                Some(pol.clone())
            }
            None => None,
        };
        let same_roster = existing_policy.as_ref().is_some_and(|pol| {
            pol.active
                && pol.threshold == spec.threshold
                && pol.cooldown_hours == spec.cooldown_hours
                && pol.guardians.len() == enrolled_guardians.len()
                && pol
                    .guardians
                    .iter()
                    .zip(enrolled_guardians.iter())
                    .all(|(left, right)| left.fingerprint == right.fingerprint)
        });
        let (relationship_id, locator_key) =
            if same_roster && let Some(pol) = existing_policy.as_ref() {
                (pol.relationship_id, pol.locator_key.clone())
            } else {
                let rel_id = generate_uuid()?;
                let mut fresh_loc = Zeroizing::new([0u8; 32]);
                loop {
                    getrandom::fill(fresh_loc.as_mut_slice()).map_err(|_| VaultError::Rng)?;
                    if !bool::from(fresh_loc.as_slice().ct_eq(&[0u8; 32])) {
                        break;
                    }
                }
                (rel_id, fresh_loc)
            };
        let base_epoch = existing_policy
            .as_ref()
            .map_or(0, |pol| pol.policy_epoch)
            .max(
                manifest
                    .sync_state
                    .emergency_recovery
                    .as_ref()
                    .map_or(0, |emg| emg.policy_epoch),
            );
        let policy_epoch = base_epoch
            .checked_add(1)
            .ok_or(VaultError::Crypto("emergency policy epoch overflow"))?;
        let channel_hex = manifest.sync_state.channel.blind_channel_id_hex()?;
        let mut prior_capsule_ids = Vec::with_capacity(4);
        if let Some(pol) = existing_policy.as_ref()
            && pol.capsule_object_id != [0u8; 16]
        {
            prior_capsule_ids.push(pol.capsule_object_id);
        }
        if let Some(emg) = manifest.sync_state.emergency_recovery.as_ref() {
            if emg.capsule_object_id != [0u8; 16] {
                prior_capsule_ids.push(emg.capsule_object_id);
            }
            if let Some(pending) = emg.pending_emergency_capsule.as_ref() {
                if pending.object_id != [0u8; 16] {
                    prior_capsule_ids.push(pending.object_id);
                }
                if let Some(prev_obj) = pending.previous_object_id
                    && prev_obj != [0u8; 16]
                {
                    prior_capsule_ids.push(prev_obj);
                }
            }
        }
        let previous_capsule_object_id = manifest
            .sync_state
            .emergency_recovery
            .as_ref()
            .and_then(|emg| {
                emg.pending_emergency_capsule
                    .as_ref()
                    .map(|pending| pending.previous_object_id)
                    .unwrap_or_else(|| {
                        (emg.capsule_object_id != [0u8; 16]).then_some(emg.capsule_object_id)
                    })
            })
            .or_else(|| {
                existing_policy.as_ref().and_then(|pol| {
                    (pol.capsule_object_id != [0u8; 16]).then_some(pol.capsule_object_id)
                })
            });

        let bootstrap_payload = crate::sync::BootstrapPayload {
            format_revision: 1,
            object_bytes: manifest.sync_state.channel.object_bytes,
            sync_epoch: manifest.sync_state.channel.sync_epoch,
            channel_root_secret: *manifest.sync_state.channel.channel_root_secret,
            epoch_key: *manifest.sync_state.channel.epoch_key,
            recovery_seed: manifest.recovery_seed,
            hybrid_identity_seed: *self.hybrid_seed.expose(),
            channel_created_at_unix: manifest.sync_state.channel_created_at_unix,
            capsule_updated_at_unix: now_unix.max(manifest.sync_state.channel_created_at_unix),
        };
        let capsule_body = build_emergency_capsule_body(
            relationship_id,
            policy_epoch,
            spec.threshold,
            spec.cooldown_hours,
            &guardian_pks,
            &bootstrap_payload,
        )?;
        let capsule_object_id = crate::sync::random_object_id()?;
        let capsule_frame =
            seal_emergency_capsule_object(&locator_key, &capsule_body, &capsule_object_id)?;

        let mut invites = Vec::with_capacity(enrolled_guardians.len());
        for (meta, pk) in enrolled_guardians.iter().zip(guardian_pks.iter()) {
            let invite = GuardianInvitePayload::seal(GuardianInviteSpec {
                relationship_id,
                policy_epoch,
                owner_display_name: &owner_name,
                guardian_index: meta.guardian_index,
                guardian_pk: pk,
                threshold: spec.threshold,
                total_guardians,
                cooldown_hours: spec.cooldown_hours,
                verification_question: question.as_deref(),
                locator_key: &locator_key,
            })?;
            invites.push((meta.clone(), invite.encode_token()?));
        }

        let policy = EmergencyPolicyRecord {
            active: true,
            relationship_id,
            owner_display_name: owner_name,
            policy_epoch,
            threshold: spec.threshold,
            cooldown_hours: spec.cooldown_hours,
            verification_question: question,
            locator_key: locator_key.clone(),
            capsule_object_id,
            guardians: enrolled_guardians,
        };
        policy.validate()?;

        let (revision, hlc, updated_at_unix, is_update) = match &existing_row {
            Some(prev) => (
                prev.revision
                    .checked_add(1)
                    .ok_or(VaultError::Crypto("emergency policy revision overflow"))?,
                prev.max_hlc().max(tick),
                now_unix.max(prev.updated_at_unix),
                true,
            ),
            None => (1, tick, now_unix, false),
        };
        let record = VaultRecord {
            kind: RecordKind::EmergencyPolicy,
            revision,
            title: String::new(),
            username: String::new(),
            password: String::new(),
            item_type: ItemType::Login,
            totp: None,
            details: None,
            custom_fields: Vec::new(),
            password_history: Vec::new(),
            history_cleared_hlc: HlcTimestamp::default(),
            url: None,
            notes: None,
            updated_at_unix,
            folder_id: None,
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            trashed_at_unix: None,
            require_step_up: false,
            hlc,
            clocks: None,
            shared_folder: None,
            file: None,
            integration_settings: None,
            emergency_policy: Some(policy.clone()),
            guardian_pass: None,
            passkey: None,
        };

        if is_update {
            remove_random_chaff(&transaction, &mut next_index.chaff_entries, 2)?;
            let existing_chaff_count = next_index.chaff_entries.len();
            insert_fresh_chaff(&transaction, keys, &mut next_index.chaff_entries, 2)?;
            write_record_row(
                &transaction,
                keys,
                &EMERGENCY_POLICY_RECORD_ID,
                &record,
                true,
            )?;
            next_index.apply_record_transition(
                EMERGENCY_POLICY_RECORD_ID,
                existing_row.as_ref(),
                Some(&record),
            )?;
            churn_existing_chaff(
                &transaction,
                keys,
                &mut next_index.chaff_entries,
                existing_chaff_count,
                1,
            )?;
        } else {
            let need_expand = next_index.chaff_entries.len() <= MIN_CHAFF_RESERVE;
            remove_random_chaff(&transaction, &mut next_index.chaff_entries, 2)?;
            let existing_chaff_count = next_index.chaff_entries.len();
            if need_expand {
                insert_fresh_chaff(
                    &transaction,
                    keys,
                    &mut next_index.chaff_entries,
                    CHAFF_BUCKET_QUANTUM,
                )?;
            }
            write_record_row(
                &transaction,
                keys,
                &EMERGENCY_POLICY_RECORD_ID,
                &record,
                false,
            )?;
            next_index.apply_record_transition(EMERGENCY_POLICY_RECORD_ID, None, Some(&record))?;
            insert_fresh_chaff(&transaction, keys, &mut next_index.chaff_entries, 1)?;
            churn_existing_chaff(
                &transaction,
                keys,
                &mut next_index.chaff_entries,
                existing_chaff_count,
                2,
            )?;
        }
        manifest
            .sync_state
            .retired_emergency_capsule_ids
            .remove(&capsule_object_id);
        if let Some(chaff) = manifest.sync_state.local_chaff_ids.get_mut(&channel_hex) {
            chaff.remove(&capsule_object_id);
            if chaff.is_empty() {
                manifest.sync_state.local_chaff_ids.remove(&channel_hex);
            }
        }
        manifest
            .sync_state
            .ignored_object_ids
            .insert(capsule_object_id);
        manifest.sync_state.emergency_recovery = Some(crate::sync::CloudEmergencyState {
            relationship_id,
            policy_epoch,
            threshold: spec.threshold,
            total_guardians,
            cooldown_hours: spec.cooldown_hours,
            locator_key,
            capsule_object_id,
            pending_emergency_capsule: Some(crate::sync::PendingEmergencyCapsule {
                policy_epoch,
                object_id: capsule_object_id,
                previous_object_id: previous_capsule_object_id,
                bytes: capsule_frame.bytes.clone(),
            }),
        });
        for old_id in prior_capsule_ids {
            if old_id != capsule_object_id && Some(old_id) != previous_capsule_object_id {
                sync_engine::retire_emergency_capsule_id(
                    &mut manifest.sync_state,
                    &channel_hex,
                    old_id,
                );
            }
        }
        let stamp = commit_transaction_manifest_stamped(
            &transaction,
            &self.dek,
            (&header, &slots),
            &mut manifest,
            &next_index,
            (&[EMERGENCY_POLICY_RECORD_ID], &[]),
        )?;
        let tx_dv = commit_tx_with_dv(transaction, &self.db_path)?;
        self.finish_local_mutation_with_manifest_scoped(next_index, stamp, manifest, tx_dv, false)?;
        self.flush_deferred_wal_checkpoint();
        Ok(ConfiguredEmergencyRecovery {
            policy,
            invites,
            capsule_frame,
            previous_capsule_object_id,
        })
    }

    /// Returns any staged [`crate::sync::PendingEmergencyCapsule`] awaiting publication to `<data_dir>`.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    ///
    /// # Returns
    /// `Ok(Some(PendingEmergencyCapsule))` if a `0x07` write is pending, `Ok(None)` otherwise, or [`VaultError`].
    pub fn pending_emergency_capsule(
        &self,
    ) -> Result<Option<crate::sync::PendingEmergencyCapsule>, VaultError> {
        self.with_verified_manifest(|manifest| {
            manifest
                .sync_state
                .emergency_recovery
                .as_ref()
                .and_then(|emg| emg.pending_emergency_capsule.clone())
        })
    }

    /// Acknowledges that `<object_id>.bin` (`0x07` Emergency Capsule) has been written and fsynced to
    /// `<data_dir>/<channel_hex>/`, clearing `pending_emergency_capsule` and moving any superseded
    /// `previous_object_id` into `retired_emergency_capsule_ids` for mandatory unlink.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `object_id` - 16-byte `.bin` filename identifier of the published `0x07` capsule.
    ///
    /// # Returns
    /// `Ok(Some(previous_object_id))` when a superseded `0x07` capsule was queued in
    /// `retired_emergency_capsule_ids`, `Ok(None)` otherwise, or [`VaultError`] on SQLite failure.
    pub fn commit_pending_emergency_capsule(
        &mut self,
        object_id: &[u8; 16],
    ) -> Result<Option<[u8; 16]>, VaultError> {
        let out = self.mutate_slots_manifest_conditional(|_tx, _keys, manifest| {
            let channel_hex = manifest.sync_state.channel.blind_channel_id_hex()?;
            let Some(emg) = manifest.sync_state.emergency_recovery.as_mut() else {
                return Ok((false, None));
            };
            let Some(pending) = emg.pending_emergency_capsule.as_ref() else {
                return Ok((false, None));
            };
            if &pending.object_id != object_id {
                return Ok((false, None));
            }
            let previous = pending.previous_object_id;
            emg.capsule_object_id = *object_id;
            emg.policy_epoch = pending.policy_epoch.max(emg.policy_epoch);
            emg.pending_emergency_capsule = None;
            manifest
                .sync_state
                .retired_emergency_capsule_ids
                .remove(object_id);
            if let Some(chaff) = manifest.sync_state.local_chaff_ids.get_mut(&channel_hex) {
                chaff.remove(object_id);
                if chaff.is_empty() {
                    manifest.sync_state.local_chaff_ids.remove(&channel_hex);
                }
            }
            manifest.sync_state.ignored_object_ids.insert(*object_id);
            if let Some(prev_id) = previous
                && prev_id != *object_id
            {
                sync_engine::retire_emergency_capsule_id(
                    &mut manifest.sync_state,
                    &channel_hex,
                    prev_id,
                );
            }
            Ok((true, previous.filter(|prev| prev != object_id)))
        })?;
        self.flush_deferred_wal_checkpoint();
        Ok(out)
    }

    /// Re-verifies human step-up `UnlockFactors`, writes a monotonically higher disabled
    /// [`EmergencyPolicyRecord`] (`active = false, policy_epoch = prev + 1`) so paired devices
    /// converge cleanly, clears `CloudSyncState.emergency_recovery`, and records all retired `0x07`
    /// `object_id`s in `retired_emergency_capsule_ids` for mandatory unlink.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `current_slot_verification` - Live human step-up unlock factors verified against `vault_key_slots`.
    /// * `now_unix` - Current Unix epoch timestamp in seconds supplied by the caller.
    ///
    /// # Returns
    /// `Ok(Vec<[u8; 16]>)` containing every retired `0x07` capsule object ID queued for unlink
    /// (empty when already inactive), or [`VaultError`] on authentication or SQLite failure.
    pub fn disable_emergency_recovery(
        &mut self,
        current_slot_verification: UnlockFactors<'_>,
        now_unix: i64,
    ) -> Result<Vec<[u8; 16]>, VaultError> {
        self.reverify_current_slot(current_slot_verification)?;
        self.ensure_blocks_verified_if_needed()?;
        let existing_check = read_record_optional(
            &self.conn,
            &self.subkeys.record_key,
            &EMERGENCY_POLICY_RECORD_ID,
        )?;
        let Some(prev_check) = existing_check else {
            return Ok(Vec::new());
        };
        if prev_check.kind != RecordKind::EmergencyPolicy {
            return Err(VaultError::AuthenticationFailed);
        }
        let prev_pol = prev_check
            .emergency_policy
            .as_ref()
            .ok_or(VaultError::AuthenticationFailed)?;
        prev_pol
            .validate()
            .map_err(|_| VaultError::AuthenticationFailed)?;
        if !prev_pol.active {
            return Ok(Vec::new());
        }

        let tick = self.next_hlc_tick_scoped(None)?;
        let mutation_probe = self.take_mutation_cache_probe_without_epoch();
        let keys = VaultKeyRing {
            dek: &self.dek,
            subkeys: &self.subkeys,
        };
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (header, slots, mut manifest, mut next_index) = load_cached_transaction_state(
            &transaction,
            &self.dek,
            &self.runtime_index,
            mutation_probe,
        )?;
        let existing = read_record_row(&transaction, keys.record(), &EMERGENCY_POLICY_RECORD_ID)?;
        if existing.kind != RecordKind::EmergencyPolicy {
            return Err(VaultError::AuthenticationFailed);
        }
        let existing_pol = existing
            .emergency_policy
            .as_ref()
            .ok_or(VaultError::AuthenticationFailed)?;
        if !existing_pol.active {
            return Ok(Vec::new());
        }
        let next_epoch = existing_pol
            .policy_epoch
            .max(
                manifest
                    .sync_state
                    .emergency_recovery
                    .as_ref()
                    .map_or(0, |emg| emg.policy_epoch),
            )
            .checked_add(1)
            .ok_or(VaultError::Crypto("emergency policy epoch overflow"))?;
        let retired_object_id = existing_pol.capsule_object_id;
        let disabled_policy = EmergencyPolicyRecord {
            active: false,
            relationship_id: existing_pol.relationship_id,
            owner_display_name: String::new(),
            policy_epoch: next_epoch,
            threshold: DEFAULT_EMERGENCY_THRESHOLD,
            cooldown_hours: DEFAULT_COOLDOWN_HOURS,
            verification_question: None,
            locator_key: Zeroizing::new([0u8; 32]),
            capsule_object_id: [0u8; 16],
            guardians: Vec::new(),
        };
        disabled_policy.validate()?;
        let next_rev = existing
            .revision
            .checked_add(1)
            .ok_or(VaultError::Crypto("emergency policy revision overflow"))?;
        let record = VaultRecord {
            kind: RecordKind::EmergencyPolicy,
            revision: next_rev,
            title: String::new(),
            username: String::new(),
            password: String::new(),
            item_type: ItemType::Login,
            totp: None,
            details: None,
            custom_fields: Vec::new(),
            password_history: Vec::new(),
            history_cleared_hlc: HlcTimestamp::default(),
            url: None,
            notes: None,
            updated_at_unix: now_unix.max(existing.updated_at_unix),
            folder_id: None,
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            trashed_at_unix: None,
            require_step_up: false,
            hlc: existing.max_hlc().max(tick),
            clocks: None,
            shared_folder: None,
            file: None,
            integration_settings: None,
            emergency_policy: Some(disabled_policy),
            guardian_pass: None,
            passkey: None,
        };
        remove_random_chaff(&transaction, &mut next_index.chaff_entries, 2)?;
        let existing_chaff_count = next_index.chaff_entries.len();
        insert_fresh_chaff(&transaction, keys, &mut next_index.chaff_entries, 2)?;
        write_record_row(
            &transaction,
            keys,
            &EMERGENCY_POLICY_RECORD_ID,
            &record,
            true,
        )?;
        next_index.apply_record_transition(
            EMERGENCY_POLICY_RECORD_ID,
            Some(&existing),
            Some(&record),
        )?;
        churn_existing_chaff(
            &transaction,
            keys,
            &mut next_index.chaff_entries,
            existing_chaff_count,
            1,
        )?;
        let channel_hex = manifest.sync_state.channel.blind_channel_id_hex()?;
        let mut retired_set = std::collections::BTreeSet::new();
        if retired_object_id != [0u8; 16] {
            retired_set.insert(retired_object_id);
        }
        if let Some(emg) = manifest.sync_state.emergency_recovery.take() {
            for id in [
                Some(emg.capsule_object_id),
                emg.pending_emergency_capsule.as_ref().map(|p| p.object_id),
                emg.pending_emergency_capsule
                    .as_ref()
                    .and_then(|p| p.previous_object_id),
            ]
            .into_iter()
            .flatten()
            {
                if id != [0u8; 16] {
                    retired_set.insert(id);
                }
            }
        }
        for id in &retired_set {
            sync_engine::retire_emergency_capsule_id(&mut manifest.sync_state, &channel_hex, *id);
        }
        let stamp = commit_transaction_manifest_stamped(
            &transaction,
            &self.dek,
            (&header, &slots),
            &mut manifest,
            &next_index,
            (&[EMERGENCY_POLICY_RECORD_ID], &[]),
        )?;
        let tx_dv = commit_tx_with_dv(transaction, &self.db_path)?;
        self.finish_local_mutation_with_manifest_scoped(next_index, stamp, manifest, tx_dv, false)?;
        self.flush_deferred_wal_checkpoint();
        Ok(retired_set.into_iter().collect())
    }

    /// Authenticates and unwraps a `CYGI1-...` (or `.coyote-guardian`) invite addressed to this
    /// vault's post-quantum `HybridPublicKey`, storing or updating the [`GuardianPassMeta`] row in
    /// `O(|guardian_pass_ids|)` without bumping `items_mutation_epoch`.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked contact `Vault` session handle.
    /// * `invite_token` - Armored `CYGI1-...` token or JSON `.coyote-guardian` payload.
    /// * `now_unix` - Acceptance Unix epoch timestamp in seconds.
    ///
    /// # Returns
    /// `(pass_id, GuardianPassMeta)` persisted in `vault_items`, or [`VaultError`] if the invite is
    /// invalid, addressed to a different vault, or exceeds [`MAX_INDEX_GUARDIAN_PASSES`] (`64`).
    pub fn accept_guardian_invite(
        &mut self,
        invite_token: &str,
        now_unix: i64,
    ) -> Result<(Uuid, GuardianPassMeta), VaultError> {
        self.ensure_blocks_verified_if_needed()?;
        let invite = GuardianInvitePayload::decode_token(invite_token)?;
        let mut pass = invite.open_into_pass(&self.hybrid_seed, &self.public_key, now_unix)?;
        let canonical_id =
            crate::emergency::derive_guardian_pass_id(&pass.relationship_id, &self.public_key);
        let mut tick = self.next_hlc_tick_scoped(None)?;
        let mutation_probe = self.take_mutation_cache_probe_without_epoch();
        let keys = VaultKeyRing {
            dek: &self.dek,
            subkeys: &self.subkeys,
        };
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (header, slots, mut manifest, mut next_index) = load_cached_transaction_state(
            &transaction,
            &self.dek,
            &self.runtime_index,
            mutation_probe,
        )?;
        let existing_row = read_record_optional(&transaction, keys.record(), &canonical_id)?;
        match existing_row {
            Some(prev) => {
                if prev.folder_id.is_some()
                    || next_index
                        .unresolved_personal_folder_members
                        .contains_key(&canonical_id)
                    || next_index.files_by_parent.contains_key(&canonical_id)
                {
                    return Err(VaultError::AuthenticationFailed);
                }
                let prev_floor =
                    prev.updated_at_unix
                        .max(prev.guardian_pass.as_ref().map_or(0, |meta| {
                            meta.accepted_at_unix.max(
                                meta.active_claim
                                    .as_ref()
                                    .map_or(0, |c| c.last_observed_unix.max(c.started_at_unix)),
                            )
                        }));
                if now_unix.saturating_add(crate::emergency::GUARDIAN_CLOCK_ROLLBACK_TOLERANCE_SECS)
                    < prev_floor
                {
                    return Err(VaultError::Crypto(
                        "system clock moved backward during waiting period",
                    ));
                }
                match prev.kind {
                    RecordKind::GuardianPass => {
                        let prev_meta = prev
                            .guardian_pass
                            .as_ref()
                            .ok_or(VaultError::AuthenticationFailed)?;
                        if pass.policy_epoch < prev_meta.policy_epoch {
                            return Err(VaultError::AuthenticationFailed);
                        }
                        pass.accepted_at_unix = prev_meta.accepted_at_unix;
                        if prev_meta.guardian_index == pass.guardian_index
                            && bool::from(
                                prev_meta
                                    .locator_key
                                    .as_slice()
                                    .ct_eq(pass.locator_key.as_slice()),
                            )
                            && let Some(ref claim_ref) = prev_meta.active_claim
                        {
                            let mut claim = claim_ref.clone();
                            let min_unlocks = claim
                                .started_at_unix
                                .checked_add(i64::from(pass.cooldown_hours).saturating_mul(3600))
                                .ok_or(VaultError::Crypto("waiting timer timestamp overflow"))?;
                            claim.unlocks_at_unix = claim.unlocks_at_unix.max(min_unlocks);
                            claim.last_observed_unix = claim
                                .last_observed_unix
                                .max(now_unix.max(claim.started_at_unix));
                            pass.active_claim = Some(claim);
                        }
                    }
                    RecordKind::Tombstone => {
                        if next_index.guardian_pass_ids.len() >= MAX_INDEX_GUARDIAN_PASSES {
                            return Err(VaultError::Crypto(
                                "maximum trusted contact pass limit (64) reached",
                            ));
                        }
                        if pass.accepted_at_unix < prev_floor {
                            pass.accepted_at_unix = prev_floor;
                        }
                    }
                    _ => return Err(VaultError::AuthenticationFailed),
                }
                pass.validate()?;
                if prev.max_hlc() >= tick {
                    let mut clock = self.clock.borrow_mut();
                    clock.observe_local(&prev.max_hlc());
                    tick = next_hlc_tick_from_clocks(
                        &mut clock,
                        &mut self.folder_clocks.borrow_mut(),
                        None,
                    )?;
                }
                let next_rev = prev
                    .revision
                    .checked_add(1)
                    .ok_or(VaultError::Crypto("guardian pass revision overflow"))?;
                let updated = VaultRecord {
                    kind: RecordKind::GuardianPass,
                    revision: next_rev,
                    title: String::new(),
                    username: String::new(),
                    password: String::new(),
                    item_type: ItemType::Login,
                    totp: None,
                    details: None,
                    custom_fields: Vec::new(),
                    password_history: Vec::new(),
                    history_cleared_hlc: HlcTimestamp::default(),
                    url: None,
                    notes: None,
                    updated_at_unix: now_unix.max(prev_floor),
                    folder_id: None,
                    favorite: false,
                    personal_folder_id: None,
                    tags: Vec::new(),
                    trashed_at_unix: None,
                    require_step_up: false,
                    hlc: tick,
                    clocks: None,
                    shared_folder: None,
                    file: None,
                    integration_settings: None,
                    emergency_policy: None,
                    guardian_pass: Some(pass.clone()),
                    passkey: None,
                };
                remove_random_chaff(&transaction, &mut next_index.chaff_entries, 2)?;
                let existing_chaff_count = next_index.chaff_entries.len();
                insert_fresh_chaff(&transaction, keys, &mut next_index.chaff_entries, 2)?;
                write_record_row(&transaction, keys, &canonical_id, &updated, true)?;
                next_index.apply_record_transition(canonical_id, Some(&prev), Some(&updated))?;
                churn_existing_chaff(
                    &transaction,
                    keys,
                    &mut next_index.chaff_entries,
                    existing_chaff_count,
                    1,
                )?;
            }
            None => {
                if next_index.guardian_pass_ids.len() >= MAX_INDEX_GUARDIAN_PASSES {
                    return Err(VaultError::Crypto(
                        "maximum trusted contact pass limit (64) reached",
                    ));
                }
                if next_index
                    .unresolved_personal_folder_members
                    .contains_key(&canonical_id)
                    || next_index.files_by_parent.contains_key(&canonical_id)
                {
                    return Err(VaultError::AuthenticationFailed);
                }
                pass.validate()?;
                let record = VaultRecord {
                    kind: RecordKind::GuardianPass,
                    revision: 1,
                    title: String::new(),
                    username: String::new(),
                    password: String::new(),
                    item_type: ItemType::Login,
                    totp: None,
                    details: None,
                    custom_fields: Vec::new(),
                    password_history: Vec::new(),
                    history_cleared_hlc: HlcTimestamp::default(),
                    url: None,
                    notes: None,
                    updated_at_unix: now_unix,
                    folder_id: None,
                    favorite: false,
                    personal_folder_id: None,
                    tags: Vec::new(),
                    trashed_at_unix: None,
                    require_step_up: false,
                    hlc: tick,
                    clocks: None,
                    shared_folder: None,
                    file: None,
                    integration_settings: None,
                    emergency_policy: None,
                    guardian_pass: Some(pass.clone()),
                    passkey: None,
                };
                let need_expand = next_index.chaff_entries.len() <= MIN_CHAFF_RESERVE;
                remove_random_chaff(&transaction, &mut next_index.chaff_entries, 2)?;
                let existing_chaff_count = next_index.chaff_entries.len();
                if need_expand {
                    insert_fresh_chaff(
                        &transaction,
                        keys,
                        &mut next_index.chaff_entries,
                        CHAFF_BUCKET_QUANTUM,
                    )?;
                }
                write_record_row(&transaction, keys, &canonical_id, &record, false)?;
                next_index.apply_record_transition(canonical_id, None, Some(&record))?;
                insert_fresh_chaff(&transaction, keys, &mut next_index.chaff_entries, 1)?;
                churn_existing_chaff(
                    &transaction,
                    keys,
                    &mut next_index.chaff_entries,
                    existing_chaff_count,
                    2,
                )?;
            }
        }
        let stamp = commit_transaction_manifest_stamped(
            &transaction,
            &self.dek,
            (&header, &slots),
            &mut manifest,
            &next_index,
            (&[canonical_id], &[]),
        )?;
        let tx_dv = commit_tx_with_dv(transaction, &self.db_path)?;
        self.finish_local_mutation_with_manifest_scoped(next_index, stamp, manifest, tx_dv, false)?;
        self.flush_deferred_wal_checkpoint();
        Ok((canonical_id, pass))
    }

    /// Lists all accepted [`GuardianPassMeta`] rows in `O(|guardian_pass_ids|)` via primary-key
    /// point reads driven by `runtime_index.guardian_pass_ids` (`0` full-vault scans).
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    ///
    /// # Returns
    /// `Vec<(Uuid, GuardianPassMeta)>` ordered by `(accepted_at_unix, pass_id)`, or [`VaultError`].
    pub fn list_guardian_passes(&self) -> Result<Vec<(Uuid, GuardianPassMeta)>, VaultError> {
        self.ensure_pool_verified()?;
        let ids: Vec<Uuid> = self
            .runtime_index
            .borrow()
            .guardian_pass_ids
            .iter()
            .copied()
            .collect();
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            let record = read_record_optional(&self.conn, &self.subkeys.record_key, &id)?
                .ok_or(VaultError::AuthenticationFailed)?;
            if record.kind != RecordKind::GuardianPass {
                return Err(VaultError::AuthenticationFailed);
            }
            validate_wire_record(&id, &record)?;
            let meta = record
                .guardian_pass
                .clone()
                .ok_or(VaultError::AuthenticationFailed)?;
            out.push((id, meta));
        }
        out.sort_by(|left, right| {
            left.1
                .accepted_at_unix
                .cmp(&right.1.accepted_at_unix)
                .then_with(|| left.0.cmp(&right.0))
        });
        Ok(out)
    }

    /// Reads a single [`GuardianPassMeta`] by `pass_id` in `O(1)`.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    /// * `pass_id` - Primary-key [`Uuid`] of the `RecordKind::GuardianPass` row.
    ///
    /// # Returns
    /// Validated [`GuardianPassMeta`], or [`VaultError::ItemNotFound`] / [`VaultError::AuthenticationFailed`].
    pub fn get_guardian_pass(&self, pass_id: &Uuid) -> Result<GuardianPassMeta, VaultError> {
        self.get_guardian_pass_with_floor(pass_id)
            .map(|(meta, _)| meta)
    }

    /// Reads a single [`GuardianPassMeta`] by `pass_id` alongside its full persisted causal
    /// wall-clock floor (`max(record.updated_at_unix, accepted_at_unix, claim_floor)`) in `O(1)`.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    /// * `pass_id` - Primary-key [`Uuid`] of the `RecordKind::GuardianPass` row.
    ///
    /// # Returns
    /// `(GuardianPassMeta, causal_floor_unix)`, or [`VaultError::ItemNotFound`] / [`VaultError::AuthenticationFailed`].
    pub fn get_guardian_pass_with_floor(
        &self,
        pass_id: &Uuid,
    ) -> Result<(GuardianPassMeta, i64), VaultError> {
        self.ensure_pool_verified()?;
        if is_reserved_system_record_id(pass_id)
            || !self
                .runtime_index
                .borrow()
                .guardian_pass_ids
                .contains(pass_id)
        {
            return Err(VaultError::ItemNotFound(*pass_id));
        }
        let record = read_record_optional(&self.conn, &self.subkeys.record_key, pass_id)?
            .ok_or(VaultError::AuthenticationFailed)?;
        if record.kind != RecordKind::GuardianPass {
            return Err(VaultError::AuthenticationFailed);
        }
        validate_wire_record(pass_id, &record)?;
        let meta = record
            .guardian_pass
            .clone()
            .ok_or(VaultError::AuthenticationFailed)?;
        let claim_floor = meta.active_claim.as_ref().map_or(0, |claim| {
            claim.last_observed_unix.max(claim.started_at_unix)
        });
        let floor_unix = record
            .updated_at_unix
            .max(meta.accepted_at_unix)
            .max(claim_floor);
        Ok((meta, floor_unix))
    }

    /// Updates `active_claim` on a contact's [`GuardianPassMeta`] in `O(1)` without bumping
    /// `items_mutation_epoch`.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `pass_id` - [`Uuid`] of the target `RecordKind::GuardianPass` row.
    /// * `active_claim` - New [`PendingGuardianClaim`] (or `None` to clear/cancel an active claim).
    /// * `now_unix` - Current Unix epoch timestamp in seconds.
    ///
    /// # Returns
    /// Updated [`GuardianPassMeta`], or [`VaultError`] if `pass_id` is missing or `active_claim` fails validation.
    pub fn update_guardian_pass_claim(
        &mut self,
        pass_id: &Uuid,
        active_claim: Option<PendingGuardianClaim>,
        now_unix: i64,
    ) -> Result<GuardianPassMeta, VaultError> {
        self.ensure_pool_verified()?;
        if is_reserved_system_record_id(pass_id)
            || !self
                .runtime_index
                .borrow()
                .guardian_pass_ids
                .contains(pass_id)
        {
            return Err(VaultError::ItemNotFound(*pass_id));
        }
        let existing = read_record_row(&self.conn, &self.subkeys.record_key, pass_id)?;
        if existing.kind != RecordKind::GuardianPass {
            return Err(VaultError::ItemNotFound(*pass_id));
        }
        let mut meta = existing
            .guardian_pass
            .clone()
            .ok_or(VaultError::AuthenticationFailed)?;
        let prev_claim_floor = meta
            .active_claim
            .as_ref()
            .map_or(0, |prev| prev.last_observed_unix.max(prev.started_at_unix));
        let causal_floor_unix = meta
            .accepted_at_unix
            .max(existing.updated_at_unix)
            .max(prev_claim_floor);
        let validated_claim =
            match active_claim {
                Some(mut next_claim) => {
                    if now_unix
                        .saturating_add(crate::emergency::GUARDIAN_CLOCK_ROLLBACK_TOLERANCE_SECS)
                        < causal_floor_unix
                        || next_claim.last_observed_unix.saturating_add(
                            crate::emergency::GUARDIAN_CLOCK_ROLLBACK_TOLERANCE_SECS,
                        ) < causal_floor_unix
                    {
                        return Err(VaultError::Crypto(
                            "system clock moved backward during waiting period",
                        ));
                    }
                    let is_new_claim = meta.active_claim.as_ref().is_none_or(|prev| {
                        !bool::from(prev.request_id.ct_eq(&next_claim.request_id))
                    });
                    if is_new_claim {
                        if next_claim.started_at_unix.saturating_add(
                            crate::emergency::GUARDIAN_CLOCK_ROLLBACK_TOLERANCE_SECS,
                        ) < causal_floor_unix
                        {
                            return Err(VaultError::Crypto(
                                "system clock moved backward during waiting period",
                            ));
                        }
                        if next_claim.started_at_unix < causal_floor_unix {
                            next_claim.started_at_unix = causal_floor_unix;
                        }
                        if next_claim.last_observed_unix < next_claim.started_at_unix {
                            next_claim.last_observed_unix = next_claim.started_at_unix;
                        }
                        let min_unlocks = next_claim
                            .started_at_unix
                            .checked_add(i64::from(meta.cooldown_hours).saturating_mul(3600))
                            .ok_or(VaultError::Crypto("waiting timer timestamp overflow"))?;
                        if next_claim.unlocks_at_unix < min_unlocks {
                            next_claim.unlocks_at_unix = min_unlocks;
                        }
                    } else if next_claim.last_observed_unix < prev_claim_floor {
                        next_claim.last_observed_unix = prev_claim_floor;
                    }
                    Some(next_claim)
                }
                None => None,
            };
        meta.active_claim = validated_claim;
        meta.validate()?;
        let tick = self.next_hlc_tick_scoped(None)?;
        let next_rev = existing
            .revision
            .checked_add(1)
            .ok_or(VaultError::Crypto("guardian pass revision overflow"))?;
        let updated = VaultRecord {
            kind: RecordKind::GuardianPass,
            revision: next_rev,
            title: String::new(),
            username: String::new(),
            password: String::new(),
            item_type: ItemType::Login,
            totp: None,
            details: None,
            custom_fields: Vec::new(),
            password_history: Vec::new(),
            history_cleared_hlc: HlcTimestamp::default(),
            url: None,
            notes: None,
            updated_at_unix: now_unix.max(causal_floor_unix),
            folder_id: None,
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            trashed_at_unix: None,
            require_step_up: false,
            hlc: existing.max_hlc().max(tick),
            clocks: None,
            shared_folder: None,
            file: None,
            integration_settings: None,
            emergency_policy: None,
            guardian_pass: Some(meta.clone()),
            passkey: None,
        };
        self.update_covered_with_epoch(pass_id, &updated, false)?;
        Ok(meta)
    }

    /// Seals `[relationship_id || locator_key]` from `pass_id` to `recovery_pk` as a `CYEL1-...`
    /// armored locator reply token.
    ///
    /// # Arguments
    /// * `self` - Unlocked guardian `Vault` session handle.
    /// * `pass_id` - [`Uuid`] of the `RecordKind::GuardianPass` row.
    /// * `recovery_pk` - Validated recovering-device [`HybridPublicKey`] from `active_claim`.
    ///
    /// # Returns
    /// Armored `CYEL1-...` token `String`, or [`VaultError`] if `pass_id` is missing or KEM sealing fails.
    pub fn seal_guardian_locator_reply(
        &self,
        pass_id: &Uuid,
        recovery_pk: &HybridPublicKey,
    ) -> Result<String, VaultError> {
        let pass = self.get_guardian_pass(pass_id)?;
        let reply = crate::emergency::EmergencyLocatorReply::seal(
            pass.relationship_id,
            &pass.locator_key,
            recovery_pk,
        )?;
        reply.encode_token()
    }

    /// Decapsulates the guardian's Shamir share $y_i$ from `challenge` using this vault's
    /// [`LockedHybridSeed`] (zeroizing expanded `ML-KEM-1024` private keys) and re-encapsulates
    /// `[guardian_index || y_i]` to `recovery_pk` as a `CYRS1-...` armored share reply token.
    ///
    /// # Arguments
    /// * `self` - Unlocked guardian `Vault` session handle.
    /// * `pass_id` - [`Uuid`] of the `RecordKind::GuardianPass` row.
    /// * `challenge` - Validated Step-2 [`EmergencyShareChallenge`] (`CYEC1`).
    /// * `params` - Validated [`EmergencyCapsuleParams`] extracted from `challenge`.
    /// * `recovery_pk` - Validated recovering-device [`HybridPublicKey`] from `active_claim`.
    ///
    /// # Returns
    /// Armored `CYRS1-...` token `String`, or [`VaultError::AuthenticationFailed`] on mismatch.
    pub fn approve_guardian_share_challenge(
        &self,
        pass_id: &Uuid,
        challenge: &EmergencyShareChallenge,
        params: &EmergencyCapsuleParams,
        recovery_pk: &HybridPublicKey,
    ) -> Result<String, VaultError> {
        let pass = self.get_guardian_pass(pass_id)?;
        if challenge.relationship_id != pass.relationship_id
            || challenge.grant.guardian_index != pass.guardian_index
        {
            return Err(VaultError::AuthenticationFailed);
        }
        let reply = crate::emergency::EmergencyShareReply::approve_from_challenge(
            challenge,
            params,
            recovery_pk,
            &self.hybrid_seed,
            &self.public_key,
        )?;
        reply.encode_token()
    }

    /// Permanently deletes a contact's [`GuardianPassMeta`] (`pass_id`) by replacing it with a
    /// scrubbed [`RecordKind::Tombstone`] under symmetric chaff cover without bumping `items_mutation_epoch`.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `pass_id` - [`Uuid`] of the `RecordKind::GuardianPass` row to delete.
    /// * `now_unix` - Deletion Unix epoch timestamp in seconds.
    ///
    /// # Returns
    /// `Ok(())` once committed and WAL-flushed, or [`VaultError::ItemNotFound`] if `pass_id` is absent.
    pub fn delete_guardian_pass(
        &mut self,
        pass_id: &Uuid,
        now_unix: i64,
    ) -> Result<(), VaultError> {
        self.ensure_blocks_verified_if_needed()?;
        if is_reserved_system_record_id(pass_id)
            || !self
                .runtime_index
                .borrow()
                .guardian_pass_ids
                .contains(pass_id)
        {
            return Err(VaultError::ItemNotFound(*pass_id));
        }
        let tick = self.next_hlc_tick_scoped(None)?;
        let mutation_probe = self.take_mutation_cache_probe_without_epoch();
        let keys = VaultKeyRing {
            dek: &self.dek,
            subkeys: &self.subkeys,
        };
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (header, slots, mut manifest, mut next_index) = load_cached_transaction_state(
            &transaction,
            &self.dek,
            &self.runtime_index,
            mutation_probe,
        )?;
        if !next_index.guardian_pass_ids.contains(pass_id) {
            return Err(VaultError::ItemNotFound(*pass_id));
        }
        let existing = read_record_row(&transaction, keys.record(), pass_id)?;
        if existing.kind != RecordKind::GuardianPass {
            return Err(VaultError::ItemNotFound(*pass_id));
        }
        let prev_pass_floor = existing.guardian_pass.as_ref().map_or(0, |meta| {
            meta.accepted_at_unix.max(
                meta.active_claim
                    .as_ref()
                    .map_or(0, |c| c.last_observed_unix.max(c.started_at_unix)),
            )
        });
        let mut tombstone = existing.scrubbed_tombstone(existing.max_hlc().max(tick));
        tombstone.revision = existing
            .revision
            .checked_add(1)
            .ok_or(VaultError::Crypto("guardian pass revision overflow"))?;
        tombstone.updated_at_unix = now_unix.max(existing.updated_at_unix).max(prev_pass_floor);
        remove_random_chaff(&transaction, &mut next_index.chaff_entries, 2)?;
        let existing_chaff_count = next_index.chaff_entries.len();
        insert_fresh_chaff(&transaction, keys, &mut next_index.chaff_entries, 2)?;
        write_record_row(&transaction, keys, pass_id, &tombstone, true)?;
        next_index.apply_record_transition(*pass_id, Some(&existing), Some(&tombstone))?;
        churn_existing_chaff(
            &transaction,
            keys,
            &mut next_index.chaff_entries,
            existing_chaff_count,
            1,
        )?;
        let stamp = commit_transaction_manifest_stamped(
            &transaction,
            &self.dek,
            (&header, &slots),
            &mut manifest,
            &next_index,
            (&[*pass_id], &[]),
        )?;
        let tx_dv = commit_tx_with_dv(transaction, &self.db_path)?;
        self.finish_local_mutation_with_manifest_scoped(next_index, stamp, manifest, tx_dv, false)?;
        self.flush_deferred_wal_checkpoint();
        Ok(())
    }

    /// Tombstones any unmaterialized personal `RecordKind::File` rows (`local_storage.is_none()`)
    /// and clears `pending_file_manifests` inside one `BEGIN IMMEDIATE` transaction prior to
    /// emergency recovery channel cutover so missing `<old_channel>` `0x04` CAS slices never abort
    /// `prepare_recovery_kit_rotation_for_cutover` with `VaultError::FileNotFound`.
    ///
    /// # Arguments
    /// * `&mut self` - Mutable unlocked [`Vault`] handle prior to recovery-kit cutover preparation.
    ///
    /// # Returns
    /// Count of unmaterialized `RecordKind::File` rows tombstoned or pending manifests cleared, or [`VaultError`].
    pub(super) fn tombstone_unmaterialized_pending_files_for_cutover(
        &mut self,
    ) -> Result<usize, VaultError> {
        self.ensure_blocks_verified_if_needed()?;
        if self.with_verified_manifest(|m| m.sync_state.pending_file_manifests.is_empty())? {
            return Ok(0);
        }
        let mutation_probe = self.take_mutation_cache_probe_without_epoch();
        let keys = VaultKeyRing::new(&self.dek, &self.subkeys);
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (header, slots, mut manifest, mut next_index) = load_cached_transaction_state(
            &transaction,
            &self.dek,
            &self.runtime_index,
            mutation_probe,
        )?;
        let candidate_ids: std::collections::BTreeSet<Uuid> = manifest
            .sync_state
            .pending_file_manifests
            .keys()
            .copied()
            .collect();
        let mut unmaterialized = Vec::new();
        for file_id in candidate_ids {
            if let Some(rec) = read_record_optional(&transaction, keys.record(), &file_id)?
                && rec.kind == RecordKind::File
                && rec
                    .file
                    .as_ref()
                    .is_none_or(|meta| meta.local_storage.is_none())
            {
                unmaterialized.push((file_id, rec));
            }
        }
        let cleared_manifests = manifest.sync_state.pending_file_manifests.len();
        if unmaterialized.is_empty() && cleared_manifests == 0 {
            let slots_hash = slots_sha384(&slots);
            let stamp = (
                header.slots_manifest.salt,
                header.slots_manifest.nonce,
                slots_hash,
            );
            let tx_dv = sqlite_data_version(&transaction)?;
            drop(transaction);
            if sqlite_data_version(&self.conn).ok() == Some(tx_dv) {
                let blocks_match = self
                    .blocks_cache
                    .borrow()
                    .as_ref()
                    .is_some_and(|bc| bc.data_version == tx_dv);
                *self.runtime_index.borrow_mut() = next_index;
                *self.manifest_cache.borrow_mut() = Some(CachedManifestState::new(
                    tx_dv,
                    self.identity_commitment,
                    stamp.0,
                    stamp.1,
                    stamp.2,
                    manifest,
                )?);
                self.index_data_version.set(Some(tx_dv));
                self.items_verified_version.set(Some(tx_dv));
                self.blocks_verified_version
                    .set(blocks_match.then_some(tx_dv));
            }
            return Ok(0);
        }
        manifest.sync_state.pending_file_manifests.clear();
        if unmaterialized.is_empty() {
            let stamp = commit_transaction_manifest_stamped(
                &transaction,
                &self.dek,
                (&header, &slots),
                &mut manifest,
                &next_index,
                (&[], &[]),
            )?;
            let tx_dv = commit_tx_with_dv(transaction, &self.db_path)?;
            self.finish_local_mutation_with_manifest_scoped(
                next_index, stamp, manifest, tx_dv, false,
            )?;
            self.flush_deferred_wal_checkpoint();
            return Ok(cleared_manifests);
        }

        let now = current_unix_time()?;
        let mut personal_clock = self.clock.borrow().clone();
        let mut folder_clocks = self.folder_clocks.borrow().clone();
        observe_clocks_from_index(&mut personal_clock, &mut folder_clocks, &next_index);
        remove_random_chaff(&transaction, &mut next_index.chaff_entries, 2)?;
        let existing_chaff_count = next_index.chaff_entries.len();
        insert_fresh_chaff(&transaction, keys, &mut next_index.chaff_entries, 2)?;
        let mut dirty_ids = Vec::with_capacity(unmaterialized.len());
        let mut purged_set = std::collections::BTreeSet::new();
        let mut evicted_shared_rows = 0usize;
        for (id, record) in unmaterialized {
            manifest.sync_state.file_cas_blobs.remove(&id);
            purged_set.insert(id);
            if let Some(fid) = record.folder_id {
                delete_row(&transaction, &id)?;
                next_index.apply_record_transition(id, Some(&record), None)?;
                manifest.sync_state.dirty_record_ids.remove(&id);
                if let Some(dirty_set) = manifest.sync_state.dirty_shared_records.get_mut(&fid) {
                    dirty_set.remove(&id);
                    if dirty_set.is_empty() {
                        manifest.sync_state.dirty_shared_records.remove(&fid);
                    }
                }
                evicted_shared_rows = evicted_shared_rows.saturating_add(1);
                continue;
            }
            personal_clock.observe_local(&record.max_hlc());
            let tick = next_hlc_tick_from_clocks(&mut personal_clock, &mut folder_clocks, None)?;
            let mut tombstone = record.scrubbed_tombstone(tick);
            tombstone.revision = record
                .revision
                .checked_add(1)
                .ok_or(VaultError::Crypto("item revision overflow"))?;
            tombstone.updated_at_unix = record.updated_at_unix.max(now);
            write_record_row(&transaction, keys, &id, &tombstone, true)?;
            next_index.apply_record_transition(id, Some(&record), Some(&tombstone))?;
            dirty_ids.push(id);
        }
        if evicted_shared_rows > 0 {
            insert_fresh_chaff(
                &transaction,
                keys,
                &mut next_index.chaff_entries,
                evicted_shared_rows,
            )?;
        }
        churn_existing_chaff(
            &transaction,
            keys,
            &mut next_index.chaff_entries,
            existing_chaff_count,
            1,
        )?;
        let dropped_count = purged_set.len().max(cleared_manifests);
        let before_breach_len = manifest.security_state.breach_cache.len();
        manifest
            .security_state
            .breach_cache
            .retain(|entry| !purged_set.contains(&entry.item_id));
        let breach_cache_changed = manifest.security_state.breach_cache.len() != before_breach_len;
        let stamp = commit_transaction_manifest_stamped(
            &transaction,
            &self.dek,
            (&header, &slots),
            &mut manifest,
            &next_index,
            (&dirty_ids, &dirty_ids),
        )?;
        if breach_cache_changed {
            self.breach_cache_mutation_epoch
                .set(self.breach_cache_mutation_epoch.get().saturating_add(1));
        }
        let tx_dv = commit_tx_with_dv(transaction, &self.db_path)?;
        *self.clock.borrow_mut() = personal_clock;
        *self.folder_clocks.borrow_mut() = folder_clocks;
        self.finish_local_mutation_with_manifest_scoped(next_index, stamp, manifest, tx_dv, true)?;
        self.flush_deferred_wal_checkpoint();
        Ok(dropped_count)
    }
}
