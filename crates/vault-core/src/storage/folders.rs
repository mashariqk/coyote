// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Personal Folder CRUD and post-quantum `SharedFolder` membership, invitation, revocation,
//! delta/checkpoint bundle sealing, and CRDT merge reconciliation (`ADR-008`, `ADR-027`, `ADR-034`).
//!
//! Preserves `O(1)` out-of-order personal folder self-healing and monotonic `grant_seq` checks.

use super::*;

impl Vault {
    /// Looks up `folder_id` in `runtime_index.personal_folder_ids`, decrypts its `vault_items` row,
    /// and validates that it is a well-formed `RecordKind::PersonalFolder`.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    /// * `folder_id` - UUID of the personal folder to fetch.
    ///
    /// # Returns
    /// Validated `RecordKind::PersonalFolder` [`VaultRecord`], or [`VaultError::FolderNotFound`] if
    /// not indexed, or [`VaultError::AuthenticationFailed`] if the indexed row is missing or corrupted.
    pub(super) fn personal_folder_record(
        &self,
        folder_id: &Uuid,
    ) -> Result<VaultRecord, VaultError> {
        self.ensure_pool_verified()?;
        if !self
            .runtime_index
            .borrow()
            .personal_folder_ids
            .contains(folder_id)
        {
            return Err(VaultError::FolderNotFound(*folder_id));
        }
        let record = read_record_optional(&self.conn, &self.subkeys.record_key, folder_id)?
            .ok_or(VaultError::AuthenticationFailed)?;
        if record.kind != RecordKind::PersonalFolder {
            return Err(VaultError::AuthenticationFailed);
        }
        validate_wire_record(folder_id, &record)?;
        Ok(record)
    }

    /// Validates that an optional `personal_folder_id` resolves to an existing
    /// `RecordKind::PersonalFolder`.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    /// * `folder_id` - Optional personal folder UUID (`None` succeeds immediately).
    ///
    /// # Returns
    /// `Ok(())` when `folder_id` is `None` or valid, or [`VaultError::FolderNotFound`] /
    /// [`VaultError::AuthenticationFailed`] otherwise.
    pub(super) fn validate_personal_folder_id(
        &self,
        folder_id: Option<Uuid>,
    ) -> Result<(), VaultError> {
        if let Some(folder_id) = folder_id {
            self.personal_folder_record(&folder_id)?;
        }
        Ok(())
    }

    /// Creates a new encrypted `RecordKind::PersonalFolder` with a validated, ASCII-case-insensitive
    /// unique `name` under symmetric chaff cover.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `name` - Display name for the personal folder (validated for length and control/bidi characters).
    ///
    /// # Returns
    /// Newly assigned personal folder `Uuid`, or [`VaultError::Crypto`] if `name` is invalid or duplicates an existing folder.
    pub fn create_personal_folder(&mut self, name: &str) -> Result<Uuid, VaultError> {
        validate_personal_folder_name(name)?;
        if self
            .list_personal_folders()?
            .iter()
            .any(|folder| folder.name.eq_ignore_ascii_case(name))
        {
            return Err(VaultError::Crypto("personal folder name already exists"));
        }
        let folder_id = generate_uuid()?;
        let record = VaultRecord {
            kind: RecordKind::PersonalFolder,
            revision: 1,
            title: name.to_owned(),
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
            updated_at_unix: current_unix_time()?,
            folder_id: None,
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            trashed_at_unix: None,
            require_step_up: false,
            hlc: self.next_hlc_tick_scoped(None)?,
            clocks: None,
            shared_folder: None,
            file: None,
            integration_settings: None,
            emergency_policy: None,
            guardian_pass: None,
            passkey: None,
        };
        self.insert_covered(folder_id, &record)?;
        Ok(folder_id)
    }

    /// Decrypts and returns all `RecordKind::PersonalFolder` summaries in `O(|personal_folders|)`
    /// via primary-key point reads driven by `runtime_index.personal_folder_ids`.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    ///
    /// # Returns
    /// `Vec<PersonalFolderSummary>` ordered by folder UUID, or [`VaultError::AuthenticationFailed`]
    /// if any indexed folder row is missing or invalid.
    pub fn list_personal_folders(&self) -> Result<Vec<PersonalFolderSummary>, VaultError> {
        self.ensure_pool_verified()?;
        let folder_ids = self
            .runtime_index
            .borrow()
            .personal_folder_ids
            .iter()
            .copied()
            .collect::<Vec<_>>();
        let mut folders = Vec::with_capacity(folder_ids.len());
        for id in folder_ids {
            let record = read_record_optional(&self.conn, &self.subkeys.record_key, &id)?
                .ok_or(VaultError::AuthenticationFailed)?;
            if record.kind != RecordKind::PersonalFolder {
                return Err(VaultError::AuthenticationFailed);
            }
            validate_wire_record(&id, &record)?;
            folders.push(PersonalFolderSummary {
                folder_id: id,
                revision: record.revision,
                name: record.title.clone(),
                updated_at_unix: record.updated_at_unix,
            });
        }
        Ok(folders)
    }

    /// Renames an existing `RecordKind::PersonalFolder` to `new_name` (enforcing case-insensitive
    /// uniqueness across personal folders), increments its revision and HLC, and updates with chaff cover.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `folder_id` - UUID of the existing personal folder to rename.
    /// * `new_name` - Validated replacement folder display name.
    ///
    /// # Returns
    /// Incremented `u64` revision counter of the personal folder, or [`VaultError::FolderNotFound`]
    /// / [`VaultError::Crypto`] if missing, invalid, or colliding with another folder name.
    pub fn rename_personal_folder(
        &mut self,
        folder_id: &Uuid,
        new_name: &str,
    ) -> Result<u64, VaultError> {
        validate_personal_folder_name(new_name)?;
        let existing = self.personal_folder_record(folder_id)?;
        if self.list_personal_folders()?.iter().any(|folder| {
            folder.folder_id != *folder_id && folder.name.eq_ignore_ascii_case(new_name)
        }) {
            return Err(VaultError::Crypto("personal folder name already exists"));
        }
        let mut updated = existing.clone();
        updated.title = new_name.to_owned();
        updated.revision = existing
            .revision
            .checked_add(1)
            .ok_or(VaultError::Crypto("item revision overflow"))?;
        updated.hlc = self.next_hlc_tick_scoped(None)?;
        updated.updated_at_unix = current_unix_time()?.max(existing.updated_at_unix);
        updated.clocks = None;
        self.update_covered(folder_id, &updated)?;
        Ok(updated.revision)
    }

    /// Deletes a `RecordKind::PersonalFolder` inside `BEGIN IMMEDIATE` by replacing its row with a
    /// scrubbed `RecordKind::Tombstone`, atomically unfiling (`personal_folder_id = None`) every
    /// `RecordKind::Real` item assigned to it with updated `FieldClocks.organization`, and rotating chaff.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `folder_id` - UUID of the personal folder to delete.
    ///
    /// # Returns
    /// `Vec<Uuid>` listing all items that were unfiled from `folder_id`, or
    /// [`VaultError::FolderNotFound`] if `folder_id` does not exist.
    pub fn delete_personal_folder(&mut self, folder_id: &Uuid) -> Result<Vec<Uuid>, VaultError> {
        self.ensure_blocks_verified_if_needed()?;
        let tick = self.next_hlc_tick_scoped(None)?;
        let mutation_probe = self.take_mutation_cache_probe();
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
        if !next_index.personal_folder_ids.contains(folder_id) {
            return Err(VaultError::FolderNotFound(*folder_id));
        }
        let folder_record = read_record_optional(&transaction, keys.record(), folder_id)?
            .ok_or(VaultError::AuthenticationFailed)?;
        if folder_record.kind != RecordKind::PersonalFolder {
            return Err(VaultError::AuthenticationFailed);
        }
        let member_ids: Vec<Uuid> = next_index
            .personal_folder_members
            .get(folder_id)
            .map(|members| members.iter().copied().collect())
            .unwrap_or_default();
        let now = current_unix_time()?;
        let mut dirty_ids = Vec::with_capacity(1 + member_ids.len());
        let mut unfiled_item_ids = Vec::with_capacity(member_ids.len());
        let mut personal_clock = self.clock.borrow().clone();
        let mut folder_clocks = self.folder_clocks.borrow().clone();
        observe_clocks_from_index(&mut personal_clock, &mut folder_clocks, &next_index);
        {
            let mut tombstone = folder_record.scrubbed_tombstone(tick);
            tombstone.revision = folder_record
                .revision
                .checked_add(1)
                .ok_or(VaultError::Crypto("item revision overflow"))?;
            tombstone.updated_at_unix = now.max(folder_record.updated_at_unix);
            write_record_row(&transaction, keys, folder_id, &tombstone, true)?;
            next_index.apply_record_transition(
                *folder_id,
                Some(&folder_record),
                Some(&tombstone),
            )?;
            record_shared_sync_transition(
                &mut manifest.sync_state,
                &next_index,
                *folder_id,
                Some(&folder_record),
                Some(&tombstone),
            );
            dirty_ids.push(*folder_id);
        }
        for record_id in member_ids {
            let record = read_record_optional(&transaction, keys.record(), &record_id)?
                .ok_or(VaultError::AuthenticationFailed)?;
            if record.kind != RecordKind::Real || record.personal_folder_id != Some(*folder_id) {
                return Err(VaultError::AuthenticationFailed);
            }
            let mut updated = record.clone();
            let item_tick = next_hlc_tick_from_clocks(
                &mut personal_clock,
                &mut folder_clocks,
                updated.folder_id,
            )?;
            updated.personal_folder_id = None;
            updated.revision = updated
                .revision
                .checked_add(1)
                .ok_or(VaultError::Crypto("item revision overflow"))?;
            let mut clocks = FieldClocks::for_record(&updated);
            clocks.organization = item_tick;
            updated.hlc = updated.max_hlc().max(item_tick);
            updated.updated_at_unix = now.max(updated.updated_at_unix);
            updated.clocks = clocks.into_normalized_option_for_record(&updated, updated.hlc);
            write_record_row(&transaction, keys, &record_id, &updated, true)?;
            next_index.apply_record_transition(record_id, Some(&record), Some(&updated))?;
            record_shared_sync_transition(
                &mut manifest.sync_state,
                &next_index,
                record_id,
                Some(&record),
                Some(&updated),
            );
            dirty_ids.push(record_id);
            unfiled_item_ids.push(record_id);
        }
        remove_random_chaff(&transaction, &mut next_index.chaff_entries, 2)?;
        let existing_chaff_count = next_index.chaff_entries.len();
        insert_fresh_chaff(&transaction, keys, &mut next_index.chaff_entries, 2)?;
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
            (&dirty_ids, &[]),
        )?;
        let tx_dv = commit_tx_with_dv(transaction, &self.db_path)?;
        *self.clock.borrow_mut() = personal_clock;
        *self.folder_clocks.borrow_mut() = folder_clocks;
        self.finish_local_mutation_with_manifest(next_index, stamp, manifest, tx_dv)?;
        Ok(unfiled_item_ids)
    }

    /// Creates a new post-quantum `RecordKind::SharedFolder` at `key_epoch = 1` with a fresh
    /// 256-bit `FEK`, reverse hash-ratchet `SharedEpochAnchor` (`SYNC_OBJECT_BYTES_V1`), and this
    /// vault enrolled as `"owner"`, persisting under symmetric chaff cover.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle becoming the shared-folder owner.
    /// * `name` - Validated shared-folder display name (`1..=256` characters, no control/bidi characters).
    ///
    /// # Returns
    /// Newly assigned shared folder `Uuid`, or [`VaultError::Crypto`] / [`VaultError`] on validation or commit failure.
    pub fn create_shared_folder(&mut self, name: &str) -> Result<Uuid, VaultError> {
        validate_folder_name(name)?;
        let folder_id = generate_uuid()?;
        let fek = LockedKey::generate()?;
        let epoch_root = crate::pqc::folder_epoch_root(&self.hybrid_seed, &folder_id)?;
        let epoch_anchor = SharedEpochAnchor {
            token: crate::pqc::advance_epoch_token(&epoch_root, MAX_FOLDER_EPOCHS - 1),
            object_bytes: SYNC_OBJECT_BYTES_V1,
        };
        let owner_fingerprint = self.public_key.short_fingerprint();
        let owner_bundle = RecipientKeyBundle::from_public_key(&self.public_key);
        let owner = crate::sharing::FolderMember {
            label: "owner".into(),
            fingerprint: owner_fingerprint.clone(),
            max_supported_object_bytes: owner_bundle.max_supported_object_bytes,
            bundle: owner_bundle,
        };
        let meta = SharedFolderMeta {
            key_epoch: 1,
            grant_seq: 1,
            owner_fingerprint,
            fek_base64: STANDARD_NO_PAD.encode(fek.expose()),
            epoch_anchor,
            members: vec![owner],
            required_upgrade_object_bytes: None,
        };
        let record = VaultRecord {
            kind: RecordKind::SharedFolder,
            revision: 1,
            title: name.to_owned(),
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
            updated_at_unix: current_unix_time()?,
            folder_id: Some(folder_id),
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            trashed_at_unix: None,
            require_step_up: false,
            hlc: self.next_hlc_tick_scoped(Some(folder_id))?,
            clocks: None,
            shared_folder: Some(meta),
            file: None,
            integration_settings: None,
            emergency_policy: None,
            guardian_pass: None,
            passkey: None,
        };
        self.insert_covered(folder_id, &record)?;
        Ok(folder_id)
    }

    /// Decrypts and summarizes all `RecordKind::SharedFolder` records in `O(|shared_folders|)` via
    /// primary-key point reads from `runtime_index.shared_folder_ids`.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    ///
    /// # Returns
    /// `Vec<SharedFolderSummary>` ordered by folder UUID, or [`VaultError::AuthenticationFailed`]
    /// if any indexed shared-folder row is missing or fails wire validation.
    pub fn list_shared_folders(&self) -> Result<Vec<SharedFolderSummary>, VaultError> {
        self.ensure_pool_verified()?;
        let folder_ids = self
            .runtime_index
            .borrow()
            .shared_folder_ids
            .iter()
            .copied()
            .collect::<Vec<_>>();
        if folder_ids.is_empty() {
            return Ok(Vec::new());
        }
        let fingerprint = self.public_key.short_fingerprint();
        let mut folders = Vec::with_capacity(folder_ids.len());
        for id in folder_ids {
            let record = read_record_optional(&self.conn, &self.subkeys.record_key, &id)?
                .ok_or(VaultError::AuthenticationFailed)?;
            if record.kind != RecordKind::SharedFolder {
                return Err(VaultError::AuthenticationFailed);
            }
            validate_wire_record(&id, &record)?;
            let meta = record
                .shared_folder
                .as_ref()
                .ok_or(VaultError::AuthenticationFailed)?;
            folders.push(SharedFolderSummary {
                folder_id: record.folder_id.unwrap_or(id),
                name: record.title.clone(),
                key_epoch: meta.key_epoch,
                member_count: meta.members.len(),
                is_owner: meta.owner_fingerprint == fingerprint,
            });
        }
        Ok(folders)
    }

    /// Enrolls `recipient` into owner-managed shared folder `folder_id` (up to
    /// `MAX_FOLDER_MEMBERS`), seals a hybrid `X25519` + `ML-KEM-1024` [`FolderInviteEnvelope`]
    /// authenticating the owner's grant, and persists the updated member roster with chaff cover.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle belonging to the folder owner.
    /// * `folder_id` - UUID of the `RecordKind::SharedFolder` to share.
    /// * `member_label` - Display label for the invited member (`1..=64` non-control characters).
    /// * `recipient` - Recipient's hybrid post-quantum [`RecipientKeyBundle`].
    ///
    /// # Returns
    /// Sealed [`FolderInviteEnvelope`] ready for out-of-band delivery to `recipient`, or
    /// [`VaultError::FolderNotFound`], [`VaultError::UpdateRequired`], or [`VaultError::Crypto`] on failure.
    pub fn invite_folder_member(
        &mut self,
        folder_id: &Uuid,
        member_label: &str,
        recipient: &RecipientKeyBundle,
    ) -> Result<FolderInviteEnvelope, VaultError> {
        validate_slot_label(member_label)?;
        let (record_id, existing) = self.folder_record(folder_id)?;
        let mut meta = existing
            .shared_folder
            .clone()
            .ok_or(VaultError::FolderNotFound(*folder_id))?;
        self.require_folder_owner(&meta)?;
        if let Some(required_object_bytes) = meta.required_upgrade_object_bytes {
            return Err(VaultError::UpdateRequired {
                required_object_bytes,
            });
        }
        meta.epoch_anchor.validate()?;
        let public_key = recipient.to_public_key()?;
        if recipient.max_supported_object_bytes < meta.epoch_anchor.object_bytes {
            return Err(VaultError::Crypto(
                "recipient does not support this shared folder's storage format",
            ));
        }
        let fingerprint = public_key.short_fingerprint();
        if meta.members.len() >= MAX_FOLDER_MEMBERS
            || meta
                .members
                .iter()
                .any(|member| member.fingerprint == fingerprint)
        {
            return Err(VaultError::Crypto(
                "folder member limit reached or duplicate member",
            ));
        }
        meta.members.push(crate::sharing::FolderMember {
            label: member_label.to_owned(),
            fingerprint,
            max_supported_object_bytes: recipient.max_supported_object_bytes,
            bundle: recipient.clone(),
        });
        meta.grant_seq = meta
            .grant_seq
            .checked_add(1)
            .ok_or(VaultError::Crypto("folder grant sequence overflow"))?;
        let object_bytes = meta.epoch_anchor.object_bytes;
        let grant = grant_from_meta(*folder_id, &existing.title, &meta);
        let sealed_grant = crate::sharing::sealed_owner_folder_grant(
            &self.hybrid_seed,
            &self.public_key,
            &public_key,
            &grant,
            &folder_invite_aad(object_bytes),
        )?;
        let mut updated = existing;
        updated.shared_folder = Some(meta);
        updated.revision = updated
            .revision
            .checked_add(1)
            .ok_or(VaultError::Crypto("item revision overflow"))?;
        updated.hlc = self.next_hlc_tick_scoped(Some(*folder_id))?;
        self.update_covered(&record_id, &updated)?;
        Ok(FolderInviteEnvelope {
            version: FORMAT_VERSION,
            object_bytes,
            sealed_grant,
        })
    }

    /// Renames an owner-managed `RecordKind::SharedFolder` to `new_name` and monotonically
    /// advances `SharedFolderMeta::grant_seq` so replayed older same-epoch sync bundles cannot
    /// revert the renamed title on member vaults.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle belonging to the folder owner.
    /// * `folder_id` - UUID of the `RecordKind::SharedFolder` to rename.
    /// * `new_name` - Validated replacement folder title (`1..=256` non-control/non-BiDi chars).
    ///
    /// # Returns
    /// Incremented `grant_seq` (`u64`) committed on the shared folder, or [`VaultError`] if not the
    /// folder owner, `new_name` is invalid, or `folder_id` does not exist.
    pub fn rename_shared_folder(
        &mut self,
        folder_id: &Uuid,
        new_name: &str,
    ) -> Result<u64, VaultError> {
        validate_folder_name(new_name)?;
        let (record_id, existing) = self.folder_record(folder_id)?;
        let mut meta = existing
            .shared_folder
            .clone()
            .ok_or(VaultError::FolderNotFound(*folder_id))?;
        self.require_folder_owner(&meta)?;
        if let Some(required_object_bytes) = meta.required_upgrade_object_bytes {
            return Err(VaultError::UpdateRequired {
                required_object_bytes,
            });
        }
        meta.epoch_anchor.validate()?;
        meta.grant_seq = meta
            .grant_seq
            .checked_add(1)
            .ok_or(VaultError::Crypto("folder grant sequence overflow"))?;
        let next_grant_seq = meta.grant_seq;
        let mut updated = existing;
        updated.title = new_name.to_owned();
        updated.shared_folder = Some(meta);
        updated.revision = updated
            .revision
            .checked_add(1)
            .ok_or(VaultError::Crypto("item revision overflow"))?;
        updated.updated_at_unix = current_unix_time()?.max(updated.updated_at_unix);
        updated.hlc = self.next_hlc_tick_scoped(Some(*folder_id))?;
        self.update_covered(&record_id, &updated)?;
        Ok(next_grant_seq)
    }

    /// Decapsulates and authenticates an incoming [`FolderInviteEnvelope`], verifies owner
    /// proof-of-origin, hash-ratchet epoch continuity (if upgrading an existing folder), and
    /// `object_bytes` support, and persists the `RecordKind::SharedFolder` anchor with chaff cover.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle of the invited recipient.
    /// * `invite` - Hybrid post-quantum [`FolderInviteEnvelope`] issued by the folder owner.
    ///
    /// # Returns
    /// Accepted shared folder `Uuid`, or [`VaultError::AuthenticationFailed`] /
    /// [`VaultError::UpdateRequired`] if tampered, replayed at a stale epoch, or requiring an app upgrade.
    pub fn accept_folder_invite(
        &mut self,
        invite: &FolderInviteEnvelope,
    ) -> Result<Uuid, VaultError> {
        if invite.version != FORMAT_VERSION || !is_valid_object_bytes_shape(invite.object_bytes) {
            return Err(VaultError::AuthenticationFailed);
        }
        let padded = self.open_shared_payload(
            &invite.sealed_grant,
            &folder_invite_aad(invite.object_bytes),
        )?;
        let serialized = unpad_payload(&padded)?;
        let grant: FolderKeyGrant =
            serde_json::from_slice(serialized).map_err(|_| VaultError::AuthenticationFailed)?;
        if grant.object_bytes != invite.object_bytes {
            return Err(VaultError::AuthenticationFailed);
        }
        validate_folder_grant(
            &grant,
            &grant.folder_id,
            grant.key_epoch,
            &self.hybrid_seed,
            &self.public_key,
        )?;
        if !grant
            .members
            .iter()
            .any(|member| member.fingerprint == self.public_key.short_fingerprint())
        {
            return Err(VaultError::AuthenticationFailed);
        }
        let folder_id = grant.folder_id;
        self.ensure_pool_verified()?;
        {
            let rt = self.runtime_index.borrow();
            if rt.personal_folder_ids.contains(&folder_id)
                || rt.personal_folder_members.contains_key(&folder_id)
                || rt
                    .unresolved_personal_folder_members
                    .contains_key(&folder_id)
                || rt.file_parents.contains_key(&folder_id)
                || rt.files_by_parent.contains_key(&folder_id)
            {
                return Err(VaultError::AuthenticationFailed);
            }
        }
        let existing_record =
            read_record_optional(&self.conn, &self.subkeys.record_key, &folder_id)?;
        let next_revision = if let Some(existing) = &existing_record {
            if existing.kind != RecordKind::SharedFolder {
                return Err(VaultError::AuthenticationFailed);
            }
            let existing_meta = existing
                .shared_folder
                .as_ref()
                .ok_or(VaultError::AuthenticationFailed)?;
            if (grant.key_epoch, grant.grant_seq)
                <= (existing_meta.key_epoch, existing_meta.grant_seq)
                || grant.grant_seq <= existing_meta.grant_seq
                || grant.owner_fingerprint != existing_meta.owner_fingerprint
                || !bool::from(
                    crate::pqc::advance_epoch_token(
                        &grant.epoch_token,
                        grant.key_epoch - existing_meta.key_epoch,
                    )
                    .ct_eq(&existing_meta.epoch_anchor.token),
                )
            {
                return Err(VaultError::AuthenticationFailed);
            }
            if grant.key_epoch == existing_meta.key_epoch {
                let grant_fek = crate::sharing::locked_fek_base64(&grant.fek_base64)?;
                let existing_fek = crate::sharing::locked_fek(existing_meta)?;
                if grant.object_bytes != existing_meta.epoch_anchor.object_bytes
                    || !bool::from(grant_fek.expose().ct_eq(existing_fek.expose()))
                {
                    return Err(VaultError::AuthenticationFailed);
                }
            }
            existing
                .revision
                .checked_add(1)
                .ok_or(VaultError::Crypto("item revision overflow"))?
        } else {
            1
        };
        if let Err(VaultError::UpdateRequired {
            required_object_bytes,
        }) = ensure_supported_object_bytes(grant.object_bytes)
        {
            if let Some(mut existing) = existing_record
                && let Some(meta) = existing.shared_folder.as_mut()
            {
                meta.required_upgrade_object_bytes = Some(
                    meta.required_upgrade_object_bytes
                        .map_or(required_object_bytes, |prev| {
                            prev.max(required_object_bytes)
                        }),
                );
                existing.revision = next_revision;
                existing.hlc = self.next_hlc_tick_scoped(Some(folder_id))?;
                self.update_covered(&folder_id, &existing)?;
            }
            return Err(VaultError::UpdateRequired {
                required_object_bytes,
            });
        }
        let meta = SharedFolderMeta {
            key_epoch: grant.key_epoch,
            grant_seq: grant.grant_seq,
            owner_fingerprint: grant.owner_fingerprint.clone(),
            fek_base64: grant.fek_base64.clone(),
            epoch_anchor: SharedEpochAnchor {
                token: grant.epoch_token,
                object_bytes: grant.object_bytes,
            },
            members: grant.members.clone(),
            required_upgrade_object_bytes: None,
        };
        let record = VaultRecord {
            kind: RecordKind::SharedFolder,
            revision: next_revision,
            title: grant.name.clone(),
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
            updated_at_unix: current_unix_time()?,
            folder_id: Some(folder_id),
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            trashed_at_unix: None,
            require_step_up: false,
            hlc: self.next_hlc_tick_scoped(Some(folder_id))?,
            clocks: None,
            shared_folder: Some(meta),
            file: None,
            integration_settings: None,
            emergency_policy: None,
            guardian_pass: None,
            passkey: None,
        };
        if existing_record.is_some() {
            self.update_covered(&folder_id, &record)?;
        } else {
            self.insert_covered(folder_id, &record)?;
        }
        Ok(folder_id)
    }

    /// Removes `member_fingerprint` from owner-managed shared folder `folder_id`, advances
    /// `key_epoch` by `1` with a freshly generated 256-bit `FEK` and ratcheted reverse-hash epoch
    /// token, commits the rotated folder metadata, and exports a re-encrypted
    /// [`SharedFolderSyncBundle`] containing fresh hybrid grants for remaining members.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle belonging to the folder owner.
    /// * `folder_id` - UUID of the `RecordKind::SharedFolder` to rekey.
    /// * `member_fingerprint` - Short public-key fingerprint of the non-owner member to revoke.
    ///
    /// # Returns
    /// Re-keyed [`SharedFolderSyncBundle`] ready for publication to the shared blind channel, or
    /// [`VaultError::FolderNotFound`], [`VaultError::UpdateRequired`], or [`VaultError::Crypto`] on failure.
    pub fn revoke_folder_member(
        &mut self,
        folder_id: &Uuid,
        member_fingerprint: &str,
    ) -> Result<SharedFolderSyncBundle, VaultError> {
        let (record_id, existing) = self.folder_record(folder_id)?;
        let mut meta = existing
            .shared_folder
            .clone()
            .ok_or(VaultError::FolderNotFound(*folder_id))?;
        self.require_folder_owner(&meta)?;
        if let Some(required_object_bytes) = meta.required_upgrade_object_bytes {
            return Err(VaultError::UpdateRequired {
                required_object_bytes,
            });
        }
        meta.epoch_anchor.validate()?;
        let normalized_fp: String = member_fingerprint
            .chars()
            .filter(|ch| !ch.is_ascii_whitespace() && *ch != '-' && *ch != ':')
            .map(|ch| ch.to_ascii_lowercase())
            .collect();
        if meta.owner_fingerprint == normalized_fp {
            return Err(VaultError::Crypto("cannot revoke the folder owner"));
        }
        let before = meta.members.len();
        meta.members
            .retain(|member| member.fingerprint != normalized_fp);
        if before == meta.members.len() {
            return Err(VaultError::Crypto("folder member not found"));
        }
        if meta.key_epoch >= MAX_FOLDER_EPOCHS {
            return Err(VaultError::Crypto("folder epoch limit reached"));
        }
        meta.key_epoch = meta
            .key_epoch
            .checked_add(1)
            .ok_or(VaultError::Crypto("folder key epoch overflow"))?;
        meta.grant_seq = meta
            .grant_seq
            .checked_add(1)
            .ok_or(VaultError::Crypto("folder grant sequence overflow"))?;
        let fek = LockedKey::generate()?;
        meta.fek_base64 = STANDARD_NO_PAD.encode(fek.expose());
        let root = crate::pqc::folder_epoch_root(&self.hybrid_seed, folder_id)?;
        meta.epoch_anchor.token =
            crate::pqc::advance_epoch_token(&root, MAX_FOLDER_EPOCHS - meta.key_epoch);
        let mut updated = existing;
        updated.shared_folder = Some(meta);
        updated.revision = updated
            .revision
            .checked_add(1)
            .ok_or(VaultError::Crypto("item revision overflow"))?;
        let mut staged_clock = self.clock.borrow().clone();
        let mut staged_folder_clocks = self.folder_clocks.borrow().clone();
        updated.hlc = next_hlc_tick_from_clocks(
            &mut staged_clock,
            &mut staged_folder_clocks,
            Some(*folder_id),
        )?;
        self.ensure_pool_verified()?;
        let (bundle, _) =
            self.export_shared_folder_records_for_record(folder_id, &updated, None, true)?;
        *self.clock.borrow_mut() = staged_clock;
        *self.folder_clocks.borrow_mut() = staged_folder_clocks;
        self.update_covered(&record_id, &updated)?;
        Ok(bundle)
    }

    /// Exports a full checkpoint [`SharedFolderSyncBundle`] containing every item, tombstone, and
    /// file in shared folder `folder_id` (plus sealed owner `recipient_grants` when exported by the
    /// folder owner) using `O(|folder_members|)` indexed primary-key lookups.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    /// * `folder_id` - UUID of the `RecordKind::SharedFolder` to export.
    ///
    /// # Returns
    /// `FEK`-encrypted, `4096`-byte-padded [`SharedFolderSyncBundle`], or
    /// [`VaultError::FolderNotFound`] / [`VaultError::UpdateRequired`] / [`VaultError`] on failure.
    pub fn export_shared_folder_bundle(
        &self,
        folder_id: &Uuid,
    ) -> Result<SharedFolderSyncBundle, VaultError> {
        self.export_shared_folder_bundle_with_receipt(folder_id)
            .map(|(bundle, _)| bundle)
    }

    /// Exports a full checkpoint [`SharedFolderSyncBundle`] alongside its causal
    /// [`crate::sync::SharedFolderPushReceipt`] so [`Self::commit_shared_folder_push`] clears only
    /// unmodified dirty state once `.bin` shards land on disk.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    /// * `folder_id` - UUID of the `RecordKind::SharedFolder` to export.
    ///
    /// # Returns
    /// Tuple `(SharedFolderSyncBundle, SharedFolderPushReceipt)`, or [`VaultError`] on failure.
    pub fn export_shared_folder_bundle_with_receipt(
        &self,
        folder_id: &Uuid,
    ) -> Result<(SharedFolderSyncBundle, crate::sync::SharedFolderPushReceipt), VaultError> {
        self.export_shared_folder_records_inner(folder_id, None, true)
    }

    /// Exports a grantless `0x05` shared-folder delta bundle containing only `record_ids` (and any
    /// attached child files) in `O(|record_ids|)` primary-key point reads without scanning personal
    /// vault items.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    /// * `folder_id` - UUID of the `RecordKind::SharedFolder` owning the delta records.
    /// * `record_ids` - Set of dirty record UUIDs within `folder_id` to include in the delta bundle.
    ///
    /// # Returns
    /// Grantless `FEK`-encrypted [`SharedFolderSyncBundle`], or [`VaultError`] if the folder is
    /// missing, requires an `object_bytes` upgrade, or fails integrity checks.
    pub fn export_shared_folder_delta(
        &self,
        folder_id: &Uuid,
        record_ids: &std::collections::BTreeSet<Uuid>,
    ) -> Result<SharedFolderSyncBundle, VaultError> {
        self.export_shared_folder_delta_with_receipt(folder_id, record_ids)
            .map(|(bundle, _)| bundle)
    }

    /// Exports a grantless `0x05` shared-folder delta [`SharedFolderSyncBundle`] alongside its
    /// causal [`crate::sync::SharedFolderPushReceipt`] so [`Self::commit_shared_folder_push`]
    /// preserves any records edited concurrently mid-push.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    /// * `folder_id` - UUID of the `RecordKind::SharedFolder` owning the delta records.
    /// * `record_ids` - Set of dirty record UUIDs within `folder_id` to include in the delta bundle.
    ///
    /// # Returns
    /// Tuple `(SharedFolderSyncBundle, SharedFolderPushReceipt)`, or [`VaultError`] on failure.
    pub fn export_shared_folder_delta_with_receipt(
        &self,
        folder_id: &Uuid,
        record_ids: &std::collections::BTreeSet<Uuid>,
    ) -> Result<(SharedFolderSyncBundle, crate::sync::SharedFolderPushReceipt), VaultError> {
        self.export_shared_folder_records_inner(folder_id, Some(record_ids), false)
    }

    /// Shared exporter backing [`Self::export_shared_folder_bundle`] and
    /// [`Self::export_shared_folder_delta`], sealing selected `folder_id` records and file payloads
    /// under `coyote.record.v2\0`-derived `FEK` subkey with `BLAKE3` `fek_commitment` and
    /// `SHA-384` grant-list binding in AAD.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    /// * `folder_id` - Target shared-folder UUID.
    /// * `selected_ids` - `Some(set)` for delta exports, or `None` to export all indexed members of `folder_id`.
    /// * `include_owner_grants` - When `true` and `self` is the folder owner, attaches hybrid-sealed `FolderKeyGrant` envelopes.
    ///
    /// # Returns
    /// Authenticated `(SharedFolderSyncBundle, SharedFolderPushReceipt)`, or [`VaultError`] on pool, grant, or AEAD failure.
    pub(super) fn export_shared_folder_records_inner(
        &self,
        folder_id: &Uuid,
        selected_ids: Option<&std::collections::BTreeSet<Uuid>>,
        include_owner_grants: bool,
    ) -> Result<(SharedFolderSyncBundle, crate::sync::SharedFolderPushReceipt), VaultError> {
        self.ensure_pool_verified()?;
        let (_, folder) = self.folder_record(folder_id)?;
        self.export_shared_folder_records_for_record(
            folder_id,
            &folder,
            selected_ids,
            include_owner_grants,
        )
    }

    /// Builds and seals a [`SharedFolderSyncBundle`] and [`crate::sync::SharedFolderPushReceipt`]
    /// against an explicit `RecordKind::SharedFolder` metadata record (enabling atomic pre-commit
    /// bundle sealing during member revocation before mutating SQLite).
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle whose pool has already been verified.
    /// * `folder_id` - Target shared-folder UUID.
    /// * `folder` - Committed or candidate `RecordKind::SharedFolder` [`VaultRecord`].
    /// * `selected_ids` - `Some(set)` for delta exports, or `None` to export all indexed members of `folder_id`.
    /// * `include_owner_grants` - When `true` and `self` is the folder owner, attaches hybrid-sealed `FolderKeyGrant` envelopes.
    ///
    /// # Returns
    /// Authenticated `(SharedFolderSyncBundle, SharedFolderPushReceipt)`, or [`VaultError`] on pool, grant, missing-file, or AEAD failure.
    pub(super) fn export_shared_folder_records_for_record(
        &self,
        folder_id: &Uuid,
        folder: &VaultRecord,
        selected_ids: Option<&std::collections::BTreeSet<Uuid>>,
        include_owner_grants: bool,
    ) -> Result<(SharedFolderSyncBundle, crate::sync::SharedFolderPushReceipt), VaultError> {
        let folder_revision = folder.revision;
        let folder_hlc = folder.max_hlc();
        let meta = folder
            .shared_folder
            .as_ref()
            .ok_or(VaultError::FolderNotFound(*folder_id))?;
        if let Some(required_object_bytes) = meta.required_upgrade_object_bytes {
            return Err(VaultError::UpdateRequired {
                required_object_bytes,
            });
        }
        meta.epoch_anchor.validate()?;
        let object_bytes = meta.epoch_anchor.object_bytes;
        let fek = locked_fek(meta)?;
        let mut recipient_grants = Vec::new();
        if include_owner_grants && meta.owner_fingerprint == self.public_key.short_fingerprint() {
            let grant = grant_from_meta(*folder_id, &folder.title, meta);
            recipient_grants.reserve(meta.members.len());
            for member in &meta.members {
                let recipient = member.bundle.to_public_key()?;
                recipient_grants.push(crate::sharing::sealed_owner_folder_grant(
                    &self.hybrid_seed,
                    &self.public_key,
                    &recipient,
                    &grant,
                    &folder_grant_aad(*folder_id, meta.key_epoch, object_bytes),
                )?);
            }
        }
        let exported_member_ids = self
            .runtime_index
            .borrow()
            .shared_folder_members
            .get(folder_id)
            .cloned()
            .unwrap_or_default();
        let (target_ids, requested_delta_ids) = if let Some(selected) = selected_ids {
            let mut expanded = selected.clone();
            let index_ref = self.runtime_index.borrow();
            for pid in selected {
                if let Some(files) = index_ref.files_by_parent.get(pid) {
                    expanded.extend(files.iter().copied());
                }
            }
            drop(index_ref);
            (expanded.iter().copied().collect::<Vec<_>>(), expanded)
        } else {
            (
                exported_member_ids.iter().copied().collect::<Vec<_>>(),
                std::collections::BTreeSet::new(),
            )
        };
        let mut folder_records = Vec::with_capacity(target_ids.len());
        let mut exported_record_hlcs = std::collections::BTreeMap::new();
        for id in target_ids {
            let Some(record) = read_record_optional(&self.conn, &self.subkeys.record_key, &id)?
            else {
                if selected_ids.is_some() {
                    continue;
                }
                return Err(VaultError::AuthenticationFailed);
            };
            if record.kind == RecordKind::Chaff {
                return Err(VaultError::AuthenticationFailed);
            }
            validate_wire_record(&id, &record)?;
            if matches!(
                record.kind,
                RecordKind::Real | RecordKind::Tombstone | RecordKind::File
            ) && record.folder_id == Some(*folder_id)
            {
                exported_record_hlcs.insert(id, record.max_hlc());
                folder_records.push((id, record));
            } else if selected_ids.is_none() {
                return Err(VaultError::AuthenticationFailed);
            }
        }
        let items = Zeroizing::new(ExportRecords(folder_records));
        let wire = self.wire_payload_from_records(items)?;
        let serialized =
            Zeroizing::new(serde_json::to_vec(&wire).map_err(|_| VaultError::Serialization)?);
        let mut padded = pad_sync_bytes(&serialized)?;
        let fek_commitment = derive_key_commitment(fek.expose());
        let fek_subkey = derive_blake3_locked_subkey(DOMAIN_RECORD_XCHACHA20, &fek)?;
        let grant_hash = grants_sha384(&recipient_grants)?;
        let buffer = std::mem::take(&mut *padded);
        let encrypted_items = xchacha_seal_in_place(
            &fek_subkey,
            buffer,
            &shared_sync_aad(
                FORMAT_VERSION,
                object_bytes,
                folder_id,
                meta.key_epoch,
                &fek_commitment,
                &grant_hash,
            ),
        )?;
        let receipt = crate::sync::SharedFolderPushReceipt {
            folder_id: *folder_id,
            pushed_full_checkpoint: selected_ids.is_none(),
            folder_revision,
            folder_hlc,
            exported_member_ids,
            exported_record_hlcs,
            requested_delta_ids,
        };
        Ok((
            SharedFolderSyncBundle {
                version: FORMAT_VERSION,
                object_bytes,
                folder_id: *folder_id,
                key_epoch: meta.key_epoch,
                fek_commitment,
                recipient_grants,
                encrypted_items,
            },
            receipt,
        ))
    }

    /// Authenticates and atomically CRDT-merges an incoming [`SharedFolderSyncBundle`] into
    /// `vault_items` and `vault_blocks`—verifying monotonic `key_epoch`, reverse hash-ratchet
    /// continuity, `fek_commitment`, `grants_sha384` AAD binding, strict `folder_id` record
    /// confinement, and re-quantized item/block chaff pools inside `BEGIN IMMEDIATE`.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle of a current shared-folder member.
    /// * `bundle` - Incoming full or grantless delta [`SharedFolderSyncBundle`] to verify and merge.
    ///
    /// # Returns
    /// [`SyncMergeReport`] counting inserted, merged, and unchanged folder records, or
    /// [`VaultError::AuthenticationFailed`] / [`VaultError::UpdateRequired`] on tampering, revocation, or required upgrade.
    pub fn merge_shared_folder_bundle(
        &mut self,
        bundle: &SharedFolderSyncBundle,
    ) -> Result<SyncMergeReport, VaultError> {
        if bundle.version != FORMAT_VERSION
            || !is_valid_object_bytes_shape(bundle.object_bytes)
            || bundle.recipient_grants.len() > MAX_FOLDER_MEMBERS + 1
        {
            return Err(VaultError::AuthenticationFailed);
        }
        let my_fingerprint = self.public_key.short_fingerprint();
        let (local_folder_id, local_folder_record) = self
            .folder_record(&bundle.folder_id)
            .map_err(|_| VaultError::AuthenticationFailed)?;
        let local_meta = local_folder_record
            .shared_folder
            .as_ref()
            .ok_or(VaultError::AuthenticationFailed)?;
        if let Some(required_object_bytes) = local_meta.required_upgrade_object_bytes {
            return Err(VaultError::UpdateRequired {
                required_object_bytes,
            });
        }
        if bundle.key_epoch < local_meta.key_epoch {
            return Err(VaultError::AuthenticationFailed);
        }
        let accepted_grant = if bundle.recipient_grants.is_empty() {
            if bundle.key_epoch != local_meta.key_epoch
                || bundle.object_bytes != local_meta.epoch_anchor.object_bytes
                || !local_meta
                    .members
                    .iter()
                    .any(|member| member.fingerprint == my_fingerprint)
            {
                return Err(VaultError::AuthenticationFailed);
            }
            None
        } else {
            ensure_unique_recipient_grants(&bundle.recipient_grants)?;
            let mut accepted = None;
            for grant in &bundle.recipient_grants {
                let Ok(padded) = self.open_shared_payload(
                    grant,
                    &folder_grant_aad(bundle.folder_id, bundle.key_epoch, bundle.object_bytes),
                ) else {
                    continue;
                };
                let serialized = unpad_payload(&padded)?;
                let candidate: FolderKeyGrant = serde_json::from_slice(serialized)
                    .map_err(|_| VaultError::AuthenticationFailed)?;
                if candidate.object_bytes != bundle.object_bytes {
                    return Err(VaultError::AuthenticationFailed);
                }
                validate_folder_grant(
                    &candidate,
                    &bundle.folder_id,
                    bundle.key_epoch,
                    &self.hybrid_seed,
                    &self.public_key,
                )?;
                if bundle.recipient_grants.len() != candidate.members.len()
                    || candidate.owner_fingerprint != local_meta.owner_fingerprint
                    || !candidate
                        .members
                        .iter()
                        .any(|member| member.fingerprint == my_fingerprint)
                    || !bool::from(
                        crate::pqc::advance_epoch_token(
                            &candidate.epoch_token,
                            bundle.key_epoch - local_meta.key_epoch,
                        )
                        .ct_eq(&local_meta.epoch_anchor.token),
                    )
                {
                    return Err(VaultError::AuthenticationFailed);
                }
                accepted = Some(candidate);
                break;
            }
            Some(accepted.ok_or(VaultError::AuthenticationFailed)?)
        };
        if !SUPPORTED_OBJECT_BYTES.contains(&bundle.object_bytes) {
            let mut paused_meta = local_meta.clone();
            paused_meta.required_upgrade_object_bytes = Some(bundle.object_bytes);
            let mut paused_record = local_folder_record;
            paused_record.shared_folder = Some(paused_meta);
            paused_record.revision = paused_record
                .revision
                .checked_add(1)
                .ok_or(VaultError::Crypto("item revision overflow"))?;
            paused_record.hlc = self.next_hlc_tick_scoped(Some(bundle.folder_id))?;
            self.update_covered(&local_folder_id, &paused_record)?;
            return Err(VaultError::UpdateRequired {
                required_object_bytes: bundle.object_bytes,
            });
        }
        let should_adopt_grant_title = accepted_grant.as_ref().is_some_and(|grant| {
            bundle.key_epoch > local_meta.key_epoch || grant.grant_seq > local_meta.grant_seq
        });
        let mut meta = if let Some(grant) = accepted_grant.as_ref() {
            let (members, next_grant_seq) = if bundle.key_epoch == local_meta.key_epoch {
                if grant.grant_seq < local_meta.grant_seq {
                    return Err(VaultError::AuthenticationFailed);
                }
                let drops_existing = local_meta.members.iter().any(|existing| {
                    grant
                        .members
                        .iter()
                        .all(|incoming| incoming.fingerprint != existing.fingerprint)
                });
                let adds_new = grant.members.iter().any(|incoming| {
                    local_meta
                        .members
                        .iter()
                        .all(|existing| existing.fingerprint != incoming.fingerprint)
                });
                if drops_existing && !adds_new && grant.name == local_folder_record.title {
                    return Err(VaultError::AuthenticationFailed);
                }
                (
                    merge_same_epoch_members(
                        &grant.owner_fingerprint,
                        &grant.members,
                        &local_meta.members,
                    )?,
                    grant.grant_seq.max(local_meta.grant_seq),
                )
            } else {
                (grant.members.clone(), grant.grant_seq)
            };
            SharedFolderMeta {
                key_epoch: grant.key_epoch,
                grant_seq: next_grant_seq,
                owner_fingerprint: grant.owner_fingerprint.clone(),
                fek_base64: grant.fek_base64.clone(),
                epoch_anchor: SharedEpochAnchor {
                    token: grant.epoch_token,
                    object_bytes: grant.object_bytes,
                },
                members,
                required_upgrade_object_bytes: local_meta.required_upgrade_object_bytes,
            }
        } else {
            local_meta.clone()
        };
        let fek = locked_fek(&meta)?;
        verify_key_commitment(fek.expose(), &bundle.fek_commitment)?;
        validate_sync_ciphertext(&bundle.encrypted_items.ciphertext)?;
        let fek_subkey = derive_blake3_locked_subkey(DOMAIN_RECORD_XCHACHA20, &fek)?;
        let grant_hash = grants_sha384(&bundle.recipient_grants)?;
        let padded = xchacha_open_in_place(
            &fek_subkey,
            &bundle.encrypted_items,
            &shared_sync_aad(
                FORMAT_VERSION,
                bundle.object_bytes,
                &bundle.folder_id,
                bundle.key_epoch,
                &bundle.fek_commitment,
                &grant_hash,
            ),
        )?;
        let serialized = unpad_sync_bytes(&padded)?;
        let wire: SyncWirePayload =
            serde_json::from_slice(serialized).map_err(|_| VaultError::AuthenticationFailed)?;
        wire.device_metadata.validate()?;
        if wire.notices.len() > 16 {
            return Err(VaultError::AuthenticationFailed);
        }
        let mut required_upgrade: Option<u32> = None;
        for notice in &wire.notices {
            match notice.validate_supported() {
                Ok(()) => {}
                Err(VaultError::UpdateRequired {
                    required_object_bytes,
                }) => {
                    required_upgrade =
                        Some(required_upgrade.map_or(required_object_bytes, |prev| {
                            prev.max(required_object_bytes)
                        }));
                }
                Err(other) => return Err(other),
            }
        }
        if let Some(req) = required_upgrade {
            meta.required_upgrade_object_bytes = Some(
                meta.required_upgrade_object_bytes
                    .map_or(req, |prev| prev.max(req)),
            );
        }
        let folder_changed = required_upgrade.is_some()
            || accepted_grant.as_ref().is_some_and(|grant| {
                meta != *local_meta
                    || (should_adopt_grant_title && local_folder_record.title != grant.name)
            });
        let decoded_files = decode_wire_files(&wire, false)?;
        self.ensure_pool_verified()?;
        let mut candidate_personal_clock = self.clock.borrow().clone();
        let mut candidate_folder_clocks = self.folder_clocks.borrow().clone();
        let now = current_wall_ms()?;
        for (_, record) in &wire.records {
            if !matches!(
                record.kind,
                RecordKind::Real | RecordKind::Tombstone | RecordKind::File
            ) || record.folder_id != Some(bundle.folder_id)
            {
                return Err(VaultError::AuthenticationFailed);
            }
            let base = candidate_personal_clock.fork_with_same_node_id();
            let folder_clock = candidate_folder_clocks
                .entry(bundle.folder_id)
                .or_insert(base);
            validate_and_observe_record_hlcs(record, folder_clock, now)?;
        }
        let mut report = SyncMergeReport::default();
        let mut blocks_mutated = false;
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
        candidate_personal_clock.observe_local(&next_index.max_personal_hlc);
        for (fid, floor) in &next_index.folder_hlc_floors {
            let base = candidate_personal_clock.fork_with_same_node_id();
            candidate_folder_clocks
                .entry(*fid)
                .or_insert(base)
                .observe_local(floor);
        }
        validate_incoming_parent_relations_targeted(
            &transaction,
            keys.record(),
            &wire.records,
            Some(bundle.folder_id),
        )?;
        for (id, record) in &wire.records {
            if next_index.personal_folder_ids.contains(id)
                || next_index.shared_folder_ids.contains(id)
                || next_index.guardian_pass_ids.contains(id)
                || next_index.personal_folder_members.contains_key(id)
                || next_index
                    .unresolved_personal_folder_members
                    .contains_key(id)
            {
                return Err(VaultError::AuthenticationFailed);
            }
            if let Some(children) = next_index.files_by_parent.get(id)
                && (!matches!(record.kind, RecordKind::Real | RecordKind::Tombstone)
                    || !children.iter().all(|cid| {
                        next_index
                            .shared_folder_members
                            .get(&bundle.folder_id)
                            .is_some_and(|members| members.contains(cid))
                    }))
            {
                return Err(VaultError::AuthenticationFailed);
            }
            if record.kind == RecordKind::File
                && let Some(pid) = record.file.as_ref().and_then(|meta| meta.parent_id)
                && (next_index.personal_folder_ids.contains(&pid)
                    || next_index.shared_folder_ids.contains(&pid)
                    || next_index.guardian_pass_ids.contains(&pid)
                    || next_index.personal_folder_members.contains_key(&pid)
                    || next_index
                        .unresolved_personal_folder_members
                        .contains_key(&pid)
                    || next_index.file_parents.contains_key(&pid))
            {
                return Err(VaultError::AuthenticationFailed);
            }
        }
        let folder_hlc = if folder_changed {
            let base = candidate_personal_clock.fork_with_same_node_id();
            let folder_clock = candidate_folder_clocks
                .entry(bundle.folder_id)
                .or_insert(base);
            folder_clock.observe_local(&candidate_personal_clock.last());
            Some(folder_clock.tick(current_wall_ms()?)?)
        } else {
            None
        };
        let may_mutate_blocks = wire.records.iter().any(|(id, record)| {
            record.kind == RecordKind::File
                || (record.kind == RecordKind::Tombstone
                    && next_index.file_parents.contains_key(id))
        });
        let mut staged_blocks = if may_mutate_blocks {
            let prior_blocks = self.blocks_cache.borrow_mut().take();
            Some(StagedBlockPool::load(
                &transaction,
                &self.dek,
                prior_blocks,
            )?)
        } else {
            None
        };
        let current_total = next_index.total_rows()? as usize;
        let mut tombstoned_ids = std::collections::BTreeSet::new();
        for (id, remote) in &wire.records {
            let step = merge_record_row_indexed(
                &transaction,
                keys,
                (&mut next_index, &mut manifest.sync_state),
                (id, remote),
                &decoded_files,
                Some(bundle.folder_id),
                staged_blocks.as_mut(),
            )?;
            blocks_mutated |= step.blocks_mutated;
            if step.final_record.kind == RecordKind::Tombstone {
                tombstoned_ids.insert(*id);
            }
            match step.outcome {
                MergeOutcome::Inserted => report.inserted += 1,
                MergeOutcome::Merged => report.merged += 1,
                MergeOutcome::Unchanged => report.unchanged += 1,
            }
            record_merge_step_passkey_delta(&mut report, &step);
        }
        if let Some(hlc) = folder_hlc {
            let mut folder_record = local_folder_record.clone();
            if should_adopt_grant_title && let Some(grant) = accepted_grant {
                folder_record.title = grant.name.clone();
            }
            folder_record.shared_folder = Some(meta);
            folder_record.hlc = hlc;
            folder_record.revision = folder_record
                .revision
                .checked_add(1)
                .ok_or(VaultError::Crypto("item revision overflow"))?;
            insert_or_update_remote_record_row(
                &transaction,
                keys,
                &local_folder_id,
                &folder_record,
                true,
            )?;
            next_index.apply_record_transition(
                local_folder_id,
                Some(&local_folder_record),
                Some(&folder_record),
            )?;
        }
        let new_non_chaff = next_index.non_chaff_rows as usize;
        let target_total = quantized_total(new_non_chaff, current_total)?;
        let target_chaff = target_total
            .checked_sub(new_non_chaff)
            .ok_or(VaultError::Crypto("item count overflow"))?;
        adjust_chaff_count(
            &transaction,
            keys,
            &mut next_index.chaff_entries,
            target_chaff,
        )?;
        let committed_blocks = if let Some(pool) = staged_blocks {
            if blocks_mutated {
                Some(pool.rebalance_and_seal(&transaction, keys)?)
            } else {
                Some(pool.into_unchanged_cache())
            }
        } else {
            None
        };
        let mut breach_cache_changed = false;
        if !tombstoned_ids.is_empty() {
            let before_breach_len = manifest.security_state.breach_cache.len();
            manifest
                .security_state
                .breach_cache
                .retain(|entry| !tombstoned_ids.contains(&entry.item_id));
            breach_cache_changed = manifest.security_state.breach_cache.len() != before_breach_len;
        }
        let stamp = commit_transaction_manifest_stamped(
            &transaction,
            &self.dek,
            (&header, &slots),
            &mut manifest,
            &next_index,
            (&[], &[]),
        )?;
        let bump_items_epoch =
            report.inserted > 0 || report.merged > 0 || folder_hlc.is_some() || blocks_mutated;
        if bump_items_epoch {
            self.items_mutation_epoch
                .set(self.items_mutation_epoch.get().saturating_add(1));
        }
        if breach_cache_changed {
            self.breach_cache_mutation_epoch
                .set(self.breach_cache_mutation_epoch.get().saturating_add(1));
        }
        let tx_dv = commit_tx_with_dv(transaction, &self.db_path)?;
        *self.clock.borrow_mut() = candidate_personal_clock;
        *self.folder_clocks.borrow_mut() = candidate_folder_clocks;
        self.finish_local_mutation_with_manifest_scoped(next_index, stamp, manifest, tx_dv, false)?;
        if let Some(committed) = committed_blocks {
            self.install_committed_blocks_cache(committed, tx_dv);
        }
        if let Some(required_object_bytes) = required_upgrade {
            return Err(VaultError::UpdateRequired {
                required_object_bytes,
            });
        }
        Ok(report)
    }

    /// Atomically unshares a shared-folder item (`folder_id = Some(shared_fid)`) and all active
    /// attached files into fresh personal-scope UUIDs (`folder_id = None`, preserving
    /// `require_step_up`) inside one `BEGIN IMMEDIATE` transaction while tombstoning the original
    /// shared item and all attached (active and trashed) shared file UUIDs, freeing their local
    /// `vault_blocks` chunks, and evicting the shared item UUID from `breach_cache`.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `item_id` - Primary-key UUID of the active shared-folder `RecordKind::Real` item to unshare.
    /// * `updated_at_unix` - Modification timestamp in Unix epoch seconds.
    ///
    /// # Returns
    /// Newly assigned personal-scope item `Uuid`, or [`VaultError::ItemNotFound`] /
    /// [`VaultError::Crypto`] if missing, trashed, or already personal.
    pub fn unshare_item(
        &mut self,
        item_id: &Uuid,
        updated_at_unix: i64,
    ) -> Result<Uuid, VaultError> {
        self.ensure_blocks_verified_if_needed()?;
        let mutation_probe = self.take_mutation_cache_probe();
        let keys = VaultKeyRing::new(&self.dek, &self.subkeys);
        let prior_blocks = self.blocks_cache.borrow_mut().take();
        let mut personal_clock = self.clock.borrow().clone();
        let mut folder_clocks = self.folder_clocks.borrow().clone();
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (header, slots, mut manifest, mut next_index) = load_cached_transaction_state(
            &transaction,
            &self.dek,
            &self.runtime_index,
            mutation_probe,
        )?;
        let current_total = next_index.total_rows()? as usize;
        observe_clocks_from_index(&mut personal_clock, &mut folder_clocks, &next_index);
        let existing = read_record_optional(&transaction, keys.record(), item_id)?
            .ok_or(VaultError::ItemNotFound(*item_id))?;
        if existing.kind == RecordKind::Chaff {
            return Err(VaultError::AuthenticationFailed);
        }
        if existing.kind != RecordKind::Real {
            return Err(VaultError::ItemNotFound(*item_id));
        }
        if existing.trashed_at_unix.is_some() {
            return Err(VaultError::Crypto(
                "restore item from Trash before unsharing",
            ));
        }
        let Some(shared_fid) = existing.folder_id else {
            return Err(VaultError::Crypto("item is not in a shared folder"));
        };
        let new_item_id = generate_uuid()?;
        if is_reserved_system_record_id(&new_item_id) || new_item_id == *item_id {
            return Err(VaultError::Crypto("unshare item UUID collision"));
        }
        let personal_tick =
            next_hlc_tick_from_clocks(&mut personal_clock, &mut folder_clocks, None)?;
        let shared_tick =
            next_hlc_tick_from_clocks(&mut personal_clock, &mut folder_clocks, Some(shared_fid))?;
        let mut personal_clone = existing.clone();
        personal_clone.revision = 1;
        personal_clone.folder_id = None;
        personal_clone.personal_folder_id = None;
        personal_clone.password_history = Vec::new();
        personal_clone.history_cleared_hlc = HlcTimestamp::default();
        personal_clone.require_step_up = existing.require_step_up;
        personal_clone.updated_at_unix = updated_at_unix.max(existing.updated_at_unix);
        personal_clone.hlc = personal_tick;
        personal_clone.clocks = None;
        validate_wire_record(&new_item_id, &personal_clone)?;

        let attachment_ids: Vec<Uuid> = next_index
            .files_by_parent
            .get(item_id)
            .map(|set| set.iter().copied().collect())
            .unwrap_or_default();
        let mut staged_blocks = if !attachment_ids.is_empty() {
            Some(StagedBlockPool::load(
                &transaction,
                &self.dek,
                prior_blocks,
            )?)
        } else {
            None
        };
        let mut attachments_to_process = Vec::with_capacity(attachment_ids.len());
        for att_id in attachment_ids {
            let att_rec = read_record_optional(&transaction, keys.record(), &att_id)?
                .ok_or(VaultError::AuthenticationFailed)?;
            if att_rec.kind != RecordKind::File {
                return Err(VaultError::AuthenticationFailed);
            }
            let meta = att_rec
                .file
                .as_ref()
                .ok_or(VaultError::AuthenticationFailed)?;
            let old_block_ids = meta
                .local_storage
                .as_ref()
                .map(|storage| decode_file_block_ids(&storage.block_ids_base64))
                .transpose()?
                .unwrap_or_default();
            let raw_bytes = if att_rec.trashed_at_unix.is_some() {
                None
            } else {
                Some(local_file_blocks(
                    &transaction,
                    &self.subkeys.attachment_key,
                    &att_id,
                    meta,
                )?)
            };
            attachments_to_process.push((att_id, att_rec, raw_bytes, old_block_ids));
        }

        let mut dirty_ids = Vec::with_capacity(2 + attachments_to_process.len() * 2);
        let mut rotated_ids = Vec::with_capacity(1 + attachments_to_process.len());

        write_record_row(&transaction, keys, &new_item_id, &personal_clone, false)?;
        next_index.apply_record_transition(new_item_id, None, Some(&personal_clone))?;
        dirty_ids.push(new_item_id);

        for (old_file_id, old_file_rec, raw_bytes_opt, old_block_ids) in attachments_to_process {
            if let Some(raw_bytes) = raw_bytes_opt {
                let new_file_id = generate_uuid()?;
                if is_reserved_system_record_id(&new_file_id) || new_file_id == old_file_id {
                    return Err(VaultError::Crypto("unshare file UUID collision"));
                }
                let sealed =
                    seal_file_chunks(&self.subkeys.attachment_key, &new_file_id, &raw_bytes)?;
                let new_file_tick =
                    next_hlc_tick_from_clocks(&mut personal_clock, &mut folder_clocks, None)?;
                let new_file_rec = VaultRecord {
                    kind: RecordKind::File,
                    revision: 1,
                    title: old_file_rec.title.clone(),
                    username: old_file_rec.username.clone(),
                    password: String::new(),
                    item_type: ItemType::Login,
                    totp: None,
                    details: None,
                    custom_fields: Vec::new(),
                    password_history: Vec::new(),
                    history_cleared_hlc: HlcTimestamp::default(),
                    url: None,
                    notes: old_file_rec.notes.clone(),
                    updated_at_unix: updated_at_unix.max(old_file_rec.updated_at_unix),
                    folder_id: None,
                    favorite: false,
                    personal_folder_id: None,
                    tags: Vec::new(),
                    trashed_at_unix: None,
                    require_step_up: false,
                    hlc: new_file_tick,
                    clocks: None,
                    shared_folder: None,
                    file: Some(FileMeta {
                        parent_id: Some(new_item_id),
                        parent_hlc: new_file_tick,
                        byte_len: u32::try_from(raw_bytes.len())
                            .map_err(|_| VaultError::Serialization)?,
                        sha384: sealed.sha384,
                        content_hlc: new_file_tick,
                        local_storage: Some(crate::files::LocalFileStorage {
                            block_ids_base64: encode_block_ids(&sealed.block_ids),
                        }),
                    }),
                    integration_settings: None,
                    emergency_policy: None,
                    guardian_pass: None,
                    passkey: None,
                };
                validate_wire_record(&new_file_id, &new_file_rec)?;
                write_record_row(&transaction, keys, &new_file_id, &new_file_rec, false)?;
                next_index.apply_record_transition(new_file_id, None, Some(&new_file_rec))?;
                let cas_blobs =
                    sync_engine::cas_blob_ids_for_bytes(&manifest.sync_state.channel, &raw_bytes)?;
                manifest
                    .sync_state
                    .file_cas_blobs
                    .insert(new_file_id, cas_blobs);
                dirty_ids.push(new_file_id);
                if let Some(pool) = staged_blocks.as_mut() {
                    for (block_id, envelope) in sealed.block_ids.iter().zip(&sealed.envelopes) {
                        pool.insert_block(&transaction, block_id, envelope)?;
                    }
                }
            }

            let old_file_tomb_tick = next_hlc_tick_from_clocks(
                &mut personal_clock,
                &mut folder_clocks,
                Some(shared_fid),
            )?;
            let mut old_file_tomb = old_file_rec.scrubbed_tombstone(old_file_tomb_tick);
            old_file_tomb.revision = old_file_rec
                .revision
                .checked_add(1)
                .ok_or(VaultError::Crypto("file revision overflow"))?;
            old_file_tomb.updated_at_unix = updated_at_unix.max(old_file_rec.updated_at_unix);
            write_record_row(&transaction, keys, &old_file_id, &old_file_tomb, true)?;
            next_index.apply_record_transition(
                old_file_id,
                Some(&old_file_rec),
                Some(&old_file_tomb),
            )?;
            record_shared_sync_transition(
                &mut manifest.sync_state,
                &next_index,
                old_file_id,
                Some(&old_file_rec),
                Some(&old_file_tomb),
            );
            manifest.sync_state.file_cas_blobs.remove(&old_file_id);
            manifest
                .sync_state
                .pending_file_manifests
                .remove(&old_file_id);
            dirty_ids.push(old_file_id);
            rotated_ids.push(old_file_id);

            if let Some(pool) = staged_blocks.as_mut() {
                for block_id in old_block_ids {
                    pool.delete_block(&transaction, &block_id)?;
                }
            }
        }

        let mut item_tomb = existing.scrubbed_tombstone(shared_tick);
        item_tomb.revision = existing
            .revision
            .checked_add(1)
            .ok_or(VaultError::Crypto("item revision overflow"))?;
        item_tomb.updated_at_unix = updated_at_unix.max(existing.updated_at_unix);
        write_record_row(&transaction, keys, item_id, &item_tomb, true)?;
        next_index.apply_record_transition(*item_id, Some(&existing), Some(&item_tomb))?;
        record_shared_sync_transition(
            &mut manifest.sync_state,
            &next_index,
            *item_id,
            Some(&existing),
            Some(&item_tomb),
        );
        let before_breach_len = manifest.security_state.breach_cache.len();
        manifest
            .security_state
            .breach_cache
            .retain(|entry| entry.item_id != *item_id);
        let breach_cache_changed = manifest.security_state.breach_cache.len() != before_breach_len;
        dirty_ids.push(*item_id);
        rotated_ids.push(*item_id);

        let target_total = quantized_total(next_index.non_chaff_rows as usize, current_total)?;
        let target_chaff = target_total
            .checked_sub(next_index.non_chaff_rows as usize)
            .ok_or(VaultError::Crypto("item count overflow"))?;
        adjust_chaff_count(
            &transaction,
            keys,
            &mut next_index.chaff_entries,
            target_chaff,
        )?;
        let committed_blocks = if let Some(pool) = staged_blocks {
            Some(pool.rebalance_and_seal(&transaction, keys)?)
        } else {
            None
        };
        let stamp = commit_transaction_manifest_stamped(
            &transaction,
            &self.dek,
            (&header, &slots),
            &mut manifest,
            &next_index,
            (&dirty_ids, &rotated_ids),
        )?;
        let tx_dv = commit_tx_with_dv(transaction, &self.db_path)?;
        if breach_cache_changed {
            self.breach_cache_mutation_epoch
                .set(self.breach_cache_mutation_epoch.get().saturating_add(1));
        }
        *self.clock.borrow_mut() = personal_clock;
        *self.folder_clocks.borrow_mut() = folder_clocks;
        self.finish_local_mutation_with_manifest(next_index, stamp, manifest, tx_dv)?;
        if let Some(blocks_state) = committed_blocks {
            self.install_committed_blocks_cache(blocks_state, tx_dv);
        }
        self.flush_deferred_wal_checkpoint();
        Ok(new_item_id)
    }

    /// Atomically unshares a shared-folder `RecordKind::File` (`folder_id = Some(shared_fid)`) into
    /// a fresh standalone personal-scope file UUID (`folder_id = None`, `parent_id = None`) inside
    /// one `BEGIN IMMEDIATE` transaction while tombstoning the original shared file UUID and
    /// freeing its local `vault_blocks` chunks.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `file_id` - Primary-key UUID of the active shared-folder `RecordKind::File` to unshare.
    /// * `updated_at_unix` - Modification timestamp in Unix epoch seconds.
    ///
    /// # Returns
    /// Newly assigned standalone personal file `Uuid`, or [`VaultError::FileNotFound`] /
    /// [`VaultError::Crypto`] if missing, trashed, or already personal.
    pub fn unshare_file(
        &mut self,
        file_id: &Uuid,
        updated_at_unix: i64,
    ) -> Result<Uuid, VaultError> {
        self.ensure_blocks_verified_if_needed()?;
        let mutation_probe = self.take_mutation_cache_probe();
        let keys = VaultKeyRing::new(&self.dek, &self.subkeys);
        let prior_blocks = self.blocks_cache.borrow_mut().take();
        let mut personal_clock = self.clock.borrow().clone();
        let mut folder_clocks = self.folder_clocks.borrow().clone();
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (header, slots, mut manifest, mut next_index) = load_cached_transaction_state(
            &transaction,
            &self.dek,
            &self.runtime_index,
            mutation_probe,
        )?;
        let current_total = next_index.total_rows()? as usize;
        observe_clocks_from_index(&mut personal_clock, &mut folder_clocks, &next_index);
        let existing = read_record_optional(&transaction, keys.record(), file_id)?
            .ok_or(VaultError::FileNotFound(*file_id))?;
        if existing.kind == RecordKind::Chaff {
            return Err(VaultError::AuthenticationFailed);
        }
        if existing.kind != RecordKind::File {
            return Err(VaultError::FileNotFound(*file_id));
        }
        if existing.trashed_at_unix.is_some() {
            return Err(VaultError::Crypto(
                "restore file from Trash before unsharing",
            ));
        }
        let Some(shared_fid) = existing.folder_id else {
            return Err(VaultError::Crypto("file is not in a shared folder"));
        };
        let meta = existing
            .file
            .as_ref()
            .ok_or(VaultError::AuthenticationFailed)?;
        let raw_bytes =
            local_file_blocks(&transaction, &self.subkeys.attachment_key, file_id, meta)?;
        let old_block_ids = meta
            .local_storage
            .as_ref()
            .map(|storage| decode_file_block_ids(&storage.block_ids_base64))
            .transpose()?
            .unwrap_or_default();

        let new_file_id = generate_uuid()?;
        if is_reserved_system_record_id(&new_file_id) || new_file_id == *file_id {
            return Err(VaultError::Crypto("unshare file UUID collision"));
        }
        let sealed = seal_file_chunks(&self.subkeys.attachment_key, &new_file_id, &raw_bytes)?;
        let personal_tick =
            next_hlc_tick_from_clocks(&mut personal_clock, &mut folder_clocks, None)?;
        let shared_tick =
            next_hlc_tick_from_clocks(&mut personal_clock, &mut folder_clocks, Some(shared_fid))?;
        // Micro-invariant: always detach `parent_id` when unsharing a file directly so a personal
        // file never references a shared-folder parent item.
        let new_file_rec = VaultRecord {
            kind: RecordKind::File,
            revision: 1,
            title: existing.title.clone(),
            username: existing.username.clone(),
            password: String::new(),
            item_type: ItemType::Login,
            totp: None,
            details: None,
            custom_fields: Vec::new(),
            password_history: Vec::new(),
            history_cleared_hlc: HlcTimestamp::default(),
            url: None,
            notes: existing.notes.clone(),
            updated_at_unix: updated_at_unix.max(existing.updated_at_unix),
            folder_id: None,
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            trashed_at_unix: None,
            require_step_up: false,
            hlc: personal_tick,
            clocks: None,
            shared_folder: None,
            file: Some(FileMeta {
                parent_id: None,
                parent_hlc: personal_tick,
                byte_len: u32::try_from(raw_bytes.len()).map_err(|_| VaultError::Serialization)?,
                sha384: sealed.sha384,
                content_hlc: personal_tick,
                local_storage: Some(crate::files::LocalFileStorage {
                    block_ids_base64: encode_block_ids(&sealed.block_ids),
                }),
            }),
            integration_settings: None,
            emergency_policy: None,
            guardian_pass: None,
            passkey: None,
        };
        validate_wire_record(&new_file_id, &new_file_rec)?;
        let mut staged_blocks = StagedBlockPool::load(&transaction, &self.dek, prior_blocks)?;
        write_record_row(&transaction, keys, &new_file_id, &new_file_rec, false)?;
        next_index.apply_record_transition(new_file_id, None, Some(&new_file_rec))?;
        let cas_blobs =
            sync_engine::cas_blob_ids_for_bytes(&manifest.sync_state.channel, &raw_bytes)?;
        manifest
            .sync_state
            .file_cas_blobs
            .insert(new_file_id, cas_blobs);

        let mut file_tomb = existing.scrubbed_tombstone(shared_tick);
        file_tomb.revision = existing
            .revision
            .checked_add(1)
            .ok_or(VaultError::Crypto("file revision overflow"))?;
        file_tomb.updated_at_unix = updated_at_unix.max(existing.updated_at_unix);
        write_record_row(&transaction, keys, file_id, &file_tomb, true)?;
        next_index.apply_record_transition(*file_id, Some(&existing), Some(&file_tomb))?;
        record_shared_sync_transition(
            &mut manifest.sync_state,
            &next_index,
            *file_id,
            Some(&existing),
            Some(&file_tomb),
        );
        manifest.sync_state.file_cas_blobs.remove(file_id);
        manifest.sync_state.pending_file_manifests.remove(file_id);

        for (block_id, envelope) in sealed.block_ids.iter().zip(&sealed.envelopes) {
            staged_blocks.insert_block(&transaction, block_id, envelope)?;
        }
        for block_id in old_block_ids {
            staged_blocks.delete_block(&transaction, &block_id)?;
        }
        let committed_blocks = staged_blocks.rebalance_and_seal(&transaction, keys)?;
        let target_total = quantized_total(next_index.non_chaff_rows as usize, current_total)?;
        let target_chaff = target_total
            .checked_sub(next_index.non_chaff_rows as usize)
            .ok_or(VaultError::Crypto("item count overflow"))?;
        adjust_chaff_count(
            &transaction,
            keys,
            &mut next_index.chaff_entries,
            target_chaff,
        )?;
        let stamp = commit_transaction_manifest_stamped(
            &transaction,
            &self.dek,
            (&header, &slots),
            &mut manifest,
            &next_index,
            (&[new_file_id, *file_id], &[*file_id]),
        )?;
        let tx_dv = commit_tx_with_dv(transaction, &self.db_path)?;
        *self.clock.borrow_mut() = personal_clock;
        *self.folder_clocks.borrow_mut() = folder_clocks;
        self.finish_local_mutation_with_manifest(next_index, stamp, manifest, tx_dv)?;
        self.install_committed_blocks_cache(committed_blocks, tx_dv);
        self.flush_deferred_wal_checkpoint();
        Ok(new_file_id)
    }

    /// Decrypts and returns the validated `RecordKind::SharedFolder` metadata record for
    /// `folder_id`.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    /// * `folder_id` - UUID of the `RecordKind::SharedFolder` to load.
    ///
    /// # Returns
    /// Decrypted `RecordKind::SharedFolder` [`VaultRecord`], or [`VaultError::FolderNotFound`] /
    /// [`VaultError::AuthenticationFailed`] if absent or invalid.
    pub fn shared_folder_record(&self, folder_id: &Uuid) -> Result<VaultRecord, VaultError> {
        self.folder_record(folder_id).map(|(_, record)| record)
    }

    /// Verifies pool watermarks, checks `runtime_index.shared_folder_ids`, and loads the validated
    /// `(folder_id, VaultRecord)` pair for a shared folder in `O(1)`.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    /// * `folder_id` - UUID of the shared folder to look up.
    ///
    /// # Returns
    /// Tuple `(Uuid, VaultRecord)` for the shared folder, or [`VaultError::FolderNotFound`] if not
    /// indexed, or [`VaultError::AuthenticationFailed`] if the SQLite row is missing or malformed.
    pub(super) fn folder_record(
        &self,
        folder_id: &Uuid,
    ) -> Result<(Uuid, VaultRecord), VaultError> {
        self.ensure_pool_verified()?;
        if !self
            .runtime_index
            .borrow()
            .shared_folder_ids
            .contains(folder_id)
        {
            return Err(VaultError::FolderNotFound(*folder_id));
        }
        let record = read_record_optional(&self.conn, &self.subkeys.record_key, folder_id)?
            .ok_or(VaultError::AuthenticationFailed)?;
        if record.kind != RecordKind::SharedFolder {
            return Err(VaultError::AuthenticationFailed);
        }
        validate_wire_record(folder_id, &record)?;
        Ok((*folder_id, record))
    }

    /// Verifies that this vault's hybrid public-key fingerprint matches `meta.owner_fingerprint`
    /// before permitting member invitation or revocation.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    /// * `meta` - Shared-folder metadata containing `owner_fingerprint`.
    ///
    /// # Returns
    /// `Ok(())` when `self` is the folder owner, or `Err(VaultError::Crypto)` otherwise.
    pub(super) fn require_folder_owner(&self, meta: &SharedFolderMeta) -> Result<(), VaultError> {
        if meta.owner_fingerprint != self.public_key.short_fingerprint() {
            return Err(VaultError::Crypto("folder owner credentials required"));
        }
        Ok(())
    }
}

/// Validates pre-AEAD framing on an incoming `SharedFolderSyncBundle` ciphertext (`4,096`-byte
/// padded payload + `16`-byte Poly1305 tag, non-empty, `<= MAX_SYNC_BUNDLE_CIPHERTEXT_BYTES`).
///
/// # Arguments
/// * `ciphertext` - Raw `encrypted_items.ciphertext` slice from a `SharedFolderSyncBundle`.
///
/// # Returns
/// `Ok(())` when framing bounds hold, or `Err(VaultError::AuthenticationFailed)` otherwise.
pub(super) fn validate_sync_ciphertext(ciphertext: &[u8]) -> Result<(), VaultError> {
    if ciphertext.len() > MAX_SYNC_BUNDLE_CIPHERTEXT_BYTES
        || ciphertext
            .len()
            .checked_sub(16)
            .is_none_or(|len| len == 0 || !len.is_multiple_of(4096))
    {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(())
}

/// Builds the `coyote:v1:cnsa2:folder-grant-aad:` associated-data buffer binding a hybrid-sealed
/// `FolderKeyGrant` inside a `SharedFolderSyncBundle` to `(FORMAT_VERSION, object_bytes, folder_id, key_epoch)`.
///
/// # Arguments
/// * `folder_id` - Shared-folder UUID.
/// * `key_epoch` - Monotonic shared-folder key epoch (`1..=MAX_FOLDER_EPOCHS`).
/// * `object_bytes` - Blind-sync object byte size (`524_288` in v1).
///
/// # Returns
/// Domain-separated `Vec<u8>` AAD byte vector.
pub(super) fn folder_grant_aad(folder_id: Uuid, key_epoch: u64, object_bytes: u32) -> Vec<u8> {
    let mut aad = Vec::new();
    aad.extend_from_slice(b"coyote:v1:cnsa2:folder-grant-aad:");
    aad.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    aad.extend_from_slice(&object_bytes.to_le_bytes());
    aad.extend_from_slice(folder_id.as_bytes());
    aad.extend_from_slice(&key_epoch.to_le_bytes());
    aad
}

/// Enforces strict per-`RecordKind` structural, field-emptiness, revision, member-key, filename,
/// and singleton-ID invariants on decrypted or incoming non-chaff `VaultRecord` instances.
///
/// # Arguments
/// * `id` - Primary-key UUID associated with `record`.
/// * `record` - Decrypted or deserialized `VaultRecord` (must not be `RecordKind::Chaff`).
///
/// # Returns
/// `Ok(())` if `record` satisfies all wire-format invariants for its `RecordKind`, or
/// `Err(VaultError::AuthenticationFailed)` on any structural anomaly.
pub(super) fn validate_wire_record(id: &Uuid, record: &VaultRecord) -> Result<(), VaultError> {
    if record.revision == 0
        || record.kind == RecordKind::Chaff
        || ((*id == INTEGRATION_SETTINGS_RECORD_ID)
            != (record.kind == RecordKind::IntegrationSettings))
        || ((*id == EMERGENCY_POLICY_RECORD_ID) != (record.kind == RecordKind::EmergencyPolicy))
        || (!matches!(record.kind, RecordKind::Real | RecordKind::File)
            && record.trashed_at_unix.is_some())
    {
        return Err(VaultError::AuthenticationFailed);
    }
    record
        .validate_real_payload()
        .map_err(|_| VaultError::AuthenticationFailed)?;
    match record.kind {
        RecordKind::Real => {
            if record.shared_folder.is_some() || record.file.is_some() {
                return Err(VaultError::AuthenticationFailed);
            }
        }
        RecordKind::File => {
            if record.shared_folder.is_some()
                || !record.password.is_empty()
                || record.url.is_some()
                || !crate::envelope::valid_notes_text(
                    record.notes.as_ref(),
                    crate::envelope::MAX_ITEM_NOTES_CHARS,
                )
            {
                return Err(VaultError::AuthenticationFailed);
            }
            let Some(meta) = record.file.as_ref() else {
                return Err(VaultError::AuthenticationFailed);
            };
            if meta.parent_id == Some(*id) {
                return Err(VaultError::AuthenticationFailed);
            }
            validate_filename(&record.title).map_err(|_| VaultError::AuthenticationFailed)?;
            validate_mime_type(&record.username).map_err(|_| VaultError::AuthenticationFailed)?;
        }
        RecordKind::Tombstone => {
            if !record.title.is_empty()
                || !record.username.is_empty()
                || !record.password.is_empty()
                || record.url.is_some()
                || record.notes.is_some()
                || record.shared_folder.is_some()
                || record.file.is_some()
            {
                return Err(VaultError::AuthenticationFailed);
            }
        }
        RecordKind::SharedFolder => {
            if record.file.is_some()
                || !record.username.is_empty()
                || !record.password.is_empty()
                || record.url.is_some()
                || record.notes.is_some()
                || record.folder_id != Some(*id)
            {
                return Err(VaultError::AuthenticationFailed);
            }
            validate_folder_name(&record.title).map_err(|_| VaultError::AuthenticationFailed)?;
            let meta = record
                .shared_folder
                .as_ref()
                .ok_or(VaultError::AuthenticationFailed)?;
            if !(1..=MAX_FOLDER_EPOCHS).contains(&meta.key_epoch)
                || meta.grant_seq == 0
                || !is_valid_object_bytes_shape(meta.epoch_anchor.object_bytes)
                || meta
                    .required_upgrade_object_bytes
                    .is_some_and(|bytes| !is_valid_object_bytes_shape(bytes))
                || meta.members.is_empty()
                || meta.members.len() > MAX_FOLDER_MEMBERS
            {
                return Err(VaultError::AuthenticationFailed);
            }
            locked_fek(meta)?;
            let mut fingerprints = std::collections::BTreeSet::new();
            for member in &meta.members {
                validate_slot_label(&member.label).map_err(|_| VaultError::AuthenticationFailed)?;
                if member.max_supported_object_bytes != member.bundle.max_supported_object_bytes
                    || member.max_supported_object_bytes < meta.epoch_anchor.object_bytes
                {
                    return Err(VaultError::AuthenticationFailed);
                }
                let public_key = member
                    .bundle
                    .to_public_key()
                    .map_err(|_| VaultError::AuthenticationFailed)?;
                if member.fingerprint != public_key.short_fingerprint()
                    || !fingerprints.insert(member.fingerprint.clone())
                {
                    return Err(VaultError::AuthenticationFailed);
                }
            }
            if !fingerprints.contains(&meta.owner_fingerprint) {
                return Err(VaultError::AuthenticationFailed);
            }
        }
        RecordKind::PersonalFolder => {
            if record.folder_id.is_some()
                || !record.username.is_empty()
                || !record.password.is_empty()
                || record.url.is_some()
                || record.notes.is_some()
                || record.shared_folder.is_some()
                || record.file.is_some()
                || record.integration_settings.is_some()
            {
                return Err(VaultError::AuthenticationFailed);
            }
            validate_personal_folder_name(&record.title)
                .map_err(|_| VaultError::AuthenticationFailed)?;
        }
        RecordKind::IntegrationSettings => {
            if *id != INTEGRATION_SETTINGS_RECORD_ID
                || record.folder_id.is_some()
                || !record.title.is_empty()
                || !record.username.is_empty()
                || !record.password.is_empty()
                || record.url.is_some()
                || record.notes.is_some()
                || record.shared_folder.is_some()
                || record.file.is_some()
            {
                return Err(VaultError::AuthenticationFailed);
            }
            let Some(settings) = record.integration_settings.as_ref() else {
                return Err(VaultError::AuthenticationFailed);
            };
            settings
                .validate()
                .map_err(|_| VaultError::AuthenticationFailed)?;
        }
        RecordKind::EmergencyPolicy => {
            if *id != EMERGENCY_POLICY_RECORD_ID
                || record.folder_id.is_some()
                || !record.title.is_empty()
                || !record.username.is_empty()
                || !record.password.is_empty()
                || record.url.is_some()
                || record.notes.is_some()
                || record.shared_folder.is_some()
                || record.file.is_some()
                || record.integration_settings.is_some()
                || record.guardian_pass.is_some()
            {
                return Err(VaultError::AuthenticationFailed);
            }
            let Some(policy) = record.emergency_policy.as_ref() else {
                return Err(VaultError::AuthenticationFailed);
            };
            policy
                .validate()
                .map_err(|_| VaultError::AuthenticationFailed)?;
        }
        RecordKind::GuardianPass => {
            if is_reserved_system_record_id(id)
                || record.folder_id.is_some()
                || !record.title.is_empty()
                || !record.username.is_empty()
                || !record.password.is_empty()
                || record.url.is_some()
                || record.notes.is_some()
                || record.shared_folder.is_some()
                || record.file.is_some()
                || record.integration_settings.is_some()
                || record.emergency_policy.is_some()
            {
                return Err(VaultError::AuthenticationFailed);
            }
            let Some(pass) = record.guardian_pass.as_ref() else {
                return Err(VaultError::AuthenticationFailed);
            };
            pass.validate()
                .map_err(|_| VaultError::AuthenticationFailed)?;
        }
        RecordKind::Chaff => return Err(VaultError::AuthenticationFailed),
    }
    Ok(())
}

/// Validates every record in `wire`, decodes Base64 `SyncedFilePayload` entries (bounded by
/// `MAX_FILE_BYTES`), verifies constant-time `SHA-384` digests and `byte_len` parity against
/// matching `RecordKind::File` manifests, and rejects pre-populated `local_storage` pointers.
///
/// # Arguments
/// * `wire` - Deserialized `SyncWirePayload` from a blind-sync frame or shared-folder bundle.
/// * `allow_pending_files` - When `false`, requires every `RecordKind::File` in `wire.records` to include its payload in `wire.files`.
///
/// # Returns
/// Map `BTreeMap<Uuid, Zeroizing<Vec<u8>>>` of verified raw file contents keyed by `file_id`, or
/// `Err(VaultError::AuthenticationFailed)` on duplicate IDs, hash mismatch, or missing payloads.
pub(super) fn decode_wire_files(
    wire: &SyncWirePayload,
    allow_pending_files: bool,
) -> Result<std::collections::BTreeMap<Uuid, Zeroizing<Vec<u8>>>, VaultError> {
    let mut records_by_id = std::collections::BTreeMap::new();
    for (id, record) in &wire.records {
        if records_by_id.insert(*id, record).is_some() {
            return Err(VaultError::AuthenticationFailed);
        }
        validate_wire_record(id, record)?;
    }
    let mut decoded = std::collections::BTreeMap::new();
    for file in &wire.files {
        let bytes = if file.data_base64.is_empty() {
            Zeroizing::new(Vec::new())
        } else {
            crate::pqc::decode_base64_bounded(&file.data_base64, MAX_FILE_BYTES)
                .map_err(|_| VaultError::AuthenticationFailed)?
        };
        if bytes.len() > MAX_FILE_BYTES
            || !bool::from(
                Sha384::digest(bytes.as_slice())
                    .as_slice()
                    .ct_eq(&file.sha384),
            )
        {
            return Err(VaultError::AuthenticationFailed);
        }
        let Some(&record) = records_by_id.get(&file.file_id) else {
            return Err(VaultError::AuthenticationFailed);
        };
        let meta = record
            .file
            .as_ref()
            .ok_or(VaultError::AuthenticationFailed)?;
        if record.kind != RecordKind::File
            || !bool::from(meta.sha384.ct_eq(&file.sha384))
            || meta.byte_len as usize != bytes.len()
        {
            return Err(VaultError::AuthenticationFailed);
        }
        if decoded.insert(file.file_id, bytes).is_some() {
            return Err(VaultError::AuthenticationFailed);
        }
    }
    for (id, record) in &wire.records {
        if record.kind == RecordKind::File {
            let meta = record
                .file
                .as_ref()
                .ok_or(VaultError::AuthenticationFailed)?;
            if meta.local_storage.is_some()
                || meta.byte_len as usize > MAX_FILE_BYTES
                || (!allow_pending_files && !decoded.contains_key(id))
            {
                return Err(VaultError::AuthenticationFailed);
            }
        }
    }
    Ok(decoded)
}

/// Seals a verified synced file's raw `bytes` into `64 KiB` `XChaCha20-Poly1305` chunks under
/// `attachment_key`, confirms constant-time `SHA-384` equality with `meta.sha384`, writes the rows
/// into `vault_blocks`, and returns the resulting `LocalFileStorage` block pointer list.
///
/// # Arguments
/// * `conn` - Active SQLite transaction connection.
/// * `attachment_key` - Page-locked `coyote.file.v2\0` `XChaCha20-Poly1305` subkey.
/// * `file_id` - UUID of the synced file record.
/// * `meta` - Validated `FileMeta` describing expected `byte_len` and `sha384`.
/// * `bytes` - Verified raw plaintext file payload from the incoming sync frame.
/// * `staged_blocks` - Active [`StagedBlockPool`] tracking inserted `BLAKE3` block row tags.
///
/// # Returns
/// `LocalFileStorage` containing the packed Base64 local `block_id` list, or
/// `Err(VaultError::AuthenticationFailed)` / [`VaultError`] on length/digest mismatch or SQLite error.
pub(super) fn materialize_synced_file(
    conn: &Connection,
    attachment_key: &LockedKey,
    file_id: &Uuid,
    meta: &FileMeta,
    bytes: &[u8],
    staged_blocks: &mut StagedBlockPool,
) -> Result<crate::files::LocalFileStorage, VaultError> {
    if meta.byte_len as usize != bytes.len() {
        return Err(VaultError::AuthenticationFailed);
    }
    let sealed = seal_file_chunks(attachment_key, file_id, bytes)?;
    if !bool::from(sealed.sha384.as_slice().ct_eq(&meta.sha384)) {
        return Err(VaultError::AuthenticationFailed);
    }
    for (block_id, envelope) in sealed.block_ids.iter().zip(&sealed.envelopes) {
        staged_blocks.insert_block(conn, block_id, envelope)?;
    }
    Ok(crate::files::LocalFileStorage {
        block_ids_base64: encode_block_ids(&sealed.block_ids),
    })
}

/// Per-record CRDT merge classification reported into [`SyncMergeReport`].
pub(super) enum MergeOutcome {
    Inserted,
    Merged,
    Unchanged,
}

/// Result of merging a single incoming record via `merge_record_row_indexed`.
pub(super) struct MergeStepOutput {
    pub(super) outcome: MergeOutcome,
    pub(super) blocks_mutated: bool,
    pub(super) previous_kind: Option<RecordKind>,
    pub(super) previous_active_passkey_rp: Option<String>,
    pub(super) final_record: VaultRecord,
}

/// Folds active passkey RP additions and removals from a single `MergeStepOutput` into `report`
/// in `O(1)` across both personal and shared-folder CRDT merges.
///
/// # Arguments
/// * `report` - Mutable [`SyncMergeReport`] accumulator for the transaction.
/// * `step` - Completed [`MergeStepOutput`] describing the previous and merged record states.
///
/// # Returns
/// `()` after updating `report.added_active_passkey_rps` and `report.removed_active_passkey`.
pub(super) fn record_merge_step_passkey_delta(
    report: &mut SyncMergeReport,
    step: &MergeStepOutput,
) {
    if matches!(step.outcome, MergeOutcome::Unchanged) {
        return;
    }
    let final_active_passkey_rp = (step.final_record.kind == RecordKind::Real
        && step.final_record.trashed_at_unix.is_none()
        && step.final_record.item_type == crate::envelope::ItemType::Login)
        .then(|| {
            step.final_record
                .passkey
                .as_ref()
                .map(|pk| pk.rp_id.as_str())
        })
        .flatten();
    match (
        step.previous_active_passkey_rp.as_deref(),
        final_active_passkey_rp,
    ) {
        (Some(prev_rp), Some(next_rp)) if prev_rp == next_rp => {}
        (Some(_), Some(next_rp)) => {
            report.removed_active_passkey = true;
            report.added_active_passkey_rps.insert(next_rp.to_owned());
        }
        (Some(_), None) => {
            report.removed_active_passkey = true;
        }
        (None, Some(next_rp)) => {
            report.added_active_passkey_rps.insert(next_rp.to_owned());
        }
        (None, None) => {}
    }
}

/// Merges a single incoming `(id, remote)` record against any existing `vault_items` row using
/// `merge_crdt_records`, enforcing shared-folder scope confinement, materializing or garbage-
/// collecting `vault_blocks` file chunks and `file_cas_blobs`, and updating `InMemoryRuntimeIndex`.
///
/// # Arguments
/// * `conn` - Active SQLite transaction connection.
/// * `keys` - Borrowed `VaultKeyRing` providing `record_key` and `attachment_key`.
/// * `state` - Mutable pair `(&mut InMemoryRuntimeIndex, &mut CloudSyncState)` updated in lockstep.
/// * `target` - Incoming `(&Uuid, &VaultRecord)` pair to insert or CRDT-merge.
/// * `decoded_files` - Map of verified raw file payloads keyed by `file_id`.
/// * `folder_scope` - Optional shared-folder UUID confining all merged records to that folder.
/// * `staged_blocks` - Optional [`StagedBlockPool`] updated incrementally whenever `vault_blocks` changes.
///
/// # Returns
/// `MergeStepOutput` recording the `MergeOutcome`, whether `vault_blocks` changed, `previous_kind`,
/// and `final_record`, or `Err(VaultError::AuthenticationFailed)` on chaff collision or scope violation.
pub(super) fn merge_record_row_indexed(
    conn: &Connection,
    keys: VaultKeyRing<'_>,
    state: (&mut InMemoryRuntimeIndex, &mut crate::sync::CloudSyncState),
    target: (&Uuid, &VaultRecord),
    decoded_files: &std::collections::BTreeMap<Uuid, Zeroizing<Vec<u8>>>,
    folder_scope: Option<Uuid>,
    mut staged_blocks: Option<&mut StagedBlockPool>,
) -> Result<MergeStepOutput, VaultError> {
    let (index, sync_state) = state;
    let (id, remote) = target;
    let mut blocks_mutated = false;
    let local = read_record_optional(conn, keys.record(), id)?;
    if let Some(local_rec) = local.as_ref()
        && local_rec.kind == RecordKind::Chaff
    {
        return Err(VaultError::AuthenticationFailed);
    }
    if let Some(folder_id) = folder_scope {
        validate_folder_record_scope_single(
            conn,
            keys.record(),
            local.as_ref(),
            remote,
            folder_id,
        )?;
    }
    let Some(local) = local else {
        let mut inserted = remote.clone();
        if inserted.kind == RecordKind::Real {
            let mut history = std::mem::take(&mut inserted.password_history);
            let cleared_floor = inserted.history_cleared_hlc;
            history.retain(|entry| cleared_floor.is_zero() || entry.replaced_hlc > cleared_floor);
            inserted.password_history = normalize_password_history(history);
        }
        if inserted.kind == RecordKind::File {
            let meta = inserted
                .file
                .as_mut()
                .ok_or(VaultError::AuthenticationFailed)?;
            if let Some(bytes) = decoded_files.get(id) {
                let pool = staged_blocks
                    .as_deref_mut()
                    .ok_or(VaultError::AuthenticationFailed)?;
                meta.local_storage = Some(materialize_synced_file(
                    conn,
                    keys.attachment(),
                    id,
                    meta,
                    bytes,
                    pool,
                )?);
                let cas_blobs = sync_engine::cas_blob_ids_for_bytes(&sync_state.channel, bytes)?;
                sync_state.file_cas_blobs.insert(*id, cas_blobs);
                sync_state.pending_file_manifests.remove(id);
                blocks_mutated = true;
            }
        } else {
            sync_state.pending_file_manifests.remove(id);
        }
        write_record_row(conn, keys, id, &inserted, false)?;
        index.apply_record_transition(*id, None, Some(&inserted))?;
        return Ok(MergeStepOutput {
            outcome: MergeOutcome::Inserted,
            blocks_mutated,
            previous_kind: None,
            previous_active_passkey_rp: None,
            final_record: inserted,
        });
    };
    let previous_kind = Some(local.kind);
    let previous_active_passkey_rp = (local.kind == RecordKind::Real
        && local.trashed_at_unix.is_none()
        && local.item_type == crate::envelope::ItemType::Login)
        .then(|| local.passkey.as_ref().map(|pk| pk.rp_id.clone()))
        .flatten();
    let mut merged = merge_crdt_records(&local, remote)?;
    let mut replace_local_blocks = false;
    if merged.kind == RecordKind::File {
        let merged_meta = merged
            .file
            .as_mut()
            .ok_or(VaultError::AuthenticationFailed)?;
        if let Some(local_meta) = local.file.as_ref()
            && local.kind == RecordKind::File
            && local_meta.content_hlc == merged_meta.content_hlc
            && bool::from(local_meta.sha384.ct_eq(&merged_meta.sha384))
        {
            merged_meta.local_storage = local_meta.local_storage.clone();
        }
        let remote_matches_winner = remote.file.as_ref().is_some_and(|rm| {
            rm.content_hlc == merged_meta.content_hlc
                && rm.byte_len == merged_meta.byte_len
                && bool::from(rm.sha384.ct_eq(&merged_meta.sha384))
        });
        if merged_meta.local_storage.is_none()
            && remote_matches_winner
            && let Some(bytes) = decoded_files.get(id)
        {
            let pool = staged_blocks
                .as_deref_mut()
                .ok_or(VaultError::AuthenticationFailed)?;
            merged_meta.local_storage = Some(materialize_synced_file(
                conn,
                keys.attachment(),
                id,
                merged_meta,
                bytes,
                pool,
            )?);
            let cas_blobs = sync_engine::cas_blob_ids_for_bytes(&sync_state.channel, bytes)?;
            sync_state.file_cas_blobs.insert(*id, cas_blobs);
            replace_local_blocks = true;
            blocks_mutated = true;
        } else if merged_meta.local_storage.is_none() {
            sync_state.file_cas_blobs.remove(id);
        }
    }
    if merged.kind == RecordKind::File
        && (replace_local_blocks
            || merged
                .file
                .as_ref()
                .is_some_and(|meta| meta.local_storage.is_none()))
        && let Some(storage) = local
            .file
            .as_ref()
            .and_then(|meta| meta.local_storage.as_ref())
    {
        let block_ids = decode_file_block_ids(&storage.block_ids_base64)?;
        if !block_ids.is_empty() {
            let pool = staged_blocks
                .as_deref_mut()
                .ok_or(VaultError::AuthenticationFailed)?;
            for block_id in block_ids {
                pool.delete_block(conn, &block_id)?;
            }
            blocks_mutated = true;
        }
    }
    if merged.kind != RecordKind::File {
        sync_state.pending_file_manifests.remove(id);
    } else if let Some(merged_meta) = merged.file.as_ref() {
        if merged_meta.local_storage.is_some()
            || sync_state
                .pending_file_manifests
                .get(id)
                .is_some_and(|existing| {
                    existing.content_hlc != merged_meta.content_hlc
                        || existing.total_size != merged_meta.byte_len
                        || !bool::from(existing.sha384.ct_eq(&merged_meta.sha384))
                })
        {
            sync_state.pending_file_manifests.remove(id);
        }
    } else {
        sync_state.pending_file_manifests.remove(id);
    }
    if merged.kind == RecordKind::Tombstone && local.kind == RecordKind::File {
        sync_state.file_cas_blobs.remove(id);
        if let Some(storage) = local
            .file
            .as_ref()
            .and_then(|meta| meta.local_storage.as_ref())
        {
            let block_ids = decode_file_block_ids(&storage.block_ids_base64)?;
            if !block_ids.is_empty() {
                let pool = staged_blocks.ok_or(VaultError::AuthenticationFailed)?;
                for block_id in block_ids {
                    pool.delete_block(conn, &block_id)?;
                }
                blocks_mutated = true;
            }
        }
    }
    if merged == local {
        return Ok(MergeStepOutput {
            outcome: MergeOutcome::Unchanged,
            blocks_mutated,
            previous_kind,
            previous_active_passkey_rp,
            final_record: merged,
        });
    }
    insert_or_update_remote_record_row(conn, keys, id, &merged, true)?;
    index.apply_record_transition(*id, Some(&local), Some(&merged))?;
    Ok(MergeStepOutput {
        outcome: MergeOutcome::Merged,
        blocks_mutated,
        previous_kind,
        previous_active_passkey_rp,
        final_record: merged,
    })
}

/// Rejects `SharedFolderSyncBundle` recipient grant lists containing duplicate `(ephemeral_x25519_pk,
/// payload.nonce)` envelopes so grant-count parity cannot be padded with replayed ciphertexts.
///
/// # Arguments
/// * `grants` - Slice of hybrid-sealed `SealedShareEnvelope` grants attached to a shared-folder bundle.
///
/// # Returns
/// `Ok(())` when all grant envelopes are pairwise distinct, or `Err(VaultError::AuthenticationFailed)` on duplicates.
pub(super) fn ensure_unique_recipient_grants(
    grants: &[SealedShareEnvelope],
) -> Result<(), VaultError> {
    for (idx, left) in grants.iter().enumerate() {
        for right in grants.get(idx.saturating_add(1)..).unwrap_or(&[]) {
            if left.encapsulation.ephemeral_x25519_pk == right.encapsulation.ephemeral_x25519_pk
                && left.payload.nonce == right.payload.nonce
            {
                return Err(VaultError::AuthenticationFailed);
            }
        }
    }
    Ok(())
}

/// Validates parent-child and personal-folder references across `incoming_records` using targeted
/// cached primary-key point lookups instead of a full `vault_items` scan—ensuring shared items
/// never carry `personal_folder_id`, self-parenting is rejected, and referenced parents have
/// compatible `RecordKind` and `folder_scope`.
///
/// # Arguments
/// * `conn` - Active SQLite transaction connection.
/// * `record_key` - Page-locked `coyote.record.v2\0` `XChaCha20-Poly1305` subkey.
/// * `incoming_records` - Slice of `(Uuid, VaultRecord)` entries about to be merged.
/// * `folder_scope` - `Some(folder_id)` when merging a shared-folder bundle, or `None` for personal sync.
///
/// # Returns
/// `Ok(())` if every incoming parent/personal-folder link is structurally valid, or
/// `Err(VaultError::AuthenticationFailed)` on cross-kind, self-referential, or cross-folder links.
pub(super) fn validate_incoming_parent_relations_targeted(
    conn: &Connection,
    record_key: &LockedKey,
    incoming_records: &[(Uuid, VaultRecord)],
    folder_scope: Option<Uuid>,
) -> Result<(), VaultError> {
    validate_incoming_parent_relations_with_mode(
        conn,
        record_key,
        incoming_records,
        folder_scope,
        false,
    )
    .map(|_| ())
}

/// Validates parent-child, personal-folder, and shared-folder references across `incoming_records`
/// using targeted cached primary-key point lookups, optionally recording unhydrated personal-sync
/// `SharedFolder` targets (`allow_missing_shared_folder = true`) while still rejecting cross-kind
/// or self-referential parent IDs immediately.
///
/// # Arguments
/// * `conn` - Active SQLite connection or transaction.
/// * `record_key` - Page-locked `coyote.record.v2\0` `XChaCha20-Poly1305` subkey.
/// * `incoming_records` - Slice of `(Uuid, VaultRecord)` entries about to be merged.
/// * `folder_scope` - `Some(folder_id)` when merging a shared-folder bundle, or `None` for personal sync.
/// * `allow_missing_shared_folder` - When `true` (and `folder_scope.is_none()`), tolerates `folder_id`
///   values that are absent from both `incoming_records` and `vault_items` and reports `Ok(true)`.
///
/// # Returns
/// `Ok(true)` if all parent relations are valid and at least one `SharedFolder` target is not yet
/// present in SQLite, `Ok(false)` if all parent relations are valid and present, or
/// `Err(VaultError::AuthenticationFailed)` on any invalid, self-referential, or cross-kind parent.
pub(super) fn validate_incoming_parent_relations_with_mode(
    conn: &Connection,
    record_key: &LockedKey,
    incoming_records: &[(Uuid, VaultRecord)],
    folder_scope: Option<Uuid>,
    allow_missing_shared_folder: bool,
) -> Result<bool, VaultError> {
    let mut incoming_by_id = std::collections::BTreeMap::new();
    for (id, record) in incoming_records {
        if incoming_by_id.insert(*id, record).is_some() {
            return Err(VaultError::AuthenticationFailed);
        }
    }
    let mut cached_existing =
        std::collections::BTreeMap::<Uuid, Option<(RecordKind, Option<Uuid>)>>::new();
    let mut lookup_existing =
        |target_id: Uuid| -> Result<Option<(RecordKind, Option<Uuid>)>, VaultError> {
            if let Some(cached) = cached_existing.get(&target_id) {
                return Ok(*cached);
            }
            let resolved = match read_record_optional(conn, record_key, &target_id)? {
                Some(record) => {
                    if record.kind == RecordKind::Chaff {
                        return Err(VaultError::AuthenticationFailed);
                    }
                    Some((record.kind, record.folder_id))
                }
                None => None,
            };
            cached_existing.insert(target_id, resolved);
            Ok(resolved)
        };
    let mut saw_missing_shared = false;
    let mut batch_shared_targets = std::collections::BTreeSet::new();
    let mut batch_personal_targets = std::collections::BTreeSet::new();
    let mut batch_file_parent_targets = std::collections::BTreeSet::new();
    for (record_id, record) in incoming_records {
        if folder_scope.is_none()
            && record.kind != RecordKind::SharedFolder
            && let Some(shared_fid) = record.folder_id
        {
            if shared_fid == *record_id || is_reserved_system_record_id(&shared_fid) {
                return Err(VaultError::AuthenticationFailed);
            }
            batch_shared_targets.insert(shared_fid);
            if let Some(incoming_parent) = incoming_by_id.get(&shared_fid) {
                if incoming_parent.kind != RecordKind::SharedFolder {
                    return Err(VaultError::AuthenticationFailed);
                }
                if let Some((existing_kind, _)) = lookup_existing(shared_fid)?
                    && existing_kind != RecordKind::SharedFolder
                {
                    return Err(VaultError::AuthenticationFailed);
                }
            } else {
                match lookup_existing(shared_fid)? {
                    Some((RecordKind::SharedFolder, _)) => {}
                    Some(_) => return Err(VaultError::AuthenticationFailed),
                    None if allow_missing_shared_folder => {
                        saw_missing_shared = true;
                    }
                    None => return Err(VaultError::AuthenticationFailed),
                }
            }
        }
        if record.kind == RecordKind::Real {
            if record.folder_id.is_some() && record.personal_folder_id.is_some() {
                return Err(VaultError::AuthenticationFailed);
            }
            if let Some(personal_folder_id) = record.personal_folder_id {
                if folder_scope.is_some()
                    || personal_folder_id == *record_id
                    || is_reserved_system_record_id(&personal_folder_id)
                {
                    return Err(VaultError::AuthenticationFailed);
                }
                batch_personal_targets.insert(personal_folder_id);
                if let Some(incoming_parent) = incoming_by_id.get(&personal_folder_id)
                    && (!matches!(
                        incoming_parent.kind,
                        RecordKind::PersonalFolder | RecordKind::Tombstone
                    ) || incoming_parent.folder_id.is_some())
                {
                    return Err(VaultError::AuthenticationFailed);
                }
                if let Some((existing_kind, existing_folder)) = lookup_existing(personal_folder_id)?
                    && (!matches!(
                        existing_kind,
                        RecordKind::PersonalFolder | RecordKind::Tombstone
                    ) || existing_folder.is_some())
                {
                    return Err(VaultError::AuthenticationFailed);
                }
            }
            continue;
        }
        if record.kind != RecordKind::File {
            continue;
        }
        let file_id = record_id;
        let Some(parent_id) = record.file.as_ref().and_then(|meta| meta.parent_id) else {
            continue;
        };
        if parent_id == *file_id || is_reserved_system_record_id(&parent_id) {
            return Err(VaultError::AuthenticationFailed);
        }
        batch_file_parent_targets.insert(parent_id);
        if let Some(incoming_parent) = incoming_by_id.get(&parent_id) {
            if !matches!(
                incoming_parent.kind,
                RecordKind::Real | RecordKind::Tombstone
            ) {
                return Err(VaultError::AuthenticationFailed);
            }
            if folder_scope.is_some() && incoming_parent.folder_id != folder_scope {
                return Err(VaultError::AuthenticationFailed);
            }
        }
        if let Some((existing_kind, existing_folder)) = lookup_existing(parent_id)? {
            if !matches!(existing_kind, RecordKind::Real | RecordKind::Tombstone) {
                return Err(VaultError::AuthenticationFailed);
            }
            if let Some(scope) = folder_scope
                && existing_folder != Some(scope)
            {
                return Err(VaultError::AuthenticationFailed);
            }
        }
    }
    if !batch_shared_targets.is_disjoint(&batch_personal_targets)
        || !batch_shared_targets.is_disjoint(&batch_file_parent_targets)
        || !batch_personal_targets.is_disjoint(&batch_file_parent_targets)
    {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(saw_missing_shared)
}

/// Computes a strictly greater deterministic [`HlcTimestamp`] successor to `base` without sampling
/// local wall time so replicas reconciling against the same folder tombstone converge deterministically.
///
/// # Arguments
/// * `base` - Baseline `HlcTimestamp` to step past.
/// * `fallback_node_id` - Node identifier used when `base.node_id == 0` (clamped to `>= 1`).
///
/// # Returns
/// Next deterministic [`HlcTimestamp`] (`logical + 1`, or `wall_ms + 1` with `logical = 0` at
/// `MAX_REMOTE_HLC_LOGICAL`), or `Err(VaultError::Crypto)` on `u64` wall-clock overflow.
pub(super) fn deterministic_hlc_step(
    base: HlcTimestamp,
    fallback_node_id: u64,
) -> Result<HlcTimestamp, VaultError> {
    let node_id = if base.node_id == 0 {
        fallback_node_id.max(1)
    } else {
        base.node_id
    };
    if base.logical < crate::sync::MAX_REMOTE_HLC_LOGICAL {
        Ok(HlcTimestamp {
            wall_ms: base.wall_ms,
            logical: base.logical.saturating_add(1),
            node_id,
        })
    } else {
        let wall_ms = base
            .wall_ms
            .checked_add(1)
            .ok_or(VaultError::Crypto("HLC timestamp overflow"))?;
        Ok(HlcTimestamp {
            wall_ms,
            logical: 0,
            node_id,
        })
    }
}

/// Clears `personal_folder_id = None` on `item_id` when its referenced personal folder has been
/// tombstoned, advancing `FieldClocks.organization` via `deterministic_hlc_step`, writing the
/// updated row to `vault_items`, and updating `index`.
///
/// # Arguments
/// * `conn` - Active SQLite transaction connection.
/// * `keys` - Borrowed `VaultKeyRing` providing `record_key`.
/// * `index` - Mutable `InMemoryRuntimeIndex` tracking record transitions and HLC floors.
/// * `item_id` - UUID of the `RecordKind::Real` item being unfiled.
/// * `before` - Pre-unfile decrypted `VaultRecord` for `item_id`.
/// * `tomb` - Tuple `(tombstone_hlc, tombstone_updated_at_unix)` of the deleted personal folder.
/// * `personal_clock` - Mutable personal `HlcClock` observing the resulting item HLC.
///
/// # Returns
/// `Ok(())` once the unfiled item is persisted and indexed, or [`VaultError`] on overflow or SQLite error.
pub(super) fn unfile_item_against_tombstone(
    conn: &Connection,
    keys: VaultKeyRing<'_>,
    index: &mut InMemoryRuntimeIndex,
    item_id: Uuid,
    before: &VaultRecord,
    tomb: (HlcTimestamp, i64),
    personal_clock: &mut HlcClock,
) -> Result<(), VaultError> {
    let (tomb_clock, tomb_ts) = tomb;
    let mut record = before.clone();
    let mut clocks = FieldClocks::for_record(&record);
    let next_org_clock =
        deterministic_hlc_step(clocks.organization.max(tomb_clock), record.hlc.node_id)?;
    record.personal_folder_id = None;
    clocks.organization = next_org_clock;
    record.hlc = record.max_hlc().max(next_org_clock);
    record.updated_at_unix = record.updated_at_unix.max(tomb_ts);
    record.revision = record
        .revision
        .checked_add(1)
        .ok_or(VaultError::Crypto("item revision overflow"))?;
    record.clocks = clocks.into_normalized_option_for_record(&record, record.hlc);
    personal_clock.observe_local(&record.max_hlc());
    insert_or_update_remote_record_row(conn, keys, &item_id, &record, true)?;
    index.apply_record_transition(item_id, Some(before), Some(&record))
}

/// Reconciles `personal_folder_id` assignments after a personal-channel CRDT merge—checking newly
/// merged filed items against existing folder tombstones via point reads, and scanning existing
/// items only when `potential_folder_tombstones` arrived in the merge batch.
///
/// # Arguments
/// * `conn` - Active SQLite transaction connection.
/// * `keys` - Borrowed `VaultKeyRing` providing `record_key`.
/// * `index` - Mutable `InMemoryRuntimeIndex` updated for every unfiled item.
/// * `incoming_filed_items` - Slice of `(item_id, personal_folder_id)` pairs merged in this batch.
/// * `potential_folder_tombstones` - Map of tombstoned personal-folder UUIDs to `(max_hlc, updated_at_unix)`.
/// * `personal_clock` - Mutable personal `HlcClock` observing deterministic unfile HLC steps.
///
/// # Returns
/// `Vec<Uuid>` of item IDs unfiled during post-merge reconciliation (to mark dirty for sync), or
/// [`VaultError`] on decryption or SQLite failure.
pub(super) fn reconcile_post_merge_personal_folders_targeted(
    conn: &Connection,
    keys: VaultKeyRing<'_>,
    index: &mut InMemoryRuntimeIndex,
    incoming_filed_items: &[(Uuid, Uuid)],
    potential_folder_tombstones: &std::collections::BTreeMap<Uuid, (HlcTimestamp, i64)>,
    personal_clock: &mut HlcClock,
) -> Result<Vec<Uuid>, VaultError> {
    let mut unfiled_ids = std::collections::BTreeSet::new();
    let mut tomb_cache = potential_folder_tombstones
        .iter()
        .map(|(id, info)| (*id, Some(*info)))
        .collect::<std::collections::BTreeMap<Uuid, Option<(HlcTimestamp, i64)>>>();
    for &(item_id, folder_id) in incoming_filed_items {
        let tomb_info = if let Some(cached) = tomb_cache.get(&folder_id) {
            *cached
        } else {
            let resolved = read_record_optional(conn, keys.record(), &folder_id)?.and_then(|rec| {
                (rec.kind == RecordKind::Tombstone).then(|| (rec.max_hlc(), rec.updated_at_unix))
            });
            tomb_cache.insert(folder_id, resolved);
            resolved
        };
        let Some((tomb_clock, tomb_ts)) = tomb_info else {
            continue;
        };
        let Some(before) = read_record_optional(conn, keys.record(), &item_id)? else {
            continue;
        };
        if before.kind == RecordKind::Real && before.personal_folder_id == Some(folder_id) {
            unfile_item_against_tombstone(
                conn,
                keys,
                index,
                item_id,
                &before,
                (tomb_clock, tomb_ts),
                personal_clock,
            )?;
            unfiled_ids.insert(item_id);
        }
    }
    if potential_folder_tombstones.is_empty() {
        return Ok(unfiled_ids.into_iter().collect());
    }
    let mut existing_to_unfile = Vec::new();
    for (folder_id, &(tomb_clock, tomb_ts)) in potential_folder_tombstones {
        let mut member_ids = Vec::new();
        if let Some(members) = index.personal_folder_members.get(folder_id) {
            member_ids.extend(members.iter().copied());
        }
        if let Some(waiting) = index.unresolved_personal_folder_members.get(folder_id) {
            member_ids.extend(waiting.iter().copied());
        }
        if member_ids.is_empty() {
            continue;
        }
        for item_id in member_ids {
            if unfiled_ids.contains(&item_id) {
                continue;
            }
            let Some(before) = read_record_optional(conn, keys.record(), &item_id)? else {
                continue;
            };
            if before.kind == RecordKind::Real && before.personal_folder_id == Some(*folder_id) {
                existing_to_unfile.push((item_id, before, tomb_clock, tomb_ts));
            }
        }
    }
    for (item_id, before, tomb_clock, tomb_ts) in existing_to_unfile {
        unfile_item_against_tombstone(
            conn,
            keys,
            index,
            item_id,
            &before,
            (tomb_clock, tomb_ts),
            personal_clock,
        )?;
        unfiled_ids.insert(item_id);
    }
    for folder_id in potential_folder_tombstones.keys() {
        index.personal_folder_members.remove(folder_id);
        index.unresolved_personal_folder_members.remove(folder_id);
    }
    Ok(unfiled_ids.into_iter().collect())
}

/// Reconciles attachment `folder_id` / `parent_id` invariants in `O(|affected_files|)` via
/// `index.file_parents` after a personal-channel CRDT merge—moving an attachment into its parent's
/// shared folder when the parent moved into a shared folder, or detaching `parent_id = None` if a
/// shared-folder file's parent is in personal scope.
///
/// # Arguments
/// * `conn` - Active SQLite transaction connection.
/// * `keys` - Borrowed `VaultKeyRing` providing `record_key`.
/// * `index` - Mutable `InMemoryRuntimeIndex` providing `file_parents` and receiving transitions.
/// * `sync_state` - Mutable [`crate::sync::CloudSyncState`] recording any reconciled shared-folder transitions.
/// * `incoming_ids` - Set of record UUIDs touched by the incoming merge batch.
/// * `personal_clock` - Mutable personal `HlcClock`.
/// * `folder_clocks` - Mutable per-shared-folder `HlcClock` map for minting folder-scoped ticks.
///
/// # Returns
/// `Vec<Uuid>` of file record IDs mutated during attachment folder reconciliation, or [`VaultError`] on failure.
pub(super) fn reconcile_post_merge_attachments_targeted(
    conn: &Connection,
    keys: VaultKeyRing<'_>,
    index: &mut InMemoryRuntimeIndex,
    sync_state: &mut crate::sync::CloudSyncState,
    incoming_ids: &std::collections::BTreeSet<Uuid>,
    personal_clock: &mut HlcClock,
    folder_clocks: &mut std::collections::BTreeMap<Uuid, HlcClock>,
) -> Result<Vec<Uuid>, VaultError> {
    if index.file_parents.is_empty() || incoming_ids.is_empty() {
        return Ok(Vec::new());
    }
    let mut candidate_files = std::collections::BTreeSet::new();
    for id in incoming_ids {
        if let Some(&Some(parent_id)) = index.file_parents.get(id) {
            candidate_files.insert((*id, parent_id));
        }
        if let Some(children) = index.files_by_parent.get(id) {
            for &file_id in children {
                candidate_files.insert((file_id, *id));
            }
        }
    }
    if candidate_files.is_empty() {
        return Ok(Vec::new());
    }
    let now = current_wall_ms()?;
    let mut mutated_file_ids = Vec::new();
    let mut parent_cache =
        std::collections::BTreeMap::<Uuid, Option<(RecordKind, Option<Uuid>)>>::new();
    for (file_id, parent_id) in candidate_files {
        let parent_state = if let Some(cached) = parent_cache.get(&parent_id) {
            *cached
        } else {
            let resolved = read_record_optional(conn, keys.record(), &parent_id)?.and_then(|rec| {
                matches!(rec.kind, RecordKind::Real | RecordKind::Tombstone)
                    .then_some((rec.kind, rec.folder_id))
            });
            parent_cache.insert(parent_id, resolved);
            resolved
        };
        let Some((parent_kind, parent_folder)) = parent_state else {
            continue;
        };
        let Some(before) = read_record_optional(conn, keys.record(), &file_id)? else {
            continue;
        };
        if before.kind != RecordKind::File || before.folder_id == parent_folder {
            continue;
        }
        let mut file_record = before.clone();
        let mut clocks = FieldClocks::for_record(&file_record);
        if before.folder_id.is_none()
            && parent_kind == RecordKind::Real
            && let Some(fid) = parent_folder
        {
            let base = personal_clock.fork_with_same_node_id();
            let fc = folder_clocks.entry(fid).or_insert(base);
            fc.observe_local(&personal_clock.last());
            fc.observe_local(&file_record.max_hlc());
            let tick = fc.tick(now)?;
            file_record.folder_id = Some(fid);
            clocks.folder = tick;
            if let Some(meta) = file_record.file.as_mut() {
                meta.parent_hlc = meta.parent_hlc.max(tick);
            }
            file_record.hlc = file_record.max_hlc().max(tick);
        } else if let Some(fid) = file_record.folder_id {
            let base = personal_clock.fork_with_same_node_id();
            let fc = folder_clocks.entry(fid).or_insert(base);
            fc.observe_local(&file_record.max_hlc());
            let tick = fc.tick(now)?;
            if let Some(meta) = file_record.file.as_mut() {
                meta.parent_id = None;
                meta.parent_hlc = tick;
            }
            clocks.folder = tick;
            file_record.hlc = file_record.max_hlc().max(tick);
        } else {
            continue;
        }
        file_record.revision = file_record
            .revision
            .checked_add(1)
            .ok_or(VaultError::Crypto("file revision overflow"))?;
        file_record.clocks =
            clocks.into_normalized_option_for_record(&file_record, file_record.hlc);
        insert_or_update_remote_record_row(conn, keys, &file_id, &file_record, true)?;
        index.apply_record_transition(file_id, Some(&before), Some(&file_record))?;
        record_shared_sync_transition(
            sync_state,
            index,
            file_id,
            Some(&before),
            Some(&file_record),
        );
        mutated_file_ids.push(file_id);
    }
    Ok(mutated_file_ids)
}

/// Enforces strict shared-folder blast-radius confinement when merging a single `incoming` record
/// for `folder_id`—preventing a compromised shared-folder peer from overwriting personal items,
/// other shared folders, `RecordKind::SharedFolder` anchors, or cross-folder file attachments.
///
/// # Arguments
/// * `conn` - Active SQLite transaction connection.
/// * `record_key` - Page-locked `coyote.record.v2\0` `XChaCha20-Poly1305` subkey.
/// * `existing` - Existing local `VaultRecord` at the same UUID, if any.
/// * `incoming` - Incoming `VaultRecord` from the shared-folder sync bundle.
/// * `folder_id` - Authoritative shared-folder UUID bounding the merge.
///
/// # Returns
/// `Ok(())` when both `incoming` and any `existing` / parent rows belong strictly to `folder_id`,
/// or `Err(VaultError::AuthenticationFailed)` on any cross-scope overwrite attempt.
pub(super) fn validate_folder_record_scope_single(
    conn: &Connection,
    record_key: &LockedKey,
    existing: Option<&VaultRecord>,
    incoming: &VaultRecord,
    folder_id: Uuid,
) -> Result<(), VaultError> {
    if !matches!(
        incoming.kind,
        RecordKind::Real | RecordKind::Tombstone | RecordKind::File
    ) || incoming.folder_id != Some(folder_id)
    {
        return Err(VaultError::AuthenticationFailed);
    }
    if incoming
        .file
        .as_ref()
        .is_some_and(|meta| meta.local_storage.is_some())
    {
        return Err(VaultError::AuthenticationFailed);
    }
    if let Some(parent_id) = incoming.file.as_ref().and_then(|meta| meta.parent_id)
        && let Some(parent_record) = read_record_optional(conn, record_key, &parent_id)?
        && (parent_record.kind == RecordKind::Chaff
            || !matches!(parent_record.kind, RecordKind::Real | RecordKind::Tombstone)
            || parent_record.folder_id != Some(folder_id))
    {
        return Err(VaultError::AuthenticationFailed);
    }
    if let Some(existing) = existing
        && (existing.kind == RecordKind::SharedFolder || existing.folder_id != Some(folder_id))
    {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(())
}
