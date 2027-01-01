// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Covered `VaultRecord` item CRUD, single-target TOTP, parallel `Lookout` audits,
//! breach candidate projection, Trash lifecycle, bulk import, and tombstone compaction.
//!
//! Maintains `O(1)` / `O(|affected|)` hot paths and immediate secret-rotation WAL truncation.

use super::*;

impl Vault {
    /// Validates and inserts a new `RecordKind::Real` vault item at `revision = 1` with a fresh
    /// random UUID, scoped HLC timestamp, symmetric chaff churn (expanding by `64` rows if
    /// `MIN_CHAFF_RESERVE` would be breached), and `dirty_record_ids` tracking.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `record` - Candidate `RecordKind::Real` payload whose fields and folder references are validated before write.
    ///
    /// # Returns
    /// Newly assigned item `Uuid`, or [`VaultError::Serialization`], [`VaultError::FolderNotFound`],
    /// or [`VaultError::Crypto`] on validation or storage failure.
    pub fn add_item(&mut self, record: &VaultRecord) -> Result<Uuid, VaultError> {
        if record.kind != RecordKind::Real {
            return Err(VaultError::Serialization);
        }
        record.validate_real_payload()?;
        self.validate_folder_id(record.folder_id)?;
        self.validate_personal_folder_id(record.personal_folder_id)?;
        let id = generate_uuid()?;
        let mut record = record.clone();
        record.revision = 1;
        record.hlc = self.next_hlc_tick_scoped(record.folder_id)?;
        record.clocks = None;
        self.insert_covered(id, &record)?;
        Ok(id)
    }

    /// Updates an active (non-trashed) `RecordKind::Real` item in-place under `BEGIN IMMEDIATE`,
    /// advancing changed per-field CRDT `FieldClocks`, appending replaced passwords to normalized
    /// `password_history`, cascading folder moves to attached files, rotating chaff rows, marking
    /// anti-harvesting exposure remediation, and immediately truncating WAL when secrets rotate.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `id` - Primary-key UUID of the existing active `RecordKind::Real` item to update.
    /// * `record` - Updated `RecordKind::Real` state (shared-folder items cannot be reassigned in-place).
    ///
    /// # Returns
    /// Incremented `u64` item revision counter, or [`VaultError::ItemNotFound`],
    /// [`VaultError::Serialization`], or [`VaultError::Crypto`] if the item is missing, trashed, or invalid.
    pub fn update_item(&mut self, id: &Uuid, record: &VaultRecord) -> Result<u64, VaultError> {
        if record.kind != RecordKind::Real {
            return Err(VaultError::Serialization);
        }
        record.validate_real_payload()?;
        self.validate_folder_id(record.folder_id)?;
        self.validate_personal_folder_id(record.personal_folder_id)?;
        self.ensure_blocks_verified_if_needed()?;
        let tick = self.next_hlc_tick_scoped(record.folder_id)?;
        let mutation_probe = self.take_mutation_cache_probe();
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
        if let Some(fid) = record.folder_id
            && !next_index.shared_folder_ids.contains(&fid)
        {
            return Err(VaultError::FolderNotFound(fid));
        }
        if let Some(pfid) = record.personal_folder_id
            && !next_index.personal_folder_ids.contains(&pfid)
        {
            return Err(VaultError::FolderNotFound(pfid));
        }
        let existing = read_record_row(&transaction, keys.record(), id)?;
        if existing.kind != RecordKind::Real {
            return Err(VaultError::ItemNotFound(*id));
        }
        if existing.trashed_at_unix.is_some() {
            return Err(VaultError::Crypto("restore item from Trash before editing"));
        }
        let mut history = existing.password_history.clone();
        let history_cleared_hlc = existing.history_cleared_hlc;
        if let Some(existing_folder) = existing.folder_id
            && record.folder_id != Some(existing_folder)
        {
            return Err(VaultError::Crypto(
                "cannot reassign a shared-folder item in place; delete and re-add in destination",
            ));
        }
        let next_revision = existing
            .revision
            .checked_add(1)
            .ok_or(VaultError::Crypto("item revision overflow"))?;
        let mut clocks = FieldClocks::for_record(&existing);
        if existing.title != record.title {
            clocks.title = tick;
        }
        if existing.username != record.username {
            clocks.username = tick;
        }
        if existing.password != record.password {
            clocks.password = tick;
            if !existing.password.is_empty() {
                history.push(PasswordHistoryEntry {
                    password: existing.password.clone(),
                    replaced_at_unix: record.updated_at_unix.max(existing.updated_at_unix),
                    replaced_hlc: tick,
                });
            }
        }
        if existing.totp != record.totp {
            clocks.totp = tick;
        }
        if existing.item_type != record.item_type || existing.details != record.details {
            clocks.details = tick;
        }
        if existing.custom_fields != record.custom_fields {
            clocks.custom_fields = tick;
        }
        if existing.url != record.url {
            clocks.url = tick;
        }
        if existing.notes != record.notes {
            clocks.notes = tick;
        }
        if existing.folder_id != record.folder_id {
            clocks.folder = tick;
        }
        if existing.favorite != record.favorite
            || existing.personal_folder_id != record.personal_folder_id
            || existing.tags != record.tags
        {
            clocks.organization = tick;
        }
        if existing.trashed_at_unix != record.trashed_at_unix {
            clocks.trash = tick;
        }
        if existing.passkey != record.passkey {
            clocks.passkey = tick;
        }
        if existing.require_step_up != record.require_step_up {
            clocks.step_up = tick;
        }
        let mut updated = record.clone();
        updated.password_history = normalize_password_history(history);
        updated.history_cleared_hlc = history_cleared_hlc;
        updated.revision = next_revision;
        updated.hlc = tick.max(existing.max_hlc());
        updated.updated_at_unix = updated.updated_at_unix.max(existing.updated_at_unix);
        updated.clocks = clocks.into_normalized_option_for_record(&updated, updated.hlc);
        let mut attachments = if existing.folder_id != updated.folder_id {
            let attachment_ids = next_index
                .files_by_parent
                .get(id)
                .map(|set| set.iter().copied().collect::<Vec<_>>())
                .unwrap_or_default();
            let mut loaded = Vec::with_capacity(attachment_ids.len());
            for attachment_id in attachment_ids {
                let att = read_record_row(&transaction, keys.record(), &attachment_id)?;
                if att.kind != RecordKind::File {
                    return Err(VaultError::AuthenticationFailed);
                }
                loaded.push((attachment_id, att.clone(), att));
            }
            loaded
        } else {
            Vec::new()
        };
        for (_, _, attachment) in &mut attachments {
            let mut clocks = FieldClocks::for_record(attachment);
            clocks.folder = tick;
            attachment.folder_id = updated.folder_id;
            attachment.updated_at_unix = attachment.updated_at_unix.max(updated.updated_at_unix);
            attachment.revision = attachment
                .revision
                .checked_add(1)
                .ok_or(VaultError::Crypto("file revision overflow"))?;
            attachment.hlc = attachment.max_hlc().max(tick);
            attachment.clocks =
                clocks.into_normalized_option_for_record(attachment, attachment.hlc);
        }
        remove_random_chaff(&transaction, &mut next_index.chaff_entries, 2)?;
        let existing_chaff_count = next_index.chaff_entries.len();
        insert_fresh_chaff(&transaction, keys, &mut next_index.chaff_entries, 2)?;
        write_record_row(&transaction, keys, id, &updated, true)?;
        next_index.apply_record_transition(*id, Some(&existing), Some(&updated))?;
        record_shared_sync_transition(
            &mut manifest.sync_state,
            &next_index,
            *id,
            Some(&existing),
            Some(&updated),
        );
        let mut dirty_ids = Vec::with_capacity(1 + attachments.len());
        dirty_ids.push(*id);
        for (attachment_id, old_attachment, attachment) in attachments {
            write_record_row(&transaction, keys, &attachment_id, &attachment, true)?;
            next_index.apply_record_transition(
                attachment_id,
                Some(&old_attachment),
                Some(&attachment),
            )?;
            record_shared_sync_transition(
                &mut manifest.sync_state,
                &next_index,
                attachment_id,
                Some(&old_attachment),
                Some(&attachment),
            );
            dirty_ids.push(attachment_id);
        }
        let rotated = existing.password != updated.password
            || existing.totp != updated.totp
            || existing.passkey != updated.passkey
            || existing.details != updated.details
            || existing.custom_fields != updated.custom_fields
            || (existing.item_type == ItemType::SecureNote && existing.notes != updated.notes);
        let rotated_slice = if rotated {
            std::slice::from_ref(id)
        } else {
            &[]
        };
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
            (&dirty_ids, rotated_slice),
        )?;
        let tx_dv = commit_tx_with_dv(transaction, &self.db_path)?;
        self.finish_local_mutation_with_manifest(next_index, stamp, manifest, tx_dv)?;
        if rotated {
            self.flush_deferred_wal_checkpoint();
        }
        Ok(next_revision)
    }

    /// Sets or clears the `favorite` flag on an active `RecordKind::Real` item in a single atomic
    /// `BEGIN IMMEDIATE` transaction (decrypting the item row once) and returns both the new
    /// `revision` and the projected [`ItemSummary`].
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `id` - Primary-key UUID of the active `RecordKind::Real` item to update.
    /// * `favorite` - Desired `favorite` boolean state.
    ///
    /// # Returns
    /// `(next_revision, ItemSummary)` after committing under symmetric chaff cover, or
    /// [`VaultError::ItemNotFound`] / [`VaultError::Crypto`] if missing or in Trash.
    pub fn set_item_favorite_with_summary(
        &mut self,
        id: &Uuid,
        favorite: bool,
    ) -> Result<(u64, ItemSummary), VaultError> {
        self.ensure_blocks_verified_if_needed()?;
        let mutation_probe = self.take_mutation_cache_probe();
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
        let mut personal_clock = self.clock.borrow().clone();
        let mut folder_clocks = self.folder_clocks.borrow().clone();
        observe_clocks_from_index(&mut personal_clock, &mut folder_clocks, &next_index);
        let existing = read_record_row(&transaction, keys.record(), id)?;
        if existing.kind != RecordKind::Real {
            return Err(VaultError::ItemNotFound(*id));
        }
        if existing.trashed_at_unix.is_some() {
            return Err(VaultError::Crypto("restore item from Trash before editing"));
        }
        let tick =
            next_hlc_tick_from_clocks(&mut personal_clock, &mut folder_clocks, existing.folder_id)?;
        let next_revision = existing
            .revision
            .checked_add(1)
            .ok_or(VaultError::Crypto("item revision overflow"))?;
        let mut clocks = FieldClocks::for_record(&existing);
        if existing.favorite != favorite {
            clocks.organization = tick;
        }
        let mut updated = existing.clone();
        updated.favorite = favorite;
        updated.revision = next_revision;
        updated.hlc = tick.max(existing.max_hlc());
        updated.updated_at_unix = current_unix_time()?.max(existing.updated_at_unix);
        updated.clocks = clocks.into_normalized_option_for_record(&updated, updated.hlc);

        remove_random_chaff(&transaction, &mut next_index.chaff_entries, 2)?;
        let existing_chaff_count = next_index.chaff_entries.len();
        insert_fresh_chaff(&transaction, keys, &mut next_index.chaff_entries, 2)?;
        write_record_row(&transaction, keys, id, &updated, true)?;
        next_index.apply_record_transition(*id, Some(&existing), Some(&updated))?;
        record_shared_sync_transition(
            &mut manifest.sync_state,
            &next_index,
            *id,
            Some(&existing),
            Some(&updated),
        );
        churn_existing_chaff(
            &transaction,
            keys,
            &mut next_index.chaff_entries,
            existing_chaff_count,
            1,
        )?;
        let summary =
            summarize_item_in_tx(&transaction, keys.record(), &next_index, *id, &updated)?;
        let stamp = commit_transaction_manifest_stamped(
            &transaction,
            &self.dek,
            (&header, &slots),
            &mut manifest,
            &next_index,
            (&[*id], &[]),
        )?;
        let tx_dv = commit_tx_with_dv(transaction, &self.db_path)?;
        *self.clock.borrow_mut() = personal_clock;
        *self.folder_clocks.borrow_mut() = folder_clocks;
        self.finish_local_mutation_with_manifest(next_index, stamp, manifest, tx_dv)?;
        Ok((next_revision, summary))
    }

    /// Sets or clears the `favorite` flag on an active `RecordKind::Real` item in a single atomic
    /// transaction and returns the updated `u64` revision counter.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `id` - Primary-key UUID of the active `RecordKind::Real` item to update.
    /// * `favorite` - Desired `favorite` boolean state.
    ///
    /// # Returns
    /// Incremented `u64` item revision counter, or [`VaultError`] if missing or in Trash.
    pub fn set_item_favorite(&mut self, id: &Uuid, favorite: bool) -> Result<u64, VaultError> {
        self.set_item_favorite_with_summary(id, favorite)
            .map(|(revision, _)| revision)
    }

    /// Scrubs all historical `password_history` entries on an active `RecordKind::Real` item,
    /// advances `history_cleared_hlc` so CRDT merges never resurrect older cleared passwords,
    /// commits with chaff cover, and immediately flushes `PRAGMA wal_checkpoint(TRUNCATE)`.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `id` - UUID of the active `RecordKind::Real` item whose password history will be cleared.
    ///
    /// # Returns
    /// New `u64` revision counter of the updated item, or [`VaultError::ItemNotFound`] /
    /// [`VaultError::Crypto`] if missing or currently in Trash.
    pub fn clear_password_history(&mut self, id: &Uuid) -> Result<u64, VaultError> {
        self.ensure_pool_verified()?;
        let mut updated = read_record_row(&self.conn, &self.subkeys.record_key, id)?;
        if updated.kind != RecordKind::Real {
            return Err(VaultError::ItemNotFound(*id));
        }
        if updated.trashed_at_unix.is_some() {
            return Err(VaultError::Crypto("restore item from Trash before editing"));
        }
        let tick = self.next_hlc_tick_scoped(updated.folder_id)?;
        updated.password_history.clear();
        updated.history_cleared_hlc = tick;
        let clocks = FieldClocks::for_record(&updated);
        updated.hlc = updated.max_hlc().max(tick);
        updated.clocks = clocks.into_normalized_option_for_record(&updated, updated.hlc);
        updated.revision = updated
            .revision
            .checked_add(1)
            .ok_or(VaultError::Crypto("item revision overflow"))?;
        self.update_covered(id, &updated)?;
        self.flush_deferred_wal_checkpoint();
        Ok(updated.revision)
    }

    /// Verifies pool integrity watermarks and decrypts a single `RecordKind::Real` item by primary
    /// key in `O(1)`, normalizing dangling `personal_folder_id` references against `runtime_index`.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    /// * `id` - Primary-key UUID of the `RecordKind::Real` item to decrypt.
    ///
    /// # Returns
    /// Decrypted [`VaultRecord`] (which implements `ZeroizeOnDrop`), or
    /// [`VaultError::ItemNotFound`] if the row is absent or is not `RecordKind::Real`.
    pub fn get_item(&self, id: &Uuid) -> Result<VaultRecord, VaultError> {
        self.ensure_pool_verified()?;
        let mut record = read_record_row(&self.conn, &self.subkeys.record_key, id)?;
        if record.kind != RecordKind::Real {
            return Err(VaultError::ItemNotFound(*id));
        }
        if let Some(personal_folder_id) = record.personal_folder_id
            && !self
                .runtime_index
                .borrow()
                .personal_folder_ids
                .contains(&personal_folder_id)
        {
            record.personal_folder_id = None;
        }
        Ok(record)
    }

    /// Fetches and decrypts `ids` in `<= 1,024`-item chunks across multi-core scoped worker threads
    /// using reusable `Zeroizing<Vec<u8>>` scratch buffers and cached SQLite prepared statements.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    /// * `ids` - Ordered slice of `RecordKind::Real` primary-key UUIDs to fetch and decrypt.
    ///
    /// # Returns
    /// `Vec<(Uuid, VaultRecord)>` in the exact order of `ids` (normalizing unresolved
    /// `personal_folder_id` values to `None`), or [`VaultError::ItemNotFound`] /
    /// [`VaultError::AuthenticationFailed`] if any row is missing, non-`Real`, or tampered.
    pub fn get_items_batch(&self, ids: &[Uuid]) -> Result<Vec<(Uuid, VaultRecord)>, VaultError> {
        self.ensure_pool_verified()?;
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        type IndexedRawRow = (usize, Uuid, [u8; XCHACHA_NONCE_BYTES], Vec<u8>);

        let personal_folder_ids = self.runtime_index.borrow().personal_folder_ids.clone();
        let mut stmt = self
            .conn
            .prepare_cached("SELECT nonce, ciphertext FROM vault_items WHERE id = ?1")?;
        let mut results = Vec::with_capacity(ids.len());
        let mut single_scratch = Zeroizing::new(Vec::with_capacity(2048));
        for chunk in ids.chunks(1024) {
            let mut indexed_keys = Vec::with_capacity(chunk.len());
            for (orig_idx, id) in chunk.iter().enumerate() {
                indexed_keys.push((orig_idx, *id, canonical_record_row_id(id)));
            }
            // Sort primary keys ascending so SQLite walks `vault_items` B-tree leaf pages
            // sequentially forward even when caller `ids` are ordered by title or timestamp.
            indexed_keys.sort_unstable_by(|left, right| {
                left.2
                    .as_ref()
                    .cmp(right.2.as_ref())
                    .then_with(|| left.0.cmp(&right.0))
            });
            let mut raw_batch: Vec<IndexedRawRow> = Vec::with_capacity(chunk.len());
            for (orig_idx, id, row_key) in indexed_keys {
                let row = stmt
                    .query_row(params![row_key.as_ref()], |row| {
                        Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
                    })
                    .optional()?
                    .ok_or(VaultError::ItemNotFound(id))?;
                let nonce = bytes_to_array::<XCHACHA_NONCE_BYTES>(&row.0)?;
                raw_batch.push((orig_idx, id, nonce, row.1));
            }
            crate::failpoints::record_db_decrypt_evaluations(self.conn.path(), raw_batch.len());
            let workers = if raw_batch.len() >= 32 {
                std::thread::available_parallelism()
                    .map(usize::from)
                    .unwrap_or(1)
                    .clamp(1, PARALLEL_SCAN_MAX_WORKERS)
            } else {
                1
            };
            let record_key = &self.subkeys.record_key;
            let folder_set = &personal_folder_ids;
            let decode_one = |row: &IndexedRawRow,
                              scratch: &mut Zeroizing<Vec<u8>>|
             -> Result<(usize, Uuid, VaultRecord), VaultError> {
                let (orig_idx, id, nonce, ciphertext) = row;
                let mut record =
                    decrypt_record_with_scratch(record_key, id, nonce, ciphertext, scratch)?;
                if record.kind != RecordKind::Real {
                    return Err(VaultError::ItemNotFound(*id));
                }
                validate_wire_record(id, &record)?;
                if let Some(pfid) = record.personal_folder_id
                    && !folder_set.contains(&pfid)
                {
                    record.personal_folder_id = None;
                }
                Ok((*orig_idx, *id, record))
            };
            let mut decoded = if workers <= 1 {
                let mut out = Vec::with_capacity(raw_batch.len());
                for row in &raw_batch {
                    out.push(decode_one(row, &mut single_scratch)?);
                }
                out
            } else {
                let slice_len = raw_batch.len().div_ceil(workers).max(1);
                std::thread::scope(
                    |scope| -> Result<Vec<(usize, Uuid, VaultRecord)>, VaultError> {
                        let mut handles = Vec::with_capacity(workers);
                        for slice in raw_batch.chunks(slice_len) {
                            handles.push(scope.spawn(
                                move || -> Result<Vec<(usize, Uuid, VaultRecord)>, VaultError> {
                                    let mut scratch = Zeroizing::new(Vec::with_capacity(2048));
                                    let mut out = Vec::with_capacity(slice.len());
                                    for row in slice {
                                        out.push(decode_one(row, &mut scratch)?);
                                    }
                                    Ok(out)
                                },
                            ));
                        }
                        let mut combined = Vec::with_capacity(raw_batch.len());
                        for handle in handles {
                            let part = handle
                                .join()
                                .map_err(|_| VaultError::AuthenticationFailed)??;
                            combined.extend(part);
                        }
                        Ok(combined)
                    },
                )?
            };
            decoded.sort_unstable_by_key(|(orig_idx, _, _)| *orig_idx);
            for (_, id, record) in decoded {
                results.push((id, record));
            }
        }
        Ok(results)
    }

    /// Projects a single item's non-secret [`ItemSummary`] in `O(1)` via a primary-key SQLite point
    /// read plus `runtime_index` folder/attachment metadata without decrypting the rest of the vault,
    /// explicitly zeroizing transient `VaultRecord` plaintexts before returning.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    /// * `id` - Primary-key UUID of the `RecordKind::Real` item to summarize.
    ///
    /// # Returns
    /// Projected [`ItemSummary`] matching [`Self::list_summaries`], or [`VaultError::ItemNotFound`]
    /// if `id` does not resolve to a `RecordKind::Real` row.
    pub fn get_item_summary(&self, id: &Uuid) -> Result<ItemSummary, VaultError> {
        self.ensure_pool_verified()?;
        let mut record = read_record_row(&self.conn, &self.subkeys.record_key, id)?;
        if record.kind != RecordKind::Real {
            record.zeroize();
            return Err(VaultError::ItemNotFound(*id));
        }
        let (effective_personal_folder_id, attached_file_ids) = {
            let index = self.runtime_index.borrow();
            let folder = record
                .personal_folder_id
                .filter(|folder_id| index.personal_folder_ids.contains(folder_id));
            let files: Vec<Uuid> = index
                .files_by_parent
                .get(id)
                .map(|set| set.iter().copied().collect())
                .unwrap_or_default();
            (folder, files)
        };
        let item_is_trashed = record.trashed_at_unix.is_some();
        let mut attached_count = 0usize;
        let mut attached_bytes = 0u64;
        for file_id in attached_file_ids {
            if let Some(mut file_record) =
                read_record_optional(&self.conn, &self.subkeys.record_key, &file_id)?
            {
                if file_record.kind == RecordKind::File {
                    let byte_len = file_record
                        .file
                        .as_ref()
                        .map_or(0, |meta| u64::from(meta.byte_len));
                    let file_trashed = file_record.trashed_at_unix.is_some();
                    if !item_is_trashed && !file_trashed {
                        attached_count = attached_count.saturating_add(1);
                        attached_bytes = attached_bytes.saturating_add(byte_len);
                    } else if item_is_trashed {
                        attached_bytes = attached_bytes.saturating_add(byte_len);
                    }
                }
                file_record.zeroize();
            }
        }
        let summary = build_item_summary(
            *id,
            &record,
            effective_personal_folder_id,
            attached_count,
            attached_bytes,
        );
        record.zeroize();
        Ok(summary)
    }

    /// Projects [`ItemSummary`] metadata for a batch of item UUIDs in a single verified SQLite
    /// pass using `runtime_index.files_by_parent` (`O(|item_attachments|)` per item) and one
    /// prepared statement + reusable zeroizing scratch buffer.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    /// * `ids` - Slice of item primary-key UUIDs (ideally sorted ascending for B-tree locality).
    ///
    /// # Returns
    /// `Ok(Vec<(Uuid, Option<ItemSummary>)>)` pairing each requested `id` with `Some(summary)`
    /// when `id` resolves to a `RecordKind::Real` row (or `None` when absent/non-`Real`), or a
    /// [`VaultError`] on pool or AEAD verification failure.
    pub fn get_item_summaries_for_ids(
        &self,
        ids: &[Uuid],
    ) -> Result<Vec<(Uuid, Option<ItemSummary>)>, VaultError> {
        self.ensure_pool_verified()?;
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let mut stmt = self
            .conn
            .prepare_cached("SELECT nonce, ciphertext FROM vault_items WHERE id = ?1")?;
        let mut scratch = Zeroizing::new(Vec::with_capacity(4096));
        let mut out = Vec::with_capacity(ids.len());
        for &id in ids {
            let row_key = canonical_record_row_id(&id);
            let Some((nonce_bytes, ciphertext)) = stmt
                .query_row(params![row_key.as_ref()], |row| {
                    Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
                })
                .optional()?
            else {
                out.push((id, None));
                continue;
            };
            let nonce = bytes_to_array::<XCHACHA_NONCE_BYTES>(&nonce_bytes)?;
            crate::failpoints::record_db_decrypt_evaluations(self.conn.path(), 1);
            let mut record = decrypt_record_with_scratch(
                &self.subkeys.record_key,
                &id,
                &nonce,
                &ciphertext,
                &mut scratch,
            )?;
            if record.kind != RecordKind::Real {
                record.zeroize();
                out.push((id, None));
                continue;
            }
            validate_wire_record(&id, &record)?;
            let (effective_personal_folder_id, attached_file_ids) = {
                let index = self.runtime_index.borrow();
                let folder = record
                    .personal_folder_id
                    .filter(|folder_id| index.personal_folder_ids.contains(folder_id));
                let files: Vec<Uuid> = index
                    .files_by_parent
                    .get(&id)
                    .map(|set| set.iter().copied().collect())
                    .unwrap_or_default();
                (folder, files)
            };
            let item_is_trashed = record.trashed_at_unix.is_some();
            let mut attached_count = 0usize;
            let mut attached_bytes = 0u64;
            for file_id in attached_file_ids {
                let file_key = canonical_record_row_id(&file_id);
                if let Some((f_nonce_bytes, f_ciphertext)) = stmt
                    .query_row(params![file_key.as_ref()], |row| {
                        Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
                    })
                    .optional()?
                {
                    let f_nonce = bytes_to_array::<XCHACHA_NONCE_BYTES>(&f_nonce_bytes)?;
                    crate::failpoints::record_db_decrypt_evaluations(self.conn.path(), 1);
                    let mut file_record = decrypt_record_with_scratch(
                        &self.subkeys.record_key,
                        &file_id,
                        &f_nonce,
                        &f_ciphertext,
                        &mut scratch,
                    )?;
                    if file_record.kind == RecordKind::File {
                        let byte_len = file_record
                            .file
                            .as_ref()
                            .map_or(0, |meta| u64::from(meta.byte_len));
                        let file_trashed = file_record.trashed_at_unix.is_some();
                        if !item_is_trashed && !file_trashed {
                            attached_count = attached_count.saturating_add(1);
                            attached_bytes = attached_bytes.saturating_add(byte_len);
                        } else if item_is_trashed {
                            attached_bytes = attached_bytes.saturating_add(byte_len);
                        }
                    }
                    file_record.zeroize();
                }
            }
            let summary = build_item_summary(
                id,
                &record,
                effective_personal_folder_id,
                attached_count,
                attached_bytes,
            );
            record.zeroize();
            out.push((id, Some(summary)));
        }
        Ok(out)
    }

    /// Decrypts item `id` and computes its current RFC 6238 TOTP code snapshot against the system
    /// UTC wall clock.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    /// * `id` - UUID of the `RecordKind::Real` item holding a `totp` URI or Base32 secret.
    ///
    /// # Returns
    /// [`crate::totp::TotpSnapshot`] containing the current OTP code and remaining period window,
    /// or [`VaultError::ItemNotFound`] / [`VaultError::Crypto`] if missing or unconfigured.
    pub fn generate_totp(&self, id: &Uuid) -> Result<crate::totp::TotpSnapshot, VaultError> {
        let record = self.get_item(id)?;
        let config = crate::totp::TotpConfig::parse(record.totp.as_deref().ok_or(
            VaultError::Crypto("item has no TOTP authenticator configured"),
        )?)?;
        config.generate_now()
    }

    /// Decrypts item `id` and computes its RFC 6238 TOTP code snapshot at an explicit Unix
    /// timestamp `unix_seconds`.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    /// * `id` - UUID of the `RecordKind::Real` item holding a `totp` configuration.
    /// * `unix_seconds` - Evaluation timestamp in seconds since the Unix epoch.
    ///
    /// # Returns
    /// [`crate::totp::TotpSnapshot`] evaluated at `unix_seconds`, or [`VaultError`] if the item is
    /// missing or has no valid TOTP secret.
    pub fn generate_totp_at(
        &self,
        id: &Uuid,
        unix_seconds: u64,
    ) -> Result<crate::totp::TotpSnapshot, VaultError> {
        let record = self.get_item(id)?;
        let config = crate::totp::TotpConfig::parse(record.totp.as_deref().ok_or(
            VaultError::Crypto("item has no TOTP authenticator configured"),
        )?)?;
        config.generate_at(unix_seconds)
    }

    /// Projects all `RecordKind::Real` items into a materialized `Vec<ItemSummary>` after
    /// verifying pool watermarks, row AEAD tags, `InMemoryRuntimeIndex` structural parity, and the
    /// complete `(live_file_blocks, chaff_ids)` disjoint partition of `vault_blocks`.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    ///
    /// # Returns
    /// `Vec<ItemSummary>` ordered by canonical item UUID, or [`VaultError::AuthenticationFailed`]
    /// if any record, chaff count, index entry, or block manifest partition fails verification.
    pub fn list_summaries(&self) -> Result<Vec<ItemSummary>, VaultError> {
        self.ensure_pool_verified()?;
        let current = sqlite_data_version(&self.conn)?;
        let scanned = scan_metadata(&self.conn, self.key_ring(), None, None, false)?;
        verify_scan_matches_index(&scanned, &self.runtime_index.borrow())?;
        self.verify_cached_block_pool_partition(&scanned.live_file_blocks)?;
        self.items_verified_version.set(Some(current));
        self.blocks_verified_version.set(Some(current));
        Ok(scanned.real)
    }

    /// Streams `RecordKind::Real` [`ItemSummary`] projections (both active and trashed) in bounded
    /// `512`-row parallel-decrypted batches (`< 2 MB` peak summary RAM even at `100,000` items),
    /// enforcing identical AEAD row-tag, AAD, chaff-watermark, folder/file/trash membership,
    /// `BlocksManifest` partition, and manifest structural invariants as [`Self::list_summaries`]
    /// without materializing a full `Vec<ItemSummary>` or `100k`-UUID `HashSet`.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    /// * `on_summary` - Visitor callback invoked immediately for each verified [`ItemSummary`]
    ///   before its `512`-row batch is dropped and zeroized.
    ///
    /// # Returns
    /// `Ok(())` once every `vault_items` row, structural `InMemoryRuntimeIndex` invariant, and
    /// `vault_blocks` partition has been verified, or [`VaultError`] if authentication, structural
    /// verification, or `on_summary` fails.
    pub fn visit_summaries_streaming<F>(&self, mut on_summary: F) -> Result<(), VaultError>
    where
        F: FnMut(ItemSummary) -> Result<(), VaultError>,
    {
        self.ensure_pool_verified()?;
        let current = sqlite_data_version(&self.conn)?;
        let live_file_blocks = {
            let index = self.runtime_index.borrow();
            stream_verified_summaries_in_batches(
                &self.conn,
                self.key_ring(),
                &index,
                &mut on_summary,
            )?
        };
        self.verify_cached_block_pool_partition(&live_file_blocks)?;
        self.blocks_verified_version.set(Some(current));
        self.items_verified_version.set(Some(current));
        Ok(())
    }

    /// Returns the total count of `RecordKind::Real` items (active + trashed) in `O(1)` from
    /// `runtime_index` after verifying pool watermarks.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    ///
    /// # Returns
    /// Total `usize` count of `RecordKind::Real` items, or [`VaultError::AuthenticationFailed`] on pool tampering.
    pub fn item_count(&self) -> Result<usize, VaultError> {
        self.ensure_pool_verified()?;
        Ok(self.runtime_index.borrow().total_real_items as usize)
    }

    /// Returns the total count of `RecordKind::File` items (active + trashed) in `O(1)` from
    /// `runtime_index` after verifying pool watermarks.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    ///
    /// # Returns
    /// Total `usize` count of `RecordKind::File` records, or [`VaultError::AuthenticationFailed`] on pool tampering.
    pub fn file_count(&self) -> Result<usize, VaultError> {
        self.ensure_pool_verified()?;
        Ok(self.runtime_index.borrow().file_parents.len())
    }

    /// Returns `true` in `O(1)` when at least one shared folder exists in this vault.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    ///
    /// # Returns
    /// `Ok(true)` if `shared_folder_ids` is non-empty, `Ok(false)` otherwise, or [`VaultError`] on pool tampering.
    pub fn has_shared_folders(&self) -> Result<bool, VaultError> {
        self.ensure_pool_verified()?;
        Ok(!self.runtime_index.borrow().shared_folder_ids.is_empty())
    }

    /// Projects `DaemonRequest::Status` item counts, sync posture, and security state in `O(1)`
    /// from `DEK`-encrypted [`SlotsManifest`] without decrypting `vault_items`.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    ///
    /// # Returns
    /// [`VaultStatusPosture`] snapshot combining `O(1)` counts, pending rotation/rekey flags,
    /// `object_bytes` upgrade notices, and `VaultSecurityState`, or [`VaultError`] on manifest tampering.
    pub fn status_posture(&self) -> Result<VaultStatusPosture, VaultError> {
        self.ensure_pool_verified()?;
        let current = sqlite_data_version(&self.conn)?;
        let (rekey_pending, pending_rotation, personal_upgrade, security_state) = self
            .with_verified_manifest(|manifest| {
                (
                    manifest.sync_state.pending_capsule.is_some(),
                    manifest.sync_state.pending_recovery_rotation.is_some(),
                    manifest.sync_state.required_upgrade_object_bytes,
                    manifest.security_state.without_breach_cache(),
                )
            })?;
        let (total_real_items, active_real_items, total_files, shared_ids) = {
            let index = self.runtime_index.borrow();
            let shared_ids = if index.shared_folder_ids.is_empty()
                || self
                    .shared_folder_required_upgrade_bytes
                    .get()
                    .is_some_and(|(dv, _)| dv == current)
            {
                None
            } else {
                Some(index.shared_folder_ids.iter().copied().collect::<Vec<_>>())
            };
            (
                index.total_real_items as usize,
                index.active_real_items as usize,
                index.file_parents.len(),
                shared_ids,
            )
        };
        let shared_upgrade = if let Some(folder_ids) = shared_ids {
            let mut found: Option<u32> = None;
            for folder_id in &folder_ids {
                match self.shared_folder_object_bytes(folder_id) {
                    Ok(_) => {}
                    Err(VaultError::UpdateRequired {
                        required_object_bytes,
                    }) => {
                        found = Some(found.map_or(required_object_bytes, |prev| {
                            prev.max(required_object_bytes)
                        }));
                    }
                    Err(err) => return Err(err),
                }
            }
            self.shared_folder_required_upgrade_bytes
                .set(Some((current, found)));
            found
        } else {
            self.shared_folder_required_upgrade_bytes
                .get()
                .and_then(|(dv, val)| (dv == current).then_some(val))
                .flatten()
        };
        let required_upgrade_bytes = match (personal_upgrade, shared_upgrade) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        Ok(VaultStatusPosture {
            total_real_items,
            active_real_items,
            total_files,
            sync_capsule_rekey_pending: rekey_pending,
            pending_recovery_rotation: pending_rotation,
            required_upgrade_bytes,
            security_state,
        })
    }

    /// Performs a read-only zero-knowledge Lookout hygiene audit across all active
    /// `RecordKind::Real` items—detecting password reuse via keyed `BLAKE3` tags, weak passwords,
    /// missing TOTP on URL-bearing logins, and expired/expiring payment cards or API credentials—
    /// while zeroizing each decrypted record immediately and verifying 64-row chaff counts.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    /// * `now_unix` - Evaluation timestamp in Unix epoch seconds for card and API credential expiry checks.
    ///
    /// # Returns
    /// Computed [`crate::lookout::LookoutReport`] with sorted affected items and `0..=100` health
    /// score, or [`VaultError::AuthenticationFailed`] if any row or chaff count is tampered.
    pub fn audit_lookout(
        &self,
        now_unix: i64,
    ) -> Result<crate::lookout::LookoutReport, VaultError> {
        use crate::lookout::{LookoutIssue, LookoutItem, LookoutReport};

        #[derive(Zeroize, ZeroizeOnDrop)]
        struct LookoutRowEval {
            #[zeroize(skip)]
            is_chaff: bool,
            #[zeroize(skip)]
            active_real_id: Option<Uuid>,
            title: String,
            #[zeroize(skip)]
            item_type: ItemType,
            reuse_tag: Option<[u8; 32]>,
            #[zeroize(skip)]
            issues: Vec<LookoutIssue>,
        }

        self.ensure_pool_verified()?;
        let (expected_non_chaff, expected_chaff) = {
            let index = self.runtime_index.borrow();
            (index.non_chaff_rows as usize, index.chaff_entries.len())
        };
        let (current_year, current_month_num) = unix_year_month(now_unix)?;
        let current_month_idx = i64::from(current_year)
            .saturating_mul(12)
            .saturating_add(i64::from(current_month_num).saturating_sub(1));
        let record_key = &self.subkeys.record_key;
        let hmac_key = &self.subkeys.watchtower_hmac_key;

        let eval_row = |row: &RawScanRow,
                        scratch: &mut Zeroizing<Vec<u8>>|
         -> Result<LookoutRowEval, VaultError> {
            let (item_id, nonce, ciphertext) = row;
            let record =
                decrypt_record_with_scratch(record_key, item_id, nonce, ciphertext, scratch)?;
            if record.kind == RecordKind::Chaff {
                return Ok(LookoutRowEval {
                    is_chaff: true,
                    active_real_id: None,
                    title: String::new(),
                    item_type: ItemType::Login,
                    reuse_tag: None,
                    issues: Vec::new(),
                });
            }
            validate_wire_record(item_id, &record)?;
            if record.kind != RecordKind::Real || record.trashed_at_unix.is_some() {
                return Ok(LookoutRowEval {
                    is_chaff: false,
                    active_real_id: None,
                    title: String::new(),
                    item_type: ItemType::Login,
                    reuse_tag: None,
                    issues: Vec::new(),
                });
            }
            let reuse_tag = if matches!(record.item_type, ItemType::Login | ItemType::ApiCredential)
                && !record.password.is_empty()
            {
                Some(blake3_keyed_tag(
                    hmac_key,
                    &[b"reuse\0", record.password.as_bytes()],
                ))
            } else {
                None
            };
            let mut issues = Vec::new();
            let character_count = record.password.chars().count();
            if (record.item_type == ItemType::Login
                && record.password.is_empty()
                && record.passkey.is_none())
                || (matches!(record.item_type, ItemType::Login | ItemType::ApiCredential)
                    && !record.password.is_empty()
                    && (character_count < 12 || password_entropy_bits(&record.password) < 50.0))
            {
                issues.push(LookoutIssue::WeakPassword);
            }
            if record.item_type == ItemType::Login
                && record.url.is_some()
                && record.totp.is_none()
                && record.passkey.is_none()
            {
                issues.push(LookoutIssue::MissingTwoFactor);
            }
            match &record.details {
                Some(crate::envelope::ItemDetails::PaymentCard(card)) => {
                    if let (Some(month), Some(year)) = (card.expiry_month, card.expiry_year) {
                        let card_month = i64::from(year)
                            .saturating_mul(12)
                            .saturating_add(i64::from(month).saturating_sub(1));
                        if card_month < current_month_idx {
                            issues.push(LookoutIssue::Expired);
                        } else if card_month <= current_month_idx.saturating_add(2) {
                            issues.push(LookoutIssue::ExpiringSoon);
                        }
                    }
                }
                Some(crate::envelope::ItemDetails::ApiCredential(api)) => {
                    if let Some(expires) = api.expires_at_unix {
                        if expires <= now_unix {
                            issues.push(LookoutIssue::Expired);
                        } else if expires <= now_unix.saturating_add(30 * 86_400) {
                            issues.push(LookoutIssue::ExpiringSoon);
                        }
                    }
                }
                _ => {}
            }
            Ok(LookoutRowEval {
                is_chaff: false,
                active_real_id: Some(*item_id),
                title: record.title.clone(),
                item_type: record.item_type,
                reuse_tag,
                issues,
            })
        };

        let mut reused = std::collections::BTreeMap::<[u8; 32], Vec<Uuid>>::new();
        let mut metadata = std::collections::BTreeMap::<Uuid, (Zeroizing<String>, ItemType)>::new();
        let mut items_by_id = std::collections::BTreeMap::<Uuid, LookoutItem>::new();
        let mut report = LookoutReport::default();
        let mut seen_ids = std::collections::HashSet::with_capacity(CHAFF_BUCKET_QUANTUM);
        let mut chaff_count = 0usize;
        let mut non_chaff_count = 0usize;
        let mut single_scratch = Zeroizing::new(Vec::with_capacity(2048));
        let mut batch: Vec<RawScanRow> = Vec::with_capacity(PARALLEL_SCAN_BATCH_ROWS);

        let mut fold_evals = |evals: Vec<LookoutRowEval>| {
            for mut ev in evals {
                if ev.is_chaff {
                    chaff_count = chaff_count.saturating_add(1);
                    continue;
                }
                non_chaff_count = non_chaff_count.saturating_add(1);
                let Some(item_id) = ev.active_real_id else {
                    continue;
                };
                if let Some(tag) = ev.reuse_tag.take() {
                    reused.entry(tag).or_default().push(item_id);
                }
                if ev.issues.is_empty() {
                    metadata.insert(
                        item_id,
                        (Zeroizing::new(std::mem::take(&mut ev.title)), ev.item_type),
                    );
                } else {
                    for issue in &ev.issues {
                        match issue {
                            LookoutIssue::ReusedPassword => {
                                report.reused_passwords = report.reused_passwords.saturating_add(1);
                            }
                            LookoutIssue::WeakPassword => {
                                report.weak_passwords = report.weak_passwords.saturating_add(1);
                            }
                            LookoutIssue::MissingTwoFactor => {
                                report.missing_two_factor =
                                    report.missing_two_factor.saturating_add(1);
                            }
                            LookoutIssue::Expired | LookoutIssue::ExpiringSoon => {
                                report.expiring_or_expired =
                                    report.expiring_or_expired.saturating_add(1);
                            }
                        }
                    }
                    items_by_id.insert(
                        item_id,
                        LookoutItem {
                            item_id,
                            title: std::mem::take(&mut ev.title),
                            item_type: ev.item_type,
                            issues: std::mem::take(&mut ev.issues),
                        },
                    );
                }
            }
        };

        let run_batch = |slice_batch: &[RawScanRow],
                         scratch: &mut Zeroizing<Vec<u8>>|
         -> Result<Vec<LookoutRowEval>, VaultError> {
            let workers = if slice_batch.len() >= PARALLEL_SCAN_MIN_ROWS {
                std::thread::available_parallelism()
                    .map(usize::from)
                    .unwrap_or(1)
                    .clamp(1, PARALLEL_SCAN_MAX_WORKERS)
            } else {
                1
            };
            if workers <= 1 {
                let mut out = Vec::with_capacity(slice_batch.len());
                for row in slice_batch {
                    out.push(eval_row(row, scratch)?);
                }
                return Ok(out);
            }
            let chunk_len = slice_batch.len().div_ceil(workers).max(1);
            std::thread::scope(|scope| -> Result<Vec<LookoutRowEval>, VaultError> {
                let mut handles = Vec::with_capacity(workers);
                for part in slice_batch.chunks(chunk_len) {
                    handles.push(scope.spawn(
                        move || -> Result<Vec<LookoutRowEval>, VaultError> {
                            let mut worker_scratch = Zeroizing::new(Vec::with_capacity(2048));
                            let mut out = Vec::with_capacity(part.len());
                            for row in part {
                                out.push(eval_row(row, &mut worker_scratch)?);
                            }
                            Ok(out)
                        },
                    ));
                }
                let mut combined = Vec::with_capacity(slice_batch.len());
                for handle in handles {
                    let chunk = handle
                        .join()
                        .map_err(|_| VaultError::AuthenticationFailed)??;
                    combined.extend(chunk);
                }
                Ok(combined)
            })
        };

        let mut statement = self
            .conn
            .prepare("SELECT id, nonce, ciphertext FROM vault_items ORDER BY id")?;
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            let raw_id = row
                .get_ref(0)?
                .as_str()
                .map_err(|_| VaultError::AuthenticationFailed)?;
            let nonce_slice = row
                .get_ref(1)?
                .as_bytes()
                .map_err(|_| VaultError::AuthenticationFailed)?;
            let ciphertext_slice = row
                .get_ref(2)?
                .as_bytes()
                .map_err(|_| VaultError::AuthenticationFailed)?;
            let item_id = parse_record_row_id(raw_id)?;
            if !seen_ids.insert(item_id) {
                return Err(VaultError::AuthenticationFailed);
            }
            let nonce = bytes_to_array::<XCHACHA_NONCE_BYTES>(nonce_slice)?;
            batch.push((item_id, nonce, ciphertext_slice.to_vec()));
            if batch.len() >= PARALLEL_SCAN_BATCH_ROWS {
                crate::failpoints::record_db_decrypt_evaluations(self.conn.path(), batch.len());
                let evals = run_batch(&batch, &mut single_scratch)?;
                batch.clear();
                fold_evals(evals);
            }
        }
        if !batch.is_empty() {
            crate::failpoints::record_db_decrypt_evaluations(self.conn.path(), batch.len());
            let evals = run_batch(&batch, &mut single_scratch)?;
            batch.clear();
            fold_evals(evals);
        }

        let total = non_chaff_count.saturating_add(chaff_count);
        if total == 0
            || !total.is_multiple_of(CHAFF_BUCKET_QUANTUM)
            || chaff_count < MIN_CHAFF_RESERVE
            || non_chaff_count != expected_non_chaff
            || chaff_count != expected_chaff
        {
            return Err(VaultError::AuthenticationFailed);
        }
        for (mut tag, item_ids) in reused {
            if item_ids.len() > 1 {
                report.reused_passwords = report.reused_passwords.saturating_add(item_ids.len());
                for item_id in item_ids {
                    if let Some(item) = items_by_id.get_mut(&item_id) {
                        item.issues.push(LookoutIssue::ReusedPassword);
                    } else {
                        let (title, item_type) = metadata
                            .remove(&item_id)
                            .map(|(t, kind)| (t.as_str().to_owned(), kind))
                            .unwrap_or_default();
                        items_by_id.insert(
                            item_id,
                            LookoutItem {
                                item_id,
                                title,
                                item_type,
                                issues: vec![LookoutIssue::ReusedPassword],
                            },
                        );
                    }
                }
            }
            tag.zeroize();
        }
        report.items = items_by_id.into_values().collect();
        report.items.sort_by(|left, right| {
            left.title
                .to_ascii_lowercase()
                .cmp(&right.title.to_ascii_lowercase())
                .then_with(|| left.item_id.cmp(&right.item_id))
        });
        let penalty = report
            .reused_passwords
            .saturating_mul(12)
            .saturating_add(report.weak_passwords.saturating_mul(18))
            .saturating_add(report.missing_two_factor.saturating_mul(7))
            .saturating_add(report.expiring_or_expired.saturating_mul(10));
        report.health_score =
            u8::try_from(100usize.saturating_sub(penalty).min(100)).unwrap_or(100);
        Ok(report)
    }

    /// Runs a full zero-knowledge [`crate::lookout::LookoutReport`] scan and atomically persists
    /// the encrypted scan timestamp, health score, and issue count inside
    /// `SlotsManifest.security_state`.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `now_unix` - Current Unix epoch timestamp in seconds recorded as `last_lookout_at_unix`.
    ///
    /// # Returns
    /// Fresh [`crate::lookout::LookoutReport`] after committing updated posture into `SlotsManifest`,
    /// or [`VaultError`] on audit or SQLite commit failure.
    pub fn run_full_lookout_scan(
        &mut self,
        now_unix: i64,
    ) -> Result<crate::lookout::LookoutReport, VaultError> {
        let report = self.audit_lookout(now_unix)?;
        self.mutate_security_state(|state| {
            state.last_lookout_at_unix = Some(now_unix);
            state.last_lookout_health_score = Some(report.health_score);
            state.last_lookout_issue_count = Some(report.items.len());
            state.lookout_nudge_snoozed_until_unix = None;
            Ok(())
        })?;
        Ok(report)
    }
}

impl Vault {
    /// Computes a non-reversible `coyote.v2.watchtower-hmac` 256-bit keyed `BLAKE3` tag over
    /// `(item_id, domain_byte, value)` for caching Lookout breach scan results without persisting
    /// plaintext or raw SHA-1 hashes.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle holding `watchtower_hmac_key`.
    /// * `item_id` - Item UUID domain-separating the tag per vault record.
    /// * `domain_byte` - Single-byte value discriminator (`b'P'` for password, `b'E'` for email).
    /// * `value` - Secret password or normalized email string to authenticate.
    ///
    /// # Returns
    /// 32-byte `[u8; 32]` keyed `BLAKE3` tag suitable for non-reversible breach-cache matching.
    pub fn breach_value_hmac_tag(
        &self,
        item_id: &Uuid,
        domain_byte: u8,
        value: &str,
    ) -> Result<[u8; 32], VaultError> {
        let domain = [domain_byte];
        Ok(blake3_keyed_tag(
            &self.subkeys.watchtower_hmac_key,
            &[item_id.as_bytes(), &domain, value.as_bytes()],
        ))
    }

    /// Collects active (non-trashed) `RecordKind::Real` items for an opt-in Lookout breach audit,
    /// hashing passwords into `Zeroizing<[u8; 20]>` SHA-1 digests and immediately zeroizing raw
    /// password strings before returning.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    ///
    /// # Returns
    /// `Vec<BreachAuditCandidate>` containing item metadata, zeroizing SHA-1 password digests,
    /// normalized emails, and keyed `BLAKE3` cache tags, or [`VaultError::AuthenticationFailed`] on pool tampering.
    pub fn collect_breach_audit_candidates(
        &self,
    ) -> Result<Vec<crate::lookout::BreachAuditCandidate>, VaultError> {
        #[derive(Zeroize, ZeroizeOnDrop)]
        struct CandidateRowEval {
            #[zeroize(skip)]
            is_chaff: bool,
            candidate: Option<crate::lookout::BreachAuditCandidate>,
        }

        self.ensure_pool_verified()?;
        let (expected_non_chaff, expected_chaff) = {
            let index = self.runtime_index.borrow();
            (index.non_chaff_rows as usize, index.chaff_entries.len())
        };
        let record_key = &self.subkeys.record_key;
        let hmac_key = &self.subkeys.watchtower_hmac_key;

        let eval_row = |row: &RawScanRow,
                        scratch: &mut Zeroizing<Vec<u8>>|
         -> Result<CandidateRowEval, VaultError> {
            let (item_id, nonce, ciphertext) = row;
            let record =
                decrypt_record_with_scratch(record_key, item_id, nonce, ciphertext, scratch)?;
            if record.kind == RecordKind::Chaff {
                return Ok(CandidateRowEval {
                    is_chaff: true,
                    candidate: None,
                });
            }
            validate_wire_record(item_id, &record)?;
            Ok(CandidateRowEval {
                is_chaff: false,
                candidate: project_breach_candidate_from_record(item_id, &record, hmac_key),
            })
        };

        let run_batch = |slice_batch: &[RawScanRow],
                         scratch: &mut Zeroizing<Vec<u8>>|
         -> Result<Vec<CandidateRowEval>, VaultError> {
            let workers = if slice_batch.len() >= PARALLEL_SCAN_MIN_ROWS {
                std::thread::available_parallelism()
                    .map(usize::from)
                    .unwrap_or(1)
                    .clamp(1, PARALLEL_SCAN_MAX_WORKERS)
            } else {
                1
            };
            if workers <= 1 {
                let mut out = Vec::with_capacity(slice_batch.len());
                for row in slice_batch {
                    out.push(eval_row(row, scratch)?);
                }
                return Ok(out);
            }
            let chunk_len = slice_batch.len().div_ceil(workers).max(1);
            std::thread::scope(|scope| -> Result<Vec<CandidateRowEval>, VaultError> {
                let mut handles = Vec::with_capacity(workers);
                for part in slice_batch.chunks(chunk_len) {
                    handles.push(scope.spawn(
                        move || -> Result<Vec<CandidateRowEval>, VaultError> {
                            let mut worker_scratch = Zeroizing::new(Vec::with_capacity(2048));
                            let mut out = Vec::with_capacity(part.len());
                            for row in part {
                                out.push(eval_row(row, &mut worker_scratch)?);
                            }
                            Ok(out)
                        },
                    ));
                }
                let mut combined = Vec::with_capacity(slice_batch.len());
                for handle in handles {
                    let chunk = handle
                        .join()
                        .map_err(|_| VaultError::AuthenticationFailed)??;
                    combined.extend(chunk);
                }
                Ok(combined)
            })
        };

        let mut candidates = Vec::new();
        let mut seen_ids = std::collections::HashSet::with_capacity(CHAFF_BUCKET_QUANTUM);
        let mut chaff_count = 0usize;
        let mut non_chaff_count = 0usize;
        let mut single_scratch = Zeroizing::new(Vec::with_capacity(2048));
        let mut batch: Vec<RawScanRow> = Vec::with_capacity(PARALLEL_SCAN_BATCH_ROWS);

        let mut fold_evals = |evals: Vec<CandidateRowEval>| {
            for mut ev in evals {
                if ev.is_chaff {
                    chaff_count = chaff_count.saturating_add(1);
                    continue;
                }
                non_chaff_count = non_chaff_count.saturating_add(1);
                if let Some(candidate) = ev.candidate.take() {
                    candidates.push(candidate);
                }
            }
        };

        let mut statement = self
            .conn
            .prepare("SELECT id, nonce, ciphertext FROM vault_items ORDER BY id")?;
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            let raw_id = row
                .get_ref(0)?
                .as_str()
                .map_err(|_| VaultError::AuthenticationFailed)?;
            let nonce_slice = row
                .get_ref(1)?
                .as_bytes()
                .map_err(|_| VaultError::AuthenticationFailed)?;
            let ciphertext_slice = row
                .get_ref(2)?
                .as_bytes()
                .map_err(|_| VaultError::AuthenticationFailed)?;
            let item_id = parse_record_row_id(raw_id)?;
            if !seen_ids.insert(item_id) {
                return Err(VaultError::AuthenticationFailed);
            }
            let nonce = bytes_to_array::<XCHACHA_NONCE_BYTES>(nonce_slice)?;
            batch.push((item_id, nonce, ciphertext_slice.to_vec()));
            if batch.len() >= PARALLEL_SCAN_BATCH_ROWS {
                crate::failpoints::record_db_decrypt_evaluations(self.conn.path(), batch.len());
                let evals = run_batch(&batch, &mut single_scratch)?;
                batch.clear();
                fold_evals(evals);
            }
        }
        if !batch.is_empty() {
            crate::failpoints::record_db_decrypt_evaluations(self.conn.path(), batch.len());
            let evals = run_batch(&batch, &mut single_scratch)?;
            batch.clear();
            fold_evals(evals);
        }

        let total = non_chaff_count.saturating_add(chaff_count);
        if total == 0
            || !total.is_multiple_of(CHAFF_BUCKET_QUANTUM)
            || chaff_count < MIN_CHAFF_RESERVE
            || non_chaff_count != expected_non_chaff
            || chaff_count != expected_chaff
        {
            return Err(VaultError::AuthenticationFailed);
        }
        Ok(candidates)
    }

    /// Decrypts and projects [`crate::lookout::BreachAuditCandidate`] entries strictly for the
    /// specified `target_ids` using primary-key point lookups ordered ascending by SQLite B-tree row
    /// key (`0` `vault_items` reads when `target_ids` is empty).
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    /// * `target_ids` - Slice of candidate item [`Uuid`]s (such as positive `breach_cache` entries) to project.
    ///
    /// # Returns
    /// `Vec<BreachAuditCandidate>` for all active non-trashed `RecordKind::Real` rows matching
    /// `target_ids`, or [`VaultError::AuthenticationFailed`] if any row fails AEAD/wire verification.
    pub fn collect_breach_candidates_for_ids(
        &self,
        target_ids: &[Uuid],
    ) -> Result<Vec<crate::lookout::BreachAuditCandidate>, VaultError> {
        self.ensure_pool_verified()?;
        if target_ids.is_empty() {
            return Ok(Vec::new());
        }
        let mut ordered_keys = Vec::with_capacity(target_ids.len());
        for id in target_ids {
            if is_reserved_system_record_id(id) {
                continue;
            }
            ordered_keys.push((canonical_record_row_id(id), *id));
        }
        ordered_keys.sort_unstable_by(|left, right| left.0.cmp(&right.0));
        ordered_keys.dedup_by(|left, right| left.1 == right.1);
        if ordered_keys.is_empty() {
            return Ok(Vec::new());
        }

        let mut stmt = self
            .conn
            .prepare_cached("SELECT nonce, ciphertext FROM vault_items WHERE id = ?1")?;
        let mut scratch = Zeroizing::new(Vec::with_capacity(2048));
        let mut candidates = Vec::with_capacity(ordered_keys.len());
        for (row_key, item_id) in ordered_keys {
            let Some((nonce_vec, ciphertext_vec)) = stmt
                .query_row(params![row_key.as_ref()], |row| {
                    Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
                })
                .optional()?
            else {
                continue;
            };
            let nonce = bytes_to_array::<XCHACHA_NONCE_BYTES>(&nonce_vec)?;
            crate::failpoints::record_db_decrypt_evaluations(self.conn.path(), 1);
            let record = decrypt_record_with_scratch(
                &self.subkeys.record_key,
                &item_id,
                &nonce,
                &ciphertext_vec,
                &mut scratch,
            )?;
            if record.kind == RecordKind::Chaff {
                return Err(VaultError::AuthenticationFailed);
            }
            validate_wire_record(&item_id, &record)?;
            if let Some(candidate) = project_breach_candidate_from_record(
                &item_id,
                &record,
                &self.subkeys.watchtower_hmac_key,
            ) {
                candidates.push(candidate);
            }
        }
        Ok(candidates)
    }

    /// Atomically persists updated non-secret breach audit cache entries (prioritizing positive
    /// findings ahead of `0`-hit rows and bounding to `MAX_CACHED_BREACH_ENTRIES`) inside
    /// `DEK`-encrypted `SlotsManifest.security_state`.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `checked_at_unix` - Unix epoch timestamp in seconds when the breach check completed.
    /// * `entries` - Keyed-HMAC-tagged breach cache entries to persist.
    ///
    /// # Returns
    /// `Ok(())` once `SlotsManifest` is updated and committed, or [`VaultError`] on SQLite/manifest failure.
    pub fn persist_breach_audit_cache(
        &mut self,
        checked_at_unix: i64,
        mut entries: Vec<crate::lookout::PersistedBreachEntry>,
    ) -> Result<(), VaultError> {
        crate::lookout::sanitize_and_fit_breach_cache_entries(&mut entries);
        self.breach_cache_mutation_epoch
            .set(self.breach_cache_mutation_epoch.get().saturating_add(1));
        self.mutate_security_state(|state| {
            state.last_breach_audit_at_unix = Some(checked_at_unix);
            state.breach_cache = entries;
            Ok(())
        })
    }

    /// Records the completion timestamp of an authorized full-vault export inside `SlotsManifest`.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `now_unix` - Unix epoch timestamp in seconds recorded as `last_export_at_unix`.
    ///
    /// # Returns
    /// `Ok(())` after committing the updated export timestamp, or [`VaultError`] on SQLite/manifest failure.
    pub fn record_vault_export(&mut self, now_unix: i64) -> Result<(), VaultError> {
        self.mutate_security_state(|state| {
            state.last_export_at_unix = Some(now_unix);
            Ok(())
        })
    }

    /// Persists an anti-harvesting incident (`DEK`-encrypted inside `SlotsManifest`, bounded to the
    /// most recent [`crate::lookout::MAX_RECORDED_HARVEST_INCIDENTS`] incidents) and checkpoints WAL.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `incident` - Anti-Harvesting Velocity Guard incident details and exposed target list.
    ///
    /// # Returns
    /// `Ok(())` after appending the bounded incident to `SlotsManifest.security_state`, or
    /// [`VaultError`] on validation or SQLite commit failure.
    pub fn record_harvest_incident(
        &mut self,
        mut incident: crate::lookout::HarvestIncident,
    ) -> Result<(), VaultError> {
        if incident.window_seconds == 0 {
            incident.window_seconds = 1;
        }
        incident
            .exposed_items
            .truncate(crate::lookout::MAX_EXPOSED_ITEMS_PER_INCIDENT);
        let sanitize_incident_title = |raw: &str| -> Option<String> {
            let cleaned: String = raw
                .chars()
                .filter(|ch| !crate::envelope::is_bidi_control(*ch) && !ch.is_control())
                .take(crate::envelope::MAX_ITEM_TITLE_CHARS)
                .collect();
            let trimmed = cleaned.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_owned())
        };
        incident.blocked_target_title = incident
            .blocked_target_title
            .as_deref()
            .and_then(sanitize_incident_title);
        for item in &mut incident.exposed_items {
            item.title =
                sanitize_incident_title(&item.title).unwrap_or_else(|| "Untitled".to_owned());
        }
        self.mutate_security_state(|state| {
            state.harvest_incidents.push(incident);
            if state.harvest_incidents.len() > crate::lookout::MAX_RECORDED_HARVEST_INCIDENTS {
                let excess =
                    state.harvest_incidents.len() - crate::lookout::MAX_RECORDED_HARVEST_INCIDENTS;
                state.harvest_incidents.drain(..excess);
            }
            Ok(())
        })
    }

    /// Marks an anti-harvesting incident acknowledged so it no longer surfaces on the homepage.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `incident_id` - UUID of the recorded `HarvestIncident` to acknowledge.
    /// * `now_unix` - Unix epoch timestamp in seconds stamped into `acknowledged_at_unix`.
    ///
    /// # Returns
    /// `Ok(())` when the incident is found and updated, or `Err(VaultError::Crypto)` if
    /// `incident_id` does not match any recorded incident.
    pub fn acknowledge_harvest_incident(
        &mut self,
        incident_id: &Uuid,
        now_unix: i64,
    ) -> Result<(), VaultError> {
        self.mutate_security_state(|state| {
            let mut matched = false;
            for incident in &mut state.harvest_incidents {
                if &incident.incident_id == incident_id {
                    incident.acknowledged_at_unix = Some(now_unix);
                    matched = true;
                }
            }
            if !matched {
                return Err(VaultError::Crypto("security incident not found"));
            }
            Ok(())
        })
    }

    /// Soft-deletes a `RecordKind::Real` item into encrypted Trash (stamping `trashed_at_unix`,
    /// cascading Trash state to attached files, updating `active_real_items`, and rotating chaff).
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `id` - UUID of the `RecordKind::Real` item to move to Trash.
    ///
    /// # Returns
    /// Resulting `u64` revision counter of the item (unchanged if already trashed), or
    /// [`VaultError::ItemNotFound`] if `id` is not a `RecordKind::Real` row.
    pub fn trash_item(&mut self, id: &Uuid) -> Result<u64, VaultError> {
        self.change_trash_state(id, RecordKind::Real, true, true)
            .map(|(revision, _)| revision)
    }

    /// Moves an active `RecordKind::Real` item (and attached files) to Trash in a single atomic
    /// transaction and returns `(revision, ItemSummary)` without a second SQLite read.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `id` - UUID of the `RecordKind::Real` item to move to Trash.
    ///
    /// # Returns
    /// `(revision, ItemSummary)` reflecting the trashed item state, or [`VaultError::ItemNotFound`].
    pub fn trash_item_with_summary(&mut self, id: &Uuid) -> Result<(u64, ItemSummary), VaultError> {
        let (revision, summary) = self.change_trash_state(id, RecordKind::Real, true, true)?;
        Ok((revision, summary.ok_or(VaultError::ItemNotFound(*id))?))
    }

    /// Restores a trashed `RecordKind::Real` item (and its attached files) back to active vault
    /// state inside an atomic `BEGIN IMMEDIATE` transaction with chaff rotation.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `id` - UUID of the `RecordKind::Real` item to restore from Trash.
    ///
    /// # Returns
    /// Resulting `u64` revision counter of the item (unchanged if already active), or
    /// [`VaultError::ItemNotFound`] if `id` is not a `RecordKind::Real` row.
    pub fn restore_item(&mut self, id: &Uuid) -> Result<u64, VaultError> {
        self.change_trash_state(id, RecordKind::Real, true, false)
            .map(|(revision, _)| revision)
    }

    /// Restores a trashed `RecordKind::Real` item (and attached files) in a single atomic
    /// transaction and returns `(revision, ItemSummary)` without a second SQLite read.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `id` - UUID of the `RecordKind::Real` item to restore from Trash.
    ///
    /// # Returns
    /// `(revision, ItemSummary)` reflecting the restored item state, or [`VaultError::ItemNotFound`].
    pub fn restore_item_with_summary(
        &mut self,
        id: &Uuid,
    ) -> Result<(u64, ItemSummary), VaultError> {
        let (revision, summary) = self.change_trash_state(id, RecordKind::Real, true, false)?;
        Ok((revision, summary.ok_or(VaultError::ItemNotFound(*id))?))
    }

    /// Soft-deletes a standalone or attached `RecordKind::File` record into encrypted Trash without
    /// altering its parent item's Trash state.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `file_id` - UUID of the `RecordKind::File` record to move to Trash.
    ///
    /// # Returns
    /// Resulting `u64` revision counter of the file record, or [`VaultError::FileNotFound`] if absent.
    pub fn trash_file(&mut self, file_id: &Uuid) -> Result<u64, VaultError> {
        self.change_trash_state(file_id, RecordKind::File, false, true)
            .map(|(revision, _)| revision)
    }

    /// Restores a trashed `RecordKind::File` record back to active state inside `BEGIN IMMEDIATE`.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `file_id` - UUID of the `RecordKind::File` record to restore from Trash.
    ///
    /// # Returns
    /// Resulting `u64` revision counter of the file record, or [`VaultError::FileNotFound`] if absent.
    pub fn restore_file(&mut self, file_id: &Uuid) -> Result<u64, VaultError> {
        self.change_trash_state(file_id, RecordKind::File, false, false)
            .map(|(revision, _)| revision)
    }

    /// Shared transactional implementation for `trash_item`, `restore_item`, `trash_file`, and
    /// `restore_file`, updating `FieldClocks.trash`, optionally cascading to child file records via
    /// `runtime_index.file_parents`, rotating chaff, updating `SlotsManifest`, and projecting an
    /// optional [`ItemSummary`] for `RecordKind::Real` items without re-reading SQLite.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `id` - Target item or file UUID.
    /// * `expected_kind` - Required `RecordKind` (`RecordKind::Real` or `RecordKind::File`).
    /// * `cascade` - When `true`, propagates the Trash state transition to files attached to `id`.
    /// * `trashed` - `true` to stamp `trashed_at_unix = Some(now)`; `false` to clear `trashed_at_unix = None`.
    ///
    /// # Returns
    /// `(updated_revision, Option<ItemSummary>)` for the primary target record, or
    /// [`VaultError::ItemNotFound`] / [`VaultError::FileNotFound`] if missing or wrong kind.
    pub(super) fn change_trash_state(
        &mut self,
        id: &Uuid,
        expected_kind: RecordKind,
        cascade: bool,
        trashed: bool,
    ) -> Result<(u64, Option<ItemSummary>), VaultError> {
        self.ensure_blocks_verified_if_needed()?;
        let mutation_probe = self.take_mutation_cache_probe();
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
        let mut personal_clock = self.clock.borrow().clone();
        let mut folder_clocks = self.folder_clocks.borrow().clone();
        observe_clocks_from_index(&mut personal_clock, &mut folder_clocks, &next_index);
        let existing = read_record_optional(&transaction, keys.record(), id)?.ok_or_else(|| {
            if expected_kind == RecordKind::File {
                VaultError::FileNotFound(*id)
            } else {
                VaultError::ItemNotFound(*id)
            }
        })?;
        if existing.kind != expected_kind {
            return Err(if expected_kind == RecordKind::File {
                VaultError::FileNotFound(*id)
            } else {
                VaultError::ItemNotFound(*id)
            });
        }
        let desired = if trashed {
            Some(current_unix_time()?)
        } else {
            None
        };
        let mut affected = Vec::new();
        if existing.trashed_at_unix.is_some() != trashed {
            affected.push((*id, existing.clone()));
        }
        let mut total_attachment_count = 0usize;
        let mut total_attachment_bytes = 0u64;
        if cascade {
            let attachment_ids = next_index
                .files_by_parent
                .get(id)
                .map(|set| set.iter().copied().collect::<Vec<_>>())
                .unwrap_or_default();
            for attachment_id in attachment_ids {
                let attachment = read_record_row(&transaction, keys.record(), &attachment_id)?;
                if attachment.kind != RecordKind::File {
                    return Err(VaultError::AuthenticationFailed);
                }
                let byte_len = attachment
                    .file
                    .as_ref()
                    .map_or(0, |meta| u64::from(meta.byte_len));
                total_attachment_count = total_attachment_count.saturating_add(1);
                total_attachment_bytes = total_attachment_bytes.saturating_add(byte_len);
                if attachment.trashed_at_unix.is_some() != trashed {
                    affected.push((attachment_id, attachment));
                }
            }
        }
        let build_target_summary =
            |rec: &VaultRecord, idx: &InMemoryRuntimeIndex| -> Option<ItemSummary> {
                if expected_kind != RecordKind::Real {
                    return None;
                }
                let effective_folder = rec
                    .personal_folder_id
                    .filter(|fid| idx.personal_folder_ids.contains(fid));
                let (att_count, att_bytes) = if rec.trashed_at_unix.is_some() {
                    (0, total_attachment_bytes)
                } else {
                    (total_attachment_count, total_attachment_bytes)
                };
                Some(build_item_summary(
                    *id,
                    rec,
                    effective_folder,
                    att_count,
                    att_bytes,
                ))
            };
        if affected.is_empty() {
            let rev = existing.revision;
            let summary = build_target_summary(&existing, &next_index);
            let slots_hash = slots_sha384(&slots);
            let stamp = (
                header.slots_manifest.salt,
                header.slots_manifest.nonce,
                slots_hash,
            );
            let tx_dv = sqlite_data_version(&transaction)?;
            drop(transaction);
            *self.clock.borrow_mut() = personal_clock;
            *self.folder_clocks.borrow_mut() = folder_clocks;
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
            return Ok((rev, summary));
        }
        let target_revision = existing
            .revision
            .checked_add(u64::from(existing.trashed_at_unix.is_some() != trashed))
            .ok_or(VaultError::Crypto("item revision overflow"))?;
        remove_random_chaff(&transaction, &mut next_index.chaff_entries, 2)?;
        let existing_chaff_count = next_index.chaff_entries.len();
        insert_fresh_chaff(&transaction, keys, &mut next_index.chaff_entries, 2)?;
        let mut dirty_ids = Vec::with_capacity(affected.len());
        let now_unix = current_unix_time()?;
        let mut updated_primary: Option<VaultRecord> = None;
        for (record_id, old_record) in affected {
            let mut record = old_record.clone();
            let tick = next_hlc_tick_from_clocks(
                &mut personal_clock,
                &mut folder_clocks,
                record.folder_id,
            )?;
            let mut clocks = FieldClocks::for_record(&record);
            clocks.trash = tick;
            record.trashed_at_unix = desired;
            record.updated_at_unix = record.updated_at_unix.max(now_unix);
            record.revision = record
                .revision
                .checked_add(1)
                .ok_or(VaultError::Crypto("item revision overflow"))?;
            record.hlc = record.max_hlc().max(tick);
            record.clocks = clocks.into_normalized_option_for_record(&record, record.hlc);
            write_record_row(&transaction, keys, &record_id, &record, true)?;
            next_index.apply_record_transition(record_id, Some(&old_record), Some(&record))?;
            record_shared_sync_transition(
                &mut manifest.sync_state,
                &next_index,
                record_id,
                Some(&old_record),
                Some(&record),
            );
            if &record_id == id {
                updated_primary = Some(record);
            }
            dirty_ids.push(record_id);
        }
        let summary =
            build_target_summary(updated_primary.as_ref().unwrap_or(&existing), &next_index);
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
        Ok((target_revision, summary))
    }

    /// Permanently purges all trashed `RecordKind::Real` and `RecordKind::File` records in
    /// `O(|Trash|)` time using `runtime_index.trashed_record_ids` primary-key lookups (`WHERE id = ?1`),
    /// replacing them in-place with scrubbed CRDT `RecordKind::Tombstone` rows, deleting freed
    /// `vault_blocks` chunks, re-quantizing `BlocksManifest` decoy blocks, rotating item chaff, and
    /// unconditionally flushing `PRAGMA wal_checkpoint(TRUNCATE)`.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    ///
    /// # Returns
    /// Count (`usize`) of trashed item and file records converted into scrubbed tombstones, or
    /// [`VaultError`] on pool verification or SQLite commit failure.
    pub fn empty_trash(&mut self) -> Result<usize, VaultError> {
        self.empty_trash_entries().map(|entries| entries.len())
    }

    /// Permanently purges all trashed `RecordKind::Real` and `RecordKind::File` records in
    /// `O(|Trash|)` time via primary-key lookups on `runtime_index.trashed_record_ids` and returns
    /// `(record_id, folder_id)` pairs so callers (such as `coyoted`) can update in-memory summary
    /// indices and route shared-folder tombstone deltas without scanning active items or shared folders.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    ///
    /// # Returns
    /// `Vec<(Uuid, Option<Uuid>)>` of all purged `(record_id, shared_folder_id)` entries, or [`VaultError`] on failure.
    pub fn empty_trash_entries(&mut self) -> Result<Vec<(Uuid, Option<Uuid>)>, VaultError> {
        self.ensure_blocks_verified_if_needed()?;
        let mutation_probe = self.take_mutation_cache_probe();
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
        let mut personal_clock = self.clock.borrow().clone();
        let mut folder_clocks = self.folder_clocks.borrow().clone();
        observe_clocks_from_index(&mut personal_clock, &mut folder_clocks, &next_index);
        let candidate_ids: Vec<Uuid> = next_index.trashed_record_ids.iter().copied().collect();
        let mut records = Vec::with_capacity(candidate_ids.len());
        for id in candidate_ids {
            let record = read_record_row(&transaction, keys.record(), &id)?;
            if !matches!(record.kind, RecordKind::Real | RecordKind::File)
                || record.trashed_at_unix.is_none()
            {
                return Err(VaultError::AuthenticationFailed);
            }
            records.push((id, record));
        }
        if records.is_empty() {
            let slots_hash = slots_sha384(&slots);
            let stamp = (
                header.slots_manifest.salt,
                header.slots_manifest.nonce,
                slots_hash,
            );
            let tx_dv = sqlite_data_version(&transaction)?;
            drop(transaction);
            *self.clock.borrow_mut() = personal_clock;
            *self.folder_clocks.borrow_mut() = folder_clocks;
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
            return Ok(Vec::new());
        }
        let now = current_unix_time()?;
        let has_trashed_files = records
            .iter()
            .any(|(_, record)| record.kind == RecordKind::File);
        let mut staged_blocks = if has_trashed_files {
            let prior_blocks = self.blocks_cache.borrow_mut().take();
            Some(StagedBlockPool::load(
                &transaction,
                &self.dek,
                prior_blocks,
            )?)
        } else {
            None
        };
        remove_random_chaff(&transaction, &mut next_index.chaff_entries, 2)?;
        let existing_chaff_count = next_index.chaff_entries.len();
        insert_fresh_chaff(&transaction, keys, &mut next_index.chaff_entries, 2)?;
        let mut dirty_ids = Vec::with_capacity(records.len());
        let mut purged_entries = Vec::with_capacity(records.len());
        for (id, record) in records {
            let folder_id = record.folder_id;
            let tick =
                next_hlc_tick_from_clocks(&mut personal_clock, &mut folder_clocks, folder_id)?;
            if record.kind == RecordKind::File {
                manifest.sync_state.file_cas_blobs.remove(&id);
                manifest.sync_state.pending_file_manifests.remove(&id);
            }
            if let Some(storage) = record
                .file
                .as_ref()
                .and_then(|meta| meta.local_storage.as_ref())
            {
                let pool = staged_blocks
                    .as_mut()
                    .ok_or(VaultError::AuthenticationFailed)?;
                for block_id in decode_file_block_ids(&storage.block_ids_base64)? {
                    pool.delete_block(&transaction, &block_id)?;
                }
            }
            let mut tombstone = record.scrubbed_tombstone(tick);
            tombstone.revision = record
                .revision
                .checked_add(1)
                .ok_or(VaultError::Crypto("item revision overflow"))?;
            tombstone.updated_at_unix = record.updated_at_unix.max(now);
            write_record_row(&transaction, keys, &id, &tombstone, true)?;
            next_index.apply_record_transition(id, Some(&record), Some(&tombstone))?;
            record_shared_sync_transition(
                &mut manifest.sync_state,
                &next_index,
                id,
                Some(&record),
                Some(&tombstone),
            );
            dirty_ids.push(id);
            purged_entries.push((id, folder_id));
        }
        churn_existing_chaff(
            &transaction,
            keys,
            &mut next_index.chaff_entries,
            existing_chaff_count,
            1,
        )?;
        let committed_blocks = staged_blocks
            .map(|pool| pool.rebalance_and_seal(&transaction, keys))
            .transpose()?;
        let purged_set: std::collections::BTreeSet<Uuid> = dirty_ids.iter().copied().collect();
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
        self.finish_local_mutation_with_manifest(next_index, stamp, manifest, tx_dv)?;
        if let Some(committed) = committed_blocks {
            self.install_committed_blocks_cache(committed, tx_dv);
        }
        self.flush_deferred_wal_checkpoint();
        Ok(purged_entries)
    }

    /// Permanently deletes a single `RecordKind::Real` item (and cascades deletion to all files
    /// attached to `id`) by overwriting each row in-place with a scrubbed `RecordKind::Tombstone`,
    /// freeing and re-quantizing `vault_blocks`, rotating item chaff, and immediately flushing
    /// `PRAGMA wal_checkpoint(TRUNCATE)`.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `id` - Primary-key UUID of the `RecordKind::Real` item to permanently delete.
    ///
    /// # Returns
    /// `Ok(())` once the item and its attachments are scrubbed and WAL is truncated, or
    /// [`VaultError::ItemNotFound`] if `id` is missing or not a `RecordKind::Real` row.
    pub fn delete_item(&mut self, id: &Uuid) -> Result<(), VaultError> {
        self.ensure_blocks_verified_if_needed()?;
        let mutation_probe = self.take_mutation_cache_probe();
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
        let mut personal_clock = self.clock.borrow().clone();
        let mut folder_clocks = self.folder_clocks.borrow().clone();
        observe_clocks_from_index(&mut personal_clock, &mut folder_clocks, &next_index);
        let existing = read_record_row(&transaction, keys.record(), id)?;
        if existing.kind != RecordKind::Real {
            return Err(VaultError::ItemNotFound(*id));
        }
        let tick =
            next_hlc_tick_from_clocks(&mut personal_clock, &mut folder_clocks, existing.folder_id)?;
        let attachment_ids = next_index
            .files_by_parent
            .get(id)
            .map(|set| set.iter().copied().collect::<Vec<_>>())
            .unwrap_or_default();
        let mut attachments = Vec::with_capacity(attachment_ids.len());
        for attachment_id in attachment_ids {
            let att = read_record_row(&transaction, keys.record(), &attachment_id)?;
            if att.kind != RecordKind::File {
                return Err(VaultError::AuthenticationFailed);
            }
            attachments.push((attachment_id, att));
        }
        let mut tombstone = existing.scrubbed_tombstone(tick);
        tombstone.revision = existing
            .revision
            .checked_add(1)
            .ok_or(VaultError::Crypto("item revision overflow"))?;
        tombstone.updated_at_unix = current_unix_time()?.max(existing.updated_at_unix);
        remove_random_chaff(&transaction, &mut next_index.chaff_entries, 2)?;
        let existing_chaff_count = next_index.chaff_entries.len();
        insert_fresh_chaff(&transaction, keys, &mut next_index.chaff_entries, 2)?;
        write_record_row(&transaction, keys, id, &tombstone, true)?;
        next_index.apply_record_transition(*id, Some(&existing), Some(&tombstone))?;
        record_shared_sync_transition(
            &mut manifest.sync_state,
            &next_index,
            *id,
            Some(&existing),
            Some(&tombstone),
        );
        let before_breach_len = manifest.security_state.breach_cache.len();
        manifest
            .security_state
            .breach_cache
            .retain(|entry| entry.item_id != *id);
        let mut dirty_ids = Vec::with_capacity(1 + attachments.len());
        dirty_ids.push(*id);
        churn_existing_chaff(
            &transaction,
            keys,
            &mut next_index.chaff_entries,
            existing_chaff_count,
            1,
        )?;
        let has_attachments = !attachments.is_empty();
        let mut staged_blocks = if has_attachments {
            let prior_blocks = self.blocks_cache.borrow_mut().take();
            Some(StagedBlockPool::load(
                &transaction,
                &self.dek,
                prior_blocks,
            )?)
        } else {
            None
        };
        for (attachment_id, attachment) in attachments {
            let previous_ids = attachment
                .file
                .as_ref()
                .and_then(|meta| meta.local_storage.as_ref())
                .map(|storage| decode_file_block_ids(&storage.block_ids_base64))
                .transpose()?
                .unwrap_or_default();
            let mut attachment_tombstone = attachment.scrubbed_tombstone(tick);
            attachment_tombstone.revision = attachment
                .revision
                .checked_add(1)
                .ok_or(VaultError::Crypto("file revision overflow"))?;
            attachment_tombstone.updated_at_unix = tombstone.updated_at_unix;
            write_record_row(
                &transaction,
                keys,
                &attachment_id,
                &attachment_tombstone,
                true,
            )?;
            next_index.apply_record_transition(
                attachment_id,
                Some(&attachment),
                Some(&attachment_tombstone),
            )?;
            record_shared_sync_transition(
                &mut manifest.sync_state,
                &next_index,
                attachment_id,
                Some(&attachment),
                Some(&attachment_tombstone),
            );
            manifest.sync_state.file_cas_blobs.remove(&attachment_id);
            manifest
                .sync_state
                .pending_file_manifests
                .remove(&attachment_id);
            dirty_ids.push(attachment_id);
            if !previous_ids.is_empty() {
                let pool = staged_blocks
                    .as_mut()
                    .ok_or(VaultError::AuthenticationFailed)?;
                for block_id in previous_ids {
                    pool.delete_block(&transaction, &block_id)?;
                }
            }
        }
        let committed_blocks = staged_blocks
            .map(|pool| pool.rebalance_and_seal(&transaction, keys))
            .transpose()?;
        let purged_set: std::collections::BTreeSet<Uuid> = dirty_ids.iter().copied().collect();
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
        self.finish_local_mutation_with_manifest(next_index, stamp, manifest, tx_dv)?;
        if let Some(committed) = committed_blocks {
            self.install_committed_blocks_cache(committed, tx_dv);
        }
        self.flush_deferred_wal_checkpoint();
        Ok(())
    }

    /// Batch-imports a slice of validated `RecordKind::Real` records inside a single
    /// `BEGIN IMMEDIATE` transaction, assigning fresh random UUIDs and scoped HLC timestamps while
    /// re-quantizing `vault_items` decoy chaff to a multiple of [`CHAFF_BUCKET_QUANTUM`] (`64`).
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `records` - Slice of `RecordKind::Real` records to validate and insert.
    ///
    /// # Returns
    /// `Vec<Uuid>` containing the newly assigned item UUIDs in input order, or
    /// [`VaultError::Serialization`], [`VaultError::FolderNotFound`], or [`VaultError::Crypto`] on failure.
    pub fn import_items(&mut self, records: &[VaultRecord]) -> Result<Vec<Uuid>, VaultError> {
        if records.iter().any(|record| record.kind != RecordKind::Real) {
            return Err(VaultError::Serialization);
        }
        for record in records {
            record.validate_real_payload()?;
            self.validate_folder_id(record.folder_id)?;
            self.validate_personal_folder_id(record.personal_folder_id)?;
        }
        if records.is_empty() {
            return Ok(Vec::new());
        }
        self.ensure_blocks_verified_if_needed()?;
        let mut prepared = Vec::with_capacity(records.len());
        for record in records {
            let id = generate_uuid()?;
            let mut imported = record.clone();
            imported.revision = 1;
            imported.hlc = self.next_hlc_tick_scoped(record.folder_id)?;
            imported.clocks = None;
            prepared.push((id, imported));
        }
        let mutation_probe = self.take_mutation_cache_probe();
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
        for (_, imported) in &prepared {
            if let Some(fid) = imported.folder_id
                && !next_index.shared_folder_ids.contains(&fid)
            {
                return Err(VaultError::FolderNotFound(fid));
            }
            if let Some(pfid) = imported.personal_folder_id
                && !next_index.personal_folder_ids.contains(&pfid)
            {
                return Err(VaultError::FolderNotFound(pfid));
            }
        }
        let current_non_chaff = next_index.non_chaff_rows as usize;
        let current_total = next_index.total_rows()? as usize;
        let new_count = current_non_chaff
            .checked_add(records.len())
            .ok_or(VaultError::Crypto("item count overflow"))?;
        let target_total = quantized_total(new_count, current_total)?;
        let target_chaff = target_total
            .checked_sub(new_count)
            .ok_or(VaultError::Crypto("item count overflow"))?;
        let mut ids = Vec::with_capacity(records.len());
        for (id, imported) in prepared {
            write_record_row(&transaction, keys, &id, &imported, false)?;
            next_index.apply_record_transition(id, None, Some(&imported))?;
            record_shared_sync_transition(
                &mut manifest.sync_state,
                &next_index,
                id,
                None,
                Some(&imported),
            );
            ids.push(id);
        }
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
            (&ids, &[]),
        )?;
        let tx_dv = commit_tx_with_dv(transaction, &self.db_path)?;
        self.finish_local_mutation_with_manifest(next_index, stamp, manifest, tx_dv)?;
        Ok(ids)
    }
}

impl Vault {
    /// Verifies pool watermarks and generates the next monotonic [`HlcTimestamp`] from either the
    /// personal vault clock (`folder_id == None`) or the specified shared folder's scoped clock.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `folder_id` - Optional shared-folder UUID selecting a folder-scoped HLC clock.
    ///
    /// # Returns
    /// Monotonically advancing [`HlcTimestamp`], or [`VaultError`] if pool verification or system clock fails.
    pub(super) fn next_hlc_tick_scoped(
        &mut self,
        folder_id: Option<Uuid>,
    ) -> Result<HlcTimestamp, VaultError> {
        self.ensure_pool_verified()?;
        next_hlc_tick_from_clocks(
            &mut self.clock.borrow_mut(),
            &mut self.folder_clocks.borrow_mut(),
            folder_id,
        )
    }

    /// Inserts a single non-chaff `VaultRecord` under symmetric chaff cover inside
    /// `BEGIN IMMEDIATE`—removing `2` random chaff rows, expanding by `64` chaff rows when the
    /// reserve hits `MIN_CHAFF_RESERVE`, inserting `1` fresh chaff row, churning `2` existing chaff
    /// rows, and committing `SlotsManifest` with `id` marked dirty.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `id` - Fresh primary-key UUID for the new `vault_items` row.
    /// * `record` - Validated non-chaff `VaultRecord` to encrypt and store.
    ///
    /// # Returns
    /// `Ok(())` once the covered insert and `SlotsManifest` update commit, or [`VaultError`] on failure.
    pub(super) fn insert_covered(
        &mut self,
        id: Uuid,
        record: &VaultRecord,
    ) -> Result<(), VaultError> {
        self.insert_covered_with_epoch(id, record, true)
    }

    /// Inserts a single non-chaff `VaultRecord` under symmetric chaff cover inside
    /// `BEGIN IMMEDIATE`, bumping `items_mutation_epoch` strictly when `bump_items_epoch` is `true`.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `id` - Fresh primary-key UUID for the new `vault_items` row.
    /// * `record` - Validated non-chaff `VaultRecord` to encrypt and store.
    /// * `bump_items_epoch` - `true` for user-visible item/folder/file/integration rows; `false` for `EmergencyPolicy` / `GuardianPass`.
    ///
    /// # Returns
    /// `Ok(())` once the covered insert and `SlotsManifest` update commit, or [`VaultError`] on failure.
    pub(super) fn insert_covered_with_epoch(
        &mut self,
        id: Uuid,
        record: &VaultRecord,
        bump_items_epoch: bool,
    ) -> Result<(), VaultError> {
        self.ensure_blocks_verified_if_needed()?;
        let mutation_probe = if bump_items_epoch {
            self.take_mutation_cache_probe()
        } else {
            self.take_mutation_cache_probe_without_epoch()
        };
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
        if record.kind == RecordKind::Real {
            if let Some(fid) = record.folder_id
                && !next_index.shared_folder_ids.contains(&fid)
            {
                return Err(VaultError::FolderNotFound(fid));
            }
            if let Some(pfid) = record.personal_folder_id
                && !next_index.personal_folder_ids.contains(&pfid)
            {
                return Err(VaultError::FolderNotFound(pfid));
            }
        }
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
        write_record_row(&transaction, keys, &id, record, false)?;
        next_index.apply_record_transition(id, None, Some(record))?;
        record_shared_sync_transition(
            &mut manifest.sync_state,
            &next_index,
            id,
            None,
            Some(record),
        );
        insert_fresh_chaff(&transaction, keys, &mut next_index.chaff_entries, 1)?;
        churn_existing_chaff(
            &transaction,
            keys,
            &mut next_index.chaff_entries,
            existing_chaff_count,
            2,
        )?;
        let stamp = commit_transaction_manifest_stamped(
            &transaction,
            &self.dek,
            (&header, &slots),
            &mut manifest,
            &next_index,
            (&[id], &[]),
        )?;
        let tx_dv = commit_tx_with_dv(transaction, &self.db_path)?;
        self.finish_local_mutation_with_manifest(next_index, stamp, manifest, tx_dv)
    }

    /// Updates an existing non-chaff `VaultRecord` in-place under symmetric chaff cover inside
    /// `BEGIN IMMEDIATE`—removing `2` random chaff rows, inserting `2` fresh chaff rows, churning
    /// `1` existing chaff row, updating `runtime_index`, and marking `id` dirty in `SlotsManifest`.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `id` - Primary-key UUID of the existing non-chaff row to overwrite.
    /// * `record` - Updated `VaultRecord` to encrypt under a fresh 24-byte `XNonce`.
    ///
    /// # Returns
    /// `Ok(())` once the covered update and `SlotsManifest` commit succeed, or [`VaultError`] if
    /// `id` is missing, points to a chaff row, or fails validation.
    pub(super) fn update_covered(
        &mut self,
        id: &Uuid,
        record: &VaultRecord,
    ) -> Result<(), VaultError> {
        self.update_covered_with_epoch(id, record, true)
    }

    /// Updates an existing non-chaff `VaultRecord` in-place under symmetric chaff cover inside
    /// `BEGIN IMMEDIATE`, bumping `items_mutation_epoch` strictly when `bump_items_epoch` is `true`.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `id` - Primary-key UUID of the existing non-chaff row to overwrite.
    /// * `record` - Updated `VaultRecord` to encrypt under a fresh 24-byte `XNonce`.
    /// * `bump_items_epoch` - `true` for user-visible item/folder/file/integration rows; `false` for `EmergencyPolicy` / `GuardianPass`.
    ///
    /// # Returns
    /// `Ok(())` once the covered update and `SlotsManifest` commit succeed, or [`VaultError`].
    pub(super) fn update_covered_with_epoch(
        &mut self,
        id: &Uuid,
        record: &VaultRecord,
        bump_items_epoch: bool,
    ) -> Result<(), VaultError> {
        self.ensure_blocks_verified_if_needed()?;
        let mutation_probe = if bump_items_epoch {
            self.take_mutation_cache_probe()
        } else {
            self.take_mutation_cache_probe_without_epoch()
        };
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
        let existing = read_record_row(&transaction, keys.record(), id)?;
        if existing.kind == RecordKind::Chaff {
            return Err(VaultError::AuthenticationFailed);
        }
        if existing.kind != record.kind {
            return Err(match record.kind {
                RecordKind::File => VaultError::FileNotFound(*id),
                RecordKind::PersonalFolder | RecordKind::SharedFolder => {
                    VaultError::FolderNotFound(*id)
                }
                _ => VaultError::ItemNotFound(*id),
            });
        }
        if existing.trashed_at_unix != record.trashed_at_unix {
            return Err(VaultError::Crypto(
                "record trash state changed concurrently",
            ));
        }
        if existing.revision.checked_add(1) != Some(record.revision) {
            return Err(VaultError::Crypto("record changed concurrently"));
        }
        if record.kind == RecordKind::File
            && existing
                .file
                .as_ref()
                .and_then(|meta| meta.local_storage.as_ref())
                != record
                    .file
                    .as_ref()
                    .and_then(|meta| meta.local_storage.as_ref())
        {
            return Err(VaultError::Crypto("file blocks changed concurrently"));
        }
        if let Some(existing_folder) = existing.folder_id
            && record.folder_id != Some(existing_folder)
        {
            return Err(VaultError::Crypto(
                "cannot reassign a shared-folder record in place; delete and re-add in destination",
            ));
        }
        if let Some(fid) = record.folder_id
            && existing.folder_id != Some(fid)
            && !next_index.shared_folder_ids.contains(&fid)
        {
            return Err(VaultError::FolderNotFound(fid));
        }
        if let Some(pfid) = record.personal_folder_id
            && existing.personal_folder_id != Some(pfid)
            && !next_index.personal_folder_ids.contains(&pfid)
        {
            return Err(VaultError::FolderNotFound(pfid));
        }
        if record.kind == RecordKind::File
            && let Some(pid) = record.file.as_ref().and_then(|meta| meta.parent_id)
        {
            let parent = read_record_optional(&transaction, keys.record(), &pid)?
                .ok_or(VaultError::ItemNotFound(pid))?;
            if parent.kind != RecordKind::Real {
                return Err(VaultError::ItemNotFound(pid));
            }
            if parent.trashed_at_unix.is_some() {
                return Err(VaultError::Crypto("restore item from Trash before editing"));
            }
            if parent.folder_id != record.folder_id {
                return Err(VaultError::Crypto(
                    "attached file folder must match parent item folder",
                ));
            }
            let changing_parent =
                existing.file.as_ref().and_then(|meta| meta.parent_id) != Some(pid);
            if changing_parent {
                let current_attached = next_index
                    .files_by_parent
                    .get(&pid)
                    .map_or(0, |files| files.iter().filter(|&&fid| fid != *id).count());
                if current_attached >= MAX_ATTACHMENTS_PER_ITEM {
                    return Err(VaultError::Crypto("maximum attachment count reached"));
                }
            }
        }
        remove_random_chaff(&transaction, &mut next_index.chaff_entries, 2)?;
        let existing_chaff_count = next_index.chaff_entries.len();
        insert_fresh_chaff(&transaction, keys, &mut next_index.chaff_entries, 2)?;
        write_record_row(&transaction, keys, id, record, true)?;
        next_index.apply_record_transition(*id, Some(&existing), Some(record))?;
        record_shared_sync_transition(
            &mut manifest.sync_state,
            &next_index,
            *id,
            Some(&existing),
            Some(record),
        );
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
            (&[*id], &[]),
        )?;
        let tx_dv = commit_tx_with_dv(transaction, &self.db_path)?;
        self.finish_local_mutation_with_manifest(next_index, stamp, manifest, tx_dv)
    }

    /// Assembles a transport-ready [`SyncWirePayload`] from a zeroizing list of `(id, VaultRecord)`
    /// entries, decrypting and Base64-encoding local `vault_blocks` content for any
    /// `RecordKind::File` records and stripping local-only `local_storage` block pointers.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    /// * `records` - Zeroizing wrapper holding `(Uuid, VaultRecord)` pairs selected for export.
    ///
    /// # Returns
    /// [`SyncWirePayload`] containing stripped records and verified `SyncedFilePayload` blobs, or
    /// [`VaultError`] if any referenced local file block is missing or corrupted.
    pub(super) fn wire_payload_from_records(
        &self,
        mut records: Zeroizing<ExportRecords>,
    ) -> Result<SyncWirePayload, VaultError> {
        let mut files = Vec::new();
        for (id, record) in &mut records.0 {
            if record.kind != RecordKind::File {
                continue;
            }
            let meta = record
                .file
                .as_ref()
                .ok_or(VaultError::AuthenticationFailed)?;
            let bytes = local_file_blocks(&self.conn, &self.subkeys.attachment_key, id, meta)?;
            files.push(SyncedFilePayload {
                file_id: *id,
                sha384: meta.sha384,
                data_base64: STANDARD_NO_PAD.encode(bytes.as_slice()),
            });
            if let Some(meta) = &mut record.file {
                meta.local_storage = None;
            }
        }
        Ok(SyncWirePayload {
            device_metadata: SyncDeviceMetadata::default(),
            notices: Vec::new(),
            records: std::mem::take(&mut records.0),
            files,
        })
    }

    /// Atomically CRDT-merges an incoming [`SyncWirePayload`] into `vault_items` and `vault_blocks`
    /// under `BEGIN IMMEDIATE`—validating parent/folder relations, materializing synced file chunks,
    /// reconciling post-merge attachment folder inheritance and tombstoned personal folders, and
    /// re-quantizing both item chaff (`64`-row buckets) and file block chaff (`16`-block buckets).
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `incoming` - Authenticated wire payload of remote records and file contents to merge.
    /// * `folder_scope` - `Some(folder_id)` when restricted to a single shared folder, or `None` for personal channel sync.
    /// * `candidate_personal_clock` - Staged personal `HlcClock` pre-observed against remote timestamps.
    /// * `candidate_folder_clocks` - Staged shared-folder `HlcClock` map pre-observed against remote timestamps.
    /// * `allow_pending_files` - `true` when CAS file slices may arrive separately from record manifests.
    ///
    /// # Returns
    /// [`SyncMergeReport`] summarizing `inserted`, `merged`, and `unchanged` record counts, or
    /// [`VaultError::AuthenticationFailed`] if any wire invariant, hash, or scope check fails.
    pub(super) fn merge_records_atomic(
        &mut self,
        incoming: SyncWirePayload,
        folder_scope: Option<Uuid>,
        mut candidate_personal_clock: HlcClock,
        mut candidate_folder_clocks: std::collections::BTreeMap<Uuid, HlcClock>,
        allow_pending_files: bool,
    ) -> Result<SyncMergeReport, VaultError> {
        let decoded_files = decode_wire_files(&incoming, allow_pending_files)?;
        self.ensure_blocks_verified_if_needed()?;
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
            &incoming.records,
            folder_scope,
        )?;
        let self_short_fp = self.public_key.short_fingerprint();
        for (id, record) in &incoming.records {
            if record.kind == RecordKind::GuardianPass {
                let Some(pass) = record.guardian_pass.as_ref() else {
                    return Err(VaultError::AuthenticationFailed);
                };
                let expected_id = crate::emergency::derive_guardian_pass_id(
                    &pass.relationship_id,
                    &self.public_key,
                );
                if *id != expected_id || pass.guardian_fingerprint != self_short_fp {
                    return Err(VaultError::AuthenticationFailed);
                }
            }
            if next_index.guardian_pass_ids.contains(id)
                && (!matches!(
                    record.kind,
                    RecordKind::GuardianPass | RecordKind::Tombstone
                ) || record.folder_id.is_some())
            {
                return Err(VaultError::AuthenticationFailed);
            }
            if (next_index.personal_folder_members.contains_key(id)
                || next_index
                    .unresolved_personal_folder_members
                    .contains_key(id))
                && (!matches!(
                    record.kind,
                    RecordKind::PersonalFolder | RecordKind::Tombstone
                ) || record.folder_id.is_some())
            {
                return Err(VaultError::AuthenticationFailed);
            }
            if next_index.files_by_parent.contains_key(id)
                && !matches!(record.kind, RecordKind::Real | RecordKind::Tombstone)
            {
                return Err(VaultError::AuthenticationFailed);
            }
            if record.kind != RecordKind::SharedFolder
                && let Some(fid) = record.folder_id
                && (next_index.personal_folder_members.contains_key(&fid)
                    || next_index
                        .unresolved_personal_folder_members
                        .contains_key(&fid)
                    || next_index.files_by_parent.contains_key(&fid)
                    || next_index.guardian_pass_ids.contains(&fid))
            {
                return Err(VaultError::AuthenticationFailed);
            }
            if let Some(pfid) = record.personal_folder_id
                && (next_index.files_by_parent.contains_key(&pfid)
                    || next_index.guardian_pass_ids.contains(&pfid))
            {
                return Err(VaultError::AuthenticationFailed);
            }
            if record.kind == RecordKind::File
                && let Some(pid) = record.file.as_ref().and_then(|meta| meta.parent_id)
                && (next_index.personal_folder_ids.contains(&pid)
                    || next_index.shared_folder_ids.contains(&pid)
                    || next_index.personal_folder_members.contains_key(&pid)
                    || next_index
                        .unresolved_personal_folder_members
                        .contains_key(&pid)
                    || next_index.file_parents.contains_key(&pid)
                    || next_index.guardian_pass_ids.contains(&pid))
            {
                return Err(VaultError::AuthenticationFailed);
            }
        }
        let may_mutate_blocks = incoming.records.iter().any(|(id, record)| {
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
        let mut ordered_incoming: Vec<&(Uuid, VaultRecord)> = incoming.records.iter().collect();
        ordered_incoming.sort_by_key(|(_, record)| match record.kind {
            RecordKind::SharedFolder | RecordKind::PersonalFolder => 0u8,
            RecordKind::Real
            | RecordKind::File
            | RecordKind::IntegrationSettings
            | RecordKind::EmergencyPolicy
            | RecordKind::GuardianPass => 1u8,
            RecordKind::Tombstone => 2u8,
            RecordKind::Chaff => 3u8,
        });
        let mut incoming_ids = std::collections::BTreeSet::new();
        let mut incoming_filed_items = Vec::new();
        let mut potential_folder_tombstones = std::collections::BTreeMap::new();
        let mut tombstoned_ids = std::collections::BTreeSet::new();
        let mut visible_records_mutated = false;
        for (id, remote) in ordered_incoming {
            incoming_ids.insert(*id);
            let step = merge_record_row_indexed(
                &transaction,
                keys,
                (&mut next_index, &mut manifest.sync_state),
                (id, remote),
                &decoded_files,
                folder_scope,
                staged_blocks.as_mut(),
            )?;
            blocks_mutated |= step.blocks_mutated;
            if !matches!(step.outcome, MergeOutcome::Unchanged) {
                let emergency_only = matches!(
                    step.final_record.kind,
                    RecordKind::EmergencyPolicy | RecordKind::GuardianPass
                ) || (step.final_record.kind == RecordKind::Tombstone
                    && matches!(step.previous_kind, Some(RecordKind::GuardianPass)));
                if !emergency_only {
                    visible_records_mutated = true;
                }
            }
            if *id == EMERGENCY_POLICY_RECORD_ID
                && step.final_record.kind == RecordKind::EmergencyPolicy
                && let Some(policy) = step.final_record.emergency_policy.as_ref()
            {
                let should_adopt = manifest
                    .sync_state
                    .emergency_recovery
                    .as_ref()
                    .is_none_or(|cur| policy.policy_epoch >= cur.policy_epoch);
                if should_adopt {
                    let channel_hex = manifest.sync_state.channel.blind_channel_id_hex()?;
                    let mut obsolete_ids = Vec::with_capacity(3);
                    if let Some(cur) = manifest.sync_state.emergency_recovery.as_ref() {
                        obsolete_ids.push(cur.capsule_object_id);
                        if let Some(pending) = cur.pending_emergency_capsule.as_ref() {
                            obsolete_ids.push(pending.object_id);
                            if let Some(prev_obj) = pending.previous_object_id {
                                obsolete_ids.push(prev_obj);
                            }
                        }
                    }
                    if !policy.active {
                        manifest.sync_state.emergency_recovery = None;
                        for old_id in obsolete_ids {
                            sync_engine::retire_emergency_capsule_id(
                                &mut manifest.sync_state,
                                &channel_hex,
                                old_id,
                            );
                        }
                    } else if let Ok(total_guardians) = u8::try_from(policy.guardians.len()) {
                        let preserved_pending = manifest
                            .sync_state
                            .emergency_recovery
                            .as_ref()
                            .and_then(|cur| {
                                (cur.policy_epoch == policy.policy_epoch
                                    && cur.capsule_object_id == policy.capsule_object_id)
                                    .then(|| cur.pending_emergency_capsule.clone())
                                    .flatten()
                            });
                        manifest
                            .sync_state
                            .retired_emergency_capsule_ids
                            .remove(&policy.capsule_object_id);
                        if let Some(ref p) = preserved_pending {
                            manifest
                                .sync_state
                                .retired_emergency_capsule_ids
                                .remove(&p.object_id);
                        }
                        if let Some(chaff) =
                            manifest.sync_state.local_chaff_ids.get_mut(&channel_hex)
                        {
                            chaff.remove(&policy.capsule_object_id);
                            if chaff.is_empty() {
                                manifest.sync_state.local_chaff_ids.remove(&channel_hex);
                            }
                        }
                        manifest
                            .sync_state
                            .ignored_object_ids
                            .insert(policy.capsule_object_id);
                        let keep_prev = preserved_pending
                            .as_ref()
                            .and_then(|pending| pending.previous_object_id);
                        manifest.sync_state.emergency_recovery =
                            Some(crate::sync::CloudEmergencyState {
                                relationship_id: policy.relationship_id,
                                policy_epoch: policy.policy_epoch,
                                threshold: policy.threshold,
                                total_guardians,
                                cooldown_hours: policy.cooldown_hours,
                                locator_key: policy.locator_key.clone(),
                                capsule_object_id: policy.capsule_object_id,
                                pending_emergency_capsule: preserved_pending,
                            });
                        for old_id in obsolete_ids {
                            if old_id != policy.capsule_object_id && Some(old_id) != keep_prev {
                                sync_engine::retire_emergency_capsule_id(
                                    &mut manifest.sync_state,
                                    &channel_hex,
                                    old_id,
                                );
                            }
                        }
                    }
                }
            }
            if step.final_record.kind == RecordKind::Tombstone {
                tombstoned_ids.insert(*id);
            }
            if step.final_record.kind == RecordKind::Real
                && let Some(pfid) = step.final_record.personal_folder_id
            {
                incoming_filed_items.push((*id, pfid));
            }
            if step.final_record.kind == RecordKind::Tombstone
                && matches!(
                    step.previous_kind,
                    None | Some(RecordKind::PersonalFolder) | Some(RecordKind::Tombstone)
                )
            {
                let stamp = (
                    step.final_record.max_hlc(),
                    step.final_record.updated_at_unix,
                );
                potential_folder_tombstones.insert(*id, stamp);
            }
            match step.outcome {
                MergeOutcome::Inserted => report.inserted += 1,
                MergeOutcome::Merged => report.merged += 1,
                MergeOutcome::Unchanged => report.unchanged += 1,
            }
            folders::record_merge_step_passkey_delta(&mut report, &step);
        }
        let mut post_merge_dirty_ids = Vec::new();
        if folder_scope.is_none() {
            let reconciled_file_ids = reconcile_post_merge_attachments_targeted(
                &transaction,
                keys,
                &mut next_index,
                &mut manifest.sync_state,
                &incoming_ids,
                &mut candidate_personal_clock,
                &mut candidate_folder_clocks,
            )?;
            let unfiled_dirty_ids = reconcile_post_merge_personal_folders_targeted(
                &transaction,
                keys,
                &mut next_index,
                &incoming_filed_items,
                &potential_folder_tombstones,
                &mut candidate_personal_clock,
            )?;
            post_merge_dirty_ids.extend(reconciled_file_ids);
            post_merge_dirty_ids.extend(unfiled_dirty_ids);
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
            (&post_merge_dirty_ids, &[]),
        )?;
        let bump_items_epoch =
            visible_records_mutated || !post_merge_dirty_ids.is_empty() || blocks_mutated;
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
        Ok(report)
    }

    /// Garbage-collects `RecordKind::Tombstone` rows older than `max_age_ms` inside an atomic
    /// `BEGIN IMMEDIATE` transaction, replacing each deleted tombstone 1:1 with fresh encrypted
    /// `RecordKind::Chaff` so `vault_items` bucket quantization remains invariant and flushing WAL.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `max_age_ms` - Minimum tombstone age in milliseconds before physical row removal.
    ///
    /// # Returns
    /// Count (`usize`) of expired tombstone rows replaced with fresh decoy chaff, or [`VaultError`]
    /// on pool scan or SQLite commit failure.
    pub fn compact_tombstones(&mut self, max_age_ms: u64) -> Result<usize, VaultError> {
        let now = current_wall_ms()?;
        let mut compacted = 0usize;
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
        let mut personal_clock = self.clock.borrow().clone();
        let mut folder_clocks = self.folder_clocks.borrow().clone();
        let scanned = scan_metadata(
            &transaction,
            keys,
            Some((&mut personal_clock, &mut folder_clocks)),
            None,
            true,
        )?;
        verify_scan_matches_index(&scanned, &next_index)?;
        let max_clamped_wall = now.saturating_add(crate::sync::MAX_HLC_DRIFT_MS);
        let mut compacted_ids = std::collections::BTreeSet::new();
        for (id, updated_at_unix, record_hlc_wall_ms) in &scanned.tombstones {
            let updated_ms = if *updated_at_unix <= 0 {
                0
            } else {
                u64::try_from(*updated_at_unix)
                    .unwrap_or(u64::MAX)
                    .saturating_mul(1000)
                    .min(max_clamped_wall)
            };
            let effective_ms = (*record_hlc_wall_ms).max(updated_ms);
            if now.saturating_sub(effective_ms) >= max_age_ms {
                let existing = read_record_row(&transaction, keys.record(), id)?;
                delete_row(&transaction, id)?;
                next_index.apply_record_transition(*id, Some(&existing), None)?;
                record_shared_sync_transition(
                    &mut manifest.sync_state,
                    &next_index,
                    *id,
                    Some(&existing),
                    None,
                );
                manifest.sync_state.dirty_record_ids.remove(id);
                manifest.sync_state.file_cas_blobs.remove(id);
                manifest.sync_state.pending_file_manifests.remove(id);
                compacted_ids.insert(*id);
                compacted += 1;
            }
        }
        let mut breach_cache_changed = false;
        let stamp = if compacted > 0 {
            let before_breach_len = manifest.security_state.breach_cache.len();
            manifest
                .security_state
                .breach_cache
                .retain(|entry| !compacted_ids.contains(&entry.item_id));
            breach_cache_changed = manifest.security_state.breach_cache.len() != before_breach_len;
            insert_fresh_chaff(&transaction, keys, &mut next_index.chaff_entries, compacted)?;
            commit_transaction_manifest_stamped(
                &transaction,
                &self.dek,
                (&header, &slots),
                &mut manifest,
                &next_index,
                (&[], &[]),
            )?
        } else {
            (
                header.slots_manifest.salt,
                header.slots_manifest.nonce,
                slots_sha384(&slots),
            )
        };
        if breach_cache_changed {
            self.breach_cache_mutation_epoch
                .set(self.breach_cache_mutation_epoch.get().saturating_add(1));
        }
        let tx_dv = commit_tx_with_dv(transaction, &self.db_path)?;
        *self.clock.borrow_mut() = personal_clock;
        *self.folder_clocks.borrow_mut() = folder_clocks;
        self.finish_local_mutation_with_manifest_scoped(next_index, stamp, manifest, tx_dv, false)?;
        if compacted > 0 {
            self.flush_deferred_wal_checkpoint();
        }
        Ok(compacted)
    }
}
