// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Encrypted file and item-attachment CRUD (`vault_blocks` `64 KiB` pool), `StagedBlockPool`
//! incremental `BLAKE3` table commitments, and bulk attachment imports.
//!
//! Enforces `12 MiB` file caps, `16`-block pool quantization, and `O(|Files|)` warm listings.

use super::*;

impl Vault {
    /// Validates, chunks into `64 KiB` `XChaCha20-Poly1305` blocks, and stores a new encrypted file
    /// (`<= 12 MiB`) in `vault_blocks` alongside its `RecordKind::File` metadata row in
    /// `vault_items`, re-quantizing both item chaff and block-pool decoys atomically.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `input` - Filename, MIME type, raw file bytes, optional notes, and optional folder/parent item IDs.
    ///
    /// # Returns
    /// Newly assigned file `Uuid`, or [`VaultError::Serialization`], [`VaultError::ItemNotFound`],
    /// [`VaultError::FolderNotFound`], or [`VaultError::Crypto`] if limits or relationships fail validation.
    pub fn add_file(&mut self, input: NewFileInput<'_>) -> Result<Uuid, VaultError> {
        validate_filename(&input.filename)?;
        validate_mime_type(&input.mime_type)?;
        if !crate::envelope::valid_notes_text(
            input.notes.as_ref(),
            crate::envelope::MAX_ITEM_NOTES_CHARS,
        ) {
            return Err(VaultError::Crypto("invalid file notes"));
        }
        if input.bytes.len() > MAX_FILE_BYTES {
            return Err(VaultError::Serialization);
        }
        self.validate_folder_id(input.folder_id)?;
        self.validate_attachment(input.parent_id, input.folder_id, None, true)?;
        let file_id = generate_uuid()?;
        let sealed = seal_file_chunks(&self.subkeys.attachment_key, &file_id, input.bytes)?;
        let tick = self.next_hlc_tick_scoped(input.folder_id)?;
        let meta = FileMeta {
            parent_id: input.parent_id,
            parent_hlc: tick,
            byte_len: u32::try_from(input.bytes.len()).map_err(|_| VaultError::Serialization)?,
            sha384: sealed.sha384,
            content_hlc: tick,
            local_storage: Some(crate::files::LocalFileStorage {
                block_ids_base64: encode_block_ids(&sealed.block_ids),
            }),
        };
        let record = VaultRecord {
            kind: RecordKind::File,
            revision: 1,
            title: input.filename,
            username: input.mime_type,
            password: String::new(),
            item_type: ItemType::Login,
            totp: None,
            details: None,
            custom_fields: Vec::new(),
            password_history: Vec::new(),
            history_cleared_hlc: HlcTimestamp::default(),
            url: None,
            notes: input.notes,
            updated_at_unix: input.updated_at_unix,
            folder_id: input.folder_id,
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            trashed_at_unix: None,
            require_step_up: false,
            hlc: tick,
            clocks: None,
            shared_folder: None,
            file: Some(meta),
            integration_settings: None,
            emergency_policy: None,
            guardian_pass: None,
            passkey: None,
        };
        self.ensure_blocks_verified_if_needed()?;
        let mutation_probe = self.take_mutation_cache_probe();
        let keys = VaultKeyRing {
            dek: &self.dek,
            subkeys: &self.subkeys,
        };
        let prior_blocks = self.blocks_cache.borrow_mut().take();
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
        if let Some(pid) = input.parent_id {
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
                    "attached file must share the exact folder scope of its parent item",
                ));
            }
            let current_attached = next_index
                .files_by_parent
                .get(&pid)
                .map_or(0, std::collections::BTreeSet::len);
            if current_attached >= MAX_ATTACHMENTS_PER_ITEM {
                return Err(VaultError::Crypto(
                    "item has reached the maximum number of attached files",
                ));
            }
        }
        let mut staged_blocks = StagedBlockPool::load(&transaction, &self.dek, prior_blocks)?;
        let cas_blobs =
            sync_engine::cas_blob_ids_for_bytes(&manifest.sync_state.channel, input.bytes)?;
        manifest
            .sync_state
            .file_cas_blobs
            .insert(file_id, cas_blobs);
        let need_expand = next_index.chaff_entries.len() <= MIN_CHAFF_RESERVE;
        remove_random_chaff(&transaction, &mut next_index.chaff_entries, 2)?;
        let existing_chaff = next_index.chaff_entries.len();
        if need_expand {
            insert_fresh_chaff(
                &transaction,
                keys,
                &mut next_index.chaff_entries,
                CHAFF_BUCKET_QUANTUM,
            )?;
        }
        write_record_row(&transaction, keys, &file_id, &record, false)?;
        next_index.apply_record_transition(file_id, None, Some(&record))?;
        record_shared_sync_transition(
            &mut manifest.sync_state,
            &next_index,
            file_id,
            None,
            Some(&record),
        );
        for (block_id, envelope) in sealed.block_ids.iter().zip(&sealed.envelopes) {
            staged_blocks.insert_block(&transaction, block_id, envelope)?;
        }
        insert_fresh_chaff(&transaction, keys, &mut next_index.chaff_entries, 1)?;
        churn_existing_chaff(
            &transaction,
            keys,
            &mut next_index.chaff_entries,
            existing_chaff,
            2,
        )?;
        let committed_blocks = staged_blocks.rebalance_and_seal(&transaction, keys)?;
        let stamp = commit_transaction_manifest_stamped(
            &transaction,
            &self.dek,
            (&header, &slots),
            &mut manifest,
            &next_index,
            (&[file_id], &[]),
        )?;
        let tx_dv = commit_tx_with_dv(transaction, &self.db_path)?;
        self.finish_local_mutation_with_manifest(next_index, stamp, manifest, tx_dv)?;
        self.install_committed_blocks_cache(committed_blocks, tx_dv);
        Ok(file_id)
    }

    /// Reads all `RecordKind::File` metadata rows indexed in `runtime_index.file_parents` via
    /// primary-key point lookups and verifies that their live block IDs plus `BlocksManifest` chaff
    /// IDs form an exact disjoint partition of `vault_blocks`.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    ///
    /// # Returns
    /// `Vec<FileSummary>` ordered by file UUID without decrypting `64 KiB` file content blocks, or
    /// [`VaultError::AuthenticationFailed`] if any file record or block partition is inconsistent.
    pub fn list_files(&self) -> Result<Vec<FileSummary>, VaultError> {
        self.ensure_pool_verified()?;
        let file_ids = self
            .runtime_index
            .borrow()
            .file_parents
            .keys()
            .copied()
            .collect::<Vec<_>>();
        if file_ids.is_empty() {
            self.verify_cached_block_pool_partition(&std::collections::BTreeSet::new())?;
            return Ok(Vec::new());
        }
        let mut stmt = self
            .conn
            .prepare_cached("SELECT nonce, ciphertext FROM vault_items WHERE id = ?1")?;
        let mut scratch = Zeroizing::new(Vec::with_capacity(2048));
        let mut live_file_blocks = std::collections::BTreeSet::new();
        let mut out = Vec::with_capacity(file_ids.len());
        for id in file_ids {
            let row_key = canonical_record_row_id(&id);
            let (nonce_bytes, ciphertext) = stmt
                .query_row(params![row_key.as_ref()], |row| {
                    Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
                })
                .optional()?
                .ok_or(VaultError::AuthenticationFailed)?;
            let nonce = bytes_to_array::<XCHACHA_NONCE_BYTES>(&nonce_bytes)?;
            crate::failpoints::record_db_decrypt_evaluations(self.conn.path(), 1);
            let record = decrypt_record_with_scratch(
                &self.subkeys.record_key,
                &id,
                &nonce,
                &ciphertext,
                &mut scratch,
            )?;
            if record.kind != RecordKind::File {
                return Err(VaultError::AuthenticationFailed);
            }
            validate_wire_record(&id, &record)?;
            collect_and_verify_live_file_blocks(&record, &mut live_file_blocks)?;
            let summary = file_summary(id, &record).ok_or(VaultError::AuthenticationFailed)?;
            out.push(summary);
        }
        self.verify_cached_block_pool_partition(&live_file_blocks)?;
        Ok(out)
    }

    /// Reads `RecordKind::File` metadata rows matching optional `folder_id` and `attached_to`
    /// filters—pre-filtering `runtime_index.file_parents` in `O(1)` RAM when `attached_to` is
    /// specified so detail-pane attachment queries perform `0` SQLite reads on items without files.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    /// * `folder_id` - Optional shared-folder UUID filter.
    /// * `attached_to` - Optional parent item UUID filter resolved via `runtime_index.file_parents`.
    ///
    /// # Returns
    /// Filtered `Vec<FileSummary>` ordered by file UUID, or [`VaultError::AuthenticationFailed`] on tampering.
    pub fn list_files_filtered(
        &self,
        folder_id: Option<Uuid>,
        attached_to: Option<Uuid>,
    ) -> Result<Vec<FileSummary>, VaultError> {
        if folder_id.is_none() && attached_to.is_none() {
            return self.list_files();
        }
        self.ensure_pool_verified()?;
        let (total_files, matching_ids) = {
            let index = self.runtime_index.borrow();
            let ids = match (folder_id, attached_to) {
                (_, Some(target_parent)) => index
                    .files_by_parent
                    .get(&target_parent)
                    .map(|set| set.iter().copied().collect::<Vec<_>>())
                    .unwrap_or_default(),
                (Some(fid), None) => index
                    .shared_folder_members
                    .get(&fid)
                    .map(|members| {
                        members
                            .iter()
                            .filter(|id| index.file_parents.contains_key(id))
                            .copied()
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default(),
                (None, None) => Vec::new(),
            };
            (index.file_parents.len(), ids)
        };
        if total_files == 0 {
            self.verify_cached_block_pool_partition(&std::collections::BTreeSet::new())?;
            return Ok(Vec::new());
        }
        if matching_ids.is_empty() {
            return Ok(Vec::new());
        }
        let mut stmt = self
            .conn
            .prepare_cached("SELECT nonce, ciphertext FROM vault_items WHERE id = ?1")?;
        let mut scratch = Zeroizing::new(Vec::with_capacity(2048));
        let mut live_file_blocks = std::collections::BTreeSet::new();
        let mut out = Vec::with_capacity(matching_ids.len());
        let matched_count = matching_ids.len();
        for id in matching_ids {
            let row_key = canonical_record_row_id(&id);
            let (nonce_bytes, ciphertext) = stmt
                .query_row(params![row_key.as_ref()], |row| {
                    Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
                })
                .optional()?
                .ok_or(VaultError::AuthenticationFailed)?;
            let nonce = bytes_to_array::<XCHACHA_NONCE_BYTES>(&nonce_bytes)?;
            crate::failpoints::record_db_decrypt_evaluations(self.conn.path(), 1);
            let record = decrypt_record_with_scratch(
                &self.subkeys.record_key,
                &id,
                &nonce,
                &ciphertext,
                &mut scratch,
            )?;
            if record.kind != RecordKind::File {
                return Err(VaultError::AuthenticationFailed);
            }
            validate_wire_record(&id, &record)?;
            collect_and_verify_live_file_blocks(&record, &mut live_file_blocks)?;
            let summary = file_summary(id, &record).ok_or(VaultError::AuthenticationFailed)?;
            if let Some(target_parent) = attached_to
                && summary.parent_id != Some(target_parent)
            {
                return Err(VaultError::AuthenticationFailed);
            }
            if let Some(fid) = folder_id {
                if attached_to.is_none() && summary.folder_id != Some(fid) {
                    return Err(VaultError::AuthenticationFailed);
                }
                if summary.folder_id != Some(fid) {
                    continue;
                }
            }
            out.push(summary);
        }
        self.verify_cached_block_pool_blocks(&live_file_blocks, matched_count == total_files)?;
        Ok(out)
    }

    /// Verifies that `live_file_blocks` and the manifest's `chaff_ids` form an exact disjoint
    /// partition of `vault_blocks`, reusing `self.blocks_cache` whenever its `(data_version, salt, nonce)`
    /// stamp matches `vault_header` so warm summary and file listings perform `0` redundant
    /// `vault_blocks` or `vault_header` overflow-BLOB reads.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    /// * `live_file_blocks` - Set of all `block_id` UUIDs referenced by live `RecordKind::File` rows.
    ///
    /// # Returns
    /// `Ok(())` when the partition holds, or [`VaultError::AuthenticationFailed`] on any mismatch.
    pub(super) fn verify_cached_block_pool_partition(
        &self,
        live_file_blocks: &std::collections::BTreeSet<Uuid>,
    ) -> Result<(), VaultError> {
        self.verify_cached_block_pool_blocks(live_file_blocks, true)
    }

    /// Verifies `live_file_blocks` against `BlocksManifest.chaff_ids` and `vault_blocks` row tags
    /// (enforcing exact disjoint partition cardinality when `exact_partition` is `true`, or live
    /// non-chaff subset membership when `exact_partition` is `false`), reusing warm `self.blocks_cache`
    /// whenever Page-1 inline `(data_version, salt, nonce)` header stamps match.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    /// * `live_file_blocks` - Complete or filtered set of `block_id` UUIDs from `RecordKind::File` rows.
    /// * `exact_partition` - `true` when `live_file_blocks` covers every `RecordKind::File` in the vault.
    ///
    /// # Returns
    /// `Ok(())` when all block invariants hold, or [`VaultError::AuthenticationFailed`] on tampering.
    pub(super) fn verify_cached_block_pool_blocks(
        &self,
        live_file_blocks: &std::collections::BTreeSet<Uuid>,
        exact_partition: bool,
    ) -> Result<(), VaultError> {
        let current = sqlite_data_version(&self.conn)?;
        let stamps = read_verified_header_manifest_stamps(&self.conn, &self.identity_commitment)?;
        if let Some(cached) = self.blocks_cache.borrow().as_ref()
            && cached.data_version == current
            && bool::from(cached.identity_commitment.ct_eq(&self.identity_commitment))
            && cached.blocks_manifest_salt == stamps.blocks_manifest_salt
            && cached.blocks_manifest_nonce == stamps.blocks_manifest_nonce
        {
            let total = cached.row_tags.len();
            let unique_chaff: std::collections::BTreeSet<Uuid> =
                cached.chaff_ids.iter().copied().collect();
            let combined = live_file_blocks.len().saturating_add(unique_chaff.len());
            let count_invalid = if exact_partition {
                combined != total
            } else {
                combined > total
            };
            if cached.chaff_ids.len() < MIN_BLOCK_CHAFF_RESERVE
                || unique_chaff.len() != cached.chaff_ids.len()
                || count_invalid
                || unique_chaff.iter().any(|id| live_file_blocks.contains(id))
                || !unique_chaff
                    .iter()
                    .all(|id| cached.row_tags.contains_key(id))
                || !live_file_blocks
                    .iter()
                    .all(|id| cached.row_tags.contains_key(id))
            {
                return Err(VaultError::AuthenticationFailed);
            }
            return Ok(());
        }
        verify_block_pool_blocks(&self.conn, &self.dek, live_file_blocks, exact_partition)
    }

    /// Reads a single file's non-content [`FileSummary`] in `O(1)` without scanning `vault_items`
    /// or decrypting `vault_blocks`.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    /// * `file_id` - Primary-key UUID of the `RecordKind::File` record.
    ///
    /// # Returns
    /// [`FileSummary`] metadata for `file_id`, or [`VaultError::FileNotFound`] if missing or not a file record.
    pub fn get_file_summary(&self, file_id: &Uuid) -> Result<FileSummary, VaultError> {
        self.ensure_pool_verified()?;
        let record = self.file_record(file_id)?;
        file_summary(*file_id, &record).ok_or(VaultError::FileNotFound(*file_id))
    }

    /// Decrypts and reassembles a file's `64 KiB` `vault_blocks` chunks, verifies the whole-file
    /// `SHA-384` digest against `FileMeta.sha384` in constant time, and returns the zeroizing bytes
    /// paired with its [`FileSummary`].
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    /// * `file_id` - Primary-key UUID of the `RecordKind::File` record to decrypt.
    ///
    /// # Returns
    /// [`DecryptedFile`] holding [`FileSummary`] and `Zeroizing<Vec<u8>>` plaintext bytes, or
    /// [`VaultError::FileNotFound`] / [`VaultError::AuthenticationFailed`] if missing or tampered.
    pub fn get_file(&self, file_id: &Uuid) -> Result<DecryptedFile, VaultError> {
        self.ensure_pool_verified()?;
        let record = self.file_record(file_id)?;
        let summary = file_summary(*file_id, &record).ok_or(VaultError::FileNotFound(*file_id))?;
        let bytes = local_file_blocks(
            &self.conn,
            &self.subkeys.attachment_key,
            file_id,
            record
                .file
                .as_ref()
                .ok_or(VaultError::FileNotFound(*file_id))?,
        )?;
        Ok(DecryptedFile { summary, bytes })
    }

    /// Updates non-content metadata (`filename`, `mime_type`, `notes`, `folder_id`, `parent_id`)
    /// on an existing `RecordKind::File` record without re-encrypting its `vault_blocks` chunks,
    /// advancing changed per-field CRDT `FieldClocks` and rotating item chaff.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `file_id` - Primary-key UUID of the `RecordKind::File` record to patch.
    /// * `patch` - Validated replacement filename, MIME type, notes, folder, parent item, and timestamp.
    ///
    /// # Returns
    /// Incremented `u64` file record revision, or [`VaultError::FileNotFound`],
    /// [`VaultError::ItemNotFound`], [`VaultError::FolderNotFound`], or [`VaultError::Crypto`] on failure.
    pub fn update_file_metadata(
        &mut self,
        file_id: &Uuid,
        patch: FileMetadataPatch,
    ) -> Result<u64, VaultError> {
        validate_filename(&patch.filename)?;
        validate_mime_type(&patch.mime_type)?;
        if !crate::envelope::valid_notes_text(
            patch.notes.as_ref(),
            crate::envelope::MAX_ITEM_NOTES_CHARS,
        ) {
            return Err(VaultError::Crypto("invalid file notes"));
        }
        let mut record = self.file_record(file_id)?;
        if let Some(existing_folder) = record.folder_id
            && patch.folder_id != Some(existing_folder)
        {
            return Err(VaultError::Crypto(
                "cannot reassign a shared-folder file in place; delete and re-add in destination",
            ));
        }
        let existing_parent = record.file.as_ref().and_then(|meta| meta.parent_id);
        let changing_parent = existing_parent != patch.parent_id;
        self.validate_folder_id(patch.folder_id)?;
        self.validate_attachment(
            patch.parent_id,
            patch.folder_id,
            Some(*file_id),
            changing_parent,
        )?;
        let tick = self.next_hlc_tick_scoped(patch.folder_id)?;
        let mut clocks = FieldClocks::for_record(&record);
        if record.title != patch.filename {
            clocks.title = tick;
        }
        if record.username != patch.mime_type {
            clocks.username = tick;
        }
        if record.notes != patch.notes {
            clocks.notes = tick;
        }
        if record.folder_id != patch.folder_id || changing_parent {
            clocks.folder = tick;
        }
        let meta = record
            .file
            .as_mut()
            .ok_or(VaultError::FileNotFound(*file_id))?;
        if meta.parent_id != patch.parent_id {
            meta.parent_id = patch.parent_id;
            meta.parent_hlc = tick;
        }
        record.title = patch.filename;
        record.username = patch.mime_type;
        record.notes = patch.notes;
        record.folder_id = patch.folder_id;
        record.updated_at_unix = record.updated_at_unix.max(patch.updated_at_unix);
        record.revision = record
            .revision
            .checked_add(1)
            .ok_or(VaultError::Crypto("file revision overflow"))?;
        record.hlc = record.max_hlc().max(tick);
        record.clocks = clocks.into_normalized_option_for_record(&record, record.hlc);
        self.update_covered(file_id, &record)?;
        Ok(record.revision)
    }

    /// Replaces the binary payload (and optional filename/MIME type) of an existing
    /// `RecordKind::File` record inside `BEGIN IMMEDIATE`—sealing fresh `64 KiB` `vault_blocks`
    /// chunks, updating CAS blob tracking and `content_hlc`, deleting superseded block rows,
    /// re-quantizing `BlocksManifest` chaff, and immediately flushing `PRAGMA wal_checkpoint(TRUNCATE)`.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `file_id` - Primary-key UUID of the `RecordKind::File` record whose bytes will be replaced.
    /// * `bytes` - New raw file payload (`<= MAX_FILE_BYTES`).
    /// * `filename` - Optional replacement filename validated via `validate_filename`.
    /// * `mime_type` - Optional replacement MIME type validated via `validate_mime_type`.
    /// * `updated_at_unix` - Modification timestamp in Unix epoch seconds.
    ///
    /// # Returns
    /// Incremented `u64` revision counter of the updated file record, or [`VaultError::FileNotFound`],
    /// [`VaultError::Serialization`], or [`VaultError::Crypto`] on validation or storage failure.
    pub fn replace_file(
        &mut self,
        file_id: &Uuid,
        bytes: &[u8],
        filename: Option<String>,
        mime_type: Option<String>,
        updated_at_unix: i64,
    ) -> Result<u64, VaultError> {
        if bytes.len() > MAX_FILE_BYTES {
            return Err(VaultError::Serialization);
        }
        if let Some(ref name) = filename {
            validate_filename(name)?;
        }
        if let Some(ref mime) = mime_type {
            validate_mime_type(mime)?;
        }
        let precheck = self.file_record(file_id)?;
        let _ = precheck;
        let sealed = seal_file_chunks(&self.subkeys.attachment_key, file_id, bytes)?;
        let byte_len = u32::try_from(bytes.len()).map_err(|_| VaultError::Serialization)?;
        let encoded_new_blocks = encode_block_ids(&sealed.block_ids);
        self.ensure_blocks_verified_if_needed()?;
        let mutation_probe = self.take_mutation_cache_probe();
        let keys = VaultKeyRing {
            dek: &self.dek,
            subkeys: &self.subkeys,
        };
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
        observe_clocks_from_index(&mut personal_clock, &mut folder_clocks, &next_index);
        let existing = read_record_optional(&transaction, keys.record(), file_id)?
            .ok_or(VaultError::FileNotFound(*file_id))?;
        if existing.kind == RecordKind::Chaff {
            return Err(VaultError::AuthenticationFailed);
        }
        if existing.kind != RecordKind::File {
            return Err(VaultError::FileNotFound(*file_id));
        }
        let tick =
            next_hlc_tick_from_clocks(&mut personal_clock, &mut folder_clocks, existing.folder_id)?;
        let mut record = existing.clone();
        let mut clocks = FieldClocks::for_record(&record);
        if let Some(filename) = filename {
            if record.title != filename {
                clocks.title = tick;
            }
            record.title = filename;
        }
        if let Some(mime_type) = mime_type {
            if record.username != mime_type {
                clocks.username = tick;
            }
            record.username = mime_type;
        }
        let previous_ids = existing
            .file
            .as_ref()
            .and_then(|meta| meta.local_storage.as_ref())
            .map(|storage| decode_file_block_ids(&storage.block_ids_base64))
            .transpose()?
            .unwrap_or_default();
        record.file = Some(FileMeta {
            parent_id: existing.file.as_ref().and_then(|meta| meta.parent_id),
            parent_hlc: existing
                .file
                .as_ref()
                .map(|meta| meta.parent_hlc)
                .unwrap_or_default(),
            byte_len,
            sha384: sealed.sha384,
            content_hlc: tick,
            local_storage: Some(crate::files::LocalFileStorage {
                block_ids_base64: encoded_new_blocks,
            }),
        });
        record.updated_at_unix = record.updated_at_unix.max(updated_at_unix);
        record.revision = record
            .revision
            .checked_add(1)
            .ok_or(VaultError::Crypto("file revision overflow"))?;
        record.hlc = record.max_hlc().max(tick);
        record.clocks = clocks.into_normalized_option_for_record(&record, record.hlc);
        let mut staged_blocks = StagedBlockPool::load(&transaction, &self.dek, prior_blocks)?;
        let cas_blobs = sync_engine::cas_blob_ids_for_bytes(&manifest.sync_state.channel, bytes)?;
        manifest
            .sync_state
            .file_cas_blobs
            .insert(*file_id, cas_blobs);
        manifest.sync_state.pending_file_manifests.remove(file_id);
        remove_random_chaff(&transaction, &mut next_index.chaff_entries, 2)?;
        let existing_chaff = next_index.chaff_entries.len();
        insert_fresh_chaff(&transaction, keys, &mut next_index.chaff_entries, 2)?;
        churn_existing_chaff(
            &transaction,
            keys,
            &mut next_index.chaff_entries,
            existing_chaff,
            1,
        )?;
        for (block_id, envelope) in sealed.block_ids.iter().zip(&sealed.envelopes) {
            staged_blocks.insert_block(&transaction, block_id, envelope)?;
        }
        write_record_row(&transaction, keys, file_id, &record, true)?;
        next_index.apply_record_transition(*file_id, Some(&existing), Some(&record))?;
        record_shared_sync_transition(
            &mut manifest.sync_state,
            &next_index,
            *file_id,
            Some(&existing),
            Some(&record),
        );
        for block_id in previous_ids {
            staged_blocks.delete_block(&transaction, &block_id)?;
        }
        let committed_blocks = staged_blocks.rebalance_and_seal(&transaction, keys)?;
        let stamp = commit_transaction_manifest_stamped(
            &transaction,
            &self.dek,
            (&header, &slots),
            &mut manifest,
            &next_index,
            (&[*file_id], &[*file_id]),
        )?;
        let tx_dv = commit_tx_with_dv(transaction, &self.db_path)?;
        *self.clock.borrow_mut() = personal_clock;
        *self.folder_clocks.borrow_mut() = folder_clocks;
        self.finish_local_mutation_with_manifest(next_index, stamp, manifest, tx_dv)?;
        self.install_committed_blocks_cache(committed_blocks, tx_dv);
        self.flush_deferred_wal_checkpoint();
        Ok(record.revision)
    }

    /// Permanently deletes a `RecordKind::File` record by replacing its `vault_items` row in-place
    /// with a scrubbed `RecordKind::Tombstone`, deleting its `vault_blocks` chunks and inserting an
    /// equal number of fresh `64 KiB` decoy blocks plus chaff churn, updating `BlocksManifest` and
    /// `SlotsManifest`, and immediately flushing `PRAGMA wal_checkpoint(TRUNCATE)`.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `file_id` - Primary-key UUID of the `RecordKind::File` record to delete.
    ///
    /// # Returns
    /// `Ok(())` once the file is tombstoned, its blocks are scrubbed, and WAL is truncated, or
    /// [`VaultError::FileNotFound`] if `file_id` does not resolve to a file record.
    pub fn delete_file(&mut self, file_id: &Uuid) -> Result<(), VaultError> {
        self.ensure_blocks_verified_if_needed()?;
        let now_unix = current_unix_time()?;
        let mutation_probe = self.take_mutation_cache_probe();
        let keys = VaultKeyRing {
            dek: &self.dek,
            subkeys: &self.subkeys,
        };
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
        observe_clocks_from_index(&mut personal_clock, &mut folder_clocks, &next_index);
        let existing = read_record_optional(&transaction, keys.record(), file_id)?
            .ok_or(VaultError::FileNotFound(*file_id))?;
        if existing.kind == RecordKind::Chaff {
            return Err(VaultError::AuthenticationFailed);
        }
        if existing.kind != RecordKind::File {
            return Err(VaultError::FileNotFound(*file_id));
        }
        let tick =
            next_hlc_tick_from_clocks(&mut personal_clock, &mut folder_clocks, existing.folder_id)?;
        let mut tombstone = existing.scrubbed_tombstone(tick);
        tombstone.revision = existing
            .revision
            .checked_add(1)
            .ok_or(VaultError::Crypto("file revision overflow"))?;
        tombstone.updated_at_unix = now_unix.max(existing.updated_at_unix);
        let old_ids = existing
            .file
            .as_ref()
            .and_then(|meta| meta.local_storage.as_ref())
            .map(|storage| decode_file_block_ids(&storage.block_ids_base64))
            .transpose()?
            .unwrap_or_default();
        let mut staged_blocks = StagedBlockPool::load(&transaction, &self.dek, prior_blocks)?;
        manifest.sync_state.file_cas_blobs.remove(file_id);
        manifest.sync_state.pending_file_manifests.remove(file_id);
        remove_random_chaff(&transaction, &mut next_index.chaff_entries, 2)?;
        let existing_chaff = next_index.chaff_entries.len();
        insert_fresh_chaff(&transaction, keys, &mut next_index.chaff_entries, 2)?;
        write_record_row(&transaction, keys, file_id, &tombstone, true)?;
        next_index.apply_record_transition(*file_id, Some(&existing), Some(&tombstone))?;
        record_shared_sync_transition(
            &mut manifest.sync_state,
            &next_index,
            *file_id,
            Some(&existing),
            Some(&tombstone),
        );
        churn_existing_chaff(
            &transaction,
            keys,
            &mut next_index.chaff_entries,
            existing_chaff,
            1,
        )?;
        let old_count = old_ids.len();
        for block_id in old_ids {
            staged_blocks.delete_block(&transaction, &block_id)?;
        }
        staged_blocks.insert_fresh_chaff_blocks(
            &transaction,
            &self.subkeys.attachment_key,
            old_count,
        )?;
        staged_blocks.churn_one_chaff_and_seal_with_check(&transaction, keys)?;
        let committed_blocks = staged_blocks.seal_manifest(&transaction, &self.dek)?;
        let stamp = commit_transaction_manifest_stamped(
            &transaction,
            &self.dek,
            (&header, &slots),
            &mut manifest,
            &next_index,
            (&[*file_id], &[*file_id]),
        )?;
        let tx_dv = commit_tx_with_dv(transaction, &self.db_path)?;
        *self.clock.borrow_mut() = personal_clock;
        *self.folder_clocks.borrow_mut() = folder_clocks;
        self.finish_local_mutation_with_manifest(next_index, stamp, manifest, tx_dv)?;
        self.install_committed_blocks_cache(committed_blocks, tx_dv);
        self.flush_deferred_wal_checkpoint();
        Ok(())
    }

    /// Assigns fresh random UUIDs to a batch of `(VaultRecord, attachments)` entries and imports
    /// all items and their attached files atomically in a single SQLite transaction.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `entries` - Slice of `(VaultRecord, Vec<(filename, bytes)>)` entries to import.
    ///
    /// # Returns
    /// Tuple `(item_ids, file_ids)` listing every imported item and attachment UUID in order, or
    /// [`VaultError`] if validation, UUID generation, or SQLite commit fails.
    pub fn import_entries_with_attachments(
        &mut self,
        entries: &[EntryWithAttachments],
    ) -> Result<(Vec<Uuid>, Vec<Uuid>), VaultError> {
        let mut prepared = Vec::with_capacity(entries.len());
        for (record, attachments) in entries {
            prepared.push((generate_uuid()?, record.clone(), attachments.clone()));
        }
        self.import_prepared_entries(&prepared)
    }

    /// Atomically imports pre-identified `(item_id, record, attachments)` entries without creating
    /// new personal folders, delegating to [`Self::import_prepared_entries_with_folders`].
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `entries` - Slice of `(Uuid, VaultRecord, attachments)` entries with caller-supplied item UUIDs.
    ///
    /// # Returns
    /// Tuple `(item_ids, file_ids)` of committed item and attachment UUIDs, or [`VaultError`] on
    /// UUID collision, validation error, or SQLite failure.
    pub fn import_prepared_entries(
        &mut self,
        entries: &[PreparedImportEntry],
    ) -> Result<(Vec<Uuid>, Vec<Uuid>), VaultError> {
        let (_, item_ids, file_ids) = self.import_prepared_entries_with_folders(&[], entries)?;
        Ok((item_ids, file_ids))
    }

    /// Atomically imports personal folders, `RecordKind::Real` items, and their file attachments
    /// inside a single `BEGIN IMMEDIATE` transaction—pre-checking UUID collisions and case-folded
    /// folder names, sealing `64 KiB` attachment chunks, and re-quantizing both `vault_items` and
    /// `vault_blocks` chaff pools in one pass.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `folders` - Slice of `(folder_id, name)` personal folders to create prior to item insertion.
    /// * `entries` - Slice of `(item_id, record, attachments)` items and raw file attachments to import.
    ///
    /// # Returns
    /// [`ImportedBatchIds`] tuple `(folder_ids, item_ids, file_ids)` of all committed UUIDs, or
    /// [`VaultError`] if any record, attachment, or collision check fails (rolling back the entire batch).
    pub fn import_prepared_entries_with_folders(
        &mut self,
        folders: &[(Uuid, String)],
        entries: &[PreparedImportEntry],
    ) -> Result<ImportedBatchIds, VaultError> {
        self.import_prepared_entries_with_folders_and_summaries(folders, entries)
            .map(|(ids, _)| ids)
    }

    /// Atomically imports personal folders, items, and encrypted file attachments in one SQLite
    /// transaction while projecting `Vec<ItemSummary>` directly in memory with zero extra post-commit
    /// row decryptions.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `folders` - Slice of `(folder_id, name)` Personal Folders to create atomically before items.
    /// * `entries` - Slice of `(item_id, VaultRecord, attachments)` tuples validated by the caller.
    ///
    /// # Returns
    /// Tuple `((folder_ids, item_ids, file_ids), summaries)` of all committed UUIDs and projected
    /// [`ItemSummary`] rows, or [`VaultError`] if any check fails (rolling back the entire batch).
    pub fn import_prepared_entries_with_folders_and_summaries(
        &mut self,
        folders: &[(Uuid, String)],
        entries: &[PreparedImportEntry],
    ) -> Result<(ImportedBatchIds, Vec<ItemSummary>), VaultError> {
        self.ensure_pool_verified()?;
        let existing_folders = self.list_personal_folders()?;
        let existing_personal_folder_ids = existing_folders
            .iter()
            .map(|folder| folder.folder_id)
            .collect::<std::collections::BTreeSet<_>>();
        let mut unique_ids = std::collections::BTreeSet::new();
        let mut planned_folder_ids = std::collections::BTreeSet::new();
        let mut seen_folder_names = existing_folders
            .iter()
            .map(|folder| folder.name.to_ascii_lowercase())
            .collect::<std::collections::BTreeSet<_>>();
        {
            let pre_rt = self.runtime_index.borrow();
            let mut exists_stmt = self
                .conn
                .prepare_cached("SELECT EXISTS(SELECT 1 FROM vault_items WHERE id = ?1)")?;
            for (folder_id, name) in folders {
                validate_personal_folder_name(name)?;
                let row_key = canonical_record_row_id(folder_id);
                let collision = exists_stmt
                    .query_row(params![row_key.as_ref()], |row| row.get::<_, bool>(0))?;
                if !unique_ids.insert(*folder_id)
                    || is_reserved_system_record_id(folder_id)
                    || collision
                    || pre_rt
                        .unresolved_personal_folder_members
                        .contains_key(folder_id)
                    || pre_rt.files_by_parent.contains_key(folder_id)
                {
                    return Err(VaultError::Crypto("imported folder UUID collision"));
                }
                if !seen_folder_names.insert(name.to_ascii_lowercase()) {
                    return Err(VaultError::Crypto("personal folder name already exists"));
                }
                planned_folder_ids.insert(*folder_id);
            }
            for (item_id, record, attachments) in entries {
                let row_key = canonical_record_row_id(item_id);
                let collision = exists_stmt
                    .query_row(params![row_key.as_ref()], |row| row.get::<_, bool>(0))?;
                if !unique_ids.insert(*item_id)
                    || is_reserved_system_record_id(item_id)
                    || collision
                    || pre_rt
                        .unresolved_personal_folder_members
                        .contains_key(item_id)
                    || pre_rt.files_by_parent.contains_key(item_id)
                {
                    return Err(VaultError::Crypto("imported item UUID collision"));
                }
                if record.kind != RecordKind::Real || attachments.len() > MAX_ATTACHMENTS_PER_ITEM {
                    return Err(VaultError::Serialization);
                }
                record.validate_real_payload()?;
                self.validate_folder_id(record.folder_id)?;
                if let Some(personal_folder_id) = record.personal_folder_id
                    && !planned_folder_ids.contains(&personal_folder_id)
                    && !existing_personal_folder_ids.contains(&personal_folder_id)
                {
                    self.personal_folder_record(&personal_folder_id)?;
                }
            }
        }
        let incoming_files: usize = entries
            .iter()
            .map(|(_, _, attachments)| attachments.len())
            .sum();
        let mut staged_clock = self.clock.borrow().clone();
        let mut staged_folder_clocks = self.folder_clocks.borrow().clone();
        let now_unix = current_unix_time()?;
        let mut prepared_folders = Vec::with_capacity(folders.len());
        for (folder_id, name) in folders {
            let tick =
                next_hlc_tick_from_clocks(&mut staged_clock, &mut staged_folder_clocks, None)?;
            let folder_record = VaultRecord {
                kind: RecordKind::PersonalFolder,
                revision: 1,
                title: name.clone(),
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
                guardian_pass: None,
                passkey: None,
            };
            validate_wire_record(folder_id, &folder_record)
                .map_err(|_| VaultError::Crypto("invalid imported folder record"))?;
            prepared_folders.push((*folder_id, folder_record));
        }
        let mut prepared_entries = Vec::with_capacity(entries.len());
        let mut projected_summaries = Vec::with_capacity(entries.len());
        let mut prepared_files = Vec::new();
        for (item_id, record, attachments) in entries {
            let item_id = *item_id;
            let mut item = record.clone();
            item.revision = 1;
            item.hlc = next_hlc_tick_from_clocks(
                &mut staged_clock,
                &mut staged_folder_clocks,
                record.folder_id,
            )?;
            item.clocks = None;
            validate_wire_record(&item_id, &item)
                .map_err(|_| VaultError::Crypto("invalid imported item record"))?;
            let attached_bytes: u64 = attachments.iter().fold(0u64, |acc, (_, bytes)| {
                acc.saturating_add(bytes.len() as u64)
            });
            let attached_count = if item.trashed_at_unix.is_some() {
                0
            } else {
                attachments.len()
            };
            projected_summaries.push(build_item_summary(
                item_id,
                &item,
                item.personal_folder_id,
                attached_count,
                attached_bytes,
            ));
            prepared_entries.push((item_id, item));
            for (filename, bytes) in attachments {
                validate_filename(filename)?;
                let file_id = generate_uuid()?;
                if !unique_ids.insert(file_id) || is_reserved_system_record_id(&file_id) {
                    return Err(VaultError::Crypto("imported file UUID collision"));
                }
                let sealed = seal_file_chunks(&self.subkeys.attachment_key, &file_id, bytes)?;
                let block_ids = sealed.block_ids;
                let envelopes = sealed.envelopes;
                let sha384 = sealed.sha384;
                let tick = next_hlc_tick_from_clocks(
                    &mut staged_clock,
                    &mut staged_folder_clocks,
                    record.folder_id,
                )?;
                let file = VaultRecord {
                    kind: RecordKind::File,
                    revision: 1,
                    title: filename.clone(),
                    username: crate::files::DEFAULT_MIME_TYPE.into(),
                    password: String::new(),
                    item_type: ItemType::Login,
                    totp: None,
                    details: None,
                    custom_fields: Vec::new(),
                    password_history: Vec::new(),
                    history_cleared_hlc: HlcTimestamp::default(),
                    url: None,
                    notes: None,
                    updated_at_unix: record.updated_at_unix,
                    folder_id: record.folder_id,
                    favorite: false,
                    personal_folder_id: None,
                    tags: Vec::new(),
                    trashed_at_unix: record.trashed_at_unix,
                    require_step_up: false,
                    hlc: tick,
                    clocks: None,
                    shared_folder: None,
                    file: Some(FileMeta {
                        parent_id: Some(item_id),
                        parent_hlc: tick,
                        byte_len: u32::try_from(bytes.len())
                            .map_err(|_| VaultError::Serialization)?,
                        sha384,
                        content_hlc: tick,
                        local_storage: Some(crate::files::LocalFileStorage {
                            block_ids_base64: encode_block_ids(&block_ids),
                        }),
                    }),
                    integration_settings: None,
                    emergency_policy: None,
                    guardian_pass: None,
                    passkey: None,
                };
                validate_wire_record(&file_id, &file)
                    .map_err(|_| VaultError::Crypto("invalid imported attachment record"))?;
                prepared_files.push((file_id, file, block_ids, envelopes, bytes.as_slice()));
            }
        }
        let mutation_probe = self.take_mutation_cache_probe();
        let keys = VaultKeyRing {
            dek: &self.dek,
            subkeys: &self.subkeys,
        };
        let prior_blocks = if incoming_files > 0 {
            self.blocks_cache.borrow_mut().take()
        } else {
            None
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
        let mut staged_blocks = if incoming_files > 0 {
            Some(StagedBlockPool::load(
                &transaction,
                &self.dek,
                prior_blocks,
            )?)
        } else {
            None
        };
        let current_non_chaff = next_index.non_chaff_rows as usize;
        let current_total = next_index.total_rows()? as usize;
        let new_non_chaff = current_non_chaff
            .checked_add(prepared_folders.len())
            .and_then(|count| count.checked_add(entries.len()))
            .and_then(|count| count.checked_add(incoming_files))
            .ok_or(VaultError::Crypto("item count overflow"))?;
        let target_total = quantized_total(new_non_chaff, current_total)?;
        let target_chaff = target_total
            .checked_sub(new_non_chaff)
            .ok_or(VaultError::Crypto("item count overflow"))?;
        let mut folder_ids = Vec::with_capacity(prepared_folders.len());
        let mut item_ids = Vec::with_capacity(prepared_entries.len());
        let mut file_ids = Vec::with_capacity(prepared_files.len());
        let mut dirty_ids = Vec::with_capacity(
            prepared_folders
                .len()
                .saturating_add(entries.len())
                .saturating_add(incoming_files),
        );
        for (id, record) in prepared_folders {
            let row_key = canonical_record_row_id(&id);
            let exists_now: bool = transaction.query_row(
                "SELECT EXISTS(SELECT 1 FROM vault_items WHERE id = ?1)",
                params![row_key.as_ref()],
                |row| row.get(0),
            )?;
            if exists_now
                || next_index
                    .unresolved_personal_folder_members
                    .contains_key(&id)
                || next_index.files_by_parent.contains_key(&id)
            {
                return Err(VaultError::Crypto("imported folder UUID collision"));
            }
            write_record_row(&transaction, keys, &id, &record, false)?;
            next_index.apply_record_transition(id, None, Some(&record))?;
            record_shared_sync_transition(
                &mut manifest.sync_state,
                &next_index,
                id,
                None,
                Some(&record),
            );
            folder_ids.push(id);
            dirty_ids.push(id);
        }
        for (id, record) in prepared_entries {
            let row_key = canonical_record_row_id(&id);
            let exists_now: bool = transaction.query_row(
                "SELECT EXISTS(SELECT 1 FROM vault_items WHERE id = ?1)",
                params![row_key.as_ref()],
                |row| row.get(0),
            )?;
            if exists_now
                || next_index
                    .unresolved_personal_folder_members
                    .contains_key(&id)
                || next_index.files_by_parent.contains_key(&id)
            {
                return Err(VaultError::Crypto("imported item UUID collision"));
            }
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
            write_record_row(&transaction, keys, &id, &record, false)?;
            next_index.apply_record_transition(id, None, Some(&record))?;
            record_shared_sync_transition(
                &mut manifest.sync_state,
                &next_index,
                id,
                None,
                Some(&record),
            );
            item_ids.push(id);
            dirty_ids.push(id);
        }
        for (id, record, block_ids, envelopes, raw_bytes) in prepared_files {
            write_record_row(&transaction, keys, &id, &record, false)?;
            next_index.apply_record_transition(id, None, Some(&record))?;
            record_shared_sync_transition(
                &mut manifest.sync_state,
                &next_index,
                id,
                None,
                Some(&record),
            );
            let cas_blobs =
                sync_engine::cas_blob_ids_for_bytes(&manifest.sync_state.channel, raw_bytes)?;
            manifest.sync_state.file_cas_blobs.insert(id, cas_blobs);
            let pool = staged_blocks
                .as_mut()
                .ok_or(VaultError::AuthenticationFailed)?;
            for (block_id, envelope) in block_ids.iter().zip(&envelopes) {
                pool.insert_block(&transaction, block_id, envelope)?;
            }
            file_ids.push(id);
            dirty_ids.push(id);
        }
        adjust_chaff_count(
            &transaction,
            keys,
            &mut next_index.chaff_entries,
            target_chaff,
        )?;
        let committed_blocks = staged_blocks
            .map(|pool| pool.rebalance_and_seal(&transaction, keys))
            .transpose()?;
        let stamp = commit_transaction_manifest_stamped(
            &transaction,
            &self.dek,
            (&header, &slots),
            &mut manifest,
            &next_index,
            (&dirty_ids, &[]),
        )?;
        let tx_dv = commit_tx_with_dv(transaction, &self.db_path)?;
        *self.clock.borrow_mut() = staged_clock;
        *self.folder_clocks.borrow_mut() = staged_folder_clocks;
        self.finish_local_mutation_with_manifest(next_index, stamp, manifest, tx_dv)?;
        if let Some(committed) = committed_blocks {
            self.install_committed_blocks_cache(committed, tx_dv);
        }
        Ok(((folder_ids, item_ids, file_ids), projected_summaries))
    }

    /// Decrypts a single `vault_items` row by `file_id` and verifies its kind is `RecordKind::File`.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    /// * `file_id` - Primary-key UUID of the expected file metadata row.
    ///
    /// # Returns
    /// Decrypted `RecordKind::File` [`VaultRecord`], or [`VaultError::FileNotFound`] if absent or of another kind.
    pub(super) fn file_record(&self, file_id: &Uuid) -> Result<VaultRecord, VaultError> {
        let record = read_record_optional(&self.conn, &self.subkeys.record_key, file_id)?
            .ok_or(VaultError::FileNotFound(*file_id))?;
        if record.kind != RecordKind::File {
            return Err(VaultError::FileNotFound(*file_id));
        }
        Ok(record)
    }

    /// Validates that an optional shared-folder UUID resolves to an existing, authentic
    /// `RecordKind::SharedFolder` record.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    /// * `folder_id` - Optional shared-folder UUID to verify (`None` succeeds immediately).
    ///
    /// # Returns
    /// `Ok(())` if `folder_id` is `None` or valid, or [`VaultError::FolderNotFound`] /
    /// [`VaultError::AuthenticationFailed`] otherwise.
    pub(super) fn validate_folder_id(&self, folder_id: Option<Uuid>) -> Result<(), VaultError> {
        if let Some(folder_id) = folder_id {
            self.folder_record(&folder_id)?;
        }
        Ok(())
    }

    /// Counts files currently attached to `parent_id` in `O(|files|)` using
    /// `runtime_index.file_parents`, optionally excluding `excluding_file_id` during updates.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    /// * `parent_id` - Parent `RecordKind::Real` item UUID.
    /// * `excluding_file_id` - Optional file UUID to omit from the count when re-validating an existing file.
    ///
    /// # Returns
    /// Number (`usize`) of file records referencing `parent_id`, or [`VaultError`] if pool verification fails.
    pub(super) fn attachment_count_for(
        &self,
        parent_id: &Uuid,
        excluding_file_id: Option<Uuid>,
    ) -> Result<usize, VaultError> {
        self.ensure_pool_verified()?;
        let rt = self.runtime_index.borrow();
        let Some(children) = rt.files_by_parent.get(parent_id) else {
            return Ok(0);
        };
        let count = if let Some(excluded) = excluding_file_id
            && children.contains(&excluded)
        {
            children.len().saturating_sub(1)
        } else {
            children.len()
        };
        Ok(count)
    }

    /// Validates that an optional `parent_id` attachment link targets an active (non-trashed)
    /// `RecordKind::Real` item in the exact same `folder_id` scope without exceeding
    /// `MAX_ATTACHMENTS_PER_ITEM`.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    /// * `parent_id` - Optional parent item UUID (`None` for standalone files).
    /// * `folder_id` - Shared-folder scope of the file (`None` for personal scope), which must match the parent's `folder_id`.
    /// * `excluding_file_id` - Optional existing file UUID excluded from the per-item attachment cap check.
    /// * `enforce_count_limit` - `true` when adding or re-parenting a file so `MAX_ATTACHMENTS_PER_ITEM` is enforced.
    ///
    /// # Returns
    /// `Ok(())` when the attachment relationship is valid, or [`VaultError::ItemNotFound`] /
    /// [`VaultError::Crypto`] if the parent is missing, trashed, at capacity, or in a different folder.
    pub(super) fn validate_attachment(
        &self,
        parent_id: Option<Uuid>,
        folder_id: Option<Uuid>,
        excluding_file_id: Option<Uuid>,
        enforce_count_limit: bool,
    ) -> Result<(), VaultError> {
        let Some(parent_id) = parent_id else {
            return Ok(());
        };
        let parent = read_record_optional(&self.conn, &self.subkeys.record_key, &parent_id)?
            .ok_or(VaultError::ItemNotFound(parent_id))?;
        if parent.kind != RecordKind::Real {
            return Err(VaultError::ItemNotFound(parent_id));
        }
        if parent.trashed_at_unix.is_some() {
            return Err(VaultError::Crypto("restore item from Trash before editing"));
        }
        if enforce_count_limit
            && self.attachment_count_for(&parent_id, excluding_file_id)? >= MAX_ATTACHMENTS_PER_ITEM
        {
            return Err(VaultError::Crypto("maximum attachment count reached"));
        }
        if folder_id != parent.folder_id {
            return Err(VaultError::Crypto(
                "attached file folder must match parent item folder",
            ));
        }
        Ok(())
    }
}

/// Inserts a single `64 KiB` encrypted file chunk or decoy chaff block (`24`-byte nonce +
/// `65,552`-byte ciphertext) into `vault_blocks`.
///
/// # Arguments
/// * `conn` - Active SQLite transaction connection.
/// * `id` - Primary-key `block_id` UUID.
/// * `envelope` - Sealed `64 KiB` `XChaChaEnvelope` bound to `id`.
///
/// # Returns
/// `Ok(())` when `1` row is inserted, or [`VaultError::AuthenticationFailed`] / [`VaultError::Storage`] otherwise.
pub(super) fn insert_block_row(
    conn: &Connection,
    id: &Uuid,
    envelope: &XChaChaEnvelope,
) -> Result<(), VaultError> {
    let changed = conn.execute(
        "INSERT INTO vault_blocks (block_id, nonce, ciphertext) VALUES (?1, ?2, ?3)",
        params![
            id.to_string(),
            envelope.nonce.as_slice(),
            envelope.ciphertext
        ],
    )?;
    if changed != 1 {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(())
}

/// Overwrites an existing `vault_blocks` decoy row in place with a fresh 24-byte `XNonce` and
/// re-encrypted `64 KiB` chaff ciphertext during block-pool churn.
///
/// # Arguments
/// * `conn` - Active SQLite transaction connection.
/// * `id` - Existing `block_id` UUID in `vault_blocks`.
/// * `envelope` - Freshly sealed `64 KiB` chaff `XChaChaEnvelope`.
///
/// # Returns
/// `Ok(())` when `1` row is updated, or `Err(VaultError::AuthenticationFailed)` if `id` is missing.
pub(super) fn update_block_row(
    conn: &Connection,
    id: &Uuid,
    envelope: &XChaChaEnvelope,
) -> Result<(), VaultError> {
    let changed = conn.execute(
        "UPDATE vault_blocks SET nonce = ?2, ciphertext = ?3 WHERE block_id = ?1",
        params![
            id.to_string(),
            envelope.nonce.as_slice(),
            envelope.ciphertext
        ],
    )?;
    if changed != 1 {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(())
}

/// Deletes a single `vault_blocks` row by `block_id` under `PRAGMA secure_delete = ON`, requiring
/// exactly `1` row to be removed.
///
/// # Arguments
/// * `conn` - Active SQLite transaction connection.
/// * `id` - Primary-key `block_id` UUID to delete.
///
/// # Returns
/// `Ok(())` when `1` block row is deleted, or `Err(VaultError::AuthenticationFailed)` if `id` was absent.
pub(super) fn delete_block_row(conn: &Connection, id: &Uuid) -> Result<(), VaultError> {
    let deleted = conn.execute(
        "DELETE FROM vault_blocks WHERE block_id = ?1",
        params![id.to_string()],
    )?;
    if deleted != 1 {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(())
}

/// Batch size (`256` rows = `16 MiB` bounded RAM) streamed when computing parallel `vault_blocks` `BLAKE3` row tags.
pub(super) const BLOCKS_HASH_BATCH_ROWS: usize = 256;

/// Sorted map of `vault_blocks` UUIDs to their 32-byte `BLAKE3` per-row commitments.
pub(super) type BlockRowTagMap = std::collections::BTreeMap<Uuid, [u8; 32]>;
/// Verified `BlocksManifest`, decoded chaff UUID list, and per-row `BLAKE3` tag map.
pub(super) type VerifiedBlocksManifestWithTags = (BlocksManifest, Vec<Uuid>, BlockRowTagMap);

/// Streams `vault_blocks ORDER BY block_id ASC` in `256`-row batches, computes per-row 32-byte
/// `BLAKE3` tags across multi-core scoped worker threads, enforces `16`-block bucket quantization
/// within `BLOCK_BUCKET_QUANTUM..=MAX_VAULT_BLOCKS`, and folds the sorted 48-byte table commitment.
///
/// # Arguments
/// * `conn` - Open SQLite connection or active transaction.
///
/// # Returns
/// Tuple `([u8; 48], BlockRowTagMap)` holding the `BLAKE3` table commitment and per-row
/// tag map, or [`VaultError::AuthenticationFailed`] on malformed dimensions, duplicates, or quantization tampering.
pub(super) fn stream_blocks_row_tags(
    conn: &Connection,
) -> Result<([u8; 48], BlockRowTagMap), VaultError> {
    type RawBlockRow = (Uuid, [u8; XCHACHA_NONCE_BYTES], Vec<u8>);

    let hash_batch = |batch: &[RawBlockRow]| -> Result<Vec<(Uuid, [u8; 32])>, VaultError> {
        let workers = if batch.len() >= 16 {
            std::thread::available_parallelism()
                .map(usize::from)
                .unwrap_or(1)
                .clamp(1, PARALLEL_SCAN_MAX_WORKERS)
        } else {
            1
        };
        if workers <= 1 {
            let mut out = Vec::with_capacity(batch.len());
            for (id, nonce, ciphertext) in batch {
                out.push((*id, compute_block_row_tag(id, nonce, ciphertext)?));
            }
            return Ok(out);
        }
        let chunk_len = batch.len().div_ceil(workers).max(1);
        std::thread::scope(|scope| -> Result<Vec<(Uuid, [u8; 32])>, VaultError> {
            let mut handles = Vec::with_capacity(workers);
            for part in batch.chunks(chunk_len) {
                handles.push(
                    scope.spawn(move || -> Result<Vec<(Uuid, [u8; 32])>, VaultError> {
                        let mut out = Vec::with_capacity(part.len());
                        for (id, nonce, ciphertext) in part {
                            out.push((*id, compute_block_row_tag(id, nonce, ciphertext)?));
                        }
                        Ok(out)
                    }),
                );
            }
            let mut combined = Vec::with_capacity(batch.len());
            for handle in handles {
                let chunk = handle
                    .join()
                    .map_err(|_| VaultError::AuthenticationFailed)??;
                combined.extend(chunk);
            }
            Ok(combined)
        })
    };

    let mut statement =
        conn.prepare("SELECT block_id, nonce, ciphertext FROM vault_blocks ORDER BY block_id ASC")?;
    let mut rows = statement.query([])?;
    let mut row_tags = std::collections::BTreeMap::new();
    let mut batch: Vec<RawBlockRow> = Vec::with_capacity(BLOCKS_HASH_BATCH_ROWS);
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
        if nonce_slice.len() != XCHACHA_NONCE_BYTES
            || ciphertext_slice.len() != FILE_BLOCK_CIPHERTEXT_BYTES
        {
            return Err(VaultError::AuthenticationFailed);
        }
        let id = parse_canonical_uuid(raw_id)?;
        let nonce = bytes_to_array::<XCHACHA_NONCE_BYTES>(nonce_slice)?;
        batch.push((id, nonce, ciphertext_slice.to_vec()));
        if batch.len() >= BLOCKS_HASH_BATCH_ROWS {
            crate::failpoints::record_db_block_reads(conn.path(), batch.len());
            for (bid, tag) in hash_batch(&batch)? {
                if row_tags.insert(bid, tag).is_some() {
                    return Err(VaultError::AuthenticationFailed);
                }
            }
            batch.clear();
        }
    }
    if !batch.is_empty() {
        crate::failpoints::record_db_block_reads(conn.path(), batch.len());
        for (bid, tag) in hash_batch(&batch)? {
            if row_tags.insert(bid, tag).is_some() {
                return Err(VaultError::AuthenticationFailed);
            }
        }
        batch.clear();
    }
    let commitment = compute_blocks_table_commitment(&row_tags)?;
    Ok((commitment, row_tags))
}

/// Streams `vault_blocks`, unwraps `header.blocks_manifest` under `dek` bound to both
/// `identity_commitment` and the 48-byte `BLAKE3` table commitment, verifies `total_blocks`,
/// `MIN_BLOCK_CHAFF_RESERVE` (`>= 4`), and chaff ID membership, and returns the decoded chaff IDs
/// alongside the verified per-row `BLAKE3` tag map.
///
/// # Arguments
/// * `conn` - Open SQLite connection or active transaction.
/// * `dek` - Page-locked 256-bit vault Data Encryption Key.
/// * `header` - Parsed `vault_header` row containing `blocks_manifest`.
///
/// # Returns
/// Tuple `(BlocksManifest, Vec<Uuid>, BTreeMap<Uuid, [u8; 32]>)`, or
/// `Err(VaultError::AuthenticationFailed)` if any block row or manifest field was tampered.
pub(super) fn verify_blocks_manifest_with_tags(
    conn: &Connection,
    dek: &LockedKey,
    header: &Header,
) -> Result<VerifiedBlocksManifestWithTags, VaultError> {
    let (hash, row_tags) = stream_blocks_row_tags(conn)?;
    let total = row_tags.len();
    let manifest = unwrap_blocks_manifest(
        dek,
        &header.blocks_manifest,
        &header.identity_commitment(),
        &hash,
    )?;
    let chaff_ids = decode_manifest_block_ids(&manifest.chaff_ids_base64)?;
    let unique: std::collections::BTreeSet<Uuid> = chaff_ids.iter().copied().collect();
    if manifest.version != FORMAT_VERSION
        || manifest.total_blocks as usize != total
        || chaff_ids.len() < MIN_BLOCK_CHAFF_RESERVE
        || unique.len() != chaff_ids.len()
        || !chaff_ids.iter().all(|id| row_tags.contains_key(id))
    {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok((manifest, chaff_ids, row_tags))
}

/// Sealed post-transaction `BlocksManifest` metadata and updated per-row `BLAKE3` tags ready to be
/// installed into [`Vault::blocks_cache`] after `commit_tx`.
pub(super) struct CommittedBlocksCache {
    pub(super) blocks_manifest_salt: [u8; 32],
    pub(super) blocks_manifest_nonce: [u8; 12],
    pub(super) chaff_ids: Vec<Uuid>,
    pub(super) row_tags: std::collections::BTreeMap<Uuid, [u8; 32]>,
}

impl Drop for CommittedBlocksCache {
    /// Zeroizes any remaining 32-byte `BLAKE3` block row tags if [`CommittedBlocksCache`] is
    /// dropped before installation.
    ///
    /// # Arguments
    /// * `self` - [`CommittedBlocksCache`] being dropped.
    ///
    /// # Returns
    /// `()` after scrubbing every tag entry.
    fn drop(&mut self) {
        for tag in self.row_tags.values_mut() {
            tag.zeroize();
        }
        self.row_tags.clear();
        self.chaff_ids.clear();
    }
}

/// Transaction-scoped incremental `vault_blocks` mutation tracker updating per-row `BLAKE3` tags
/// in `O(blocks_touched)` without re-reading unmodified `64 KiB` block ciphertexts from SQLite.
pub(super) struct StagedBlockPool {
    pub(super) identity_commitment: [u8; 48],
    pub(super) blocks_manifest_salt: [u8; 32],
    pub(super) blocks_manifest_nonce: [u8; 12],
    pub(super) chaff_ids: Vec<Uuid>,
    pub(super) previous_block_total: usize,
    pub(super) row_tags: std::collections::BTreeMap<Uuid, [u8; 32]>,
}

impl Drop for StagedBlockPool {
    /// Zeroizes any remaining staged 32-byte `BLAKE3` block row tags when a transaction rolls back
    /// or finishes.
    ///
    /// # Arguments
    /// * `self` - [`StagedBlockPool`] being dropped.
    ///
    /// # Returns
    /// `()` after scrubbing every tag entry.
    fn drop(&mut self) {
        for tag in self.row_tags.values_mut() {
            tag.zeroize();
        }
        self.row_tags.clear();
        self.chaff_ids.clear();
    }
}

impl StagedBlockPool {
    /// Initializes a [`StagedBlockPool`] inside `conn`, reusing `prior_cache` in `0` `vault_blocks`
    /// reads whenever `PRAGMA data_version` and `vault_header.blocks_manifest` `(salt, nonce)` match,
    /// or streaming and authenticating `vault_blocks` on cold/external-write cache misses.
    ///
    /// # Arguments
    /// * `conn` - Active `BEGIN IMMEDIATE` SQLite transaction connection.
    /// * `dek` - Page-locked 256-bit vault Data Encryption Key.
    /// * `prior_cache` - Previously verified [`CachedBlocksState`] extracted from `Vault`.
    ///
    /// # Returns
    /// Authenticated [`StagedBlockPool`], or `Err(VaultError::AuthenticationFailed)` on tampering.
    pub(super) fn load(
        conn: &Connection,
        dek: &LockedKey,
        prior_cache: Option<CachedBlocksState>,
    ) -> Result<Self, VaultError> {
        let tx_dv = sqlite_data_version(conn)?;
        if let Some(mut cached) = prior_cache
            && cached.data_version == tx_dv
        {
            let stamps = read_header_manifest_stamps(conn)?;
            let stamp_commitment = stamps.identity_commitment();
            if bool::from(stamp_commitment.ct_eq(&cached.identity_commitment))
                && cached.blocks_manifest_salt == stamps.blocks_manifest_salt
                && cached.blocks_manifest_nonce == stamps.blocks_manifest_nonce
            {
                let total = cached.row_tags.len();
                if (BLOCK_BUCKET_QUANTUM..=MAX_VAULT_BLOCKS).contains(&total)
                    && total.is_multiple_of(BLOCK_BUCKET_QUANTUM)
                    && cached.chaff_ids.len() >= MIN_BLOCK_CHAFF_RESERVE
                {
                    let chaff_ids = std::mem::take(&mut cached.chaff_ids);
                    let row_tags = std::mem::take(&mut cached.row_tags);
                    return Ok(Self {
                        identity_commitment: stamp_commitment,
                        blocks_manifest_salt: stamps.blocks_manifest_salt,
                        blocks_manifest_nonce: stamps.blocks_manifest_nonce,
                        chaff_ids,
                        previous_block_total: total,
                        row_tags,
                    });
                }
            }
        }
        let header = read_header(conn)?;
        let (_, chaff_ids, row_tags) = verify_blocks_manifest_with_tags(conn, dek, &header)?;
        let previous_block_total = row_tags.len();
        Ok(Self {
            identity_commitment: header.identity_commitment(),
            blocks_manifest_salt: header.blocks_manifest.salt,
            blocks_manifest_nonce: header.blocks_manifest.nonce,
            chaff_ids,
            previous_block_total,
            row_tags,
        })
    }

    /// Inserts a `64 KiB` encrypted block row into `vault_blocks` and records its 32-byte `BLAKE3`
    /// row tag in `self.row_tags`.
    ///
    /// # Arguments
    /// * `conn` - Active SQLite transaction connection.
    /// * `id` - Primary-key `block_id` UUID (must not already exist in `self.row_tags`).
    /// * `envelope` - Sealed `64 KiB` `XChaChaEnvelope` bound to `id`.
    ///
    /// # Returns
    /// `Ok(())` once inserted in SQLite and `self.row_tags`, or [`VaultError`] on collision/failure.
    pub(super) fn insert_block(
        &mut self,
        conn: &Connection,
        id: &Uuid,
        envelope: &XChaChaEnvelope,
    ) -> Result<(), VaultError> {
        let tag = compute_block_row_tag(id, &envelope.nonce, &envelope.ciphertext)?;
        insert_block_row(conn, id, envelope)?;
        if self.row_tags.insert(*id, tag).is_some() {
            return Err(VaultError::AuthenticationFailed);
        }
        Ok(())
    }

    /// Updates an existing `vault_blocks` decoy row in place and refreshes its 32-byte `BLAKE3` tag.
    ///
    /// # Arguments
    /// * `conn` - Active SQLite transaction connection.
    /// * `id` - Existing `block_id` UUID in `vault_blocks`.
    /// * `envelope` - Freshly sealed `64 KiB` chaff `XChaChaEnvelope`.
    ///
    /// # Returns
    /// `Ok(())` once updated in SQLite and `self.row_tags`, or `Err(VaultError::AuthenticationFailed)`.
    pub(super) fn update_block(
        &mut self,
        conn: &Connection,
        id: &Uuid,
        envelope: &XChaChaEnvelope,
    ) -> Result<(), VaultError> {
        let tag = compute_block_row_tag(id, &envelope.nonce, &envelope.ciphertext)?;
        update_block_row(conn, id, envelope)?;
        let Some(slot) = self.row_tags.get_mut(id) else {
            return Err(VaultError::AuthenticationFailed);
        };
        *slot = tag;
        Ok(())
    }

    /// Deletes a `vault_blocks` row by `id` and removes its entry from `self.row_tags`.
    ///
    /// # Arguments
    /// * `conn` - Active SQLite transaction connection.
    /// * `id` - Existing `block_id` UUID to remove.
    ///
    /// # Returns
    /// `Ok(())` once removed from SQLite and `self.row_tags`, or `Err(VaultError::AuthenticationFailed)`.
    pub(super) fn delete_block(&mut self, conn: &Connection, id: &Uuid) -> Result<(), VaultError> {
        delete_block_row(conn, id)?;
        if self.row_tags.remove(id).is_none() {
            return Err(VaultError::AuthenticationFailed);
        }
        Ok(())
    }

    /// Mints and inserts `count` fresh `64 KiB` decoy chaff blocks into `vault_blocks`, recording
    /// both their `chaff_ids` and their `BLAKE3` row tags in memory.
    ///
    /// # Arguments
    /// * `conn` - Active SQLite transaction connection.
    /// * `attachment_key` - Page-locked `coyote.file.v2\0` `XChaCha20-Poly1305` subkey.
    /// * `count` - Number of fresh `64 KiB` decoy blocks to insert.
    ///
    /// # Returns
    /// `Ok(())` once all `count` decoys are inserted, or [`VaultError`] on RNG, AEAD, or SQLite failure.
    pub(super) fn insert_fresh_chaff_blocks(
        &mut self,
        conn: &Connection,
        attachment_key: &LockedKey,
        count: usize,
    ) -> Result<(), VaultError> {
        for _ in 0..count {
            let id = generate_uuid()?;
            let envelope = seal_chaff_block(attachment_key, &id)?;
            self.insert_block(conn, &id, &envelope)?;
            self.chaff_ids.push(id);
        }
        Ok(())
    }

    /// Re-encrypts one randomly chosen decoy chaff block in place with a fresh 24-byte `XNonce`.
    ///
    /// # Arguments
    /// * `conn` - Active SQLite transaction connection.
    /// * `keys` - Borrowed `VaultKeyRing` providing `attachment_key`.
    ///
    /// # Returns
    /// `Ok(())` after churning one decoy block (or no-op if `chaff_ids` is empty).
    pub(super) fn churn_one_chaff_and_seal_with_check(
        &mut self,
        conn: &Connection,
        keys: VaultKeyRing<'_>,
    ) -> Result<(), VaultError> {
        if !self.chaff_ids.is_empty() {
            let index = pick_random_index(self.chaff_ids.len())?;
            let block_id = self
                .chaff_ids
                .get(index)
                .copied()
                .ok_or(VaultError::AuthenticationFailed)?;
            let envelope = seal_chaff_block(keys.attachment(), &block_id)?;
            self.update_block(conn, &block_id, &envelope)?;
        }
        Ok(())
    }

    /// Computes the 48-byte `BLAKE3` table commitment from `self.row_tags` in memory, seals an
    /// updated [`BlocksManifest`] into `vault_header`, and returns the [`CommittedBlocksCache`].
    ///
    /// # Arguments
    /// * `mut self` - Finalized [`StagedBlockPool`].
    /// * `conn` - Active SQLite transaction connection.
    /// * `dek` - Page-locked 256-bit vault Data Encryption Key.
    ///
    /// # Returns
    /// [`CommittedBlocksCache`] ready to install post-commit, or [`VaultError`] on validation/SQLite error.
    pub(super) fn seal_manifest(
        mut self,
        conn: &Connection,
        dek: &LockedKey,
    ) -> Result<CommittedBlocksCache, VaultError> {
        let total = self.row_tags.len();
        let hash = compute_blocks_table_commitment(&self.row_tags)?;
        let manifest = wrap_blocks_manifest(
            dek,
            &BlocksManifest {
                version: FORMAT_VERSION,
                total_blocks: u32::try_from(total)
                    .map_err(|_| VaultError::Crypto("block count overflow"))?,
                chaff_ids_base64: encode_block_ids(&self.chaff_ids),
            },
            &self.identity_commitment,
            &hash,
        )?;
        let updated = conn.execute(
            "UPDATE vault_header SET blocks_manifest_salt = ?1, blocks_manifest_nonce = ?2, wrapped_blocks_manifest = ?3 WHERE id = 1",
            params![
                manifest.salt.as_slice(),
                manifest.nonce.as_slice(),
                manifest.ciphertext
            ],
        )?;
        if updated != 1 {
            return Err(VaultError::AuthenticationFailed);
        }
        Ok(CommittedBlocksCache {
            blocks_manifest_salt: manifest.salt,
            blocks_manifest_nonce: manifest.nonce,
            chaff_ids: std::mem::take(&mut self.chaff_ids),
            row_tags: std::mem::take(&mut self.row_tags),
        })
    }

    /// Re-quantizes `vault_blocks` to a non-decreasing multiple of `BLOCK_BUCKET_QUANTUM` (`16`)
    /// with at least `MIN_BLOCK_CHAFF_RESERVE` (`4`) decoys (`<= MAX_VAULT_BLOCKS`), churns one
    /// random decoy block in place, and seals the updated `BlocksManifest` in `O(blocks_touched)`.
    ///
    /// # Arguments
    /// * `mut self` - Active [`StagedBlockPool`] after file block inserts/deletes.
    /// * `conn` - Active SQLite transaction connection.
    /// * `keys` - Borrowed `VaultKeyRing` providing `DEK` and `attachment_key`.
    ///
    /// # Returns
    /// [`CommittedBlocksCache`] ready to install post-commit, or [`VaultError`] on capacity/SQLite error.
    pub(super) fn rebalance_and_seal(
        mut self,
        conn: &Connection,
        keys: VaultKeyRing<'_>,
    ) -> Result<CommittedBlocksCache, VaultError> {
        let total = self.row_tags.len();
        let real = total
            .checked_sub(self.chaff_ids.len())
            .ok_or(VaultError::AuthenticationFailed)?;
        let target = real
            .checked_add(MIN_BLOCK_CHAFF_RESERVE)
            .ok_or(VaultError::Crypto("block count overflow"))?
            .div_ceil(BLOCK_BUCKET_QUANTUM)
            .checked_mul(BLOCK_BUCKET_QUANTUM)
            .ok_or(VaultError::Crypto("block count overflow"))?
            .max(self.previous_block_total);
        if target > MAX_VAULT_BLOCKS {
            return Err(VaultError::Crypto("vault file storage capacity reached"));
        }
        let target_chaff = target
            .checked_sub(real)
            .ok_or(VaultError::Crypto("block count overflow"))?;
        if self.chaff_ids.len() > target_chaff {
            for _ in 0..self.chaff_ids.len() - target_chaff {
                let index = pick_random_index(self.chaff_ids.len())?;
                let id = self.chaff_ids.swap_remove(index);
                self.delete_block(conn, &id)?;
            }
        }
        if self.chaff_ids.len() < target_chaff {
            let count = target_chaff - self.chaff_ids.len();
            self.insert_fresh_chaff_blocks(conn, keys.attachment(), count)?;
        }
        self.churn_one_chaff_and_seal_with_check(conn, keys)?;
        self.seal_manifest(conn, keys.dek)
    }

    /// Converts an untouched [`StagedBlockPool`] back into a [`CommittedBlocksCache`] when a sync
    /// merge transaction inspected `may_mutate_blocks` without modifying any `vault_blocks` rows.
    ///
    /// # Arguments
    /// * `mut self` - Unmodified [`StagedBlockPool`].
    ///
    /// # Returns
    /// [`CommittedBlocksCache`] preserving the existing `blocks_manifest` salt, nonce, and row tags.
    pub(super) fn into_unchanged_cache(mut self) -> CommittedBlocksCache {
        CommittedBlocksCache {
            blocks_manifest_salt: self.blocks_manifest_salt,
            blocks_manifest_nonce: self.blocks_manifest_nonce,
            chaff_ids: std::mem::take(&mut self.chaff_ids),
            row_tags: std::mem::take(&mut self.row_tags),
        }
    }
}

/// Fetches a file's ordered `64 KiB` `vault_blocks` rows by primary key, decrypts and unpads each
/// chunk with chunk-index-bound AAD, and verifies the whole-file `SHA-384` digest against `meta.sha384`.
///
/// # Arguments
/// * `conn` - Open SQLite connection or active transaction.
/// * `attachment_key` - Page-locked `coyote.file.v2\0` `XChaCha20-Poly1305` subkey.
/// * `file_id` - Parent file UUID bound into per-chunk AAD.
/// * `meta` - `FileMeta` supplying `byte_len`, `sha384`, and `local_storage.block_ids_base64`.
///
/// # Returns
/// Reassembled `Zeroizing<Vec<u8>>` plaintext file bytes, or [`VaultError::FileNotFound`] if
/// `local_storage` is absent, or [`VaultError::AuthenticationFailed`] if any chunk or hash fails.
pub(super) fn local_file_blocks(
    conn: &Connection,
    attachment_key: &LockedKey,
    file_id: &Uuid,
    meta: &FileMeta,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let storage = meta
        .local_storage
        .as_ref()
        .ok_or(VaultError::FileNotFound(*file_id))?;
    let ids = decode_file_block_ids(&storage.block_ids_base64)?;
    let expected = (meta.byte_len as usize)
        .max(1)
        .div_ceil(crate::files::FILE_BLOCK_SIZE);
    if ids.len() != expected {
        return Err(VaultError::AuthenticationFailed);
    }
    let mut blocks = Vec::with_capacity(ids.len());
    for id in ids {
        let row = conn
            .query_row(
                "SELECT nonce, ciphertext FROM vault_blocks WHERE block_id = ?1",
                params![id.to_string()],
                |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?)),
            )
            .optional()?
            .ok_or(VaultError::AuthenticationFailed)?;
        crate::failpoints::record_db_block_reads(conn.path(), 1);
        blocks.push((
            id,
            XChaChaEnvelope {
                nonce: bytes_to_array(&row.0)?,
                ciphertext: row.1,
            },
        ));
    }
    open_file_chunks(meta, attachment_key, file_id, &blocks)
}
