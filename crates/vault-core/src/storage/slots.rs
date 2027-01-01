// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Unlock slot lifecycle, vault initialization, pre-auth header/stamp inspection,
//! two-stage Distress cache shredding, credential rotation, and SQLite connection hardening.
//!
//! Keeps `create_vault_file` isolated as the sole sanctioned `create_new` site in `vault-core`.

use super::*;

impl Vault {
    /// Creates and initializes a brand-new `.vault` SQLite cache at `path` (mode `0600` on Unix,
    /// rejecting symlinks and existing files) with fresh `DEK`, hybrid PQC identity seed, `CYQ1`
    /// recovery seed, primary device-bound unlock slot, `64` decoy item rows, and `16` decoy file
    /// blocks inside an atomic `BEGIN IMMEDIATE` transaction, removing partial files on failure.
    ///
    /// # Arguments
    /// * `path` - Destination filesystem path for the new `.vault` SQLite database.
    /// * `enrollment` - Primary human unlock slot credentials (`Master Password + 512-bit .key`, optional YubiKey, and Argon2id `KdfParams`).
    ///
    /// # Returns
    /// Unlocked [`Vault`] handle ready for use and blind-pool Setup Capsule publication, or a
    /// [`VaultError`] if validation, file creation, cryptography, or SQLite initialization fails.
    pub fn init_with_enrollment(
        path: &Path,
        enrollment: NewSlotEnrollment<'_>,
    ) -> Result<Self, VaultError> {
        enrollment.kdf_params.validate()?;
        validate_slot_label(&enrollment.label)?;
        create_vault_file(path)?;
        let result = initialize_with_enrollment(path, &enrollment);
        if result.is_err() {
            cleanup_vault_files(path);
        }
        result
    }

    /// Unlocks an existing `.vault` SQLite cache at `path` using a Master Password and one or more
    /// `.key` Device Key files hashed into a composite 512-bit `LockedKey` factor (without YubiKey).
    ///
    /// # Arguments
    /// * `path` - Filesystem path to the existing `.vault` SQLite cache.
    /// * `master_password` - Master Password secret for Argon2id slot KEK derivation.
    /// * `keyfile_paths` - Non-empty slice of `.key` Device Key filesystem paths.
    ///
    /// # Returns
    /// Unlocked [`Vault`] session after verifying `dek_commitment`, `SlotsManifest`, and
    /// `BlocksManifest`, or `Err(VaultError::AuthenticationFailed)` on invalid credentials or tampering.
    pub fn open_with_keyfiles(
        path: &Path,
        master_password: &SecretString,
        keyfile_paths: &[&Path],
    ) -> Result<Self, VaultError> {
        let keyfile =
            derive_keyfiles_factor(keyfile_paths).map_err(|_| VaultError::AuthenticationFailed)?;
        Self::open_with_factors(
            path,
            UnlockFactors {
                master_password,
                keyfile_factor: &keyfile,
                hardware_provider: None,
                target_slot_id: None,
            },
        )
    }

    /// Unlocks an existing `.vault` SQLite cache at `path` using pre-loaded [`UnlockFactors`]
    /// (`Master Password + 512-bit .key` or biometric split-secret, plus optional YubiKey provider).
    ///
    /// # Arguments
    /// * `path` - Filesystem path to the existing `.vault` SQLite cache.
    /// * `factors` - Multi-factor authentication credentials and optional target slot filter.
    ///
    /// # Returns
    /// Unlocked [`Vault`] handle after full header, manifest, and block-pool authentication, or
    /// [`VaultError::AuthenticationFailed`] / [`VaultError::HardwareKey`] on failure.
    pub fn open_with_factors(path: &Path, factors: UnlockFactors<'_>) -> Result<Self, VaultError> {
        Self::open_authenticated(path, factors)
    }

    /// Reads `vault_header` read-only (`PRAGMA query_only = ON`) and computes its 48-byte
    /// `SHA-384` identity commitment prior to slot authentication (used to locate per-vault
    /// Distress PIN verifiers).
    ///
    /// # Arguments
    /// * `path` - Filesystem path to the local `.vault` SQLite cache (symlinks are rejected).
    ///
    /// # Returns
    /// 48-byte `[u8; 48]` `SHA-384` identity commitment, or [`VaultError::AuthenticationFailed`] /
    /// [`VaultError::Io`] if the file or header is invalid.
    pub fn inspect_preauth_identity_commitment(path: &Path) -> Result<[u8; 48], VaultError> {
        let conn = open_readonly_query_connection(path)?;
        Ok(read_header_manifest_stamps(&conn)?.identity_commitment())
    }

    /// Stage 1 Distress PIN cache shredder: overwrites all `vault_key_slots` `dek_salt`,
    /// `dek_nonce`, and `wrapped_dek` columns plus `vault_header` `slots_manifest_*` and
    /// `blocks_manifest_*` envelopes in-place with equal-length CSPRNG bytes under
    /// `BEGIN IMMEDIATE`, `PRAGMA secure_delete = ON`, and `PRAGMA wal_checkpoint(TRUNCATE)`.
    ///
    /// Immediately makes `DEK` unrecoverable from disk while preserving `identity_commitment` so
    /// subsequent Distress PIN retries can still locate `<locator_id>.bin` if an external daemon
    /// or surviving credential store has not yet been verified destroyed.
    ///
    /// # Arguments
    /// * `path` - Filesystem path to the target `.vault` SQLite cache to brick in Stage 1.
    ///
    /// # Returns
    /// `Ok(())` once slot DEKs and manifests are overwritten and WAL is truncated, or a
    /// [`VaultError`] if CSPRNG generation, SQLite execution, or WAL checkpointing fails.
    pub fn shred_slot_keys_and_manifests_at_path(path: &Path) -> Result<(), VaultError> {
        let mut conn = open_connection(path, false)?;
        let transaction = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let header_lengths = transaction.query_row(
            "SELECT length(wrapped_slots_manifest), length(wrapped_blocks_manifest)
             FROM vault_header WHERE id = 1",
            [],
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
        )?;
        let mut slots_salt = random_header_bytes(32)?;
        let mut slots_nonce = random_header_bytes(12)?;
        let mut slots = random_header_bytes_bounded(
            usize::try_from(header_lengths.0).map_err(|_| VaultError::AuthenticationFailed)?,
            MAX_SLOTS_MANIFEST_CIPHERTEXT_BYTES,
        )?;
        let mut blocks_salt = random_header_bytes(32)?;
        let mut blocks_nonce = random_header_bytes(12)?;
        let mut blocks = random_header_bytes(
            usize::try_from(header_lengths.1).map_err(|_| VaultError::AuthenticationFailed)?,
        )?;
        let changed = transaction.execute(
            "UPDATE vault_header
             SET slots_manifest_salt = ?1, slots_manifest_nonce = ?2, wrapped_slots_manifest = ?3,
                 blocks_manifest_salt = ?4, blocks_manifest_nonce = ?5, wrapped_blocks_manifest = ?6
             WHERE id = 1",
            params![
                slots_salt.as_slice(),
                slots_nonce.as_slice(),
                slots.as_slice(),
                blocks_salt.as_slice(),
                blocks_nonce.as_slice(),
                blocks.as_slice()
            ],
        )?;
        slots_salt.zeroize();
        slots_nonce.zeroize();
        slots.zeroize();
        blocks_salt.zeroize();
        blocks_nonce.zeroize();
        blocks.zeroize();
        if changed != 1 {
            return Err(VaultError::AuthenticationFailed);
        }
        shred_key_slot_deks(&transaction)?;
        commit_tx(transaction, path)?;
        checkpoint(&conn, path)
    }

    /// Stage 2 Distress PIN cache shredder: overwrites all wrapped key material, salts, and nonces
    /// in `vault_header` (including `dek_commitment` and `wrapped_identity_seed`) and
    /// `vault_key_slots` in-place with equal-length CSPRNG bytes under `BEGIN IMMEDIATE` and
    /// `PRAGMA secure_delete = ON`, followed by `PRAGMA wal_checkpoint(TRUNCATE)`.
    ///
    /// # Arguments
    /// * `path` - Filesystem path to the local `.vault` SQLite cache to finalize shredding on.
    ///
    /// # Returns
    /// `Ok(())` once all header commitments, wrapped identity bytes, manifests, and slot DEKs are
    /// overwritten and WAL is truncated, or a [`VaultError`] on I/O, RNG, or SQLite failure.
    pub fn shred_unlock_headers_at_path(path: &Path) -> Result<(), VaultError> {
        let mut conn = open_connection(path, false)?;
        let transaction = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let header_lengths = transaction.query_row(
            "SELECT length(wrapped_identity_seed), length(wrapped_slots_manifest),
                    length(wrapped_blocks_manifest)
             FROM vault_header WHERE id = 1",
            [],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            },
        )?;
        let mut dek_commit = random_header_bytes(32)?;
        let mut id_salt = random_header_bytes(32)?;
        let mut id_nonce = random_header_bytes(12)?;
        let mut identity = random_header_bytes(
            usize::try_from(header_lengths.0).map_err(|_| VaultError::AuthenticationFailed)?,
        )?;
        let mut slots_salt = random_header_bytes(32)?;
        let mut slots_nonce = random_header_bytes(12)?;
        let mut slots = random_header_bytes_bounded(
            usize::try_from(header_lengths.1).map_err(|_| VaultError::AuthenticationFailed)?,
            MAX_SLOTS_MANIFEST_CIPHERTEXT_BYTES,
        )?;
        let mut blocks_salt = random_header_bytes(32)?;
        let mut blocks_nonce = random_header_bytes(12)?;
        let mut blocks = random_header_bytes(
            usize::try_from(header_lengths.2).map_err(|_| VaultError::AuthenticationFailed)?,
        )?;
        let changed = transaction.execute(
            "UPDATE vault_header
             SET dek_commitment = ?1,
                 identity_salt = ?2, identity_nonce = ?3, wrapped_identity_seed = ?4,
                 slots_manifest_salt = ?5, slots_manifest_nonce = ?6, wrapped_slots_manifest = ?7,
                 blocks_manifest_salt = ?8, blocks_manifest_nonce = ?9, wrapped_blocks_manifest = ?10
             WHERE id = 1",
            params![
                dek_commit.as_slice(),
                id_salt.as_slice(),
                id_nonce.as_slice(),
                identity.as_slice(),
                slots_salt.as_slice(),
                slots_nonce.as_slice(),
                slots.as_slice(),
                blocks_salt.as_slice(),
                blocks_nonce.as_slice(),
                blocks.as_slice()
            ],
        )?;
        dek_commit.zeroize();
        id_salt.zeroize();
        id_nonce.zeroize();
        identity.zeroize();
        slots_salt.zeroize();
        slots_nonce.zeroize();
        slots.zeroize();
        blocks_salt.zeroize();
        blocks_nonce.zeroize();
        blocks.zeroize();
        if changed != 1 {
            return Err(VaultError::AuthenticationFailed);
        }
        shred_key_slot_deks(&transaction)?;
        commit_tx(transaction, path)?;
        checkpoint(&conn, path)
    }

    /// Inspects unauthenticated slot factor flags (`requires_keyfile`, `requires_yubikey`,
    /// `is_fido2`) across `vault_key_slots` over a read-only SQLite connection prior to unlock.
    ///
    /// # Arguments
    /// * `path` - Filesystem path to the `.vault` SQLite cache.
    ///
    /// # Returns
    /// Ordered `Vec<PreAuthSlotInfo>` for all enrolled unlock slots, or
    /// [`VaultError::AuthenticationFailed`] / [`VaultError::Io`] if the header or slot rows are malformed.
    pub fn inspect_preauth_slots(path: &Path) -> Result<Vec<PreAuthSlotInfo>, VaultError> {
        let conn = open_readonly_query_connection(path)?;
        let _header = read_header_manifest_stamps(&conn)?;
        let slots = read_slots(&conn)?;
        Ok(slots
            .into_iter()
            .map(|slot| PreAuthSlotInfo {
                slot_id: slot.slot_id,
                requires_keyfile: slot.factor_mask & FACTOR_KEYFILE != 0,
                requires_yubikey: slot.factor_mask & FACTOR_YUBIKEY != 0,
                is_fido2: matches!(
                    slot.yubikey_config,
                    Some(YubiKeyConfig::Fido2HmacSecret { .. })
                ),
            })
            .collect())
    }

    /// Reads the inline Page-1 `identity_commitment` alongside every enrolled unlock slot's
    /// `(slot_id, PreAuthSlotDekStamp)` (`1..=MAX_UNLOCK_SLOTS`, ordered by `slot_id ASC`) over a
    /// single read-only SQLite connection (`0` overflow-BLOB reads) so daemon and mobile bootstrap
    /// guards can verify cache integrity across all enrolled slots before KDF work.
    ///
    /// # Arguments
    /// * `path` - Filesystem path to the `.vault` SQLite cache.
    ///
    /// # Returns
    /// `Ok((identity_commitment, slot_stamps))` containing `1..=16` `(Uuid, PreAuthSlotDekStamp)`
    /// entries, or [`VaultError::AuthenticationFailed`] / [`VaultError::Io`] if `0` slots,
    /// `> MAX_UNLOCK_SLOTS` slots, or malformed header/slot rows are encountered.
    pub fn inspect_preauth_all_slot_dek_stamps(
        path: &Path,
    ) -> Result<PreAuthAllSlotDekStamps, VaultError> {
        let conn = open_readonly_query_connection(path)?;
        let stamps = read_header_manifest_stamps(&conn)?;
        let slots = read_slots(&conn)?;
        let slot_stamps = slots
            .into_iter()
            .map(|slot| {
                (
                    slot.slot_id,
                    (
                        slot.params.salt,
                        slot.wrapped_dek.salt,
                        slot.wrapped_dek.nonce,
                    ),
                )
            })
            .collect();
        Ok((stamps.identity_commitment(), slot_stamps))
    }

    /// Reads the inline Page-1 `identity_commitment` alongside the first enrolled unlock slot's
    /// `(slot_id, PreAuthSlotDekStamp)` over a single read-only SQLite connection (`0` overflow-BLOB
    /// reads) so daemon bootstrap guards can snapshot baseline cache integrity before KDF work.
    ///
    /// # Arguments
    /// * `path` - Filesystem path to the `.vault` SQLite cache.
    ///
    /// # Returns
    /// `Ok(Some((identity_commitment, slot_id, stamp)))` when at least one slot exists, `Ok(None)`
    /// if no slots exist, or [`VaultError`] on malformed header/slot rows.
    pub fn inspect_preauth_first_slot_dek_stamp(
        path: &Path,
    ) -> Result<Option<([u8; 48], Uuid, PreAuthSlotDekStamp)>, VaultError> {
        let (identity_commitment, slot_stamps) = Self::inspect_preauth_all_slot_dek_stamps(path)?;
        Ok(slot_stamps
            .into_iter()
            .next()
            .map(|(slot_id, stamp)| (identity_commitment, slot_id, stamp)))
    }

    /// Reads the pre-authentication `(kdf_salt, dek_salt, dek_nonce)` stamp for `slot_id` from
    /// `vault_key_slots` so out-of-lock callers can distinguish `RevokeSlot` (`None`),
    /// `RotateMasterPassword` (`kdf_salt` and `dek_salt`/`dek_nonce` rotated together), and
    /// Stage-1 Distress shredding (`dek_salt`/`dek_nonce` randomized while `kdf_salt` is unchanged).
    ///
    /// # Arguments
    /// * `path` - Filesystem path to the `.vault` SQLite cache.
    /// * `slot_id` - Target unlock slot UUID to inspect.
    ///
    /// # Returns
    /// `Ok(Some((kdf_salt, dek_salt, dek_nonce)))` if `slot_id` exists, `Ok(None)` if `slot_id` was
    /// removed, or [`VaultError`] if the database header or slot rows are malformed.
    pub fn inspect_preauth_slot_dek_stamp(
        path: &Path,
        slot_id: &Uuid,
    ) -> Result<Option<PreAuthSlotDekStamp>, VaultError> {
        let conn = open_readonly_query_connection(path)?;
        let _header = read_header_manifest_stamps(&conn)?;
        let slots = read_slots(&conn)?;
        Ok(slots
            .into_iter()
            .find(|slot| &slot.slot_id == slot_id)
            .map(|slot| {
                (
                    slot.params.salt,
                    slot.wrapped_dek.salt,
                    slot.wrapped_dek.nonce,
                )
            }))
    }

    /// Reads the `(kdf_salt, dek_salt, dek_nonce)` stamp of `slot_id` from `vault_key_slots` after
    /// cryptographically verifying `SlotsManifest` under this session's `DEK` (failing closed with
    /// [`VaultError::AuthenticationFailed`] if Stage-1 or Stage-2 Distress shredded the cache).
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    /// * `slot_id` - Enrolled unlock slot UUID to authenticate.
    ///
    /// # Returns
    /// Authenticated `(identity_commitment, PreAuthSlotDekStamp)` for `slot_id`, or [`VaultError`]
    /// if `SlotsManifest` was shredded/tampered or `slot_id` is absent.
    pub fn authenticated_slot_dek_stamp(
        &self,
        slot_id: &Uuid,
    ) -> Result<([u8; 48], PreAuthSlotDekStamp), VaultError> {
        let header = read_header(&self.conn)?;
        let slots = read_slots(&self.conn)?;
        let _manifest = verify_slots_manifest(&self.dek, &header, &slots)?;
        let slot = slots
            .into_iter()
            .find(|entry| &entry.slot_id == slot_id)
            .ok_or(VaultError::AuthenticationFailed)?;
        Ok((
            header.identity_commitment(),
            (
                slot.params.salt,
                slot.wrapped_dek.salt,
                slot.wrapped_dek.nonce,
            ),
        ))
    }

    /// Reads the `(kdf_salt, dek_salt, dek_nonce)` stamp of `slot_id` from `vault_key_slots` after
    /// verifying inline `vault_header` stamps and `PRAGMA data_version` against the warm
    /// `DEK`-authenticated `CachedManifestState` (avoiding `wrapped_slots_manifest` overflow-BLOB
    /// re-decryption on 100k-item vaults while failing closed on any external Stage-1/2 Distress shred).
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    /// * `slot_id` - Enrolled unlock slot UUID to authenticate.
    ///
    /// # Returns
    /// Authenticated `(identity_commitment, PreAuthSlotDekStamp)` for `slot_id`, or [`VaultError`]
    /// if on-disk headers/manifests were shredded or `slot_id` is absent.
    pub fn fast_authenticated_slot_dek_stamp(
        &self,
        slot_id: &Uuid,
    ) -> Result<([u8; 48], PreAuthSlotDekStamp), VaultError> {
        self.with_verified_manifest_and_slots(
            |_manifest, _seed, _channel, _emg_loc, commitment, slots| {
                slots
                    .iter()
                    .find(|entry| &entry.slot_id == slot_id)
                    .map(|slot| {
                        (
                            commitment,
                            (
                                slot.params.salt,
                                slot.wrapped_dek.salt,
                                slot.wrapped_dek.nonce,
                            ),
                        )
                    })
                    .ok_or(VaultError::AuthenticationFailed)
            },
        )?
    }

    /// Checks read-only whether a specific unlock slot in `vault_key_slots` requires a YubiKey
    /// hardware factor (`FACTOR_YUBIKEY`).
    ///
    /// # Arguments
    /// * `path` - Filesystem path to the `.vault` SQLite cache.
    /// * `slot_id` - Target slot UUID to inspect.
    ///
    /// # Returns
    /// `Ok(Some(true))` if the slot exists and requires YubiKey, `Ok(Some(false))` if it exists
    /// without YubiKey, `Ok(None)` if `slot_id` is absent, or [`VaultError`] if the database is invalid.
    pub fn slot_requires_yubikey(path: &Path, slot_id: &Uuid) -> Result<Option<bool>, VaultError> {
        let conn = open_readonly_query_connection(path)?;
        let _header = read_header_manifest_stamps(&conn)?;
        let slots = read_slots(&conn)?;
        Ok(slots
            .iter()
            .find(|slot| &slot.slot_id == slot_id)
            .map(|slot| slot.factor_mask & FACTOR_YUBIKEY != 0))
    }

    /// Core unlock routine that opens `path` with `HARDENING_PRAGMAS`, unwraps `DEK` from a
    /// matching `vault_key_slots` row, verifies `dek_commitment`, `SlotsManifest`,
    /// `VaultRuntimeIndex`, hybrid PQC identity seed, and `BlocksManifest`, and seeds HLC floors.
    ///
    /// # Arguments
    /// * `path` - Filesystem path to the `.vault` SQLite cache.
    /// * `factors` - Multi-factor unlock credentials (`Master Password + 512-bit .key` + optional YubiKey).
    ///
    /// # Returns
    /// Fully authenticated [`Vault`] session handle, or [`VaultError::AuthenticationFailed`] /
    /// [`VaultError::HardwareKey`] if credentials fail or any integrity check detects tampering.
    pub(super) fn open_authenticated(
        path: &Path,
        factors: UnlockFactors<'_>,
    ) -> Result<Self, VaultError> {
        let conn = open_connection(path, false)?;
        let header = read_header(&conn)?;
        let slots = read_slots(&conn)?;
        let commitment = header.identity_commitment();
        let (slot_id, dek) = try_unlock_slots(&slots, &commitment, &factors)?;
        verify_key_commitment(dek.expose(), &header.dek_commitment)?;
        let subkeys = SessionSubkeys::derive(&dek)?;
        let unlocked_slot_requires_keyfile = slots
            .iter()
            .find(|slot| slot.slot_id == slot_id)
            .map(|slot| slot.factor_mask & FACTOR_KEYFILE != 0)
            .ok_or(VaultError::AuthenticationFailed)?;
        let manifest = verify_slots_manifest(&dek, &header, &slots)?;
        let runtime_index = InMemoryRuntimeIndex::from_persisted(&manifest.runtime_index)?;
        let hybrid_seed = unwrap_hybrid_seed(
            &dek,
            &header.wrapped_identity,
            FORMAT_VERSION,
            header.cipher_suite,
            &header.dek_commitment,
        )?;
        let public_key = derive_public_key_from_seed(&hybrid_seed);
        let (_, initial_chaff_ids, initial_row_tags) =
            verify_blocks_manifest_with_tags(&conn, &dek, &header)?;
        let data_version = sqlite_data_version(&conn)?;
        let mut clock = HlcClock::new()?;
        clock.observe_local(&runtime_index.max_personal_hlc);
        let mut folder_clocks = std::collections::BTreeMap::new();
        for (fid, floor) in &runtime_index.folder_hlc_floors {
            let mut fc = clock.fork_with_same_node_id();
            fc.observe_local(floor);
            folder_clocks.insert(*fid, fc);
        }
        let initial_slots_hash = slots_sha384(&slots);
        let identity_commitment = header.identity_commitment();
        let initial_cache = CachedManifestState::new(
            data_version,
            identity_commitment,
            header.slots_manifest.salt,
            header.slots_manifest.nonce,
            initial_slots_hash,
            manifest,
        )?;
        let initial_blocks_cache = CachedBlocksState {
            data_version,
            identity_commitment,
            blocks_manifest_salt: header.blocks_manifest.salt,
            blocks_manifest_nonce: header.blocks_manifest.nonce,
            chaff_ids: initial_chaff_ids,
            row_tags: initial_row_tags,
        };
        Ok(Self {
            db_path: path.to_path_buf(),
            conn,
            dek,
            subkeys,
            hybrid_seed,
            public_key,
            identity_commitment,
            unlocked_via_slot_id: slot_id,
            unlocked_slot_requires_keyfile,
            runtime_index: RefCell::new(runtime_index),
            manifest_cache: RefCell::new(Some(initial_cache)),
            blocks_cache: RefCell::new(Some(initial_blocks_cache)),
            index_data_version: Cell::new(Some(data_version)),
            items_verified_version: Cell::new(None),
            blocks_verified_version: Cell::new(Some(data_version)),
            clock: RefCell::new(clock),
            folder_clocks: RefCell::new(folder_clocks),
            last_maintenance_warning: RefCell::new(None),
            defer_wal_checkpoint: Cell::new(false),
            wal_checkpoint_pending: Cell::new(false),
            deferred_wal_commits: Cell::new(0),
            items_mutation_epoch: Cell::new(0),
            breach_cache_mutation_epoch: Cell::new(0),
            shared_folder_required_upgrade_bytes: Cell::new(None),
        })
    }
}

impl Vault {
    /// Authenticates `SlotsManifest` against `vault_key_slots` and returns decrypted
    /// [`KeySlotSummary`] entries for all enrolled unlock slots.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    ///
    /// # Returns
    /// Ordered `Vec<KeySlotSummary>` pairing slot factor masks/YubiKey configs with decrypted labels
    /// and creation timestamps, or [`VaultError::AuthenticationFailed`] on manifest tampering.
    pub fn list_slots(&self) -> Result<Vec<KeySlotSummary>, VaultError> {
        let header = read_header(&self.conn)?;
        let slots = read_slots(&self.conn)?;
        let manifest = verify_slots_manifest(&self.dek, &header, &slots)?;
        Ok(slots
            .iter()
            .filter_map(|slot| {
                manifest
                    .slots
                    .iter()
                    .find(|metadata| metadata.slot_id == slot.slot_id)
                    .map(|metadata| KeySlotSummary {
                        slot_id: slot.slot_id,
                        label: metadata.label.clone(),
                        requires_keyfile: slot.factor_mask & FACTOR_KEYFILE != 0,
                        yubikey_config: slot.yubikey_config.clone(),
                        created_at_unix: metadata.created_at_unix,
                    })
            })
            .collect())
    }

    /// Re-verifies an active unlock slot and enrolls an additional device-bound unlock slot (up to
    /// [`MAX_UNLOCK_SLOTS`]) wrapping `DEK` under `new_slot`, committing both `vault_key_slots` and
    /// `SlotsManifest` atomically.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `current_slot_verification` - Live step-up unlock factors authorizing slot enrollment.
    /// * `new_slot` - Credentials, mandatory 512-bit Device Key, optional YubiKey, and KDF parameters for the new slot.
    ///
    /// # Returns
    /// Newly enrolled slot `Uuid`, or [`VaultError::AuthenticationFailed`] / [`VaultError::Crypto`]
    /// if verification fails, the slot cap (`16`) is reached, or the Device Key is all-zero.
    pub fn add_slot(
        &mut self,
        current_slot_verification: UnlockFactors<'_>,
        new_slot: NewSlotEnrollment<'_>,
    ) -> Result<Uuid, VaultError> {
        if read_slots(&self.conn)?.len() >= MAX_UNLOCK_SLOTS {
            return Err(VaultError::Crypto("maximum unlock slot count reached"));
        }
        self.reverify_current_slot(current_slot_verification)?;
        let slot_id = generate_uuid()?;
        let created_at_unix = current_unix_time()?;
        let header = read_header(&self.conn)?;
        let prepared = prepare_slot(
            &slot_id,
            &new_slot,
            &self.dek,
            &header.identity_commitment(),
        )?;
        self.insert_prepared_slot(prepared, new_slot.label, created_at_unix)
    }

    /// Re-verifies `current_slot_verification` first, invokes `build_enrollment` only after step-up
    /// succeeds, enforces in constant time that the new slot shares the active Master Password and
    /// 512-bit Device Key, and atomically enrolls the resulting slot.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `current_slot_verification` - Step-up unlock factors verified prior to running `build_enrollment`.
    /// * `build_enrollment` - Fallible closure producing an [`OwnedSlotEnrollment`] (such as interactive YubiKey touch setup).
    ///
    /// # Returns
    /// Newly enrolled slot `Uuid`, or `Err(E)` if step-up fails, `build_enrollment` errors, or the
    /// password/Device Key differs from `current_slot_verification`.
    pub fn add_slot_with<'a, E, F>(
        &mut self,
        current_slot_verification: UnlockFactors<'_>,
        build_enrollment: F,
    ) -> Result<Uuid, E>
    where
        E: From<VaultError>,
        F: FnOnce() -> Result<OwnedSlotEnrollment<'a>, E>,
    {
        if read_slots(&self.conn).map_err(E::from)?.len() >= MAX_UNLOCK_SLOTS {
            return Err(VaultError::Crypto("maximum unlock slot count reached").into());
        }
        self.reverify_current_slot(current_slot_verification)
            .map_err(E::from)?;
        let owned = build_enrollment()?;
        if !bool::from(
            owned.master_password.expose_secret().as_bytes().ct_eq(
                current_slot_verification
                    .master_password
                    .expose_secret()
                    .as_bytes(),
            ),
        ) || !bool::from(
            owned
                .keyfile_factor
                .expose()
                .as_slice()
                .ct_eq(current_slot_verification.keyfile_factor.expose().as_slice()),
        ) {
            return Err(E::from(VaultError::Crypto(
                "unlock slots must use the current Master Password and device key",
            )));
        }
        let new_slot = NewSlotEnrollment {
            label: owned.label.clone(),
            master_password: &owned.master_password,
            keyfile_factor: &owned.keyfile_factor,
            yubikey: owned
                .yubikey
                .as_ref()
                .map(|(config, provider)| (config, *provider)),
            kdf_params: owned.kdf_params.clone(),
        };
        let header = read_header(&self.conn).map_err(E::from)?;
        let prepared = prepare_slot(
            &generate_uuid().map_err(E::from)?,
            &new_slot,
            &self.dek,
            &header.identity_commitment(),
        )
        .map_err(E::from)?;
        self.insert_prepared_slot(prepared, owned.label, current_unix_time().map_err(E::from)?)
            .map_err(E::from)
    }

    /// Inserts a pre-derived `KeySlot` row into `vault_key_slots` and appends its encrypted
    /// `SlotMetadata` to `SlotsManifest` inside a single `BEGIN IMMEDIATE` transaction.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `prepared` - Cryptographically wrapped `KeySlot` prepared outside the write lock.
    /// * `label` - Validated human-readable or `biometric:<id>` slot label.
    /// * `created_at_unix` - Enrollment timestamp in Unix epoch seconds.
    ///
    /// # Returns
    /// Inserted slot `Uuid`, or [`VaultError`] if `MAX_UNLOCK_SLOTS` is exceeded or SQLite commit fails.
    pub(super) fn insert_prepared_slot(
        &mut self,
        prepared: KeySlot,
        label: String,
        created_at_unix: i64,
    ) -> Result<Uuid, VaultError> {
        let slot_id = prepared.slot_id;
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let header = read_header(&transaction)?;
        let slots = read_slots(&transaction)?;
        let mut manifest = verify_slots_manifest(&self.dek, &header, &slots)?;
        if slots.len() >= MAX_UNLOCK_SLOTS {
            return Err(VaultError::Crypto("maximum unlock slot count reached"));
        }
        insert_slot(&transaction, &prepared)?;
        manifest.slots.push(SlotMetadata {
            slot_id,
            label,
            created_at_unix,
        });
        refresh_slots_manifest(
            &transaction,
            &self.dek,
            &header.identity_commitment(),
            &manifest,
        )?;
        commit_tx(transaction, &self.db_path)?;
        *self.manifest_cache.borrow_mut() = None;
        self.checkpoint_post_commit();
        Ok(slot_id)
    }

    /// Re-verifies `current_slot_verification`, deletes `slot_id_to_revoke` from `vault_key_slots`
    /// and `SlotsManifest` inside `BEGIN IMMEDIATE` (refusing to remove the last remaining unlock
    /// slot), and immediately flushes `PRAGMA wal_checkpoint(TRUNCATE)`.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `current_slot_verification` - Live step-up unlock factors authorizing slot revocation.
    /// * `slot_id_to_revoke` - UUID of the unlock slot to remove.
    ///
    /// # Returns
    /// `Ok(())` once the slot is deleted and WAL is truncated, or [`VaultError::LastUnlockSlot`],
    /// [`VaultError::SlotNotFound`], or [`VaultError::AuthenticationFailed`] on failure.
    pub fn revoke_slot(
        &mut self,
        current_slot_verification: UnlockFactors<'_>,
        slot_id_to_revoke: &Uuid,
    ) -> Result<(), VaultError> {
        self.reverify_current_slot(current_slot_verification)?;
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let header = read_header(&transaction)?;
        let slots = read_slots(&transaction)?;
        let mut manifest = verify_slots_manifest(&self.dek, &header, &slots)?;
        if slots.len() == 1 {
            return Err(VaultError::LastUnlockSlot);
        }
        if !slots.iter().any(|slot| &slot.slot_id == slot_id_to_revoke) {
            return Err(VaultError::SlotNotFound(*slot_id_to_revoke));
        }
        let deleted = transaction.execute(
            "DELETE FROM vault_key_slots WHERE slot_id = ?1",
            params![slot_id_to_revoke.to_string()],
        )?;
        if deleted != 1 {
            return Err(VaultError::SlotNotFound(*slot_id_to_revoke));
        }
        manifest
            .slots
            .retain(|metadata| &metadata.slot_id != slot_id_to_revoke);
        refresh_slots_manifest(
            &transaction,
            &self.dek,
            &header.identity_commitment(),
            &manifest,
        )?;
        commit_tx(transaction, &self.db_path)?;
        *self.manifest_cache.borrow_mut() = None;
        self.checkpoint_post_commit();
        self.flush_deferred_wal_checkpoint();
        Ok(())
    }

    /// Rotates the Master Password and Argon2id parameters across all non-biometric human unlock
    /// slots while preserving the mandatory 512-bit Device Key and immutable `CYQ1` Recovery Kit,
    /// staging a re-keyed blind-pool Setup Capsule in `SlotsManifest.sync_state.pending_capsule`
    /// and unconditionally flushing `PRAGMA wal_checkpoint(TRUNCATE)`.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `current_factors` - Explicit human unlock factors (`target_slot_id` must be `Some`) for current slot verification.
    /// * `updated_enrollment` - New Master Password, label, and Argon2id `KdfParams` paired with the unchanged 512-bit Device Key.
    ///
    /// # Returns
    /// [`CredentialRotation`] identifying the rotated primary human `slot_id`, or
    /// [`VaultError::AuthenticationFailed`] / [`VaultError::Crypto`] if verification fails or `.key` differs.
    pub fn rotate_slot_credentials(
        &mut self,
        current_factors: UnlockFactors<'_>,
        updated_enrollment: NewSlotEnrollment<'_>,
    ) -> Result<CredentialRotation, VaultError> {
        if current_factors.target_slot_id.is_none() {
            return Err(VaultError::Crypto(
                "credential rotation requires an explicit human unlock slot",
            ));
        }
        if !bool::from(
            current_factors
                .keyfile_factor
                .expose()
                .as_slice()
                .ct_eq(updated_enrollment.keyfile_factor.expose().as_slice()),
        ) {
            return Err(VaultError::Crypto(
                "password rotation cannot replace the device key",
            ));
        }
        let slots = read_slots(&self.conn)?;
        let target_slot = slots
            .iter()
            .find(|slot| Some(slot.slot_id) == current_factors.target_slot_id)
            .ok_or(VaultError::AuthenticationFailed)?;
        let verification_factors = UnlockFactors {
            hardware_provider: if target_slot.yubikey_config.is_some() {
                current_factors.hardware_provider
            } else {
                None
            },
            ..current_factors
        };
        let slot_id = self.reverify_current_slot(verification_factors)?;
        let profile = sync_engine::rotation_profile(&updated_enrollment.kdf_params);
        let (mut rotation_sync_state, sync_capsule) =
            sync_engine::seal_rotation_capsule(self, updated_enrollment.master_password, profile)?;
        let header = read_header(&self.conn)?;
        let manifest = verify_slots_manifest(&self.dek, &header, &slots)?;
        let mut prepared_slots = Vec::new();
        for slot in &slots {
            let Some(metadata) = manifest
                .slots
                .iter()
                .find(|metadata| metadata.slot_id == slot.slot_id)
            else {
                return Err(VaultError::AuthenticationFailed);
            };
            if metadata.label.starts_with("biometric:") {
                continue;
            }
            let dek = attempt_slot_unlock(slot, &header.identity_commitment(), &current_factors)
                .map_err(|error| match error {
                    SlotUnlockError::PreChallengeAuthenticationFailed => {
                        VaultError::AuthenticationFailed
                    }
                    SlotUnlockError::Other(error) => error,
                })?;
            if !bool::from(dek.expose().as_slice().ct_eq(self.dek.expose().as_slice())) {
                return Err(VaultError::AuthenticationFailed);
            }
            drop(dek);
            let params = if slot.slot_id == slot_id {
                updated_enrollment.kdf_params.clone()
            } else {
                KdfParams::with_costs(
                    updated_enrollment.kdf_params.m_cost_kib,
                    updated_enrollment.kdf_params.t_cost,
                    updated_enrollment.kdf_params.p_cost,
                )?
            };
            let provider = current_factors.hardware_provider;
            let yubikey = slot
                .yubikey_config
                .as_ref()
                .map(|config| {
                    provider
                        .map(|provider| (config, provider))
                        .ok_or(VaultError::AuthenticationFailed)
                })
                .transpose()?;
            prepared_slots.push(prepare_slot(
                &slot.slot_id,
                &NewSlotEnrollment {
                    label: metadata.label.clone(),
                    master_password: updated_enrollment.master_password,
                    keyfile_factor: updated_enrollment.keyfile_factor,
                    yubikey,
                    kdf_params: params,
                },
                &self.dek,
                &header.identity_commitment(),
            )?);
        }
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let header = read_header(&transaction)?;
        let slots = read_slots(&transaction)?;
        let mut manifest = verify_slots_manifest(&self.dek, &header, &slots)?;
        let new_requires_keyfile = prepared_slots
            .iter()
            .find(|slot| slot.slot_id == slot_id)
            .map(|slot| slot.factor_mask & FACTOR_KEYFILE != 0)
            .ok_or(VaultError::AuthenticationFailed)?;
        for prepared in &prepared_slots {
            update_slot(&transaction, prepared)?;
        }
        if let Some(metadata) = manifest
            .slots
            .iter_mut()
            .find(|metadata| metadata.slot_id == slot_id)
        {
            metadata.label = updated_enrollment.label.clone();
        }
        rotation_sync_state.pending_capsule = Some(sync_capsule);
        *manifest.sync_state = rotation_sync_state;
        manifest.security_state.last_master_password_auth_unix = Some(current_unix_time()?);
        refresh_slots_manifest(
            &transaction,
            &self.dek,
            &header.identity_commitment(),
            &manifest,
        )?;
        commit_tx(transaction, &self.db_path)?;
        *self.manifest_cache.borrow_mut() = None;
        if slot_id == self.unlocked_via_slot_id {
            self.unlocked_slot_requires_keyfile = new_requires_keyfile;
        }
        self.checkpoint_post_commit();
        self.flush_deferred_wal_checkpoint();
        Ok(CredentialRotation { slot_id })
    }

    /// Returns the validated blind-sync `object_bytes` frame size anchored to shared folder
    /// `folder_id`, or surfaces `VaultError::UpdateRequired` if the folder is paused awaiting an
    /// application upgrade.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    /// * `folder_id` - UUID of the `RecordKind::SharedFolder` record to inspect.
    ///
    /// # Returns
    /// Supported `u32` blind-sync `object_bytes` (currently `524_288`), or
    /// [`VaultError::FolderNotFound`] / [`VaultError::UpdateRequired`] / [`VaultError::AuthenticationFailed`].
    pub fn shared_folder_object_bytes(&self, folder_id: &Uuid) -> Result<u32, VaultError> {
        let (_, folder) = self.folder_record(folder_id)?;
        let meta = folder
            .shared_folder
            .as_ref()
            .ok_or(VaultError::AuthenticationFailed)?;
        if let Some(required_object_bytes) = meta.required_upgrade_object_bytes {
            return Err(VaultError::UpdateRequired {
                required_object_bytes,
            });
        }
        meta.epoch_anchor.validate()?;
        Ok(meta.epoch_anchor.object_bytes)
    }

    /// Derives the epoch-invariant 256-bit outer blind-channel discovery key for shared folder
    /// `folder_id` by hashing its `epoch_anchor.token` forward to epoch `1`.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    /// * `folder_id` - UUID of the `RecordKind::SharedFolder` record.
    ///
    /// # Returns
    /// `Zeroizing<[u8; 32]>` shared-channel outer discovery key, or [`VaultError::FolderNotFound`] /
    /// [`VaultError::AuthenticationFailed`] if missing or invalid.
    pub fn shared_folder_discovery_key(
        &self,
        folder_id: &Uuid,
    ) -> Result<Zeroizing<[u8; 32]>, VaultError> {
        let (_, folder) = self.folder_record(folder_id)?;
        let meta = folder
            .shared_folder
            .as_ref()
            .ok_or(VaultError::AuthenticationFailed)?;
        meta.epoch_anchor.validate()?;
        let steps = meta
            .key_epoch
            .checked_sub(1)
            .ok_or(VaultError::AuthenticationFailed)?;
        let epoch_one_anchor = crate::pqc::advance_epoch_token(&meta.epoch_anchor.token, steps);
        crate::sync::shared_channel_discovery_key(
            folder_id,
            &epoch_one_anchor,
            meta.epoch_anchor.object_bytes,
        )
    }

    /// Derives the deterministic blind-pool [`SyncChannelId`] directory identifier for shared
    /// folder `folder_id` from its epoch-1 hash-ratchet anchor and `object_bytes`.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    /// * `folder_id` - UUID of the `RecordKind::SharedFolder` record.
    ///
    /// # Returns
    /// Derived [`SyncChannelId`] for locating shared-folder `.bin` objects under `<data_dir>`, or
    /// [`VaultError`] if the folder is missing or invalid.
    pub fn shared_folder_sync_channel_id(
        &self,
        folder_id: &Uuid,
    ) -> Result<SyncChannelId, VaultError> {
        let (_, folder) = self.folder_record(folder_id)?;
        let meta = folder
            .shared_folder
            .as_ref()
            .ok_or(VaultError::AuthenticationFailed)?;
        meta.epoch_anchor.validate()?;
        let steps = meta
            .key_epoch
            .checked_sub(1)
            .ok_or(VaultError::AuthenticationFailed)?;
        let epoch_one_anchor = crate::pqc::advance_epoch_token(&meta.epoch_anchor.token, steps);
        derive_shared_folder_sync_channel_id(
            folder_id,
            &epoch_one_anchor,
            meta.epoch_anchor.object_bytes,
        )
    }

    /// Returns this vault's hybrid post-quantum (`X25519` + `ML-KEM-1024`) public key derived at
    /// unlock time from `wrapped_identity_seed`.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    ///
    /// # Returns
    /// Borrowed reference to the vault's [`HybridPublicKey`].
    pub fn public_key(&self) -> &HybridPublicKey {
        &self.public_key
    }

    /// Returns the UUID of the `vault_key_slots` slot that authenticated this `Vault` session.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    ///
    /// # Returns
    /// `Uuid` of the unlock slot used during [`Self::open_with_factors`] or [`Self::init_with_enrollment`].
    pub fn unlocked_via_slot_id(&self) -> Uuid {
        self.unlocked_via_slot_id
    }

    /// Reports whether the slot that unlocked this `Vault` session carries `FACTOR_KEYFILE`
    /// (`true` for all valid Coyote v1 device-bound slots).
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    ///
    /// # Returns
    /// `true` when the active unlock slot requires the 512-bit Device Key factor.
    pub fn unlocked_slot_requires_keyfile(&self) -> bool {
        self.unlocked_slot_requires_keyfile
    }

    /// Decapsulates and opens a hybrid `X25519` + `ML-KEM-1024` [`SealedShareEnvelope`] addressed
    /// to this vault's identity key using `context_aad`.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle holding `LockedHybridSeed`.
    /// * `envelope` - Hybrid KEM + AEAD share envelope to decapsulate.
    /// * `context_aad` - Domain-separated associated data bound to the share payload.
    ///
    /// # Returns
    /// Decrypted `Zeroizing<Vec<u8>>` payload bytes, or [`VaultError::AuthenticationFailed`] if
    /// decapsulation or AEAD tag verification fails.
    pub fn open_shared_payload(
        &self,
        envelope: &SealedShareEnvelope,
        context_aad: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        open_share_payload(&self.hybrid_seed, &self.public_key, envelope, context_aad)
    }

    /// Opens a hybrid `X25519 + ML-KEM-1024` Coyote Drop token (`CYDP1-...`) using this vault's
    /// pinned identity seed without exposing the raw seed outside `vault-core`.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    /// * `token` - Armored `CYDP1-...` token string.
    /// * `now_unix` - Current wall-clock time in Unix seconds.
    ///
    /// # Returns
    /// Decrypted, non-expired [`crate::drop_share::CoyoteDropPayload`], or [`VaultError`] if
    /// invalid, tampered, wrong recipient, or expired.
    pub fn open_coyote_drop_pqc(
        &self,
        token: &str,
        now_unix: i64,
    ) -> Result<crate::drop_share::CoyoteDropPayload, VaultError> {
        crate::drop_share::open_coyote_drop_pqc(
            token,
            &self.hybrid_seed,
            &self.public_key,
            now_unix,
        )
    }

    /// Advances the in-memory personal and per-shared-folder `HlcClock` instances to be at least as
    /// recent as the HLC floors persisted in `index`.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    /// * `index` - Hydrated `InMemoryRuntimeIndex` containing `max_personal_hlc` and `folder_hlc_floors`.
    ///
    /// # Returns
    /// `()` after fast-forwarding in-memory HLC clocks to the observed floors.
    pub(super) fn observe_index_hlc_floors(&self, index: &InMemoryRuntimeIndex) {
        observe_clocks_from_index(
            &mut self.clock.borrow_mut(),
            &mut self.folder_clocks.borrow_mut(),
            index,
        );
    }

    /// Clears cached `PRAGMA data_version` verification watermarks and `manifest_cache` without
    /// incrementing `items_mutation_epoch`, used before conditional CRDT merges and tombstone GC
    /// where `items_mutation_epoch` advances strictly when user-visible records mutate.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle about to begin a conditional write transaction.
    ///
    /// # Returns
    /// `()` after clearing cached verification watermarks.
    pub(super) fn clear_verified_versions_without_epoch(&self) {
        self.items_verified_version.set(None);
        self.blocks_verified_version.set(None);
        self.index_data_version.set(None);
        self.shared_folder_required_upgrade_bytes.set(None);
        *self.manifest_cache.borrow_mut() = None;
    }

    /// Increments `items_mutation_epoch` and clears cached `PRAGMA data_version` verification
    /// watermarks prior to executing a mutating SQLite transaction so a rolled-back or failed write
    /// forces full manifest re-verification on subsequent reads.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle about to begin a write transaction.
    ///
    /// # Returns
    /// `()` after invalidating cached verification watermarks.
    pub(super) fn invalidate_verified_versions(&self) {
        self.items_mutation_epoch
            .set(self.items_mutation_epoch.get().saturating_add(1));
        self.clear_verified_versions_without_epoch();
    }

    /// Extracts the prior verified `items_verified_version` watermark and `CachedManifestState`
    /// snapshot while invalidating in-memory verification stamps before starting a write transaction.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle preparing a write transaction.
    ///
    /// # Returns
    /// `(was_items_verified, prior_cache)` tuple consumed by [`load_cached_transaction_state`].
    pub(super) fn take_mutation_cache_probe(&self) -> (Option<i64>, Option<CachedManifestState>) {
        let was_items_verified = self.items_verified_version.get();
        let prior_cache = self.manifest_cache.borrow_mut().take();
        self.invalidate_verified_versions();
        (was_items_verified, prior_cache)
    }

    /// Extracts the prior verified `items_verified_version` watermark and `CachedManifestState`
    /// snapshot while clearing `data_version` verification stamps without bumping
    /// `items_mutation_epoch` upfront, allowing no-op sync merges and tombstone-to-chaff GC to
    /// preserve warm `VaultSummaryIndex` and `CachedBreachProjection` caches.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle preparing a conditional merge or GC transaction.
    ///
    /// # Returns
    /// `(was_items_verified, prior_cache)` tuple consumed by [`load_cached_transaction_state`].
    pub(super) fn take_mutation_cache_probe_without_epoch(
        &self,
    ) -> (Option<i64>, Option<CachedManifestState>) {
        let was_items_verified = self.items_verified_version.get();
        let prior_cache = self.manifest_cache.borrow_mut().take();
        self.clear_verified_versions_without_epoch();
        (was_items_verified, prior_cache)
    }

    /// Verifies `BlocksManifest` against the sorted `SHA-384` digest of `vault_blocks` whenever
    /// SQLite's `PRAGMA data_version` has advanced past `blocks_verified_version`.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    ///
    /// # Returns
    /// `Ok(())` when `vault_blocks` matches `BlocksManifest`, or
    /// [`VaultError::AuthenticationFailed`] if block tampering is detected.
    pub(super) fn ensure_blocks_verified_if_needed(&self) -> Result<(), VaultError> {
        let current = sqlite_data_version(&self.conn)?;
        if self.blocks_verified_version.get() != Some(current)
            || self.blocks_cache.borrow().is_none()
        {
            let header = read_header(&self.conn)?;
            let header_commitment = header.identity_commitment();
            if !bool::from(header_commitment.ct_eq(&self.identity_commitment)) {
                return Err(VaultError::AuthenticationFailed);
            }
            let (_, chaff_ids, row_tags) =
                verify_blocks_manifest_with_tags(&self.conn, &self.dek, &header)?;
            *self.blocks_cache.borrow_mut() = Some(CachedBlocksState {
                data_version: current,
                identity_commitment: header_commitment,
                blocks_manifest_salt: header.blocks_manifest.salt,
                blocks_manifest_nonce: header.blocks_manifest.nonce,
                chaff_ids,
                row_tags,
            });
            self.blocks_verified_version.set(Some(current));
        }
        Ok(())
    }

    /// Ensures `SlotsManifest.runtime_index`, `vault_items` quantized row counts, and
    /// `BlocksManifest` are all authenticated against the current SQLite `PRAGMA data_version`,
    /// running in `O(1)` when no external process has modified the database since the last check.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    ///
    /// # Returns
    /// `Ok(())` once `runtime_index`, `vault_items` count, and `vault_blocks` are verified for the
    /// current `data_version`, or [`VaultError::AuthenticationFailed`] on any mismatch.
    pub(super) fn ensure_pool_verified(&self) -> Result<(), VaultError> {
        let current = sqlite_data_version(&self.conn)?;
        if self.index_data_version.get() != Some(current) {
            let header = read_header(&self.conn)?;
            let header_commitment = header.identity_commitment();
            if !bool::from(header_commitment.ct_eq(&self.identity_commitment)) {
                return Err(VaultError::AuthenticationFailed);
            }
            let slots = read_slots(&self.conn)?;
            let slots_hash = slots_sha384(&slots);
            let manifest = verify_slots_manifest(&self.dek, &header, &slots)?;
            let loaded = InMemoryRuntimeIndex::from_persisted(&manifest.runtime_index)?;
            self.observe_index_hlc_floors(&loaded);
            *self.runtime_index.borrow_mut() = loaded;
            *self.manifest_cache.borrow_mut() = None;
            *self.manifest_cache.borrow_mut() = Some(CachedManifestState::new(
                current,
                header_commitment,
                header.slots_manifest.salt,
                header.slots_manifest.nonce,
                slots_hash,
                manifest,
            )?);
            self.index_data_version.set(Some(current));
        }
        if self.items_verified_version.get() != Some(current) {
            verify_item_pool_counts(&self.conn, &self.runtime_index.borrow())?;
            self.items_verified_version.set(Some(current));
        }
        if self.blocks_verified_version.get() != Some(current)
            || self.blocks_cache.borrow().is_none()
        {
            let header = read_header(&self.conn)?;
            let header_commitment = header.identity_commitment();
            if !bool::from(header_commitment.ct_eq(&self.identity_commitment)) {
                return Err(VaultError::AuthenticationFailed);
            }
            let (_, chaff_ids, row_tags) =
                verify_blocks_manifest_with_tags(&self.conn, &self.dek, &header)?;
            *self.blocks_cache.borrow_mut() = Some(CachedBlocksState {
                data_version: current,
                identity_commitment: header_commitment,
                blocks_manifest_salt: header.blocks_manifest.salt,
                blocks_manifest_nonce: header.blocks_manifest.nonce,
                chaff_ids,
                row_tags,
            });
            self.blocks_verified_version.set(Some(current));
        }
        Ok(())
    }

    /// Installs `next_index` and the newly sealed `(salt, nonce, slots_hash, SlotsManifest)` cache
    /// entry after a committed local transaction, triggers post-commit WAL checkpoint policy, and
    /// stamps `PRAGMA data_version` verification watermarks strictly when `sqlite_data_version`
    /// still matches `tx_dv` so the next write runs in `O(1)`.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle after `commit_tx_with_dv` succeeds.
    /// * `next_index` - Committed `InMemoryRuntimeIndex` matching `manifest.runtime_index`.
    /// * `stamp` - Newly persisted `(slots_manifest_salt, slots_manifest_nonce, slots_sha384)`.
    /// * `manifest` - Committed `SlotsManifest` to retain in `manifest_cache`.
    /// * `tx_dv` - SQLite `PRAGMA data_version` observed under `BEGIN IMMEDIATE` before commit.
    ///
    /// # Returns
    /// `Ok(())` after updating `runtime_index`, `manifest_cache`, WAL status, and `data_version` stamps.
    pub(super) fn finish_local_mutation_with_manifest(
        &self,
        next_index: InMemoryRuntimeIndex,
        stamp: ManifestCacheStamp,
        manifest: SlotsManifest,
        tx_dv: i64,
    ) -> Result<(), VaultError> {
        self.finish_local_mutation_with_manifest_scoped(next_index, stamp, manifest, tx_dv, false)
    }

    /// Installs `next_index` and the newly sealed `(salt, nonce, slots_hash, SlotsManifest)` cache
    /// entry after a committed local transaction, optionally incrementing `items_mutation_epoch`
    /// strictly when user-visible records changed (`bump_items_epoch == true`).
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle after `commit_tx_with_dv` succeeds.
    /// * `next_index` - Committed `InMemoryRuntimeIndex` matching `manifest.runtime_index`.
    /// * `stamp` - Newly persisted `(slots_manifest_salt, slots_manifest_nonce, slots_sha384)`.
    /// * `manifest` - Committed `SlotsManifest` to retain in `manifest_cache`.
    /// * `tx_dv` - SQLite `PRAGMA data_version` observed under `BEGIN IMMEDIATE` before commit.
    /// * `bump_items_epoch` - `true` when user-visible records or attachment blocks changed in a
    ///   transaction opened via [`Self::take_mutation_cache_probe_without_epoch`].
    ///
    /// # Returns
    /// `Ok(())` after updating `items_mutation_epoch`, `runtime_index`, `manifest_cache`, WAL
    /// status, and `data_version` stamps.
    pub(super) fn finish_local_mutation_with_manifest_scoped(
        &self,
        next_index: InMemoryRuntimeIndex,
        stamp: ManifestCacheStamp,
        manifest: SlotsManifest,
        tx_dv: i64,
        bump_items_epoch: bool,
    ) -> Result<(), VaultError> {
        if bump_items_epoch {
            self.items_mutation_epoch
                .set(self.items_mutation_epoch.get().saturating_add(1));
        }
        self.observe_index_hlc_floors(&next_index);
        *self.runtime_index.borrow_mut() = next_index;
        self.checkpoint_post_commit();
        if sqlite_data_version(&self.conn).ok() == Some(tx_dv) {
            let mut blocks_still_match = false;
            {
                let mut bc_guard = self.blocks_cache.borrow_mut();
                if let Some(bc) = bc_guard.as_mut() {
                    if bc.data_version == tx_dv {
                        blocks_still_match = true;
                    } else {
                        *bc_guard = None;
                    }
                }
            }
            *self.manifest_cache.borrow_mut() = None;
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
                .set(blocks_still_match.then_some(tx_dv));
        } else {
            *self.manifest_cache.borrow_mut() = None;
            *self.blocks_cache.borrow_mut() = None;
            self.index_data_version.set(None);
            self.items_verified_version.set(None);
            self.blocks_verified_version.set(None);
        }
        Ok(())
    }

    /// Installs a newly committed incremental [`CachedBlocksState`] snapshot onto `self.blocks_cache`
    /// stamped strictly at `tx_dv` when no external SQLite commit raced post-commit.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle after `commit_tx_with_dv` succeeds.
    /// * `committed` - Sealed `(salt, nonce, chaff_ids, row_tags)` produced by [`StagedBlockPool`].
    /// * `tx_dv` - SQLite `PRAGMA data_version` observed under `BEGIN IMMEDIATE` before commit.
    ///
    /// # Returns
    /// `()` after storing or invalidating the block-tag cache.
    pub(super) fn install_committed_blocks_cache(
        &self,
        mut committed: CommittedBlocksCache,
        tx_dv: i64,
    ) {
        if sqlite_data_version(&self.conn).ok() == Some(tx_dv) {
            *self.blocks_cache.borrow_mut() = Some(CachedBlocksState {
                data_version: tx_dv,
                identity_commitment: self.identity_commitment,
                blocks_manifest_salt: committed.blocks_manifest_salt,
                blocks_manifest_nonce: committed.blocks_manifest_nonce,
                chaff_ids: std::mem::take(&mut committed.chaff_ids),
                row_tags: std::mem::take(&mut committed.row_tags),
            });
            self.blocks_verified_version.set(Some(tx_dv));
        } else {
            *self.blocks_cache.borrow_mut() = None;
            self.blocks_verified_version.set(None);
        }
    }

    /// Cryptographically re-verifies step-up `UnlockFactors` against `vault_key_slots` and confirms
    /// the unwrapped `DEK` matches the active session `DEK` in constant time.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    /// * `factors` - Candidate `UnlockFactors` (`Master Password + 512-bit .key` + optional YubiKey or biometric split-secret).
    ///
    /// # Returns
    /// `Uuid` of the verified unlock slot, or [`VaultError::AuthenticationFailed`] /
    /// [`VaultError::HardwareKey`] if verification fails.
    pub fn verify_current_slot(&self, factors: UnlockFactors<'_>) -> Result<Uuid, VaultError> {
        self.reverify_current_slot(factors)
    }

    /// Verifies `SlotsManifest` integrity and unwraps a matching `vault_key_slots` entry using
    /// `factors`, confirming in constant time that it yields the active vault `DEK`.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    /// * `factors` - Multi-factor unlock credentials (with optional `target_slot_id` pin).
    ///
    /// # Returns
    /// `Uuid` of the slot that successfully unwrapped `DEK`, or [`VaultError::AuthenticationFailed`]
    /// / [`VaultError::HardwareKey`] if no slot authenticates.
    pub fn verify_slot(&self, factors: UnlockFactors<'_>) -> Result<Uuid, VaultError> {
        let header = read_header(&self.conn)?;
        let slots = read_slots(&self.conn)?;
        let commitment = header.identity_commitment();
        verify_slots_manifest(&self.dek, &header, &slots)?;
        let (slot_id, dek) = try_unlock_slots(&slots, &commitment, &factors)?;
        if !bool::from(dek.expose().ct_eq(self.dek.expose())) {
            return Err(VaultError::AuthenticationFailed);
        }
        Ok(slot_id)
    }

    /// Internal alias delegating step-up slot verification to [`Self::verify_slot`].
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    /// * `factors` - Multi-factor unlock credentials to verify against `vault_key_slots`.
    ///
    /// # Returns
    /// `Uuid` of the verified unlock slot, or [`VaultError`] on authentication failure.
    pub(super) fn reverify_current_slot(
        &self,
        factors: UnlockFactors<'_>,
    ) -> Result<Uuid, VaultError> {
        self.verify_slot(factors)
    }
}

/// Checks whether `slot.factor_mask` carries the mandatory `FACTOR_KEYFILE` bit required for all
/// valid Coyote unlock slots.
///
/// # Arguments
/// * `slot` - Candidate `KeySlot` row from `vault_key_slots`.
/// * `_factors` - Presented `UnlockFactors` (all valid `UnlockFactors` carry a 512-bit `LockedKey`).
///
/// # Returns
/// `true` if `slot.factor_mask` includes `FACTOR_KEYFILE`, or `false` otherwise.
pub(super) fn slot_keyfile_matches(slot: &KeySlot, _factors: &UnlockFactors<'_>) -> bool {
    slot.factor_mask & FACTOR_KEYFILE != 0
}

/// Internal error classification distinguishing pre-KDF hardware-key mismatches from Argon2id/AEAD
/// failures while iterating across candidate `vault_key_slots`.
pub(super) enum SlotUnlockError {
    PreChallengeAuthenticationFailed,
    Other(VaultError),
}

impl From<VaultError> for SlotUnlockError {
    /// Wraps a general [`VaultError`] into `SlotUnlockError::Other`.
    ///
    /// # Arguments
    /// * `error` - Underlying `VaultError` encountered during slot key derivation or AEAD unwrapping.
    ///
    /// # Returns
    /// `SlotUnlockError::Other(error)` preserving the original `VaultError` variant.
    fn from(error: VaultError) -> Self {
        Self::Other(error)
    }
}

/// Filters `slots` by `target_slot_id` and factor compatibility (`FACTOR_KEYFILE` + presence or
/// absence of `FACTOR_YUBIKEY`) and attempts `attempt_slot_unlock` sequentially until a slot
/// unwraps `DEK`, collapsing credential mismatches to [`VaultError::AuthenticationFailed`].
///
/// # Arguments
/// * `slots` - Parsed `vault_key_slots` rows from the target database.
/// * `identity_commitment` - 48-byte `SHA-384` `vault_header` identity commitment bound into slot AAD.
/// * `factors` - Multi-factor unlock credentials (`Master Password + 512-bit .key` + optional YubiKey).
///
/// # Returns
/// Tuple `(slot_id, LockedKey)` holding the authenticated slot UUID and unwrapped 256-bit `DEK`,
/// or [`VaultError::HardwareKey`], [`VaultError::MemoryLock`], [`VaultError::Rng`], or
/// [`VaultError::AuthenticationFailed`].
pub(super) fn try_unlock_slots(
    slots: &[KeySlot],
    identity_commitment: &[u8; 48],
    factors: &UnlockFactors<'_>,
) -> Result<(Uuid, LockedKey), VaultError> {
    let mut candidates: Vec<&KeySlot> = Vec::new();
    if let Some(target) = factors.target_slot_id {
        let slot = slots
            .iter()
            .find(|slot| slot.slot_id == target)
            .ok_or(VaultError::AuthenticationFailed)?;
        let hardware_matches =
            (slot.factor_mask & FACTOR_YUBIKEY != 0) == factors.hardware_provider.is_some();
        if slot_keyfile_matches(slot, factors) && hardware_matches {
            candidates.push(slot);
        }
    } else {
        for slot in slots {
            let hardware_matches =
                (slot.factor_mask & FACTOR_YUBIKEY != 0) == factors.hardware_provider.is_some();
            if slot_keyfile_matches(slot, factors) && hardware_matches {
                candidates.push(slot);
            }
        }
    }

    if candidates.is_empty() {
        let mut inspected = slots.iter().filter(|slot| {
            factors
                .target_slot_id
                .is_none_or(|target| slot.slot_id == target)
        });
        let missing_hardware = factors.hardware_provider.is_none()
            && inspected.any(|slot| {
                slot.factor_mask & FACTOR_YUBIKEY != 0 && slot_keyfile_matches(slot, factors)
            });
        if missing_hardware {
            return Err(VaultError::HardwareKey(
                "unlock requires a YubiKey hardware provider (pass --yubikey)".into(),
            ));
        }
        return Err(VaultError::AuthenticationFailed);
    }

    let mut hardware_error = None;
    let mut saw_crypto_auth_failure = false;
    for slot in candidates {
        match attempt_slot_unlock(slot, identity_commitment, factors) {
            Ok(dek) => return Ok((slot.slot_id, dek)),
            Err(SlotUnlockError::PreChallengeAuthenticationFailed) => {}
            Err(SlotUnlockError::Other(VaultError::MemoryLock(message))) => {
                return Err(VaultError::MemoryLock(message));
            }
            Err(SlotUnlockError::Other(VaultError::Rng)) => return Err(VaultError::Rng),
            Err(SlotUnlockError::Other(VaultError::HardwareKey(message))) => {
                hardware_error = Some(message);
            }
            Err(SlotUnlockError::Other(_)) => saw_crypto_auth_failure = true,
        }
    }
    if !saw_crypto_auth_failure && let Some(message) = hardware_error {
        return Err(VaultError::HardwareKey(message));
    }
    Err(VaultError::AuthenticationFailed)
}

/// Attempts to unwrap `DEK` from a single `KeySlot`—rejecting all-zero Device Keys, executing any
/// YubiKey challenge-response, deriving the composite RFC 9106 Argon2id secret pepper, running
/// Argon2id for `KEK`, and opening `wrapped_dek` with full `SlotBinding` AAD.
///
/// # Arguments
/// * `slot` - Candidate `KeySlot` row to evaluate.
/// * `identity_commitment` - 48-byte `SHA-384` `vault_header` identity commitment bound into `SlotBinding`.
/// * `factors` - Presented `Master Password`, non-zero 512-bit `keyfile_factor`, and optional YubiKey provider.
///
/// # Returns
/// Unwrapped page-locked 256-bit `DEK` [`LockedKey`], or `Err(SlotUnlockError)` if any factor or AEAD tag fails.
pub(super) fn attempt_slot_unlock(
    slot: &KeySlot,
    identity_commitment: &[u8; 48],
    factors: &UnlockFactors<'_>,
) -> Result<LockedKey, SlotUnlockError> {
    if slot.factor_mask & FACTOR_KEYFILE == 0
        || factors
            .keyfile_factor
            .expose()
            .iter()
            .all(|byte| *byte == 0)
    {
        return Err(VaultError::AuthenticationFailed.into());
    }
    let keyfile_factor = factors.keyfile_factor;
    let mut yubikey_factor = None;
    if let (Some(config), Some(challenge)) = (&slot.yubikey_config, &slot.yubikey_challenge) {
        let provider = factors
            .hardware_provider
            .ok_or(VaultError::AuthenticationFailed)?;
        let response = provider
            .challenge_response(config, challenge)
            .map_err(|error| {
                if matches!(error, VaultError::AuthenticationFailed) {
                    SlotUnlockError::PreChallengeAuthenticationFailed
                } else {
                    SlotUnlockError::Other(error)
                }
            })?;
        yubikey_factor = Some(derive_hardware_factor(config, challenge, response)?);
    }
    let (factor_mask, pepper) =
        derive_composite_pepper(&slot.params.salt, keyfile_factor, yubikey_factor.as_ref())?;
    drop(yubikey_factor);
    if factor_mask != slot.factor_mask {
        return Err(VaultError::AuthenticationFailed.into());
    }
    let kek =
        derive_slot_kek(factors.master_password, &pepper, &slot.params).map_err(
            |error| match error {
                VaultError::MemoryLock(_) | VaultError::Rng => error,
                _ => VaultError::AuthenticationFailed,
            },
        )?;
    drop(pepper);
    let yubikey = slot
        .yubikey_config
        .as_ref()
        .zip(slot.yubikey_challenge.as_ref());
    let binding = SlotBinding {
        version: FORMAT_VERSION,
        slot_id: &slot.slot_id,
        factor_mask: slot.factor_mask,
        params: &slot.params,
        yubikey,
        identity_commitment,
    };
    let dek = unwrap_slot_dek(&kek, &slot.wrapped_dek, &binding)?;
    drop(kek);
    Ok(dek)
}

/// Validates `enrollment`, rejects all-zero Device Keys, generates any 32-byte YubiKey challenge
/// (forcing non-zero byte 31 for `OtpHmacSha1` padding safety), derives the composite pepper +
/// Argon2id `KEK`, and wraps `dek` under `SlotBinding` AAD into a ready-to-insert `KeySlot`.
///
/// # Arguments
/// * `slot_id` - UUID assigned to the unlock slot.
/// * `enrollment` - Slot label, Master Password, mandatory 512-bit Device Key, optional YubiKey, and `KdfParams`.
/// * `dek` - Page-locked 256-bit vault `DEK` to wrap.
/// * `identity_commitment` - 48-byte `SHA-384` `vault_header` identity commitment bound into slot AAD.
///
/// # Returns
/// Constructed `KeySlot` ready for `insert_slot` or `update_slot`, or [`VaultError`] on validation,
/// hardware challenge, RNG, or KDF failure.
pub(super) fn prepare_slot(
    slot_id: &Uuid,
    enrollment: &NewSlotEnrollment<'_>,
    dek: &LockedKey,
    identity_commitment: &[u8; 48],
) -> Result<KeySlot, VaultError> {
    if enrollment
        .keyfile_factor
        .expose()
        .iter()
        .all(|byte| *byte == 0)
    {
        return Err(VaultError::Crypto("invalid all-zero device key"));
    }
    validate_slot_label(&enrollment.label)?;
    enrollment.kdf_params.validate()?;
    let mut yubikey_challenge = None;
    let mut yubikey_config = None;
    let mut yubikey_factor = None;
    if let Some((config, provider)) = enrollment.yubikey {
        config.validate()?;
        let mut challenge = [0u8; 32];
        getrandom::fill(&mut challenge).map_err(|_| VaultError::Rng)?;
        if matches!(config, YubiKeyConfig::OtpHmacSha1 { .. })
            && let Some(last) = challenge.get_mut(31)
            && *last == 0
        {
            *last = 1;
        }
        let response = provider.challenge_response(config, &challenge)?;
        yubikey_factor = Some(derive_hardware_factor(config, &challenge, response)?);
        yubikey_challenge = Some(challenge);
        yubikey_config = Some(config.clone());
    }
    let (factor_mask, pepper) = derive_composite_pepper(
        &enrollment.kdf_params.salt,
        enrollment.keyfile_factor,
        yubikey_factor.as_ref(),
    )?;
    drop(yubikey_factor);
    let kek = derive_slot_kek(enrollment.master_password, &pepper, &enrollment.kdf_params)?;
    drop(pepper);
    let yubikey = yubikey_config.as_ref().zip(yubikey_challenge.as_ref());
    let binding = SlotBinding {
        version: FORMAT_VERSION,
        slot_id,
        factor_mask,
        params: &enrollment.kdf_params,
        yubikey,
        identity_commitment,
    };
    let wrapped_dek = wrap_slot_dek(&kek, dek, &binding)?;
    drop(kek);
    Ok(KeySlot {
        slot_id_text: slot_id.to_string(),
        slot_id: *slot_id,
        factor_mask,
        kdf_params_blob: enrollment.kdf_params.canonical_bytes(),
        params: enrollment.kdf_params.clone(),
        yubikey_challenge,
        yubikey_config_blob: yubikey_config.as_ref().map(YubiKeyConfig::canonical_bytes),
        yubikey_config,
        wrapped_dek,
    })
}

/// Unwraps `header.slots_manifest` under `dek` with `identity_commitment` and `slots_sha384(slots)`
/// bound into AAD, then verifies exact 1:1 slot membership, valid slot labels, `security_state`,
/// `sync_state`, and `runtime_index` structural invariants.
///
/// # Arguments
/// * `dek` - Page-locked 256-bit vault Data Encryption Key.
/// * `header` - Parsed `vault_header` row containing `slots_manifest` and identity commitment inputs.
/// * `slots` - All `KeySlot` rows currently read from `vault_key_slots`.
///
/// # Returns
/// Authenticated [`SlotsManifest`], or `Err(VaultError::AuthenticationFailed)` if any slot, label,
/// sync state, security state, or runtime index invariant is tampered.
pub(super) fn verify_slots_manifest(
    dek: &LockedKey,
    header: &Header,
    slots: &[KeySlot],
) -> Result<SlotsManifest, VaultError> {
    let hash = slots_sha384(slots);
    let manifest = unwrap_slots_manifest(
        dek,
        &header.slots_manifest,
        FORMAT_VERSION,
        &header.identity_commitment(),
        &hash,
    )?;
    if manifest.version != FORMAT_VERSION || manifest.slots.len() != slots.len() {
        return Err(VaultError::AuthenticationFailed);
    }
    for slot in slots {
        let matching: Vec<&SlotMetadata> = manifest
            .slots
            .iter()
            .filter(|metadata| metadata.slot_id == slot.slot_id)
            .collect();
        if matching.len() != 1 {
            return Err(VaultError::AuthenticationFailed);
        }
        for metadata in matching {
            validate_slot_label(&metadata.label).map_err(|_| VaultError::AuthenticationFailed)?;
        }
    }
    manifest.security_state.validate()?;
    sync_engine::validate_sync_state(&manifest.sync_state)?;
    let _ = InMemoryRuntimeIndex::from_persisted(&manifest.runtime_index)?;
    Ok(manifest)
}

/// Re-reads `vault_key_slots` from `conn`, computes their canonical `SHA-384` digest, seals
/// `manifest` under a fresh single-use `HKDF-SHA384` + `AES-256-GCM` subkey derived from `dek`, and
/// updates `vault_header`'s `slots_manifest_*` columns.
///
/// # Arguments
/// * `conn` - Active SQLite transaction connection.
/// * `dek` - Page-locked 256-bit vault Data Encryption Key.
/// * `identity_commitment` - 48-byte `SHA-384` `vault_header` identity commitment bound into AAD.
/// * `manifest` - Updated `SlotsManifest` to encrypt and store.
///
/// # Returns
/// `Ok(())` when `vault_header` (`id = 1`) is updated, or [`VaultError::AuthenticationFailed`] /
/// [`VaultError`] on failure.
pub(super) fn refresh_slots_manifest(
    conn: &Connection,
    dek: &LockedKey,
    identity_commitment: &[u8; 48],
    manifest: &SlotsManifest,
) -> Result<(), VaultError> {
    let slots = read_slots(conn)?;
    let hash = slots_sha384(&slots);
    let manifest = wrap_slots_manifest(dek, FORMAT_VERSION, manifest, identity_commitment, &hash)?;
    let updated = conn.execute(
        "UPDATE vault_header
         SET slots_manifest_salt = ?1, slots_manifest_nonce = ?2, wrapped_slots_manifest = ?3
         WHERE id = 1",
        params![
            manifest.salt.as_slice(),
            manifest.nonce.as_slice(),
            manifest.ciphertext
        ],
    )?;
    if updated != 1 {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(())
}

/// Computes a deterministic, length-prefixed 48-byte `SHA-384` digest across all `KeySlot` rows
/// sorted lexicographically by `slot_id_text`, binding every slot column into `SlotsManifest` AAD.
///
/// # Arguments
/// * `slots` - Slice of `KeySlot` rows from `vault_key_slots`.
///
/// # Returns
/// 48-byte `[u8; 48]` `SHA-384` digest over the canonical ordered slot table.
pub(super) fn slots_sha384(slots: &[KeySlot]) -> [u8; 48] {
    let mut ordered: Vec<&KeySlot> = slots.iter().collect();
    ordered.sort_by(|left, right| left.slot_id_text.cmp(&right.slot_id_text));
    let mut hasher = Sha384::new();
    for slot in ordered {
        hash_field(&mut hasher, slot.slot_id_text.as_bytes());
        hash_field(&mut hasher, &i64::from(slot.factor_mask).to_le_bytes());
        hash_field(&mut hasher, &slot.kdf_params_blob);
        match &slot.yubikey_challenge {
            Some(challenge) => {
                hasher.update([1]);
                hash_field(&mut hasher, challenge);
            }
            None => hasher.update([0]),
        }
        match &slot.yubikey_config_blob {
            Some(config) => {
                hasher.update([1]);
                hash_field(&mut hasher, config);
            }
            None => hasher.update([0]),
        }
        hash_field(&mut hasher, &slot.wrapped_dek.salt);
        hash_field(&mut hasher, &slot.wrapped_dek.nonce);
        hash_field(&mut hasher, &slot.wrapped_dek.ciphertext);
    }
    let mut output = [0u8; 48];
    output.copy_from_slice(&hasher.finalize());
    output
}

/// Feeds a 64-bit little-endian byte length prefix followed by `bytes` into `hasher` to prevent
/// boundary-shifting collisions across variable-length fields.
///
/// # Arguments
/// * `hasher` - Mutable `Sha384` digest state.
/// * `bytes` - Raw field slice to length-prefix and absorb.
///
/// # Returns
/// `()` after updating `hasher`.
pub(super) fn hash_field(hasher: &mut Sha384, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

/// Rejects `path` with `ErrorKind::InvalidInput` if `std::fs::symlink_metadata` reports a symbolic
/// link, preventing symlink redirection attacks against `.vault` SQLite caches.
///
/// # Arguments
/// * `path` - Candidate `.vault` filesystem path to inspect without following symlinks.
///
/// # Returns
/// `Ok(())` when `path` is not a symbolic link, or `Err(VaultError::Io)` if it is a symlink.
pub(super) fn reject_symlink_path(path: &Path) -> Result<(), VaultError> {
    if let Ok(metadata) = std::fs::symlink_metadata(path)
        && metadata.file_type().is_symlink()
    {
        return Err(VaultError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "vault path must not be a symbolic link",
        )));
    }
    Ok(())
}

/// Best-effort cleanup removing a partially initialized `.vault` database file alongside any
/// companion `-wal` and `-shm` SQLite files when vault initialization fails.
///
/// # Arguments
/// * `path` - Base `.vault` filesystem path whose main, `-wal`, and `-shm` files should be unlinked.
///
/// # Returns
/// `()` after attempting removal of all three paths.
pub(super) fn cleanup_vault_files(path: &Path) {
    let _ = std::fs::remove_file(path);
    let mut wal = path.as_os_str().to_os_string();
    wal.push("-wal");
    let _ = std::fs::remove_file(std::path::PathBuf::from(wal));
    let mut shm = path.as_os_str().to_os_string();
    shm.push("-shm");
    let _ = std::fs::remove_file(std::path::PathBuf::from(shm));
}

/// Queries SQLite's per-connection `PRAGMA data_version` integer used to detect commits performed
/// by external SQLite connections.
///
/// # Arguments
/// * `conn` - Open SQLite connection.
///
/// # Returns
/// Current `i64` `PRAGMA data_version` counter, or `Err(VaultError::Storage)` on query failure.
pub(super) fn sqlite_data_version(conn: &Connection) -> Result<i64, VaultError> {
    conn.query_row("PRAGMA data_version", [], |row| row.get::<_, i64>(0))
        .map_err(VaultError::from)
}

/// Overwrites `dek_salt`, `dek_nonce`, and `wrapped_dek` across every row in `vault_key_slots`
/// in-place with equal-length CSPRNG bytes inside `transaction`, zeroizing transient buffers.
///
/// # Arguments
/// * `transaction` - Active `BEGIN IMMEDIATE` SQLite transaction on a vault undergoing Distress shredding.
///
/// # Returns
/// `Ok(())` once all slot `DEK` envelopes are overwritten, or [`VaultError`] on RNG or SQLite failure.
pub(super) fn shred_key_slot_deks(transaction: &Transaction<'_>) -> Result<(), VaultError> {
    let mut statement =
        transaction.prepare("SELECT slot_id, length(wrapped_dek) FROM vault_key_slots")?;
    let rows = statement.query_map([], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
    })?;
    let mut slot_lengths = Vec::new();
    for row in rows {
        slot_lengths.push(row?);
    }
    drop(statement);
    for (slot_id, length) in slot_lengths {
        let mut dek_salt = random_header_bytes(32)?;
        let mut dek_nonce = random_header_bytes(12)?;
        let mut random = random_header_bytes(
            usize::try_from(length).map_err(|_| VaultError::AuthenticationFailed)?,
        )?;
        transaction.execute(
            "UPDATE vault_key_slots
             SET dek_salt = ?1, dek_nonce = ?2, wrapped_dek = ?3
             WHERE slot_id = ?4",
            params![
                dek_salt.as_slice(),
                dek_nonce.as_slice(),
                random.as_slice(),
                slot_id
            ],
        )?;
        dek_salt.zeroize();
        dek_nonce.zeroize();
        random.zeroize();
    }
    Ok(())
}

/// Allocates a bounded (`1..=MAX_RECORD_CIPHERTEXT_BYTES`) `Zeroizing<Vec<u8>>` buffer filled with
/// OS CSPRNG bytes for in-place Distress header and slot overwriting.
///
/// # Arguments
/// * `length` - Exact byte length matching the existing SQLite column blob to overwrite in place.
///
/// # Returns
/// CSPRNG-filled `Zeroizing<Vec<u8>>` of `length` bytes, or [`VaultError::AuthenticationFailed`] /
/// [`VaultError::Rng`] if `length` is out of bounds or RNG fails.
pub(super) fn random_header_bytes(length: usize) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    random_header_bytes_bounded(length, MAX_RECORD_CIPHERTEXT_BYTES)
}

/// Allocates a bounded (`1..=max_length`) `Zeroizing<Vec<u8>>` buffer filled with OS CSPRNG bytes
/// for in-place Distress header and composite `SlotsManifest` (`<= 96 MiB + 528 B`) overwriting.
///
/// # Arguments
/// * `length` - Exact byte length matching the existing SQLite column blob to overwrite in place.
/// * `max_length` - Maximum permitted byte length for the target column (`MAX_RECORD_CIPHERTEXT_BYTES` or `MAX_SLOTS_MANIFEST_CIPHERTEXT_BYTES`).
///
/// # Returns
/// CSPRNG-filled `Zeroizing<Vec<u8>>` of `length` bytes, or [`VaultError::AuthenticationFailed`] /
/// [`VaultError::Rng`] if `length == 0`, `length > max_length`, or RNG fails.
pub(super) fn random_header_bytes_bounded(
    length: usize,
    max_length: usize,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    if length == 0 || length > max_length {
        return Err(VaultError::AuthenticationFailed);
    }
    let mut bytes = Zeroizing::new(vec![0u8; length]);
    getrandom::fill(bytes.as_mut_slice()).map_err(|_| VaultError::Rng)?;
    Ok(bytes)
}

/// Atomically creates an empty `.vault` file at `path` using `create_new(true)` (and Unix mode
/// `0600`) after rejecting symbolic links, failing if the file already exists.
///
/// # Arguments
/// * `path` - Target filesystem path for the new `.vault` SQLite cache.
///
/// # Returns
/// `Ok(())` once the exclusive regular file is created, or `Err(VaultError::Io)` if it exists or is a symlink.
pub(super) fn create_vault_file(path: &Path) -> Result<(), VaultError> {
    reject_symlink_path(path)?;
    let mut options = OpenOptions::new();
    options.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    drop(options.open(path)?);
    Ok(())
}

/// Generates a fresh hybrid `X25519` + `ML-KEM-1024` identity seed, 256-bit `recovery_seed`, and
/// initial blind-sync Setup Capsule state, then delegates to `initialize_with_identity`.
///
/// # Arguments
/// * `path` - Pre-created `.vault` filesystem path.
/// * `enrollment` - Primary human unlock slot credentials and Argon2id `KdfParams`.
///
/// # Returns
/// Initialized and unlocked [`Vault`] handle, or [`VaultError`] on cryptographic or SQLite failure.
pub(super) fn initialize_with_enrollment(
    path: &Path,
    enrollment: &NewSlotEnrollment<'_>,
) -> Result<Vault, VaultError> {
    let hybrid_seed = LockedHybridSeed::generate()?;
    let recovery_seed = LockedKey::generate()?;
    let profile = sync_engine::rotation_profile(&enrollment.kdf_params);
    let sync_state = sync_engine::initial_sync_state(
        &recovery_seed,
        &hybrid_seed,
        enrollment.master_password,
        profile,
    )?;
    initialize_with_identity(path, enrollment, hybrid_seed, sync_state, recovery_seed)
}

/// Populates a pre-created `.vault` SQLite database with the 4-table zero-metadata schema, fresh
/// `DEK`, wrapped `hybrid_seed`, primary `KeySlot`, `SlotsManifest`, `BlocksManifest`, `64` decoy
/// `vault_items` rows, and `16` decoy `vault_blocks` rows inside `BEGIN IMMEDIATE`, followed by
/// `PRAGMA wal_checkpoint(TRUNCATE)`.
///
/// # Arguments
/// * `path` - Pre-created `.vault` SQLite filesystem path.
/// * `enrollment` - Primary device-bound unlock slot enrollment parameters.
/// * `hybrid_seed` - Vault's hybrid `X25519` + `ML-KEM-1024` identity seed in locked memory.
/// * `sync_state` - Initial or bootstrapped `CloudSyncState` persisted inside `SlotsManifest`.
/// * `recovery_seed` - 256-bit `CYQ1` recovery seed persisted inside `SlotsManifest`.
///
/// # Returns
/// Initialized and unlocked [`Vault`] session handle, or [`VaultError`] if KDF, AEAD, or SQLite fails.
pub(super) fn initialize_with_identity(
    path: &Path,
    enrollment: &NewSlotEnrollment<'_>,
    hybrid_seed: LockedHybridSeed,
    sync_state: crate::sync::CloudSyncState,
    recovery_seed: LockedKey,
) -> Result<Vault, VaultError> {
    let dek = LockedKey::generate()?;
    let subkeys = SessionSubkeys::derive(&dek)?;
    let dek_commitment = derive_key_commitment(dek.expose());
    let public_key = derive_public_key_from_seed(&hybrid_seed);
    let slot_id = generate_uuid()?;
    let created_at_unix = current_unix_time()?;
    let wrapped_identity = wrap_hybrid_seed(
        &dek,
        &hybrid_seed,
        FORMAT_VERSION,
        CIPHER_SUITE_XCHACHA20_POLY1305,
        &dek_commitment,
    )?;
    let commitment = identity_envelope_commitment(
        FORMAT_VERSION,
        CIPHER_SUITE_XCHACHA20_POLY1305,
        &dek_commitment,
        &wrapped_identity,
    );
    let slot = prepare_slot(&slot_id, enrollment, &dek, &commitment)?;
    let unlocked_slot_requires_keyfile = slot.factor_mask & FACTOR_KEYFILE != 0;
    let slots = vec![slot];
    let hash = slots_sha384(&slots);
    let initial_created = if sync_state.channel_created_at_unix > 0 {
        sync_state.channel_created_at_unix
    } else {
        created_at_unix
    };
    let mut prepared_chaff = Vec::with_capacity(CHAFF_BUCKET_QUANTUM);
    let mut chaff_entries = Vec::with_capacity(CHAFF_BUCKET_QUANTUM);
    for _ in 0..CHAFF_BUCKET_QUANTUM {
        let id = generate_uuid()?;
        let record = generate_chaff_record()?;
        chaff_entries.push((id, 1));
        prepared_chaff.push((id, record));
    }
    let runtime_index = InMemoryRuntimeIndex {
        non_chaff_rows: 0,
        total_real_items: 0,
        active_real_items: 0,
        max_personal_hlc: HlcTimestamp::default(),
        folder_hlc_floors: std::collections::BTreeMap::new(),
        chaff_entries,
        shared_folder_ids: std::collections::BTreeSet::new(),
        personal_folder_ids: std::collections::BTreeSet::new(),
        file_parents: std::collections::BTreeMap::new(),
        files_by_parent: std::collections::BTreeMap::new(),
        shared_folder_members: std::collections::BTreeMap::new(),
        personal_folder_members: std::collections::BTreeMap::new(),
        unresolved_personal_folder_members: std::collections::BTreeMap::new(),
        trashed_record_ids: std::collections::BTreeSet::new(),
        guardian_pass_ids: std::collections::BTreeSet::new(),
    };
    let manifest = SlotsManifest {
        version: FORMAT_VERSION,
        recovery_seed: *recovery_seed.expose(),
        slots: vec![SlotMetadata {
            slot_id,
            label: enrollment.label.clone(),
            created_at_unix,
        }],
        sync_state: Box::new(sync_state),
        security_state: crate::lookout::VaultSecurityState::new(initial_created),
        runtime_index: runtime_index.to_persisted()?,
    };
    let slots_manifest = wrap_slots_manifest(&dek, FORMAT_VERSION, &manifest, &commitment, &hash)?;
    let mut block_ids = Vec::with_capacity(BLOCK_BUCKET_QUANTUM);
    let mut block_envelopes = Vec::with_capacity(BLOCK_BUCKET_QUANTUM);
    let mut initial_row_tags = std::collections::BTreeMap::new();
    for _ in 0..BLOCK_BUCKET_QUANTUM {
        let block_id = generate_uuid()?;
        let env = seal_chaff_block(&subkeys.attachment_key, &block_id)?;
        let tag = compute_block_row_tag(&block_id, &env.nonce, &env.ciphertext)?;
        initial_row_tags.insert(block_id, tag);
        block_envelopes.push(env);
        block_ids.push(block_id);
    }
    let blocks_hash = compute_blocks_table_commitment(&initial_row_tags)?;
    let blocks_manifest = wrap_blocks_manifest(
        &dek,
        &BlocksManifest {
            version: FORMAT_VERSION,
            total_blocks: BLOCK_BUCKET_QUANTUM as u32,
            chaff_ids_base64: encode_block_ids(&block_ids),
        },
        &commitment,
        &blocks_hash,
    )?;

    let mut conn = open_connection(path, true)?;
    let transaction = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    transaction.execute_batch(SCHEMA)?;
    insert_header(
        &transaction,
        CIPHER_SUITE_XCHACHA20_POLY1305,
        &dek_commitment,
        &wrapped_identity,
        &slots_manifest,
        &blocks_manifest,
    )?;
    for slot in &slots {
        insert_slot(&transaction, slot)?;
    }
    for (block_id, envelope) in block_ids.iter().zip(block_envelopes.iter()) {
        insert_block_row(&transaction, block_id, envelope)?;
    }
    let keys = VaultKeyRing {
        dek: &dek,
        subkeys: &subkeys,
    };
    for (chaff_id, chaff_record) in &prepared_chaff {
        write_record_row(&transaction, keys, chaff_id, chaff_record, false)?;
    }
    commit_tx(transaction, path)?;
    checkpoint(&conn, path)?;
    let data_version = sqlite_data_version(&conn)?;
    let initial_cache = CachedManifestState::new(
        data_version,
        commitment,
        slots_manifest.salt,
        slots_manifest.nonce,
        hash,
        manifest,
    )?;
    let initial_blocks_cache = CachedBlocksState {
        data_version,
        identity_commitment: commitment,
        blocks_manifest_salt: blocks_manifest.salt,
        blocks_manifest_nonce: blocks_manifest.nonce,
        chaff_ids: block_ids,
        row_tags: initial_row_tags,
    };
    Ok(Vault {
        db_path: path.to_path_buf(),
        conn,
        dek,
        subkeys,
        hybrid_seed,
        public_key,
        identity_commitment: commitment,
        unlocked_via_slot_id: slot_id,
        unlocked_slot_requires_keyfile,
        runtime_index: RefCell::new(runtime_index),
        manifest_cache: RefCell::new(Some(initial_cache)),
        blocks_cache: RefCell::new(Some(initial_blocks_cache)),
        index_data_version: Cell::new(Some(data_version)),
        items_verified_version: Cell::new(Some(data_version)),
        blocks_verified_version: Cell::new(Some(data_version)),
        clock: RefCell::new(HlcClock::new()?),
        folder_clocks: RefCell::new(std::collections::BTreeMap::new()),
        last_maintenance_warning: RefCell::new(None),
        defer_wal_checkpoint: Cell::new(false),
        wal_checkpoint_pending: Cell::new(false),
        deferred_wal_commits: Cell::new(0),
        items_mutation_epoch: Cell::new(0),
        breach_cache_mutation_epoch: Cell::new(0),
        shared_folder_required_upgrade_bytes: Cell::new(None),
    })
}

/// Opens a read-write SQLite connection to regular file `path` (rejecting symlinks), configures a
/// 5-second busy timeout, and applies `HARDENING_PRAGMAS` (`WAL`, `synchronous = FULL`,
/// `fullfsync = ON`, `checkpoint_fullfsync = ON`, `secure_delete = ON`, `temp_store = MEMORY`).
///
/// # Arguments
/// * `path` - Filesystem path to the `.vault` SQLite cache.
/// * `allow_create` - Whether `SQLITE_OPEN_CREATE` is included in the open flags.
///
/// # Returns
/// Hardened `rusqlite::Connection`, or [`VaultError::Io`] / [`VaultError::Storage`] if `path` is not a regular file or pragma setup fails.
pub(super) fn open_connection(path: &Path, allow_create: bool) -> Result<Connection, VaultError> {
    reject_symlink_path(path)?;
    if !allow_create && !std::fs::metadata(path)?.is_file() {
        return Err(VaultError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "vault path must be a regular file",
        )));
    }
    let mut flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    if allow_create {
        flags |= OpenFlags::SQLITE_OPEN_CREATE;
    }
    let conn = Connection::open_with_flags(path, flags)?;
    conn.busy_timeout(Duration::from_millis(5_000))?;
    conn.execute_batch(HARDENING_PRAGMAS)?;
    Ok(conn)
}

/// Opens a strictly read-only (`SQLITE_OPEN_READ_ONLY` + `PRAGMA query_only = ON`) SQLite
/// connection to regular file `path` (rejecting symlinks) for pre-authentication header and slot
/// inspection without touching disk state.
///
/// # Arguments
/// * `path` - Filesystem path to an existing regular `.vault` SQLite file.
///
/// # Returns
/// Read-only `rusqlite::Connection`, or [`VaultError::Io`] / [`VaultError::Storage`] on invalid path or open failure.
pub(super) fn open_readonly_query_connection(path: &Path) -> Result<Connection, VaultError> {
    reject_symlink_path(path)?;
    if !std::fs::metadata(path)?.is_file() {
        return Err(VaultError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "vault path must be a regular file",
        )));
    }
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.busy_timeout(Duration::from_millis(5_000))?;
    conn.execute_batch("PRAGMA query_only = ON; PRAGMA temp_store = MEMORY;")?;
    Ok(conn)
}

/// Commits an active SQLite `Transaction`, capturing its `BEGIN IMMEDIATE` `PRAGMA data_version`
/// right before commit and evaluating deterministic crash-durability failpoints
/// (`BeforeSqliteCommit` and `AfterSqliteCommit`) scoped to `db_path`.
///
/// # Arguments
/// * `transaction` - Active SQLite write transaction to commit.
/// * `db_path` - Path of the `.vault` database used for failpoint matching in tests.
///
/// # Returns
/// `Ok(tx_dv)` with the transaction's pre-commit `PRAGMA data_version` once `transaction.commit()`
/// and failpoint checks succeed, or [`VaultError`] on failure.
pub(super) fn commit_tx_with_dv(
    transaction: Transaction<'_>,
    db_path: &Path,
) -> Result<i64, VaultError> {
    crate::failpoints::check(
        db_path,
        crate::failpoints::CoreFailpoint::BeforeSqliteCommit,
    )?;
    let tx_dv = sqlite_data_version(&transaction)?;
    transaction.commit()?;
    crate::failpoints::check(db_path, crate::failpoints::CoreFailpoint::AfterSqliteCommit)?;
    Ok(tx_dv)
}

/// Commits an active SQLite `Transaction`, evaluating deterministic crash-durability failpoints
/// (`BeforeSqliteCommit` and `AfterSqliteCommit`) scoped to `db_path`.
///
/// # Arguments
/// * `transaction` - Active SQLite write transaction to commit.
/// * `db_path` - Path of the `.vault` database used for failpoint matching in tests.
///
/// # Returns
/// `Ok(())` once `transaction.commit()` and failpoint checks succeed, or [`VaultError`] on failure.
pub(super) fn commit_tx(transaction: Transaction<'_>, db_path: &Path) -> Result<(), VaultError> {
    commit_tx_with_dv(transaction, db_path).map(|_| ())
}

/// Executes `PRAGMA wal_checkpoint(TRUNCATE)` with up to `5` retries (`10 ms` backoff) so committed
/// WAL frames are fsynced into the main `.vault` file and `-wal` is truncated to zero bytes.
///
/// # Arguments
/// * `conn` - Open read-write SQLite connection.
/// * `db_path` - Path of the `.vault` database used for `CoreFailpoint::WalCheckpoint` checks.
///
/// # Returns
/// `Ok(())` when `busy == 0` and all WAL frames are checkpointed and truncated, or
/// `Err(VaultError::Crypto)` if an active reader blocks truncation across all attempts.
pub(super) fn checkpoint(conn: &Connection, db_path: &Path) -> Result<(), VaultError> {
    crate::failpoints::check(db_path, crate::failpoints::CoreFailpoint::WalCheckpoint)?;
    const MAX_CHECKPOINT_ATTEMPTS: usize = 5;
    for attempt in 0..MAX_CHECKPOINT_ATTEMPTS {
        let (busy, log, checkpointed) =
            conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            })?;
        if busy == 0 && (log <= 0 || log == checkpointed) {
            return Ok(());
        }
        if attempt + 1 < MAX_CHECKPOINT_ATTEMPTS {
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    Err(VaultError::Crypto(
        "SQLite WAL checkpoint busy; active reader prevented WAL truncation",
    ))
}

/// Estimates character-pool password entropy in bits (`char_count * log2(pool_size)`) for Lookout
/// weak-password detection without retaining any copy of `password`.
///
/// # Arguments
/// * `password` - Candidate password slice to evaluate.
///
/// # Returns
/// Estimated `f64` Shannon character-class entropy in bits (`0.0` for an empty password).
pub(super) fn password_entropy_bits(password: &str) -> f64 {
    let mut pool = 0u32;
    if password.bytes().any(|byte| byte.is_ascii_lowercase()) {
        pool = pool.saturating_add(26);
    }
    if password.bytes().any(|byte| byte.is_ascii_uppercase()) {
        pool = pool.saturating_add(26);
    }
    if password.bytes().any(|byte| byte.is_ascii_digit()) {
        pool = pool.saturating_add(10);
    }
    if !password.is_ascii() {
        pool = pool.saturating_add(100);
    }
    if password
        .chars()
        .any(|character| character.is_ascii_punctuation())
    {
        pool = pool.saturating_add(32);
    }
    if password.chars().any(char::is_whitespace) {
        pool = pool.saturating_add(1);
    }
    if pool == 0 {
        0.0
    } else {
        (password.chars().count() as f64) * (pool as f64).log2()
    }
}

/// Converts a Unix epoch timestamp in seconds into its UTC proleptic Gregorian `(year, month)` pair
/// for payment-card expiration comparisons.
///
/// # Arguments
/// * `now_unix` - Unix timestamp in seconds since `1970-01-01T00:00:00Z`.
///
/// # Returns
/// Tuple `(year, month)` with `month` in `1..=12`, or `Err(VaultError::Crypto)` on integer overflow.
pub(super) fn unix_year_month(now_unix: i64) -> Result<(i32, u32), VaultError> {
    let days = now_unix.div_euclid(86_400);
    let shifted = days
        .checked_add(719_468)
        .ok_or(VaultError::Crypto("date conversion overflow"))?;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted - era.saturating_mul(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era.saturating_add(era.saturating_mul(400));
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let month = month_prime + if month_prime < 10 { 3 } else { -9 };
    let year = year + if month <= 2 { 1 } else { 0 };
    Ok((
        i32::try_from(year).map_err(|_| VaultError::Crypto("date conversion overflow"))?,
        u32::try_from(month).map_err(|_| VaultError::Crypto("date conversion overflow"))?,
    ))
}

/// Reads the current system wall clock in whole seconds since the Unix epoch.
///
/// # Arguments
/// * None.
///
/// # Returns
/// Current `i64` Unix epoch timestamp in seconds, or `Err(VaultError::Crypto)` if the system clock
/// precedes `UNIX_EPOCH` or overflows `i64`.
pub(super) fn current_unix_time() -> Result<i64, VaultError> {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| VaultError::Crypto("system clock is before the Unix epoch"))?
        .as_secs();
    i64::try_from(seconds).map_err(|_| VaultError::Crypto("system timestamp overflow"))
}

/// Reads the current system wall clock in milliseconds since the Unix epoch for HLC ticking.
///
/// # Arguments
/// * None.
///
/// # Returns
/// Current `u64` Unix epoch timestamp in milliseconds, or `Err(VaultError::Crypto)` if the system
/// clock precedes `UNIX_EPOCH` or overflows `u64`.
pub(super) fn current_wall_ms() -> Result<u64, VaultError> {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| VaultError::Crypto("system clock is before the Unix epoch"))?
        .as_millis();
    u64::try_from(millis).map_err(|_| VaultError::Crypto("system timestamp overflow"))
}

/// Generates a random RFC 4122 v4 `Uuid` from OS CSPRNG bytes, resampling on the negligible chance
/// it collides with `INTEGRATION_SETTINGS_RECORD_ID`.
///
/// # Arguments
/// * None.
///
/// # Returns
/// Fresh random `Uuid`, or `Err(VaultError::Rng)` if the OS CSPRNG fails.
pub(super) fn generate_uuid() -> Result<Uuid, VaultError> {
    loop {
        let mut random_bytes = [0u8; 16];
        getrandom::fill(&mut random_bytes).map_err(|_| VaultError::Rng)?;
        let candidate = uuid::Builder::from_random_bytes(random_bytes).into_uuid();
        if !is_reserved_system_record_id(&candidate) {
            return Ok(candidate);
        }
    }
}

/// Performs a bounded syntactic check determining whether `raw` looks like an email address
/// candidate (`local@domain.tld`, `3..=320` bytes, free of whitespace, control, and Unicode bidi
/// characters) for opt-in account-breach auditing.
///
/// # Arguments
/// * `raw` - Candidate username or identity email string.
///
/// # Returns
/// `true` if `raw.trim()` satisfies basic email syntax without disallowed characters, or `false` otherwise.
pub(super) fn looks_like_email_addr(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.len() < 3
        || trimmed.len() > 320
        || trimmed
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control() || crate::envelope::is_bidi_control(ch))
    {
        return false;
    }
    let Some((local, domain)) = trimmed.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && !domain.is_empty()
        && !domain.contains('@')
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
}

/// Validates an unlock-slot or shared-folder member label (`1..=64` Unicode scalar values, free of
/// control and Unicode bidirectional override characters).
///
/// # Arguments
/// * `label` - Candidate slot or member display label.
///
/// # Returns
/// `Ok(())` when `label` is valid, or `Err(VaultError::Crypto("invalid unlock slot label"))` otherwise.
pub fn validate_slot_label(label: &str) -> Result<(), VaultError> {
    let length = label.chars().count();
    if !(1..=64).contains(&length)
        || label
            .chars()
            .any(|character| character.is_control() || crate::envelope::is_bidi_control(character))
    {
        return Err(VaultError::Crypto("invalid unlock slot label"));
    }
    Ok(())
}

/// Validates a personal folder display name (`1..=MAX_PERSONAL_FOLDER_NAME_CHARS` characters, free
/// of control and Unicode bidirectional override characters).
///
/// # Arguments
/// * `name` - Candidate personal folder name.
///
/// # Returns
/// `Ok(())` when `name` is valid, or `Err(VaultError::Crypto("invalid personal folder name"))` otherwise.
pub fn validate_personal_folder_name(name: &str) -> Result<(), VaultError> {
    if name.is_empty()
        || name.chars().count() > crate::envelope::MAX_PERSONAL_FOLDER_NAME_CHARS
        || name
            .chars()
            .any(|character| character.is_control() || crate::envelope::is_bidi_control(character))
    {
        return Err(VaultError::Crypto("invalid personal folder name"));
    }
    Ok(())
}

/// Validates a shared folder display name (`1..=256` Unicode scalar values, free of control and
/// Unicode bidirectional override characters).
///
/// # Arguments
/// * `name` - Candidate shared folder name.
///
/// # Returns
/// `Ok(())` when `name` is valid, or `Err(VaultError::Crypto("invalid shared folder name"))` otherwise.
pub fn validate_folder_name(name: &str) -> Result<(), VaultError> {
    if name.is_empty()
        || name.chars().count() > 256
        || name
            .chars()
            .any(|character| character.is_control() || crate::envelope::is_bidi_control(character))
    {
        return Err(VaultError::Crypto("invalid shared folder name"));
    }
    Ok(())
}

/// Inserts the singleton `vault_header` row (`id = 1`, `version = 1`) containing `cipher_suite`,
/// `dek_commitment`, `wrapped_identity`, `slots_manifest`, and `blocks_manifest` during initial
/// vault creation.
///
/// # Arguments
/// * `transaction` - Active `BEGIN IMMEDIATE` initialization transaction.
/// * `cipher_suite` - Record/file AEAD suite identifier (`CIPHER_SUITE_XCHACHA20_POLY1305 = 1`).
/// * `dek_commitment` - 32-byte `BLAKE3` commitment over `DEK`.
/// * `wrapped_identity` - `DEK`-wrapped hybrid `X25519` + `ML-KEM-1024` identity seed envelope.
/// * `slots_manifest` - `DEK`-wrapped initial `SlotsManifest` envelope.
/// * `blocks_manifest` - `DEK`-wrapped initial `BlocksManifest` envelope.
///
/// # Returns
/// `Ok(())` once the singleton header row is inserted, or `Err(VaultError::Storage)` on failure.
pub(super) fn insert_header(
    transaction: &Transaction<'_>,
    cipher_suite: u8,
    dek_commitment: &[u8; 32],
    wrapped_identity: &DerivedAeadEnvelope,
    slots_manifest: &DerivedAeadEnvelope,
    blocks_manifest: &DerivedAeadEnvelope,
) -> Result<(), VaultError> {
    transaction.execute(
        "INSERT INTO vault_header (
            id, version, cipher_suite, dek_commitment,
            identity_salt, identity_nonce, wrapped_identity_seed,
            slots_manifest_salt, slots_manifest_nonce,
            blocks_manifest_salt, blocks_manifest_nonce,
            wrapped_slots_manifest, wrapped_blocks_manifest
         ) VALUES (1, 1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        params![
            i64::from(cipher_suite),
            dek_commitment.as_slice(),
            wrapped_identity.salt.as_slice(),
            wrapped_identity.nonce.as_slice(),
            wrapped_identity.ciphertext.as_slice(),
            slots_manifest.salt.as_slice(),
            slots_manifest.nonce.as_slice(),
            blocks_manifest.salt.as_slice(),
            blocks_manifest.nonce.as_slice(),
            slots_manifest.ciphertext,
            blocks_manifest.ciphertext
        ],
    )?;
    Ok(())
}

/// Inserts a prepared device-bound `KeySlot` row into `vault_key_slots`.
///
/// # Arguments
/// * `transaction` - Active `BEGIN IMMEDIATE` SQLite transaction.
/// * `slot` - Prepared `KeySlot` containing canonical `kdf_params_blob`, optional YubiKey fields, and `wrapped_dek`.
///
/// # Returns
/// `Ok(())` once the slot row is inserted, or `Err(VaultError::Storage)` on failure.
pub(super) fn insert_slot(transaction: &Transaction<'_>, slot: &KeySlot) -> Result<(), VaultError> {
    let challenge = slot
        .yubikey_challenge
        .as_ref()
        .map(|value| value.as_slice());
    transaction.execute(
        "INSERT INTO vault_key_slots (
            slot_id, factor_mask, kdf_params,
            yubikey_challenge, yubikey_config,
            dek_salt, dek_nonce, wrapped_dek
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            slot.slot_id_text,
            slot.factor_mask,
            slot.kdf_params_blob,
            challenge,
            slot.yubikey_config_blob,
            slot.wrapped_dek.salt.as_slice(),
            slot.wrapped_dek.nonce.as_slice(),
            slot.wrapped_dek.ciphertext
        ],
    )?;
    Ok(())
}

/// Updates an existing `vault_key_slots` row in place by `slot.slot_id_text` during Master Password
/// and KDF credential rotation.
///
/// # Arguments
/// * `transaction` - Active `BEGIN IMMEDIATE` SQLite transaction.
/// * `slot` - Re-keyed `KeySlot` preserving `slot_id` and mandatory Device Key binding.
///
/// # Returns
/// `Ok(())` when `1` row is updated, or [`VaultError::SlotNotFound`] if `slot_id` was missing.
pub(super) fn update_slot(transaction: &Transaction<'_>, slot: &KeySlot) -> Result<(), VaultError> {
    let challenge = slot
        .yubikey_challenge
        .as_ref()
        .map(|value| value.as_slice());
    let updated = transaction.execute(
        "UPDATE vault_key_slots SET
            factor_mask = ?2, kdf_params = ?3,
            yubikey_challenge = ?4, yubikey_config = ?5,
            dek_salt = ?6, dek_nonce = ?7, wrapped_dek = ?8
         WHERE slot_id = ?1",
        params![
            slot.slot_id_text,
            slot.factor_mask,
            slot.kdf_params_blob,
            challenge,
            slot.yubikey_config_blob,
            slot.wrapped_dek.salt.as_slice(),
            slot.wrapped_dek.nonce.as_slice(),
            slot.wrapped_dek.ciphertext
        ],
    )?;
    if updated != 1 {
        return Err(VaultError::SlotNotFound(slot.slot_id));
    }
    Ok(())
}

/// Checks pre-AEAD ciphertext framing for `BlocksManifest`: non-empty 512-byte padded payload plus
/// 16-byte AES-256-GCM tag, bounded by `MAX_RECORD_CIPHERTEXT_BYTES`.
///
/// # Arguments
/// * `ciphertext` - Raw `wrapped_blocks_manifest` blob read from `vault_header`.
///
/// # Returns
/// `true` if `ciphertext` has valid 512-byte block padding + 16-byte tag within bounds, or `false` otherwise.
pub(super) fn valid_manifest_ciphertext(ciphertext: &[u8]) -> bool {
    ciphertext.len().checked_sub(16).is_some_and(|len| {
        len >= 512 && len.is_multiple_of(512) && ciphertext.len() <= MAX_RECORD_CIPHERTEXT_BYTES
    })
}

/// Checks pre-AEAD ciphertext framing for `SlotsManifest`: non-empty 512-byte padded payload plus
/// 16-byte AES-256-GCM tag, bounded by `MAX_SLOTS_MANIFEST_CIPHERTEXT_BYTES` (`96 MiB + 512 B + 16 B`)
/// to accommodate 100,000+-item composite `SlotsManifest` tables.
///
/// # Arguments
/// * `ciphertext` - Raw `wrapped_slots_manifest` blob read from `vault_header`.
///
/// # Returns
/// `true` if `ciphertext` has valid 512-byte block padding + 16-byte tag within bounds, or `false` otherwise.
pub(super) fn valid_slots_manifest_ciphertext(ciphertext: &[u8]) -> bool {
    ciphertext.len().checked_sub(16).is_some_and(|len| {
        len >= 512
            && len.is_multiple_of(512)
            && ciphertext.len() <= MAX_SLOTS_MANIFEST_CIPHERTEXT_BYTES
    })
}

/// Queries the singleton `vault_header` row (`id = 1`) and validates `FORMAT_VERSION`,
/// `CIPHER_SUITE_XCHACHA20_POLY1305`, 32-byte `dek_commitment`, 112-byte `wrapped_identity_seed`,
/// and pre-AEAD 512-byte padded ciphertext bounds on `wrapped_slots_manifest` and
/// `wrapped_blocks_manifest`.
///
/// # Arguments
/// * `conn` - Open SQLite connection or active transaction.
///
/// # Returns
/// Parsed `Header` struct, or `Err(VaultError::AuthenticationFailed)` if missing or out of bounds.
pub(super) fn read_header(conn: &Connection) -> Result<Header, VaultError> {
    crate::failpoints::record_db_header_blob_reads(conn.path(), 1);
    let row = conn
        .query_row(
            "SELECT version, cipher_suite, dek_commitment,
                    identity_salt, identity_nonce, wrapped_identity_seed,
                    slots_manifest_salt, slots_manifest_nonce, wrapped_slots_manifest,
                    blocks_manifest_salt, blocks_manifest_nonce, wrapped_blocks_manifest
             FROM vault_header WHERE id = 1",
            [],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                    row.get::<_, Vec<u8>>(3)?,
                    row.get::<_, Vec<u8>>(4)?,
                    row.get::<_, Vec<u8>>(5)?,
                    row.get::<_, Vec<u8>>(6)?,
                    row.get::<_, Vec<u8>>(7)?,
                    row.get::<_, Vec<u8>>(8)?,
                    row.get::<_, Vec<u8>>(9)?,
                    row.get::<_, Vec<u8>>(10)?,
                    row.get::<_, Vec<u8>>(11)?,
                ))
            },
        )
        .optional()?
        .ok_or(VaultError::AuthenticationFailed)?;
    let (
        version,
        cipher_suite,
        dek_commitment,
        identity_salt,
        identity_nonce,
        wrapped_identity,
        manifest_salt,
        manifest_nonce,
        wrapped_manifest,
        blocks_salt,
        blocks_nonce,
        wrapped_blocks,
    ) = row;
    let cipher_suite = u8::try_from(cipher_suite).map_err(|_| VaultError::AuthenticationFailed)?;
    if version != i64::from(FORMAT_VERSION)
        || cipher_suite != CIPHER_SUITE_XCHACHA20_POLY1305
        || dek_commitment.len() != 32
        || wrapped_identity.len() != 96 + 16
        || !valid_slots_manifest_ciphertext(&wrapped_manifest)
        || !valid_manifest_ciphertext(&wrapped_blocks)
    {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(Header {
        cipher_suite,
        dek_commitment: bytes_to_array(&dek_commitment)?,
        wrapped_identity: DerivedAeadEnvelope {
            salt: bytes_to_array(&identity_salt)?,
            nonce: bytes_to_array(&identity_nonce)?,
            ciphertext: wrapped_identity,
        },
        slots_manifest: DerivedAeadEnvelope {
            salt: bytes_to_array(&manifest_salt)?,
            nonce: bytes_to_array(&manifest_nonce)?,
            ciphertext: wrapped_manifest,
        },
        blocks_manifest: DerivedAeadEnvelope {
            salt: bytes_to_array(&blocks_salt)?,
            nonce: bytes_to_array(&blocks_nonce)?,
            ciphertext: wrapped_blocks,
        },
    })
}

/// Inline `vault_header` stamp projection avoiding `wrapped_slots_manifest` (`<= 16 MiB`) and
/// `wrapped_blocks_manifest` overflow-page BLOB copies on warm cache hits.
pub(super) struct HeaderManifestStamps {
    pub(super) cipher_suite: u8,
    pub(super) dek_commitment: [u8; 32],
    pub(super) wrapped_identity: DerivedAeadEnvelope,
    pub(super) slots_manifest_salt: [u8; 32],
    pub(super) slots_manifest_nonce: [u8; 12],
    pub(super) blocks_manifest_salt: [u8; 32],
    pub(super) blocks_manifest_nonce: [u8; 12],
}

impl HeaderManifestStamps {
    /// Computes the 48-byte `SHA-384` `identity_commitment` from inline `vault_header` columns.
    ///
    /// # Arguments
    /// * `self` - Validated [`HeaderManifestStamps`] projection.
    ///
    /// # Returns
    /// 48-byte `[u8; 48]` `SHA-384` identity commitment digest.
    pub(super) fn identity_commitment(&self) -> [u8; 48] {
        identity_envelope_commitment(
            FORMAT_VERSION,
            self.cipher_suite,
            &self.dek_commitment,
            &self.wrapped_identity,
        )
    }

    /// Converts these inline stamps into a `Header` shell carrying `wrapped_identity` and manifest
    /// `(salt, nonce)` stamps without allocating multi-megabyte manifest ciphertext BLOBs.
    ///
    /// # Arguments
    /// * `self` - Validated [`HeaderManifestStamps`] projection.
    ///
    /// # Returns
    /// `Header` suitable for `identity_commitment()` and stamp comparisons on warm transactions.
    pub(super) fn into_stamp_only_header(self) -> Header {
        Header {
            cipher_suite: self.cipher_suite,
            dek_commitment: self.dek_commitment,
            wrapped_identity: self.wrapped_identity,
            slots_manifest: DerivedAeadEnvelope {
                salt: self.slots_manifest_salt,
                nonce: self.slots_manifest_nonce,
                ciphertext: Vec::new(),
            },
            blocks_manifest: DerivedAeadEnvelope {
                salt: self.blocks_manifest_salt,
                nonce: self.blocks_manifest_nonce,
                ciphertext: Vec::new(),
            },
        }
    }
}

/// Queries the fixed-width Page-1 `vault_header` identity and manifest `(salt, nonce)` stamp
/// columns (`278` inline bytes, positioned strictly before `wrapped_slots_manifest` and
/// `wrapped_blocks_manifest`) without traversing any SQLite overflow pages.
///
/// # Arguments
/// * `conn` - Open SQLite connection or active transaction.
///
/// # Returns
/// Validated [`HeaderManifestStamps`], or [`VaultError::AuthenticationFailed`] if missing or malformed.
pub(super) fn read_header_manifest_stamps(
    conn: &Connection,
) -> Result<HeaderManifestStamps, VaultError> {
    let mut stmt = conn.prepare_cached(
        "SELECT version, cipher_suite, dek_commitment,
                identity_salt, identity_nonce, wrapped_identity_seed,
                slots_manifest_salt, slots_manifest_nonce,
                blocks_manifest_salt, blocks_manifest_nonce
         FROM vault_header WHERE id = 1",
    )?;
    let row = stmt
        .query_row([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, Vec<u8>>(2)?,
                row.get::<_, Vec<u8>>(3)?,
                row.get::<_, Vec<u8>>(4)?,
                row.get::<_, Vec<u8>>(5)?,
                row.get::<_, Vec<u8>>(6)?,
                row.get::<_, Vec<u8>>(7)?,
                row.get::<_, Vec<u8>>(8)?,
                row.get::<_, Vec<u8>>(9)?,
            ))
        })
        .optional()?
        .ok_or(VaultError::AuthenticationFailed)?;
    let (
        version,
        cipher_suite,
        dek_commitment,
        identity_salt,
        identity_nonce,
        wrapped_identity,
        slots_salt,
        slots_nonce,
        blocks_salt,
        blocks_nonce,
    ) = row;
    let cipher_suite = u8::try_from(cipher_suite).map_err(|_| VaultError::AuthenticationFailed)?;
    if version != i64::from(FORMAT_VERSION)
        || cipher_suite != CIPHER_SUITE_XCHACHA20_POLY1305
        || dek_commitment.len() != 32
        || wrapped_identity.len() != 96 + 16
    {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(HeaderManifestStamps {
        cipher_suite,
        dek_commitment: bytes_to_array(&dek_commitment)?,
        wrapped_identity: DerivedAeadEnvelope {
            salt: bytes_to_array(&identity_salt)?,
            nonce: bytes_to_array(&identity_nonce)?,
            ciphertext: wrapped_identity,
        },
        slots_manifest_salt: bytes_to_array(&slots_salt)?,
        slots_manifest_nonce: bytes_to_array(&slots_nonce)?,
        blocks_manifest_salt: bytes_to_array(&blocks_salt)?,
        blocks_manifest_nonce: bytes_to_array(&blocks_nonce)?,
    })
}

/// Queries inline Page-1 `vault_header` stamps via [`read_header_manifest_stamps`] and verifies in
/// constant time that their `SHA-384` `identity_commitment` matches `expected_identity_commitment`.
///
/// # Arguments
/// * `conn` - Open SQLite connection or active transaction.
/// * `expected_identity_commitment` - Authenticated 48-byte `identity_commitment` pinned on [`Vault`].
///
/// # Returns
/// Verified [`HeaderManifestStamps`], or [`VaultError::AuthenticationFailed`] on tampering.
pub(super) fn read_verified_header_manifest_stamps(
    conn: &Connection,
    expected_identity_commitment: &[u8; 48],
) -> Result<HeaderManifestStamps, VaultError> {
    let stamps = read_header_manifest_stamps(conn)?;
    if !bool::from(
        stamps
            .identity_commitment()
            .ct_eq(expected_identity_commitment),
    ) {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(stamps)
}

/// Reads all rows from `vault_key_slots ORDER BY slot_id ASC` (`1..=MAX_UNLOCK_SLOTS`), validating
/// canonical lowercase UUIDs, mandatory `FACTOR_KEYFILE`, canonical 28-byte `KdfParams`, consistent
/// optional YubiKey challenge/config pairs, and 48-byte `wrapped_dek` lengths prior to KDF execution.
///
/// # Arguments
/// * `conn` - Open SQLite connection or active transaction.
///
/// # Returns
/// Ordered `Vec<KeySlot>` containing `1..=16` validated unlock slots, or
/// `Err(VaultError::AuthenticationFailed)` if empty, over capacity, or malformed.
pub(super) fn read_slots(conn: &Connection) -> Result<Vec<KeySlot>, VaultError> {
    let mut statement = conn.prepare(
        "SELECT slot_id, factor_mask, kdf_params,
                yubikey_challenge, yubikey_config,
                dek_salt, dek_nonce, wrapped_dek
         FROM vault_key_slots ORDER BY slot_id ASC LIMIT 17",
    )?;
    let rows = statement.query_map([], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, i64>(1)?,
            row.get::<_, Vec<u8>>(2)?,
            row.get::<_, Option<Vec<u8>>>(3)?,
            row.get::<_, Option<Vec<u8>>>(4)?,
            row.get::<_, Vec<u8>>(5)?,
            row.get::<_, Vec<u8>>(6)?,
            row.get::<_, Vec<u8>>(7)?,
        ))
    })?;
    let mut slots = Vec::new();
    let mut seen_slot_ids = std::collections::BTreeSet::new();
    for row in rows {
        let (
            slot_id_text,
            factor_mask,
            kdf_params_blob,
            challenge,
            config_blob,
            dek_salt,
            dek_nonce,
            wrapped_dek,
        ) = row?;
        let slot_id = parse_canonical_uuid(&slot_id_text)?;
        if !seen_slot_ids.insert(slot_id) {
            return Err(VaultError::AuthenticationFailed);
        }
        let factor_mask =
            u8::try_from(factor_mask).map_err(|_| VaultError::AuthenticationFailed)?;
        if factor_mask & FACTOR_KEYFILE == 0
            || factor_mask & !(FACTOR_KEYFILE | FACTOR_YUBIKEY) != 0
            || kdf_params_blob.len() != 28
            || wrapped_dek.len() != 32 + 16
        {
            return Err(VaultError::AuthenticationFailed);
        }
        let params = KdfParams::from_canonical_bytes(&kdf_params_blob)?;
        let yubikey_challenge = challenge.as_deref().map(bytes_to_array::<32>).transpose()?;
        let yubikey_config = config_blob
            .as_deref()
            .map(YubiKeyConfig::from_canonical_bytes)
            .transpose()?;
        let requires_yubikey = factor_mask & FACTOR_YUBIKEY != 0;
        if requires_yubikey != (yubikey_challenge.is_some() && yubikey_config.is_some())
            || (!requires_yubikey && (yubikey_challenge.is_some() || yubikey_config.is_some()))
            || config_blob
                .as_ref()
                .is_some_and(|config| config.len() > 4096)
        {
            return Err(VaultError::AuthenticationFailed);
        }
        slots.push(KeySlot {
            slot_id_text,
            slot_id,
            factor_mask,
            params,
            kdf_params_blob,
            yubikey_challenge,
            yubikey_config_blob: config_blob,
            yubikey_config,
            wrapped_dek: DerivedAeadEnvelope {
                salt: bytes_to_array(&dek_salt)?,
                nonce: bytes_to_array(&dek_nonce)?,
                ciphertext: wrapped_dek,
            },
        });
    }
    if slots.is_empty() || slots.len() > MAX_UNLOCK_SLOTS {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(slots)
}
