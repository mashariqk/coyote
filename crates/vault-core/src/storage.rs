// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

use std::{
    fs::OpenOptions,
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use rusqlite::{
    Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior, params,
};
use secrecy::SecretString;
use sha2::{Digest, Sha384};
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    VaultError,
    crypto::{
        DerivedAeadEnvelope, FACTOR_KEYFILE, FACTOR_YUBIKEY, KdfParams, SlotBinding, SlotMetadata,
        SlotsManifest, bytes_to_array, derive_composite_pepper, derive_slot_kek,
        identity_envelope_commitment, unwrap_hybrid_seed, unwrap_slot_dek, unwrap_slots_manifest,
        wrap_hybrid_seed, wrap_slot_dek, wrap_slots_manifest,
    },
    envelope::{
        MAX_RECORD_CIPHERTEXT_BYTES, RecordKind, VaultRecord, decrypt_record, encrypt_record,
        generate_chaff_record, unpad_payload,
    },
    hardware::{HardwareKeyProvider, YubiKeyConfig, derive_hardware_factor},
    keyfile::derive_keyfiles_factor,
    memory::{LockedHybridSeed, LockedKey},
    pqc::{
        HybridPublicKey, RecipientKeyBundle, SealedShareEnvelope, derive_public_key_from_seed,
        open_share_payload,
    },
    sharing::{
        FolderInviteEnvelope, FolderKeyGrant, MAX_FOLDER_MEMBERS, SharedFolderMeta,
        SharedFolderSummary, SharedFolderSyncBundle, grant_from_meta, grants_sha384, locked_fek,
        sealed_folder_grant, shared_sync_aad, validate_folder_grant,
    },
    sync::{
        EncryptedSyncBundle, FieldClocks, HlcClock, HlcTimestamp, MAX_SYNC_BUNDLE_CIPHERTEXT_BYTES,
        SyncMergeReport, merge_crdt_records, pad_sync_bytes, unpad_sync_bytes,
    },
};

pub const FORMAT_VERSION: u32 = 1;
pub const MAX_UNLOCK_SLOTS: usize = 16;
pub const CHAFF_BUCKET_QUANTUM: usize = 64;
pub const MIN_CHAFF_RESERVE: usize = 16;

const HARDENING_PRAGMAS: &str = "
PRAGMA journal_mode = WAL;
PRAGMA synchronous = FULL;
PRAGMA secure_delete = ON;
PRAGMA foreign_keys = ON;
PRAGMA temp_store = MEMORY;
";

const SCHEMA: &str = "
CREATE TABLE vault_header (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    version INTEGER NOT NULL CHECK (version = 1),
    identity_salt BLOB NOT NULL,
    identity_nonce BLOB NOT NULL,
    wrapped_identity_seed BLOB NOT NULL,
    slots_manifest_salt BLOB NOT NULL,
    slots_manifest_nonce BLOB NOT NULL,
    wrapped_slots_manifest BLOB NOT NULL
);

CREATE TABLE vault_key_slots (
    slot_id TEXT PRIMARY KEY,
    factor_mask INTEGER NOT NULL CHECK (factor_mask BETWEEN 1 AND 3),
    kdf_params BLOB NOT NULL,
    yubikey_challenge BLOB,
    yubikey_config BLOB,
    dek_salt BLOB NOT NULL,
    dek_nonce BLOB NOT NULL,
    wrapped_dek BLOB NOT NULL
);

CREATE TABLE vault_items (
    id TEXT PRIMARY KEY,
    record_salt BLOB NOT NULL,
    nonce BLOB NOT NULL,
    ciphertext BLOB NOT NULL
);
";

#[derive(Debug, Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct ItemSummary {
    #[zeroize(skip)]
    pub id: Uuid,
    pub revision: u64,
    pub title: String,
    pub username: String,
    pub url: Option<String>,
    pub updated_at_unix: i64,
    #[zeroize(skip)]
    pub folder_id: Option<Uuid>,
}

pub struct UnlockFactors<'a> {
    pub master_password: &'a SecretString,
    pub keyfile_factor: Option<&'a LockedKey>,
    pub hardware_provider: Option<&'a dyn HardwareKeyProvider>,
    pub target_slot_id: Option<Uuid>,
}

pub struct NewSlotEnrollment<'a> {
    pub label: String,
    pub master_password: &'a SecretString,
    pub keyfile_factor: Option<&'a LockedKey>,
    pub yubikey: Option<(&'a YubiKeyConfig, &'a dyn HardwareKeyProvider)>,
    pub kdf_params: KdfParams,
}

pub struct OwnedSlotEnrollment<'a> {
    pub label: String,
    pub master_password: SecretString,
    pub keyfile_factor: Option<LockedKey>,
    pub yubikey: Option<(YubiKeyConfig, &'a dyn HardwareKeyProvider)>,
    pub kdf_params: KdfParams,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeySlotSummary {
    pub slot_id: Uuid,
    pub label: String,
    pub requires_keyfile: bool,
    pub yubikey_config: Option<YubiKeyConfig>,
    pub created_at_unix: i64,
}

struct Header {
    wrapped_identity: DerivedAeadEnvelope,
    slots_manifest: DerivedAeadEnvelope,
}

impl Header {
    fn identity_commitment(&self) -> [u8; 48] {
        identity_envelope_commitment(FORMAT_VERSION, &self.wrapped_identity)
    }
}

struct KeySlot {
    slot_id_text: String,
    slot_id: Uuid,
    factor_mask: u8,
    params: KdfParams,
    kdf_params_blob: Vec<u8>,
    yubikey_challenge: Option<[u8; 32]>,
    yubikey_config_blob: Option<Vec<u8>>,
    yubikey_config: Option<YubiKeyConfig>,
    wrapped_dek: DerivedAeadEnvelope,
}

pub struct Vault {
    conn: Connection,
    dek: LockedKey,
    hybrid_seed: LockedHybridSeed,
    public_key: HybridPublicKey,
    unlocked_via_slot_id: Uuid,
    unlocked_slot_requires_keyfile: bool,
    chaff_entries: Option<Vec<(Uuid, u64)>>,
    clock: HlcClock,
}

impl Vault {
    pub fn init_with_enrollment(
        path: &Path,
        enrollment: NewSlotEnrollment<'_>,
    ) -> Result<Self, VaultError> {
        enrollment.kdf_params.validate()?;
        validate_slot_label(&enrollment.label)?;
        create_vault_file(path)?;
        let result = initialize_with_enrollment(path, &enrollment);
        if result.is_err() {
            let _ = std::fs::remove_file(path);
        }
        result
    }

    pub fn open_with_keyfiles(
        path: &Path,
        master_password: &SecretString,
        keyfile_paths: &[&Path],
    ) -> Result<Self, VaultError> {
        let keyfile = derive_keyfiles_factor(keyfile_paths)?;
        Self::open_with_factors(
            path,
            UnlockFactors {
                master_password,
                keyfile_factor: Some(&keyfile),
                hardware_provider: None,
                target_slot_id: None,
            },
        )
    }

    pub fn open_with_factors(path: &Path, factors: UnlockFactors<'_>) -> Result<Self, VaultError> {
        Self::open_with_default_keyfile_fallback(path, factors, None)
    }

    pub fn open_with_default_keyfile_fallback(
        path: &Path,
        factors: UnlockFactors<'_>,
        default_keyfile: Option<&LockedKey>,
    ) -> Result<Self, VaultError> {
        let conn = open_connection(path, false)?;
        let header = read_header(&conn)?;
        let slots = read_slots(&conn)?;
        let commitment = header.identity_commitment();
        let (slot_id, dek) = try_unlock_slots(&slots, &commitment, &factors, default_keyfile)?;
        let unlocked_slot_requires_keyfile = slots
            .iter()
            .find(|slot| slot.slot_id == slot_id)
            .map(|slot| slot.factor_mask & FACTOR_KEYFILE != 0)
            .ok_or(VaultError::AuthenticationFailed)?;
        verify_slots_manifest(&dek, &header, &slots)?;
        let hybrid_seed = unwrap_hybrid_seed(&dek, &header.wrapped_identity, FORMAT_VERSION)?;
        let public_key = derive_public_key_from_seed(&hybrid_seed);
        Ok(Self {
            conn,
            dek,
            hybrid_seed,
            public_key,
            unlocked_via_slot_id: slot_id,
            unlocked_slot_requires_keyfile,
            chaff_entries: None,
            clock: HlcClock::new()?,
        })
    }

    pub fn add_item(&mut self, record: &VaultRecord) -> Result<Uuid, VaultError> {
        if record.kind != RecordKind::Real {
            return Err(VaultError::Serialization);
        }
        let id = generate_uuid()?;
        let mut record = record.clone();
        record.revision = 1;
        record.hlc = self.next_hlc_tick()?;
        record.clocks = None;
        self.insert_covered(id, &record)?;
        Ok(id)
    }

    pub fn update_item(&mut self, id: &Uuid, record: &VaultRecord) -> Result<u64, VaultError> {
        if record.kind != RecordKind::Real {
            return Err(VaultError::Serialization);
        }
        self.ensure_chaff_loaded()?;
        let tick = self.next_hlc_tick()?;
        let mut next_chaff = self
            .chaff_entries
            .clone()
            .ok_or(VaultError::AuthenticationFailed)?;
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing = read_record_row(&transaction, &self.dek, id)?;
        if existing.kind != RecordKind::Real {
            return Err(VaultError::ItemNotFound(*id));
        }
        let next_revision = existing
            .revision
            .checked_add(1)
            .ok_or(VaultError::Crypto("item revision overflow"))?;
        let mut clocks = existing.clocks.unwrap_or(FieldClocks {
            title: existing.hlc,
            username: existing.hlc,
            password: existing.hlc,
            url: existing.hlc,
            notes: existing.hlc,
            folder: existing.hlc,
        });
        if existing.title != record.title {
            clocks.title = tick;
        }
        if existing.username != record.username {
            clocks.username = tick;
        }
        if existing.password != record.password {
            clocks.password = tick;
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
        let mut updated = record.clone();
        updated.revision = next_revision;
        updated.hlc = tick.max(existing.hlc);
        updated.clocks = if clocks
            == (FieldClocks {
                title: updated.hlc,
                username: updated.hlc,
                password: updated.hlc,
                url: updated.hlc,
                notes: updated.hlc,
                folder: updated.hlc,
            }) {
            None
        } else {
            Some(clocks)
        };
        remove_random_chaff(&transaction, &mut next_chaff, 2)?;
        let existing_chaff_count = next_chaff.len();
        insert_fresh_chaff(&transaction, &self.dek, &mut next_chaff, 2)?;
        insert_or_update_record_row(&transaction, &self.dek, id, &updated, true)?;
        churn_existing_chaff(
            &transaction,
            &self.dek,
            &mut next_chaff,
            existing_chaff_count,
            1,
        )?;
        transaction.commit()?;
        self.chaff_entries = Some(next_chaff);
        checkpoint(&self.conn)?;
        Ok(next_revision)
    }

    pub fn get_item(&self, id: &Uuid) -> Result<VaultRecord, VaultError> {
        let record = read_record_row(&self.conn, &self.dek, id)?;
        if record.kind != RecordKind::Real {
            return Err(VaultError::ItemNotFound(*id));
        }
        Ok(record)
    }

    pub fn list_summaries(&self) -> Result<Vec<ItemSummary>, VaultError> {
        Ok(scan_items(&self.conn, &self.dek)?.real)
    }

    pub fn delete_item(&mut self, id: &Uuid) -> Result<(), VaultError> {
        self.ensure_chaff_loaded()?;
        let tick = self.next_hlc_tick()?;
        let mut next_chaff = self
            .chaff_entries
            .clone()
            .ok_or(VaultError::AuthenticationFailed)?;
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing = read_record_row(&transaction, &self.dek, id)?;
        if existing.kind != RecordKind::Real {
            return Err(VaultError::ItemNotFound(*id));
        }
        let mut tombstone = existing.scrubbed_tombstone(tick);
        tombstone.revision = existing
            .revision
            .checked_add(1)
            .ok_or(VaultError::Crypto("item revision overflow"))?;
        tombstone.updated_at_unix = current_unix_time()?;
        remove_random_chaff(&transaction, &mut next_chaff, 2)?;
        let existing_chaff_count = next_chaff.len();
        insert_fresh_chaff(&transaction, &self.dek, &mut next_chaff, 2)?;
        insert_or_update_record_row(&transaction, &self.dek, id, &tombstone, true)?;
        churn_existing_chaff(
            &transaction,
            &self.dek,
            &mut next_chaff,
            existing_chaff_count,
            1,
        )?;
        transaction.commit()?;
        self.chaff_entries = Some(next_chaff);
        checkpoint(&self.conn)?;
        Ok(())
    }

    pub fn import_items(&mut self, records: &[VaultRecord]) -> Result<Vec<Uuid>, VaultError> {
        if records.iter().any(|record| record.kind != RecordKind::Real) {
            return Err(VaultError::Serialization);
        }
        if records.is_empty() {
            return Ok(Vec::new());
        }
        let scanned = scan_items(&self.conn, &self.dek)?;
        let mut next_chaff = scanned.chaff;
        let current_non_chaff = scanned.records.len();
        let current_total = current_non_chaff + next_chaff.len();
        let new_count = current_non_chaff
            .checked_add(records.len())
            .ok_or(VaultError::Crypto("item count overflow"))?;
        let target_total = quantized_total(new_count, current_total)?;
        let target_chaff = target_total
            .checked_sub(new_count)
            .ok_or(VaultError::Crypto("item count overflow"))?;
        let mut prepared = Vec::with_capacity(records.len());
        for record in records {
            let id = generate_uuid()?;
            let mut imported = record.clone();
            imported.revision = 1;
            imported.hlc = self.next_hlc_tick()?;
            imported.clocks = None;
            prepared.push((id, imported));
        }
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut ids = Vec::with_capacity(records.len());
        for (id, imported) in prepared {
            insert_record_row(&transaction, &self.dek, &id, &imported)?;
            ids.push(id);
        }
        adjust_chaff_count(&transaction, &self.dek, &mut next_chaff, target_chaff)?;
        transaction.commit()?;
        self.chaff_entries = Some(next_chaff);
        checkpoint(&self.conn)?;
        Ok(ids)
    }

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
        let new_slot = NewSlotEnrollment {
            label: owned.label.clone(),
            master_password: &owned.master_password,
            keyfile_factor: owned.keyfile_factor.as_ref(),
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

    fn insert_prepared_slot(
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
        transaction.commit()?;
        checkpoint(&self.conn)?;
        Ok(slot_id)
    }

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
        transaction.commit()?;
        checkpoint(&self.conn)?;
        Ok(())
    }

    pub fn rotate_slot_credentials(
        &mut self,
        current_factors: UnlockFactors<'_>,
        updated_enrollment: NewSlotEnrollment<'_>,
    ) -> Result<Uuid, VaultError> {
        let slot_id = self.reverify_current_slot(current_factors)?;
        let header = read_header(&self.conn)?;
        let prepared = prepare_slot(
            &slot_id,
            &updated_enrollment,
            &self.dek,
            &header.identity_commitment(),
        )?;
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let header = read_header(&transaction)?;
        let slots = read_slots(&transaction)?;
        let manifest = verify_slots_manifest(&self.dek, &header, &slots)?;
        update_slot(&transaction, &prepared)?;
        refresh_slots_manifest(
            &transaction,
            &self.dek,
            &header.identity_commitment(),
            &manifest,
        )?;
        transaction.commit()?;
        checkpoint(&self.conn)?;
        Ok(slot_id)
    }

    pub fn public_key(&self) -> &HybridPublicKey {
        &self.public_key
    }

    pub fn unlocked_via_slot_id(&self) -> Uuid {
        self.unlocked_via_slot_id
    }

    pub fn unlocked_slot_requires_keyfile(&self) -> bool {
        self.unlocked_slot_requires_keyfile
    }

    pub fn open_shared_payload(
        &self,
        envelope: &SealedShareEnvelope,
        context_aad: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        open_share_payload(&self.hybrid_seed, &self.public_key, envelope, context_aad)
    }

    fn ensure_chaff_loaded(&mut self) -> Result<(), VaultError> {
        if self.chaff_entries.is_none() {
            let scanned = scan_items(&self.conn, &self.dek)?;
            self.chaff_entries = Some(scanned.chaff);
        }
        Ok(())
    }

    fn reverify_current_slot(&self, factors: UnlockFactors<'_>) -> Result<Uuid, VaultError> {
        let header = read_header(&self.conn)?;
        let slots = read_slots(&self.conn)?;
        let commitment = header.identity_commitment();
        verify_slots_manifest(&self.dek, &header, &slots)?;
        let (slot_id, dek) = try_unlock_slots(&slots, &commitment, &factors, None)?;
        if !bool::from(dek.expose().ct_eq(self.dek.expose())) {
            return Err(VaultError::AuthenticationFailed);
        }
        Ok(slot_id)
    }

    fn next_hlc_tick(&mut self) -> Result<HlcTimestamp, VaultError> {
        self.clock.tick(current_wall_ms()?)
    }

    fn insert_covered(&mut self, id: Uuid, record: &VaultRecord) -> Result<(), VaultError> {
        self.ensure_chaff_loaded()?;
        let mut next_chaff = self
            .chaff_entries
            .clone()
            .ok_or(VaultError::AuthenticationFailed)?;
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let need_expand = next_chaff.len() <= MIN_CHAFF_RESERVE;
        remove_random_chaff(&transaction, &mut next_chaff, 2)?;
        let existing_chaff_count = next_chaff.len();
        if need_expand {
            insert_fresh_chaff(
                &transaction,
                &self.dek,
                &mut next_chaff,
                CHAFF_BUCKET_QUANTUM,
            )?;
        }
        insert_record_row(&transaction, &self.dek, &id, record)?;
        insert_fresh_chaff(&transaction, &self.dek, &mut next_chaff, 1)?;
        churn_existing_chaff(
            &transaction,
            &self.dek,
            &mut next_chaff,
            existing_chaff_count,
            2,
        )?;
        transaction.commit()?;
        self.chaff_entries = Some(next_chaff);
        checkpoint(&self.conn)
    }

    fn update_covered(&mut self, id: &Uuid, record: &VaultRecord) -> Result<(), VaultError> {
        self.ensure_chaff_loaded()?;
        let mut next_chaff = self
            .chaff_entries
            .clone()
            .ok_or(VaultError::AuthenticationFailed)?;
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        remove_random_chaff(&transaction, &mut next_chaff, 2)?;
        let existing_chaff_count = next_chaff.len();
        insert_fresh_chaff(&transaction, &self.dek, &mut next_chaff, 2)?;
        insert_or_update_record_row(&transaction, &self.dek, id, record, true)?;
        churn_existing_chaff(
            &transaction,
            &self.dek,
            &mut next_chaff,
            existing_chaff_count,
            1,
        )?;
        transaction.commit()?;
        self.chaff_entries = Some(next_chaff);
        checkpoint(&self.conn)
    }

    pub fn export_sync_bundle(&self) -> Result<EncryptedSyncBundle, VaultError> {
        let scanned = scan_items(&self.conn, &self.dek)?;
        let records: Vec<(Uuid, VaultRecord)> = scanned
            .records
            .into_iter()
            .filter(|(_, record)| record.kind != RecordKind::Chaff)
            .collect();
        let serialized =
            Zeroizing::new(serde_json::to_vec(&records).map_err(|_| VaultError::Serialization)?);
        let padded = pad_sync_bytes(&serialized)?;
        let envelope = crate::crypto::aead_seal_with_subkey(
            self.dek.expose(),
            b"coyote:v1:cnsa2:sync-bundle-subkey",
            &padded,
            &personal_sync_aad(&self.public_key),
        )?;
        Ok(EncryptedSyncBundle {
            version: FORMAT_VERSION,
            envelope,
        })
    }

    pub fn merge_sync_bundle(
        &mut self,
        bundle: &EncryptedSyncBundle,
    ) -> Result<SyncMergeReport, VaultError> {
        if bundle.version != FORMAT_VERSION {
            return Err(VaultError::AuthenticationFailed);
        }
        let records = self.open_personal_bundle(bundle)?;
        self.merge_records_atomic(records, None)
    }

    fn open_personal_bundle(
        &mut self,
        bundle: &EncryptedSyncBundle,
    ) -> Result<Vec<(Uuid, VaultRecord)>, VaultError> {
        validate_sync_ciphertext(&bundle.envelope.ciphertext)?;
        let padded = crate::crypto::aead_open_with_subkey(
            self.dek.expose(),
            b"coyote:v1:cnsa2:sync-bundle-subkey",
            &bundle.envelope,
            &personal_sync_aad(&self.public_key),
        )?;
        let serialized = unpad_sync_bytes(&padded)?;
        let records: Vec<(Uuid, VaultRecord)> =
            serde_json::from_slice(serialized).map_err(|_| VaultError::AuthenticationFailed)?;
        let now = current_wall_ms()?;
        for (_, record) in &records {
            if record.kind == RecordKind::Chaff || record.revision == 0 {
                return Err(VaultError::AuthenticationFailed);
            }
            self.clock
                .validate_and_observe_remote(&record.max_hlc(), now)?;
        }
        Ok(records)
    }

    fn merge_records_atomic(
        &mut self,
        incoming: Vec<(Uuid, VaultRecord)>,
        folder_scope: Option<Uuid>,
    ) -> Result<SyncMergeReport, VaultError> {
        let scanned = scan_items(&self.conn, &self.dek)?;
        let mut next_chaff = scanned.chaff;
        let original_non_chaff = scanned.records.len();
        let current_total = original_non_chaff + next_chaff.len();
        let mut report = SyncMergeReport::default();
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        for (id, remote) in &incoming {
            if let Some(folder_id) = folder_scope {
                validate_folder_record_scope(&scanned.records, id, remote, folder_id)?;
            }
            match read_record_optional(&transaction, &self.dek, id)? {
                None => {
                    insert_record_row(&transaction, &self.dek, id, remote)?;
                    report.inserted += 1;
                }
                Some(local) => {
                    if local.kind == RecordKind::Chaff {
                        return Err(VaultError::AuthenticationFailed);
                    }
                    let merged = merge_crdt_records(&local, remote)?;
                    if merged == local {
                        report.unchanged += 1;
                    } else {
                        insert_or_update_record_row(&transaction, &self.dek, id, &merged, true)?;
                        report.merged += 1;
                    }
                }
            }
        }
        let new_non_chaff = original_non_chaff + report.inserted;
        let target_total = quantized_total(new_non_chaff, current_total)?;
        let target_chaff = target_total
            .checked_sub(new_non_chaff)
            .ok_or(VaultError::Crypto("item count overflow"))?;
        adjust_chaff_count(&transaction, &self.dek, &mut next_chaff, target_chaff)?;
        transaction.commit()?;
        self.chaff_entries = Some(next_chaff);
        checkpoint(&self.conn)?;
        Ok(report)
    }

    pub fn compact_tombstones(&mut self, max_age_ms: u64) -> Result<usize, VaultError> {
        let scanned = scan_items(&self.conn, &self.dek)?;
        let now = current_wall_ms()?;
        let mut next_chaff = scanned.chaff;
        let mut compacted = 0usize;
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        for (id, record) in &scanned.records {
            if record.kind != RecordKind::Tombstone || record.updated_at_unix < 0 {
                continue;
            }
            let updated_ms = u64::try_from(record.updated_at_unix)
                .ok()
                .and_then(|seconds| seconds.checked_mul(1000))
                .ok_or(VaultError::AuthenticationFailed)?;
            if now.saturating_sub(updated_ms) >= max_age_ms {
                delete_row(&transaction, id)?;
                compacted += 1;
            }
        }
        if compacted > 0 {
            insert_fresh_chaff(&transaction, &self.dek, &mut next_chaff, compacted)?;
        }
        transaction.commit()?;
        self.chaff_entries = Some(next_chaff);
        checkpoint(&self.conn)?;
        Ok(compacted)
    }

    pub fn create_shared_folder(&mut self, name: &str) -> Result<Uuid, VaultError> {
        validate_folder_name(name)?;
        let folder_id = generate_uuid()?;
        let fek = LockedKey::generate()?;
        let owner_fingerprint = self.public_key.short_fingerprint();
        let owner = crate::sharing::FolderMember {
            label: "owner".into(),
            fingerprint: owner_fingerprint.clone(),
            bundle: RecipientKeyBundle::from_public_key(&self.public_key),
        };
        let meta = SharedFolderMeta {
            key_epoch: 1,
            owner_fingerprint,
            fek_base64: STANDARD_NO_PAD.encode(fek.expose()),
            members: vec![owner],
        };
        let record = VaultRecord {
            kind: RecordKind::SharedFolder,
            revision: 1,
            title: name.to_owned(),
            username: String::new(),
            password: String::new(),
            url: None,
            notes: None,
            updated_at_unix: current_unix_time()?,
            folder_id: Some(folder_id),
            hlc: self.next_hlc_tick()?,
            clocks: None,
            shared_folder: Some(meta),
        };
        self.insert_covered(folder_id, &record)?;
        Ok(folder_id)
    }

    pub fn list_shared_folders(&self) -> Result<Vec<SharedFolderSummary>, VaultError> {
        let fingerprint = self.public_key.short_fingerprint();
        Ok(scan_items(&self.conn, &self.dek)?
            .records
            .into_iter()
            .filter_map(|(id, record)| {
                let meta = record.shared_folder.as_ref()?;
                if record.kind != RecordKind::SharedFolder {
                    return None;
                }
                Some(SharedFolderSummary {
                    folder_id: record.folder_id.unwrap_or(id),
                    name: record.title.clone(),
                    key_epoch: meta.key_epoch,
                    member_count: meta.members.len(),
                    is_owner: meta.owner_fingerprint == fingerprint,
                })
            })
            .collect())
    }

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
        let public_key = recipient.to_public_key()?;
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
            bundle: recipient.clone(),
        });
        let grant = grant_from_meta(*folder_id, &existing.title, &meta);
        let sealed_grant =
            sealed_folder_grant(&public_key, &grant, b"coyote:v1:cnsa2:folder-invite-v1")?;
        let mut updated = existing;
        updated.shared_folder = Some(meta);
        updated.revision = updated
            .revision
            .checked_add(1)
            .ok_or(VaultError::Crypto("item revision overflow"))?;
        updated.hlc = self.next_hlc_tick()?;
        self.update_covered(&record_id, &updated)?;
        Ok(FolderInviteEnvelope {
            version: FORMAT_VERSION,
            sealed_grant,
        })
    }

    pub fn accept_folder_invite(
        &mut self,
        invite: &FolderInviteEnvelope,
    ) -> Result<Uuid, VaultError> {
        if invite.version != FORMAT_VERSION {
            return Err(VaultError::AuthenticationFailed);
        }
        let padded =
            self.open_shared_payload(&invite.sealed_grant, b"coyote:v1:cnsa2:folder-invite-v1")?;
        let serialized = unpad_payload(&padded)?;
        let grant: FolderKeyGrant =
            serde_json::from_slice(serialized).map_err(|_| VaultError::AuthenticationFailed)?;
        validate_folder_grant(&grant, &grant.folder_id, grant.key_epoch)?;
        match self.folder_record(&grant.folder_id) {
            Ok(_) => return Err(VaultError::AuthenticationFailed),
            Err(VaultError::FolderNotFound(_)) => {}
            Err(error) => return Err(error),
        }
        let folder_id = grant.folder_id;
        let meta = SharedFolderMeta {
            key_epoch: grant.key_epoch,
            owner_fingerprint: grant.owner_fingerprint,
            fek_base64: grant.fek_base64,
            members: grant.members,
        };
        let record = VaultRecord {
            kind: RecordKind::SharedFolder,
            revision: 1,
            title: grant.name,
            username: String::new(),
            password: String::new(),
            url: None,
            notes: None,
            updated_at_unix: current_unix_time()?,
            folder_id: Some(folder_id),
            hlc: self.next_hlc_tick()?,
            clocks: None,
            shared_folder: Some(meta),
        };
        self.insert_covered(folder_id, &record)?;
        Ok(folder_id)
    }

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
        if meta.owner_fingerprint == member_fingerprint {
            return Err(VaultError::Crypto("cannot revoke the folder owner"));
        }
        let before = meta.members.len();
        meta.members
            .retain(|member| member.fingerprint != member_fingerprint);
        if before == meta.members.len() {
            return Err(VaultError::Crypto("folder member not found"));
        }
        meta.key_epoch = meta
            .key_epoch
            .checked_add(1)
            .ok_or(VaultError::Crypto("folder key epoch overflow"))?;
        let fek = LockedKey::generate()?;
        meta.fek_base64 = STANDARD_NO_PAD.encode(fek.expose());
        let mut updated = existing;
        updated.shared_folder = Some(meta);
        updated.revision = updated
            .revision
            .checked_add(1)
            .ok_or(VaultError::Crypto("item revision overflow"))?;
        updated.hlc = self.next_hlc_tick()?;
        self.update_covered(&record_id, &updated)?;
        self.export_shared_folder_bundle(folder_id)
    }

    pub fn export_shared_folder_bundle(
        &self,
        folder_id: &Uuid,
    ) -> Result<SharedFolderSyncBundle, VaultError> {
        let (_, folder) = self.folder_record(folder_id)?;
        let meta = folder
            .shared_folder
            .as_ref()
            .ok_or(VaultError::FolderNotFound(*folder_id))?;
        let fek = locked_fek(meta)?;
        let grant = grant_from_meta(*folder_id, &folder.title, meta);
        let mut recipient_grants = Vec::with_capacity(meta.members.len());
        for member in &meta.members {
            let recipient = member.bundle.to_public_key()?;
            recipient_grants.push(sealed_folder_grant(
                &recipient,
                &grant,
                &folder_grant_aad(*folder_id, meta.key_epoch),
            )?);
        }
        let items: Vec<(Uuid, VaultRecord)> = scan_items(&self.conn, &self.dek)?
            .records
            .into_iter()
            .filter(|(_, record)| {
                matches!(record.kind, RecordKind::Real | RecordKind::Tombstone)
                    && record.folder_id == Some(*folder_id)
            })
            .collect();
        let serialized =
            Zeroizing::new(serde_json::to_vec(&items).map_err(|_| VaultError::Serialization)?);
        let padded = pad_sync_bytes(&serialized)?;
        let grant_hash = grants_sha384(&recipient_grants)?;
        let encrypted_items = crate::crypto::aead_seal_with_subkey(
            fek.expose(),
            b"coyote:v1:cnsa2:shared-folder-sync-subkey",
            &padded,
            &shared_sync_aad(FORMAT_VERSION, folder_id, meta.key_epoch, &grant_hash),
        )?;
        Ok(SharedFolderSyncBundle {
            version: FORMAT_VERSION,
            folder_id: *folder_id,
            key_epoch: meta.key_epoch,
            recipient_grants,
            encrypted_items,
        })
    }

    pub fn merge_shared_folder_bundle(
        &mut self,
        bundle: &SharedFolderSyncBundle,
    ) -> Result<SyncMergeReport, VaultError> {
        if bundle.version != FORMAT_VERSION
            || bundle.recipient_grants.is_empty()
            || bundle.recipient_grants.len() > MAX_FOLDER_MEMBERS + 1
        {
            return Err(VaultError::AuthenticationFailed);
        }
        let local_folder = self.folder_record(&bundle.folder_id).ok();
        let local_epoch = local_folder
            .as_ref()
            .and_then(|(_, record)| record.shared_folder.as_ref())
            .map(|meta| meta.key_epoch);
        if local_epoch.is_some_and(|epoch| bundle.key_epoch < epoch) {
            return Err(VaultError::AuthenticationFailed);
        }
        let needs_grant = local_epoch != Some(bundle.key_epoch);
        let mut accepted_grant = None;
        if needs_grant {
            for grant in &bundle.recipient_grants {
                let Ok(padded) = self.open_shared_payload(
                    grant,
                    &folder_grant_aad(bundle.folder_id, bundle.key_epoch),
                ) else {
                    continue;
                };
                let serialized = unpad_payload(&padded)?;
                let candidate: FolderKeyGrant = serde_json::from_slice(serialized)
                    .map_err(|_| VaultError::AuthenticationFailed)?;
                validate_folder_grant(&candidate, &bundle.folder_id, bundle.key_epoch)?;
                accepted_grant = Some(candidate);
                break;
            }
        }
        let accepted_name = accepted_grant.as_ref().map(|grant| grant.name.clone());
        let meta = if let Some(grant) = accepted_grant {
            SharedFolderMeta {
                key_epoch: grant.key_epoch,
                owner_fingerprint: grant.owner_fingerprint,
                fek_base64: grant.fek_base64,
                members: grant.members,
            }
        } else if let Some((_, folder)) = &local_folder {
            folder
                .shared_folder
                .clone()
                .ok_or(VaultError::AuthenticationFailed)?
        } else {
            return Err(VaultError::AuthenticationFailed);
        };
        let fek = locked_fek(&meta)?;
        validate_sync_ciphertext(&bundle.encrypted_items.ciphertext)?;
        let grant_hash = grants_sha384(&bundle.recipient_grants)?;
        let padded = crate::crypto::aead_open_with_subkey(
            fek.expose(),
            b"coyote:v1:cnsa2:shared-folder-sync-subkey",
            &bundle.encrypted_items,
            &shared_sync_aad(
                FORMAT_VERSION,
                &bundle.folder_id,
                bundle.key_epoch,
                &grant_hash,
            ),
        )?;
        let serialized = unpad_sync_bytes(&padded)?;
        let records: Vec<(Uuid, VaultRecord)> =
            serde_json::from_slice(serialized).map_err(|_| VaultError::AuthenticationFailed)?;
        let now = current_wall_ms()?;
        for (_, record) in &records {
            if !matches!(record.kind, RecordKind::Real | RecordKind::Tombstone)
                || record.folder_id != Some(bundle.folder_id)
                || record.revision == 0
            {
                return Err(VaultError::AuthenticationFailed);
            }
            self.clock
                .validate_and_observe_remote(&record.max_hlc(), now)?;
        }
        let scanned = scan_items(&self.conn, &self.dek)?;
        let mut next_chaff = scanned.chaff;
        let original_non_chaff = scanned.records.len();
        let current_total = original_non_chaff + next_chaff.len();
        let folder_hlc = if needs_grant {
            Some(self.next_hlc_tick()?)
        } else {
            None
        };
        let mut report = SyncMergeReport::default();
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        for (id, remote) in &records {
            validate_folder_record_scope(&scanned.records, id, remote, bundle.folder_id)?;
            match read_record_optional(&transaction, &self.dek, id)? {
                None => {
                    insert_record_row(&transaction, &self.dek, id, remote)?;
                    report.inserted += 1;
                }
                Some(local) => {
                    let merged = merge_crdt_records(&local, remote)?;
                    if merged == local {
                        report.unchanged += 1;
                    } else {
                        insert_or_update_record_row(&transaction, &self.dek, id, &merged, true)?;
                        report.merged += 1;
                    }
                }
            }
        }
        if needs_grant {
            let (folder_id, folder_record) = if let Some((id, mut local)) = local_folder {
                local.shared_folder = Some(meta);
                local.hlc = folder_hlc.unwrap_or(local.hlc);
                local.revision = local
                    .revision
                    .checked_add(1)
                    .ok_or(VaultError::Crypto("item revision overflow"))?;
                (id, local)
            } else {
                let name = accepted_name.unwrap_or_else(|| "Shared folder".into());
                (
                    bundle.folder_id,
                    VaultRecord {
                        kind: RecordKind::SharedFolder,
                        revision: 1,
                        title: name,
                        username: String::new(),
                        password: String::new(),
                        url: None,
                        notes: None,
                        updated_at_unix: current_unix_time()?,
                        folder_id: Some(bundle.folder_id),
                        hlc: folder_hlc.unwrap_or_default(),
                        clocks: None,
                        shared_folder: Some(meta),
                    },
                )
            };
            if read_record_optional(&transaction, &self.dek, &folder_id)?.is_some() {
                insert_or_update_record_row(
                    &transaction,
                    &self.dek,
                    &folder_id,
                    &folder_record,
                    true,
                )?;
            } else {
                insert_record_row(&transaction, &self.dek, &folder_id, &folder_record)?;
                report.inserted += 1;
            }
        }
        let new_non_chaff = original_non_chaff + report.inserted;
        let target_total = quantized_total(new_non_chaff, current_total)?;
        let target_chaff = target_total
            .checked_sub(new_non_chaff)
            .ok_or(VaultError::Crypto("item count overflow"))?;
        adjust_chaff_count(&transaction, &self.dek, &mut next_chaff, target_chaff)?;
        transaction.commit()?;
        self.chaff_entries = Some(next_chaff);
        checkpoint(&self.conn)?;
        Ok(report)
    }

    fn folder_record(&self, folder_id: &Uuid) -> Result<(Uuid, VaultRecord), VaultError> {
        scan_items(&self.conn, &self.dek)?
            .records
            .into_iter()
            .find(|(id, record)| {
                record.kind == RecordKind::SharedFolder
                    && (*id == *folder_id || record.folder_id == Some(*folder_id))
            })
            .ok_or(VaultError::FolderNotFound(*folder_id))
    }

    fn require_folder_owner(&self, meta: &SharedFolderMeta) -> Result<(), VaultError> {
        if meta.owner_fingerprint != self.public_key.short_fingerprint() {
            return Err(VaultError::Crypto("folder owner credentials required"));
        }
        Ok(())
    }
}

struct ScannedItems {
    chaff: Vec<(Uuid, u64)>,
    real: Vec<ItemSummary>,
    records: Vec<(Uuid, VaultRecord)>,
}

fn scan_items(conn: &Connection, dek: &LockedKey) -> Result<ScannedItems, VaultError> {
    let mut statement =
        conn.prepare("SELECT id, record_salt, nonce, ciphertext FROM vault_items ORDER BY id")?;
    let rows = statement.query_map([], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, Vec<u8>>(1)?,
            row.get::<_, Vec<u8>>(2)?,
            row.get::<_, Vec<u8>>(3)?,
        ))
    })?;
    let mut chaff = Vec::new();
    let mut real = Vec::new();
    let mut records = Vec::new();
    for row in rows {
        let (raw_id, record_salt, nonce, ciphertext) = row?;
        let id = Uuid::parse_str(&raw_id).map_err(|_| VaultError::AuthenticationFailed)?;
        let envelope = DerivedAeadEnvelope {
            salt: bytes_to_array(&record_salt)?,
            nonce: bytes_to_array(&nonce)?,
            ciphertext,
        };
        let record = decrypt_record(dek, &id, &envelope)?;
        if record.kind == RecordKind::Chaff {
            chaff.push((id, record.revision));
        } else {
            if record.kind == RecordKind::Real {
                real.push(ItemSummary {
                    id,
                    revision: record.revision,
                    title: record.title.clone(),
                    username: record.username.clone(),
                    url: record.url.clone(),
                    updated_at_unix: record.updated_at_unix,
                    folder_id: record.folder_id,
                });
            }
            records.push((id, record));
        }
    }
    if records.len() + chaff.len() == 0
        || !(records.len() + chaff.len()).is_multiple_of(CHAFF_BUCKET_QUANTUM)
        || chaff.len() < MIN_CHAFF_RESERVE
    {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(ScannedItems {
        chaff,
        real,
        records,
    })
}

fn read_record_optional(
    conn: &Connection,
    dek: &LockedKey,
    id: &Uuid,
) -> Result<Option<VaultRecord>, VaultError> {
    let row = conn
        .query_row(
            "SELECT record_salt, nonce, ciphertext FROM vault_items WHERE id = ?1",
            params![id.to_string()],
            |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                ))
            },
        )
        .optional()?;
    let Some((salt, nonce, ciphertext)) = row else {
        return Ok(None);
    };
    let envelope = DerivedAeadEnvelope {
        salt: bytes_to_array(&salt)?,
        nonce: bytes_to_array(&nonce)?,
        ciphertext,
    };
    Ok(Some(decrypt_record(dek, id, &envelope)?))
}

fn read_record_row(
    conn: &Connection,
    dek: &LockedKey,
    id: &Uuid,
) -> Result<VaultRecord, VaultError> {
    read_record_optional(conn, dek, id)?.ok_or(VaultError::ItemNotFound(*id))
}

fn insert_record_row(
    conn: &Connection,
    dek: &LockedKey,
    id: &Uuid,
    record: &VaultRecord,
) -> Result<(), VaultError> {
    insert_or_update_record_row(conn, dek, id, record, false)
}

fn insert_or_update_record_row(
    conn: &Connection,
    dek: &LockedKey,
    id: &Uuid,
    record: &VaultRecord,
    update: bool,
) -> Result<(), VaultError> {
    let envelope = encrypt_record(dek, id, record)?;
    let changed = if update {
        conn.execute(
            "UPDATE vault_items SET record_salt = ?2, nonce = ?3, ciphertext = ?4 WHERE id = ?1",
            params![
                id.to_string(),
                envelope.salt.as_slice(),
                envelope.nonce.as_slice(),
                envelope.ciphertext
            ],
        )?
    } else {
        conn.execute(
            "INSERT INTO vault_items (id, record_salt, nonce, ciphertext) VALUES (?1, ?2, ?3, ?4)",
            params![
                id.to_string(),
                envelope.salt.as_slice(),
                envelope.nonce.as_slice(),
                envelope.ciphertext
            ],
        )?
    };
    if changed != 1 {
        return Err(VaultError::ItemNotFound(*id));
    }
    Ok(())
}

fn delete_row(conn: &Connection, id: &Uuid) -> Result<(), VaultError> {
    let deleted = conn.execute(
        "DELETE FROM vault_items WHERE id = ?1",
        params![id.to_string()],
    )?;
    if deleted != 1 {
        return Err(VaultError::ItemNotFound(*id));
    }
    Ok(())
}

fn pick_random_index(len: usize) -> Result<usize, VaultError> {
    if len == 0 {
        return Err(VaultError::AuthenticationFailed);
    }
    let len_u64 = u64::try_from(len).map_err(|_| VaultError::AuthenticationFailed)?;
    let acceptance_limit = u64::MAX - (u64::MAX % len_u64);
    loop {
        let mut random = [0u8; 8];
        getrandom::fill(&mut random).map_err(|_| VaultError::Rng)?;
        let candidate = u64::from_le_bytes(random);
        if candidate < acceptance_limit {
            return usize::try_from(candidate % len_u64)
                .map_err(|_| VaultError::AuthenticationFailed);
        }
    }
}

fn remove_random_chaff(
    conn: &Connection,
    entries: &mut Vec<(Uuid, u64)>,
    count: usize,
) -> Result<(), VaultError> {
    if entries.len() < count {
        return Err(VaultError::AuthenticationFailed);
    }
    for _ in 0..count {
        let index = pick_random_index(entries.len())?;
        let (id, _) = entries.swap_remove(index);
        delete_row(conn, &id)?;
    }
    Ok(())
}

fn insert_fresh_chaff(
    conn: &Connection,
    dek: &LockedKey,
    entries: &mut Vec<(Uuid, u64)>,
    count: usize,
) -> Result<(), VaultError> {
    for _ in 0..count {
        let id = generate_uuid()?;
        let record = generate_chaff_record()?;
        insert_record_row(conn, dek, &id, &record)?;
        entries.push((id, 1));
    }
    Ok(())
}

fn churn_existing_chaff(
    conn: &Connection,
    dek: &LockedKey,
    entries: &mut [(Uuid, u64)],
    eligible_len: usize,
    count: usize,
) -> Result<(), VaultError> {
    if eligible_len < count || entries.len() < eligible_len {
        return Err(VaultError::AuthenticationFailed);
    }
    let mut selected = Vec::with_capacity(count);
    while selected.len() < count {
        let index = pick_random_index(eligible_len)?;
        if selected.contains(&index) {
            continue;
        }
        selected.push(index);
        let (id, revision) = entries
            .get(index)
            .copied()
            .ok_or(VaultError::AuthenticationFailed)?;
        let next_revision = revision
            .checked_add(1)
            .ok_or(VaultError::Crypto("chaff revision overflow"))?;
        let mut record = generate_chaff_record()?;
        record.revision = next_revision;
        insert_or_update_record_row(conn, dek, &id, &record, true)?;
        if let Some(entry) = entries.get_mut(index) {
            entry.1 = next_revision;
        }
    }
    Ok(())
}

fn quantized_total(non_chaff: usize, current_total: usize) -> Result<usize, VaultError> {
    let computed = non_chaff
        .checked_add(MIN_CHAFF_RESERVE)
        .ok_or(VaultError::Crypto("item count overflow"))?
        .div_ceil(CHAFF_BUCKET_QUANTUM)
        .checked_mul(CHAFF_BUCKET_QUANTUM)
        .ok_or(VaultError::Crypto("item count overflow"))?;
    Ok(computed.max(current_total))
}

fn adjust_chaff_count(
    conn: &Connection,
    dek: &LockedKey,
    entries: &mut Vec<(Uuid, u64)>,
    target: usize,
) -> Result<(), VaultError> {
    if entries.len() > target {
        let count = entries.len() - target;
        remove_random_chaff(conn, entries, count)?;
    }
    let existing = entries.len();
    if entries.len() < target {
        insert_fresh_chaff(conn, dek, entries, target - entries.len())?;
    }
    churn_existing_chaff(conn, dek, entries, existing, 2)?;
    Ok(())
}

fn slot_keyfile_matches(
    slot: &KeySlot,
    factors: &UnlockFactors<'_>,
    default_keyfile: Option<&LockedKey>,
) -> bool {
    let requires_keyfile = slot.factor_mask & FACTOR_KEYFILE != 0;
    if factors.keyfile_factor.is_some() {
        requires_keyfile
    } else {
        default_keyfile.is_some() || !requires_keyfile
    }
}

enum SlotUnlockError {
    PreChallengeAuthenticationFailed,
    Other(VaultError),
}

impl From<VaultError> for SlotUnlockError {
    fn from(error: VaultError) -> Self {
        Self::Other(error)
    }
}

fn try_unlock_slots(
    slots: &[KeySlot],
    identity_commitment: &[u8; 48],
    factors: &UnlockFactors<'_>,
    default_keyfile: Option<&LockedKey>,
) -> Result<(Uuid, LockedKey), VaultError> {
    let mut candidates: Vec<&KeySlot> = Vec::new();
    if let Some(target) = factors.target_slot_id {
        let slot = slots
            .iter()
            .find(|slot| slot.slot_id == target)
            .ok_or(VaultError::AuthenticationFailed)?;
        let hardware_matches =
            (slot.factor_mask & FACTOR_YUBIKEY != 0) == factors.hardware_provider.is_some();
        if slot_keyfile_matches(slot, factors, default_keyfile) && hardware_matches {
            candidates.push(slot);
        }
    } else {
        for slot in slots {
            let hardware_matches =
                (slot.factor_mask & FACTOR_YUBIKEY != 0) == factors.hardware_provider.is_some();
            if slot_keyfile_matches(slot, factors, default_keyfile) && hardware_matches {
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
                slot.factor_mask & FACTOR_YUBIKEY != 0
                    && slot_keyfile_matches(slot, factors, default_keyfile)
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
        match attempt_slot_unlock(slot, identity_commitment, factors, default_keyfile) {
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

fn attempt_slot_unlock(
    slot: &KeySlot,
    identity_commitment: &[u8; 48],
    factors: &UnlockFactors<'_>,
    default_keyfile: Option<&LockedKey>,
) -> Result<LockedKey, SlotUnlockError> {
    let requires_keyfile = slot.factor_mask & FACTOR_KEYFILE != 0;
    let keyfile_factor = if let Some(explicit) = factors.keyfile_factor {
        if !requires_keyfile {
            return Err(VaultError::AuthenticationFailed.into());
        }
        Some(explicit)
    } else if let Some(default) = default_keyfile {
        if requires_keyfile {
            Some(default)
        } else {
            None
        }
    } else {
        if requires_keyfile {
            return Err(VaultError::AuthenticationFailed.into());
        }
        None
    };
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

fn prepare_slot(
    slot_id: &Uuid,
    enrollment: &NewSlotEnrollment<'_>,
    dek: &LockedKey,
    identity_commitment: &[u8; 48],
) -> Result<KeySlot, VaultError> {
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

fn verify_slots_manifest(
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
    Ok(manifest)
}

fn refresh_slots_manifest(
    transaction: &Transaction<'_>,
    dek: &LockedKey,
    identity_commitment: &[u8; 48],
    manifest: &SlotsManifest,
) -> Result<(), VaultError> {
    let slots = read_slots(transaction)?;
    let hash = slots_sha384(&slots);
    let manifest = wrap_slots_manifest(dek, FORMAT_VERSION, manifest, identity_commitment, &hash)?;
    let updated = transaction.execute(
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

fn slots_sha384(slots: &[KeySlot]) -> [u8; 48] {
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

fn hash_field(hasher: &mut Sha384, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

fn create_vault_file(path: &Path) -> Result<(), VaultError> {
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

fn initialize_with_enrollment(
    path: &Path,
    enrollment: &NewSlotEnrollment<'_>,
) -> Result<Vault, VaultError> {
    let dek = LockedKey::generate()?;
    let hybrid_seed = LockedHybridSeed::generate()?;
    let public_key = derive_public_key_from_seed(&hybrid_seed);
    let slot_id = generate_uuid()?;
    let created_at_unix = current_unix_time()?;
    let wrapped_identity = wrap_hybrid_seed(&dek, &hybrid_seed, FORMAT_VERSION)?;
    let commitment = identity_envelope_commitment(FORMAT_VERSION, &wrapped_identity);
    let slot = prepare_slot(&slot_id, enrollment, &dek, &commitment)?;
    let unlocked_slot_requires_keyfile = slot.factor_mask & FACTOR_KEYFILE != 0;
    let slots = vec![slot];
    let hash = slots_sha384(&slots);
    let manifest = SlotsManifest {
        version: FORMAT_VERSION,
        slots: vec![SlotMetadata {
            slot_id,
            label: enrollment.label.clone(),
            created_at_unix,
        }],
    };
    let slots_manifest = wrap_slots_manifest(&dek, FORMAT_VERSION, &manifest, &commitment, &hash)?;

    let mut conn = open_connection(path, true)?;
    let transaction = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    transaction.execute_batch(SCHEMA)?;
    insert_header(&transaction, &wrapped_identity, &slots_manifest)?;
    for slot in &slots {
        insert_slot(&transaction, slot)?;
    }
    let mut chaff_entries = Vec::with_capacity(CHAFF_BUCKET_QUANTUM);
    insert_fresh_chaff(&transaction, &dek, &mut chaff_entries, CHAFF_BUCKET_QUANTUM)?;
    transaction.commit()?;
    checkpoint(&conn)?;
    Ok(Vault {
        conn,
        dek,
        hybrid_seed,
        public_key,
        unlocked_via_slot_id: slot_id,
        unlocked_slot_requires_keyfile,
        chaff_entries: Some(chaff_entries),
        clock: HlcClock::new()?,
    })
}

fn open_connection(path: &Path, allow_create: bool) -> Result<Connection, VaultError> {
    let mut flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    if allow_create {
        flags |= OpenFlags::SQLITE_OPEN_CREATE;
    }
    let conn = Connection::open_with_flags(path, flags)?;
    conn.busy_timeout(Duration::from_secs(5))?;
    conn.execute_batch(HARDENING_PRAGMAS)?;
    Ok(conn)
}

fn checkpoint(conn: &Connection) -> Result<(), VaultError> {
    conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
    Ok(())
}

fn current_unix_time() -> Result<i64, VaultError> {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| VaultError::Crypto("system clock is before the Unix epoch"))?
        .as_secs();
    i64::try_from(seconds).map_err(|_| VaultError::Crypto("system timestamp overflow"))
}

fn current_wall_ms() -> Result<u64, VaultError> {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| VaultError::Crypto("system clock is before the Unix epoch"))?
        .as_millis();
    u64::try_from(millis).map_err(|_| VaultError::Crypto("system timestamp overflow"))
}

fn generate_uuid() -> Result<Uuid, VaultError> {
    let mut random_bytes = [0u8; 16];
    getrandom::fill(&mut random_bytes).map_err(|_| VaultError::Rng)?;
    Ok(uuid::Builder::from_random_bytes(random_bytes).into_uuid())
}

pub fn validate_slot_label(label: &str) -> Result<(), VaultError> {
    let length = label.chars().count();
    if !(1..=64).contains(&length) || label.chars().any(char::is_control) {
        return Err(VaultError::Crypto("invalid unlock slot label"));
    }
    Ok(())
}

fn validate_folder_name(name: &str) -> Result<(), VaultError> {
    if name.is_empty() || name.chars().count() > 256 || name.chars().any(char::is_control) {
        return Err(VaultError::Crypto("invalid shared folder name"));
    }
    Ok(())
}

fn insert_header(
    transaction: &Transaction<'_>,
    wrapped_identity: &DerivedAeadEnvelope,
    slots_manifest: &DerivedAeadEnvelope,
) -> Result<(), VaultError> {
    transaction.execute(
        "INSERT INTO vault_header (
            id, version, identity_salt, identity_nonce, wrapped_identity_seed,
            slots_manifest_salt, slots_manifest_nonce, wrapped_slots_manifest
         ) VALUES (1, 1, ?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            wrapped_identity.salt.as_slice(),
            wrapped_identity.nonce.as_slice(),
            wrapped_identity.ciphertext,
            slots_manifest.salt.as_slice(),
            slots_manifest.nonce.as_slice(),
            slots_manifest.ciphertext
        ],
    )?;
    Ok(())
}

fn insert_slot(transaction: &Transaction<'_>, slot: &KeySlot) -> Result<(), VaultError> {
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

fn update_slot(transaction: &Transaction<'_>, slot: &KeySlot) -> Result<(), VaultError> {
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

fn read_header(conn: &Connection) -> Result<Header, VaultError> {
    let row = conn
        .query_row(
            "SELECT version, identity_salt, identity_nonce, wrapped_identity_seed,
                    slots_manifest_salt, slots_manifest_nonce, wrapped_slots_manifest
             FROM vault_header WHERE id = 1",
            [],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                    row.get::<_, Vec<u8>>(3)?,
                    row.get::<_, Vec<u8>>(4)?,
                    row.get::<_, Vec<u8>>(5)?,
                    row.get::<_, Vec<u8>>(6)?,
                ))
            },
        )
        .optional()?
        .ok_or(VaultError::AuthenticationFailed)?;
    let (
        version,
        identity_salt,
        identity_nonce,
        wrapped_identity,
        manifest_salt,
        manifest_nonce,
        wrapped_manifest,
    ) = row;
    let manifest_payload = wrapped_manifest.len().checked_sub(16);
    if version != i64::from(FORMAT_VERSION)
        || wrapped_identity.len() != 96 + 16
        || !manifest_payload.is_some_and(|len| {
            len >= 512
                && len.is_multiple_of(512)
                && wrapped_manifest.len() <= MAX_RECORD_CIPHERTEXT_BYTES
        })
    {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(Header {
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
    })
}

fn read_slots(conn: &Connection) -> Result<Vec<KeySlot>, VaultError> {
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
        let slot_id =
            Uuid::parse_str(&slot_id_text).map_err(|_| VaultError::AuthenticationFailed)?;
        let factor_mask =
            u8::try_from(factor_mask).map_err(|_| VaultError::AuthenticationFailed)?;
        if factor_mask == 0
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

fn personal_sync_aad(public_key: &HybridPublicKey) -> Vec<u8> {
    let mut aad = Vec::new();
    aad.extend_from_slice(b"coyote:v1:cnsa2:sync-bundle-aad:");
    aad.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    aad.extend_from_slice(&public_key.x25519_pk);
    aad.extend_from_slice(public_key.mlkem1024_pk.as_slice());
    aad
}

fn validate_sync_ciphertext(ciphertext: &[u8]) -> Result<(), VaultError> {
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

fn folder_grant_aad(folder_id: Uuid, key_epoch: u64) -> Vec<u8> {
    let mut aad = Vec::new();
    aad.extend_from_slice(b"coyote:v1:cnsa2:folder-grant-aad:");
    aad.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    aad.extend_from_slice(folder_id.as_bytes());
    aad.extend_from_slice(&key_epoch.to_le_bytes());
    aad
}

fn validate_folder_record_scope(
    existing_records: &[(Uuid, VaultRecord)],
    incoming_id: &Uuid,
    incoming: &VaultRecord,
    folder_id: Uuid,
) -> Result<(), VaultError> {
    if !matches!(incoming.kind, RecordKind::Real | RecordKind::Tombstone)
        || incoming.folder_id != Some(folder_id)
    {
        return Err(VaultError::AuthenticationFailed);
    }
    for (id, existing) in existing_records {
        if id != incoming_id {
            continue;
        }
        if existing.kind == RecordKind::SharedFolder
            || (matches!(existing.kind, RecordKind::Real | RecordKind::Tombstone)
                && existing.folder_id != Some(folder_id))
        {
            return Err(VaultError::AuthenticationFailed);
        }
    }
    Ok(())
}
