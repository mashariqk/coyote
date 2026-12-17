// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

use std::{
    fs::OpenOptions,
    mem,
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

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
        DerivedAeadEnvelope, FACTOR_KEYFILE, FACTOR_YUBIKEY, KdfParams, SlotBinding,
        bytes_to_array, derive_composite_pepper, derive_slot_kek, unwrap_hybrid_seed,
        unwrap_slot_dek, unwrap_slots_manifest, wrap_hybrid_seed, wrap_slot_dek,
        wrap_slots_manifest,
    },
    envelope::{RecordKind, VaultRecord, decrypt_record, encrypt_record, generate_chaff_record},
    hardware::{HardwareKeyProvider, YubiKeyConfig, derive_hardware_factor},
    keyfile::derive_keyfiles_factor,
    memory::{LockedHybridSeed, LockedKey},
    pqc::{HybridPublicKey, SealedShareEnvelope, derive_public_key_from_seed, open_share_payload},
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
    wrapped_slots_manifest BLOB NOT NULL,
    x25519_public_key BLOB NOT NULL,
    mlkem1024_public_key BLOB NOT NULL
);

CREATE TABLE vault_key_slots (
    slot_id TEXT PRIMARY KEY,
    label TEXT NOT NULL,
    factor_mask INTEGER NOT NULL CHECK (factor_mask BETWEEN 1 AND 3),
    kdf_params_json TEXT NOT NULL,
    yubikey_challenge BLOB,
    yubikey_config_json TEXT,
    dek_salt BLOB NOT NULL,
    dek_nonce BLOB NOT NULL,
    wrapped_dek BLOB NOT NULL,
    created_at_unix INTEGER NOT NULL
);

CREATE TABLE vault_items (
    id TEXT PRIMARY KEY,
    revision INTEGER NOT NULL CHECK (revision >= 1),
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
    public_key: HybridPublicKey,
}

struct KeySlot {
    slot_id_text: String,
    slot_id: Uuid,
    label: String,
    factor_mask: u8,
    kdf_params_json: String,
    params: KdfParams,
    yubikey_challenge: Option<[u8; 32]>,
    yubikey_config_json: Option<String>,
    yubikey_config: Option<YubiKeyConfig>,
    wrapped_dek: DerivedAeadEnvelope,
    created_at_unix: i64,
}

pub struct Vault {
    conn: Connection,
    dek: LockedKey,
    hybrid_seed: LockedHybridSeed,
    public_key: HybridPublicKey,
    unlocked_via_slot_id: Uuid,
    unlocked_slot_requires_keyfile: bool,
    chaff_entries: Option<Vec<(Uuid, u64)>>,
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
        let (slot_id, dek) =
            try_unlock_slots(&slots, &header.public_key, &factors, default_keyfile)?;
        let unlocked_slot_requires_keyfile = slots
            .iter()
            .find(|slot| slot.slot_id == slot_id)
            .map(|slot| slot.factor_mask & FACTOR_KEYFILE != 0)
            .ok_or(VaultError::AuthenticationFailed)?;
        verify_slots_manifest(&dek, &header, &slots)?;
        let hybrid_seed = unwrap_hybrid_seed(
            &dek,
            &header.wrapped_identity,
            FORMAT_VERSION,
            &header.public_key.x25519_pk,
            &header.public_key.mlkem1024_pk,
        )?;
        let expected_pk = derive_public_key_from_seed(&hybrid_seed);
        let x25519_equal = bool::from(expected_pk.x25519_pk.ct_eq(&header.public_key.x25519_pk));
        let mlkem_equal = bool::from(
            expected_pk
                .mlkem1024_pk
                .as_slice()
                .ct_eq(header.public_key.mlkem1024_pk.as_slice()),
        );
        if !(x25519_equal & mlkem_equal) {
            return Err(VaultError::AuthenticationFailed);
        }
        Ok(Self {
            conn,
            dek,
            hybrid_seed,
            public_key: header.public_key,
            unlocked_via_slot_id: slot_id,
            unlocked_slot_requires_keyfile,
            chaff_entries: None,
        })
    }

    pub fn add_item(&mut self, record: &VaultRecord) -> Result<Uuid, VaultError> {
        if record.kind != RecordKind::Real {
            return Err(VaultError::Serialization);
        }
        self.ensure_chaff_loaded()?;
        let mut next_chaff = self
            .chaff_entries
            .clone()
            .ok_or(VaultError::AuthenticationFailed)?;
        let id = generate_uuid()?;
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
        insert_record_row(&transaction, &self.dek, &id, 1, record)?;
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
        self.conn
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
        Ok(id)
    }

    pub fn update_item(&mut self, id: &Uuid, record: &VaultRecord) -> Result<u64, VaultError> {
        if record.kind != RecordKind::Real {
            return Err(VaultError::Serialization);
        }
        self.ensure_chaff_loaded()?;
        let mut next_chaff = self
            .chaff_entries
            .clone()
            .ok_or(VaultError::AuthenticationFailed)?;
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (existing, current_revision) = read_record_row(&transaction, &self.dek, id)?;
        if existing.kind == RecordKind::Chaff {
            return Err(VaultError::ItemNotFound(*id));
        }
        let next_revision = current_revision
            .checked_add(1)
            .ok_or(VaultError::Crypto("item revision overflow"))?;
        remove_random_chaff(&transaction, &mut next_chaff, 2)?;
        let existing_chaff_count = next_chaff.len();
        insert_fresh_chaff(&transaction, &self.dek, &mut next_chaff, 2)?;
        insert_or_update_real_row(&transaction, &self.dek, id, next_revision, record, true)?;
        churn_existing_chaff(
            &transaction,
            &self.dek,
            &mut next_chaff,
            existing_chaff_count,
            1,
        )?;
        transaction.commit()?;
        self.chaff_entries = Some(next_chaff);
        self.conn
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
        Ok(next_revision)
    }

    pub fn get_item(&self, id: &Uuid) -> Result<VaultRecord, VaultError> {
        let (record, _) = read_record_row(&self.conn, &self.dek, id)?;
        if record.kind == RecordKind::Chaff {
            return Err(VaultError::ItemNotFound(*id));
        }
        Ok(record)
    }

    pub fn list_summaries(&self) -> Result<Vec<ItemSummary>, VaultError> {
        Ok(scan_items(&self.conn, &self.dek)?.real)
    }

    pub fn delete_item(&mut self, id: &Uuid) -> Result<(), VaultError> {
        self.ensure_chaff_loaded()?;
        let mut next_chaff = self
            .chaff_entries
            .clone()
            .ok_or(VaultError::AuthenticationFailed)?;
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (existing, _) = read_record_row(&transaction, &self.dek, id)?;
        if existing.kind == RecordKind::Chaff {
            return Err(VaultError::ItemNotFound(*id));
        }
        delete_row(&transaction, id)?;
        remove_random_chaff(&transaction, &mut next_chaff, 1)?;
        let existing_chaff_count = next_chaff.len();
        insert_fresh_chaff(&transaction, &self.dek, &mut next_chaff, 2)?;
        churn_existing_chaff(
            &transaction,
            &self.dek,
            &mut next_chaff,
            existing_chaff_count,
            2,
        )?;
        transaction.commit()?;
        self.chaff_entries = Some(next_chaff);
        self.conn
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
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
        let current_real = scanned
            .total_rows
            .checked_sub(next_chaff.len())
            .ok_or(VaultError::AuthenticationFailed)?;
        let new_real_count = current_real
            .checked_add(records.len())
            .ok_or(VaultError::Crypto("item count overflow"))?;
        let computed_total = new_real_count
            .checked_add(MIN_CHAFF_RESERVE)
            .ok_or(VaultError::Crypto("item count overflow"))?
            .div_ceil(CHAFF_BUCKET_QUANTUM)
            .checked_mul(CHAFF_BUCKET_QUANTUM)
            .ok_or(VaultError::Crypto("item count overflow"))?;
        let target_total = computed_total.max(scanned.total_rows);
        let target_chaff = target_total
            .checked_sub(new_real_count)
            .ok_or(VaultError::Crypto("item count overflow"))?;

        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut ids = Vec::with_capacity(records.len());
        for record in records {
            let id = generate_uuid()?;
            insert_record_row(&transaction, &self.dek, &id, 1, record)?;
            ids.push(id);
        }
        if next_chaff.len() > target_chaff {
            let remove_count = next_chaff.len() - target_chaff;
            remove_random_chaff(&transaction, &mut next_chaff, remove_count)?;
        }
        let existing_chaff_count = next_chaff.len();
        if next_chaff.len() < target_chaff {
            let insert_count = target_chaff - next_chaff.len();
            insert_fresh_chaff(&transaction, &self.dek, &mut next_chaff, insert_count)?;
        }
        churn_existing_chaff(
            &transaction,
            &self.dek,
            &mut next_chaff,
            existing_chaff_count,
            2,
        )?;
        transaction.commit()?;
        self.chaff_entries = Some(next_chaff);
        self.conn
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
        Ok(ids)
    }

    pub fn list_slots(&self) -> Result<Vec<KeySlotSummary>, VaultError> {
        let header = read_header(&self.conn)?;
        let slots = read_slots(&self.conn)?;
        verify_slots_manifest(&self.dek, &header, &slots)?;
        Ok(slots
            .iter()
            .map(|slot| KeySlotSummary {
                slot_id: slot.slot_id,
                label: slot.label.clone(),
                requires_keyfile: slot.factor_mask & FACTOR_KEYFILE != 0,
                yubikey_config: slot.yubikey_config.clone(),
                created_at_unix: slot.created_at_unix,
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
        let prepared = prepare_slot(
            &slot_id,
            created_at_unix,
            &new_slot,
            &self.dek,
            &self.public_key,
        )?;
        self.insert_prepared_slot(prepared, slot_id)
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
        let slot_id = generate_uuid().map_err(E::from)?;
        let created_at_unix = current_unix_time().map_err(E::from)?;
        let prepared = prepare_slot(
            &slot_id,
            created_at_unix,
            &new_slot,
            &self.dek,
            &self.public_key,
        )
        .map_err(E::from)?;
        self.insert_prepared_slot(prepared, slot_id)
            .map_err(E::from)
    }

    fn insert_prepared_slot(
        &mut self,
        prepared: KeySlot,
        slot_id: Uuid,
    ) -> Result<Uuid, VaultError> {
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let header = read_header(&transaction)?;
        let slots = read_slots(&transaction)?;
        verify_slots_manifest(&self.dek, &header, &slots)?;
        if slots.len() >= MAX_UNLOCK_SLOTS {
            return Err(VaultError::Crypto("maximum unlock slot count reached"));
        }
        insert_slot(&transaction, &prepared)?;
        refresh_slots_manifest(&transaction, &self.dek, &self.public_key)?;
        transaction.commit()?;
        self.conn
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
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
        verify_slots_manifest(&self.dek, &header, &slots)?;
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
        refresh_slots_manifest(&transaction, &self.dek, &self.public_key)?;
        transaction.commit()?;
        self.conn
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
        Ok(())
    }

    pub fn rotate_slot_credentials(
        &mut self,
        current_factors: UnlockFactors<'_>,
        updated_enrollment: NewSlotEnrollment<'_>,
    ) -> Result<Uuid, VaultError> {
        let slot_id = self.reverify_current_slot(current_factors)?;
        let slots = read_slots(&self.conn)?;
        let existing = slots
            .iter()
            .find(|slot| slot.slot_id == slot_id)
            .ok_or(VaultError::AuthenticationFailed)?;
        let prepared = prepare_slot(
            &slot_id,
            existing.created_at_unix,
            &updated_enrollment,
            &self.dek,
            &self.public_key,
        )?;
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let header = read_header(&transaction)?;
        let slots = read_slots(&transaction)?;
        verify_slots_manifest(&self.dek, &header, &slots)?;
        update_slot(&transaction, &prepared)?;
        refresh_slots_manifest(&transaction, &self.dek, &self.public_key)?;
        transaction.commit()?;
        self.conn
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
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
        verify_slots_manifest(&self.dek, &header, &slots)?;
        let (slot_id, dek) = try_unlock_slots(&slots, &self.public_key, &factors, None)?;
        if !bool::from(dek.expose().ct_eq(self.dek.expose())) {
            return Err(VaultError::AuthenticationFailed);
        }
        Ok(slot_id)
    }
}

struct ScannedItems {
    chaff: Vec<(Uuid, u64)>,
    real: Vec<ItemSummary>,
    total_rows: usize,
}

fn scan_items(conn: &Connection, dek: &LockedKey) -> Result<ScannedItems, VaultError> {
    let mut statement = conn.prepare(
        "SELECT id, revision, record_salt, nonce, ciphertext FROM vault_items ORDER BY id",
    )?;
    let rows = statement.query_map([], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, i64>(1)?,
            row.get::<_, Vec<u8>>(2)?,
            row.get::<_, Vec<u8>>(3)?,
            row.get::<_, Vec<u8>>(4)?,
        ))
    })?;
    let mut chaff = Vec::new();
    let mut real = Vec::new();
    let mut total_rows = 0usize;
    for row in rows {
        let (raw_id, raw_revision, record_salt, nonce, ciphertext) = row?;
        let id = Uuid::parse_str(&raw_id).map_err(|_| VaultError::AuthenticationFailed)?;
        let revision = u64::try_from(raw_revision).map_err(|_| VaultError::AuthenticationFailed)?;
        let envelope = DerivedAeadEnvelope {
            salt: bytes_to_array(&record_salt)?,
            nonce: bytes_to_array(&nonce)?,
            ciphertext,
        };
        let mut record = decrypt_record(dek, &id, revision, &envelope)?;
        total_rows = total_rows
            .checked_add(1)
            .ok_or(VaultError::AuthenticationFailed)?;
        if record.kind == RecordKind::Chaff {
            chaff.push((id, revision));
            continue;
        }
        real.push(ItemSummary {
            id,
            revision,
            title: mem::take(&mut record.title),
            username: mem::take(&mut record.username),
            url: mem::take(&mut record.url),
            updated_at_unix: record.updated_at_unix,
        });
    }
    if total_rows == 0
        || !total_rows.is_multiple_of(CHAFF_BUCKET_QUANTUM)
        || chaff.len() < MIN_CHAFF_RESERVE
    {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(ScannedItems {
        chaff,
        real,
        total_rows,
    })
}

fn read_record_row(
    conn: &Connection,
    dek: &LockedKey,
    id: &Uuid,
) -> Result<(VaultRecord, u64), VaultError> {
    let row = conn
        .query_row(
            "SELECT revision, record_salt, nonce, ciphertext FROM vault_items WHERE id = ?1",
            params![id.to_string()],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                    row.get::<_, Vec<u8>>(3)?,
                ))
            },
        )
        .optional()?
        .ok_or(VaultError::ItemNotFound(*id))?;
    let (revision, salt, nonce, ciphertext) = row;
    let revision = u64::try_from(revision).map_err(|_| VaultError::AuthenticationFailed)?;
    let envelope = DerivedAeadEnvelope {
        salt: bytes_to_array(&salt)?,
        nonce: bytes_to_array(&nonce)?,
        ciphertext,
    };
    let record = decrypt_record(dek, id, revision, &envelope)?;
    Ok((record, revision))
}

fn insert_record_row(
    conn: &Connection,
    dek: &LockedKey,
    id: &Uuid,
    revision: u64,
    record: &VaultRecord,
) -> Result<(), VaultError> {
    insert_or_update_real_row(conn, dek, id, revision, record, false)
}

fn insert_or_update_real_row(
    conn: &Connection,
    dek: &LockedKey,
    id: &Uuid,
    revision: u64,
    record: &VaultRecord,
    update: bool,
) -> Result<(), VaultError> {
    let envelope = encrypt_record(dek, id, revision, record)?;
    let revision_sql = i64::try_from(revision)
        .map_err(|_| VaultError::Crypto("item revision exceeds SQLite limits"))?;
    let changed = if update {
        conn.execute(
            "UPDATE vault_items SET revision = ?2, record_salt = ?3, nonce = ?4, ciphertext = ?5 WHERE id = ?1",
            params![
                id.to_string(),
                revision_sql,
                envelope.salt.as_slice(),
                envelope.nonce.as_slice(),
                envelope.ciphertext
            ],
        )?
    } else {
        conn.execute(
            "INSERT INTO vault_items (id, revision, record_salt, nonce, ciphertext) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                id.to_string(),
                revision_sql,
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
        insert_record_row(conn, dek, &id, 1, &record)?;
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
        let record = generate_chaff_record()?;
        insert_or_update_real_row(conn, dek, &id, next_revision, &record, true)?;
        if let Some(entry) = entries.get_mut(index) {
            entry.1 = next_revision;
        }
    }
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
    public_key: &HybridPublicKey,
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
        match attempt_slot_unlock(slot, public_key, factors, default_keyfile) {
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
    public_key: &HybridPublicKey,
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
        label: &slot.label,
        factor_mask: slot.factor_mask,
        params: &slot.params,
        yubikey,
        x25519_pk: &public_key.x25519_pk,
        mlkem_pk: &public_key.mlkem1024_pk,
    };
    let dek = unwrap_slot_dek(&kek, &slot.wrapped_dek, &binding)?;
    drop(kek);
    Ok(dek)
}

fn prepare_slot(
    slot_id: &Uuid,
    created_at_unix: i64,
    enrollment: &NewSlotEnrollment<'_>,
    dek: &LockedKey,
    public_key: &HybridPublicKey,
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
        label: &enrollment.label,
        factor_mask,
        params: &enrollment.kdf_params,
        yubikey,
        x25519_pk: &public_key.x25519_pk,
        mlkem_pk: &public_key.mlkem1024_pk,
    };
    let wrapped_dek = wrap_slot_dek(&kek, dek, &binding)?;
    drop(kek);
    let kdf_params_json =
        serde_json::to_string(&enrollment.kdf_params).map_err(|_| VaultError::Serialization)?;
    let yubikey_config_json = yubikey_config
        .as_ref()
        .map(serde_json::to_string)
        .transpose()
        .map_err(|_| VaultError::Serialization)?;
    Ok(KeySlot {
        slot_id_text: slot_id.to_string(),
        slot_id: *slot_id,
        label: enrollment.label.clone(),
        factor_mask,
        kdf_params_json,
        params: enrollment.kdf_params.clone(),
        yubikey_challenge,
        yubikey_config_json,
        yubikey_config,
        wrapped_dek,
        created_at_unix,
    })
}

fn verify_slots_manifest(
    dek: &LockedKey,
    header: &Header,
    slots: &[KeySlot],
) -> Result<(), VaultError> {
    let hash = slots_sha384(slots);
    let count = unwrap_slots_manifest(
        dek,
        &header.slots_manifest,
        FORMAT_VERSION,
        &header.public_key.x25519_pk,
        &header.public_key.mlkem1024_pk,
        &hash,
    )?;
    if count as usize != slots.len() {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(())
}

fn refresh_slots_manifest(
    transaction: &Transaction<'_>,
    dek: &LockedKey,
    public_key: &HybridPublicKey,
) -> Result<(), VaultError> {
    let slots = read_slots(transaction)?;
    let hash = slots_sha384(&slots);
    let manifest = wrap_slots_manifest(
        dek,
        FORMAT_VERSION,
        slots.len() as u32,
        &public_key.x25519_pk,
        &public_key.mlkem1024_pk,
        &hash,
    )?;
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
        hash_field(&mut hasher, slot.label.as_bytes());
        hash_field(&mut hasher, &i64::from(slot.factor_mask).to_le_bytes());
        hash_field(&mut hasher, slot.kdf_params_json.as_bytes());
        match &slot.yubikey_challenge {
            Some(challenge) => {
                hasher.update([1]);
                hash_field(&mut hasher, challenge);
            }
            None => hasher.update([0]),
        }
        match &slot.yubikey_config_json {
            Some(config) => {
                hasher.update([1]);
                hash_field(&mut hasher, config.as_bytes());
            }
            None => hasher.update([0]),
        }
        hash_field(&mut hasher, &slot.wrapped_dek.salt);
        hash_field(&mut hasher, &slot.wrapped_dek.nonce);
        hash_field(&mut hasher, &slot.wrapped_dek.ciphertext);
        hash_field(&mut hasher, &slot.created_at_unix.to_le_bytes());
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
    let slot = prepare_slot(&slot_id, created_at_unix, enrollment, &dek, &public_key)?;
    let unlocked_slot_requires_keyfile = slot.factor_mask & FACTOR_KEYFILE != 0;
    let wrapped_identity = wrap_hybrid_seed(
        &dek,
        &hybrid_seed,
        FORMAT_VERSION,
        &public_key.x25519_pk,
        &public_key.mlkem1024_pk,
    )?;
    let slots = vec![slot];
    let hash = slots_sha384(&slots);
    let slots_manifest = wrap_slots_manifest(
        &dek,
        FORMAT_VERSION,
        1,
        &public_key.x25519_pk,
        &public_key.mlkem1024_pk,
        &hash,
    )?;

    let mut conn = open_connection(path, true)?;
    let transaction = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    transaction.execute_batch(SCHEMA)?;
    insert_header(
        &transaction,
        &wrapped_identity,
        &slots_manifest,
        &public_key,
    )?;
    for slot in &slots {
        insert_slot(&transaction, slot)?;
    }
    let mut chaff_entries = Vec::with_capacity(CHAFF_BUCKET_QUANTUM);
    insert_fresh_chaff(&transaction, &dek, &mut chaff_entries, CHAFF_BUCKET_QUANTUM)?;
    transaction.commit()?;
    conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
    Ok(Vault {
        conn,
        dek,
        hybrid_seed,
        public_key,
        unlocked_via_slot_id: slot_id,
        unlocked_slot_requires_keyfile,
        chaff_entries: Some(chaff_entries),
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

fn current_unix_time() -> Result<i64, VaultError> {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| VaultError::Crypto("system clock is before the Unix epoch"))?
        .as_secs();
    i64::try_from(seconds).map_err(|_| VaultError::Crypto("system timestamp overflow"))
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

fn insert_header(
    transaction: &Transaction<'_>,
    wrapped_identity: &DerivedAeadEnvelope,
    slots_manifest: &DerivedAeadEnvelope,
    public_key: &HybridPublicKey,
) -> Result<(), VaultError> {
    transaction.execute(
        "INSERT INTO vault_header (
            id, version, identity_salt, identity_nonce, wrapped_identity_seed,
            slots_manifest_salt, slots_manifest_nonce, wrapped_slots_manifest,
            x25519_public_key, mlkem1024_public_key
         ) VALUES (1, 1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            wrapped_identity.salt.as_slice(),
            wrapped_identity.nonce.as_slice(),
            wrapped_identity.ciphertext,
            slots_manifest.salt.as_slice(),
            slots_manifest.nonce.as_slice(),
            slots_manifest.ciphertext,
            public_key.x25519_pk.as_slice(),
            public_key.mlkem1024_pk.as_slice()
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
            slot_id, label, factor_mask, kdf_params_json,
            yubikey_challenge, yubikey_config_json,
            dek_salt, dek_nonce, wrapped_dek, created_at_unix
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            slot.slot_id_text,
            slot.label,
            slot.factor_mask,
            slot.kdf_params_json,
            challenge,
            slot.yubikey_config_json,
            slot.wrapped_dek.salt.as_slice(),
            slot.wrapped_dek.nonce.as_slice(),
            slot.wrapped_dek.ciphertext,
            slot.created_at_unix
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
            label = ?2, factor_mask = ?3, kdf_params_json = ?4,
            yubikey_challenge = ?5, yubikey_config_json = ?6,
            dek_salt = ?7, dek_nonce = ?8, wrapped_dek = ?9
         WHERE slot_id = ?1",
        params![
            slot.slot_id_text,
            slot.label,
            slot.factor_mask,
            slot.kdf_params_json,
            challenge,
            slot.yubikey_config_json,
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
                    slots_manifest_salt, slots_manifest_nonce, wrapped_slots_manifest,
                    x25519_public_key, mlkem1024_public_key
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
                    row.get::<_, Vec<u8>>(7)?,
                    row.get::<_, Vec<u8>>(8)?,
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
        x25519_public_key,
        mlkem1024_public_key,
    ) = row;
    if version != i64::from(FORMAT_VERSION)
        || wrapped_identity.len() != 96 + 16
        || wrapped_manifest.len() != 4 + 16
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
        public_key: HybridPublicKey {
            x25519_pk: bytes_to_array(&x25519_public_key)?,
            mlkem1024_pk: Box::new(bytes_to_array(&mlkem1024_public_key)?),
        },
    })
}

fn read_slots(conn: &Connection) -> Result<Vec<KeySlot>, VaultError> {
    let mut statement = conn.prepare(
        "SELECT slot_id, label, factor_mask, kdf_params_json,
                yubikey_challenge, yubikey_config_json,
                dek_salt, dek_nonce, wrapped_dek, created_at_unix
         FROM vault_key_slots ORDER BY slot_id ASC LIMIT 17",
    )?;
    let rows = statement.query_map([], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, i64>(2)?,
            row.get::<_, String>(3)?,
            row.get::<_, Option<Vec<u8>>>(4)?,
            row.get::<_, Option<String>>(5)?,
            row.get::<_, Vec<u8>>(6)?,
            row.get::<_, Vec<u8>>(7)?,
            row.get::<_, Vec<u8>>(8)?,
            row.get::<_, i64>(9)?,
        ))
    })?;
    let mut slots = Vec::new();
    for row in rows {
        let (
            slot_id_text,
            label,
            factor_mask,
            kdf_params_json,
            challenge,
            config_json,
            dek_salt,
            dek_nonce,
            wrapped_dek,
            created_at_unix,
        ) = row?;
        let slot_id =
            Uuid::parse_str(&slot_id_text).map_err(|_| VaultError::AuthenticationFailed)?;
        validate_slot_label(&label).map_err(|_| VaultError::AuthenticationFailed)?;
        let factor_mask =
            u8::try_from(factor_mask).map_err(|_| VaultError::AuthenticationFailed)?;
        if factor_mask == 0 || factor_mask & !(FACTOR_KEYFILE | FACTOR_YUBIKEY) != 0 {
            return Err(VaultError::AuthenticationFailed);
        }
        if kdf_params_json.len() > 1024 || wrapped_dek.len() != 32 + 16 {
            return Err(VaultError::AuthenticationFailed);
        }
        let params: KdfParams =
            serde_json::from_str(&kdf_params_json).map_err(|_| VaultError::AuthenticationFailed)?;
        params
            .validate()
            .map_err(|_| VaultError::AuthenticationFailed)?;
        let yubikey_challenge = challenge.as_deref().map(bytes_to_array::<32>).transpose()?;
        let yubikey_config = config_json
            .as_deref()
            .map(serde_json::from_str::<YubiKeyConfig>)
            .transpose()
            .map_err(|_| VaultError::AuthenticationFailed)?;
        if let Some(config) = &yubikey_config {
            config
                .validate()
                .map_err(|_| VaultError::AuthenticationFailed)?;
        }
        let requires_yubikey = factor_mask & FACTOR_YUBIKEY != 0;
        if requires_yubikey != (yubikey_challenge.is_some() && yubikey_config.is_some())
            || (!requires_yubikey && (yubikey_challenge.is_some() || yubikey_config.is_some()))
            || config_json.as_ref().is_some_and(|json| json.len() > 4096)
        {
            return Err(VaultError::AuthenticationFailed);
        }
        slots.push(KeySlot {
            slot_id_text,
            slot_id,
            label,
            factor_mask,
            kdf_params_json,
            params,
            yubikey_challenge,
            yubikey_config_json: config_json,
            yubikey_config,
            wrapped_dek: DerivedAeadEnvelope {
                salt: bytes_to_array(&dek_salt)?,
                nonce: bytes_to_array(&dek_nonce)?,
                ciphertext: wrapped_dek,
            },
            created_at_unix,
        });
    }
    if slots.is_empty() || slots.len() > MAX_UNLOCK_SLOTS {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(slots)
}
