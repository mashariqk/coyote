// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

use std::{fs::OpenOptions, mem, path::Path, time::Duration};

use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use rusqlite::{
    Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior, params,
};
use secrecy::SecretString;
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    VaultError,
    crypto::{
        DerivedAeadEnvelope, KdfParams, bytes_to_array, derive_kek, unwrap_dek, unwrap_hybrid_seed,
        wrap_dek, wrap_hybrid_seed,
    },
    envelope::{VaultRecord, decrypt_record, encrypt_record},
    memory::{LockedHybridSeed, LockedKey},
    pqc::{
        HybridPublicKey, MLKEM1024_PK_LEN, SealedShareEnvelope, X25519_PK_LEN,
        derive_public_key_from_seed, locked_key_from_base64, open_share_payload,
    },
};

pub const FORMAT_VERSION: u32 = 2;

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
    version INTEGER NOT NULL CHECK (version = 2),
    kdf_params_json TEXT NOT NULL,
    dek_salt BLOB NOT NULL,
    dek_nonce BLOB NOT NULL,
    wrapped_dek BLOB NOT NULL,
    identity_salt BLOB NOT NULL,
    identity_nonce BLOB NOT NULL,
    wrapped_identity_seed BLOB NOT NULL,
    x25519_public_key BLOB NOT NULL,
    mlkem1024_public_key BLOB NOT NULL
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

struct Header {
    params: KdfParams,
    wrapped_dek: DerivedAeadEnvelope,
    wrapped_identity: DerivedAeadEnvelope,
    public_key: HybridPublicKey,
}

pub struct Vault {
    conn: Connection,
    dek: LockedKey,
    hybrid_seed: LockedHybridSeed,
    public_key: HybridPublicKey,
    secret_key: LockedKey,
}

impl Vault {
    pub fn init(
        path: &Path,
        master_password: &SecretString,
    ) -> Result<(Self, Zeroizing<String>), VaultError> {
        Self::init_with_params(path, master_password, KdfParams::new_default()?)
    }

    pub fn init_with_params(
        path: &Path,
        master_password: &SecretString,
        params: KdfParams,
    ) -> Result<(Self, Zeroizing<String>), VaultError> {
        params.validate()?;
        create_vault_file(path)?;
        let result = initialize_created_vault(path, master_password, &params);
        if result.is_err() {
            let _ = std::fs::remove_file(path);
        }
        result
    }

    pub fn open(
        path: &Path,
        master_password: &SecretString,
        secret_key_b64: &str,
    ) -> Result<Self, VaultError> {
        let conn = open_connection(path, false)?;
        let header = read_header(&conn)?;
        let secret_key = locked_key_from_base64(secret_key_b64)?;
        let kek = derive_kek(master_password, &secret_key, &header.params)
            .map_err(|_| VaultError::AuthenticationFailed)?;
        let dek = unwrap_dek(
            &kek,
            &header.wrapped_dek,
            FORMAT_VERSION,
            &header.params,
            &header.public_key.x25519_pk,
            &header.public_key.mlkem1024_pk,
        )?;
        drop(kek);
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
            secret_key,
        })
    }

    pub fn add_item(&mut self, record: &VaultRecord) -> Result<Uuid, VaultError> {
        let id = generate_uuid()?;
        let envelope = encrypt_record(&self.dek, &id, 1, record)?;
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.execute(
            "INSERT INTO vault_items (id, revision, record_salt, nonce, ciphertext)
             VALUES (?1, 1, ?2, ?3, ?4)",
            params![
                id.to_string(),
                envelope.salt.as_slice(),
                envelope.nonce.as_slice(),
                envelope.ciphertext
            ],
        )?;
        transaction.commit()?;
        Ok(id)
    }

    pub fn update_item(&mut self, id: &Uuid, record: &VaultRecord) -> Result<u64, VaultError> {
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current_revision = transaction
            .query_row(
                "SELECT revision FROM vault_items WHERE id = ?1",
                params![id.to_string()],
                |row| row.get::<_, i64>(0),
            )
            .optional()?
            .ok_or(VaultError::ItemNotFound(*id))?;
        let current_revision =
            u64::try_from(current_revision).map_err(|_| VaultError::AuthenticationFailed)?;
        let next_revision = current_revision
            .checked_add(1)
            .ok_or(VaultError::Crypto("item revision overflow"))?;
        let next_revision_sql = i64::try_from(next_revision)
            .map_err(|_| VaultError::Crypto("item revision exceeds SQLite limits"))?;
        let envelope = encrypt_record(&self.dek, id, next_revision, record)?;
        let updated = transaction.execute(
            "UPDATE vault_items
             SET revision = ?2, record_salt = ?3, nonce = ?4, ciphertext = ?5
             WHERE id = ?1",
            params![
                id.to_string(),
                next_revision_sql,
                envelope.salt.as_slice(),
                envelope.nonce.as_slice(),
                envelope.ciphertext
            ],
        )?;
        if updated != 1 {
            return Err(VaultError::ItemNotFound(*id));
        }
        transaction.commit()?;
        self.conn
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
        Ok(next_revision)
    }

    pub fn get_item(&self, id: &Uuid) -> Result<VaultRecord, VaultError> {
        let row = self
            .conn
            .query_row(
                "SELECT revision, record_salt, nonce, ciphertext
                 FROM vault_items WHERE id = ?1",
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
        let (revision, record_salt, nonce, ciphertext) = row;
        let revision = u64::try_from(revision).map_err(|_| VaultError::AuthenticationFailed)?;
        let envelope = DerivedAeadEnvelope {
            salt: bytes_to_array(&record_salt)?,
            nonce: bytes_to_array(&nonce)?,
            ciphertext,
        };
        decrypt_record(&self.dek, id, revision, &envelope)
    }

    pub fn list_summaries(&self) -> Result<Vec<ItemSummary>, VaultError> {
        let mut statement = self.conn.prepare(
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
        let mut summaries = Vec::new();
        for row in rows {
            let (raw_id, raw_revision, record_salt, nonce, ciphertext) = row?;
            let id = Uuid::parse_str(&raw_id).map_err(|_| VaultError::AuthenticationFailed)?;
            let revision =
                u64::try_from(raw_revision).map_err(|_| VaultError::AuthenticationFailed)?;
            let envelope = DerivedAeadEnvelope {
                salt: bytes_to_array(&record_salt)?,
                nonce: bytes_to_array(&nonce)?,
                ciphertext,
            };
            let mut record = decrypt_record(&self.dek, &id, revision, &envelope)?;
            summaries.push(ItemSummary {
                id,
                revision,
                title: mem::take(&mut record.title),
                username: mem::take(&mut record.username),
                url: mem::take(&mut record.url),
                updated_at_unix: record.updated_at_unix,
            });
        }
        Ok(summaries)
    }

    pub fn delete_item(&mut self, id: &Uuid) -> Result<(), VaultError> {
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let deleted = transaction.execute(
            "DELETE FROM vault_items WHERE id = ?1",
            params![id.to_string()],
        )?;
        if deleted != 1 {
            return Err(VaultError::ItemNotFound(*id));
        }
        transaction.commit()?;
        self.conn
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
        Ok(())
    }

    pub fn rotate_master_password(
        &mut self,
        current_secret_key_b64: &str,
        new_master_password: &SecretString,
    ) -> Result<(), VaultError> {
        self.rotate_master_password_with_params(
            current_secret_key_b64,
            new_master_password,
            KdfParams::new_default()?,
        )
    }

    pub fn rotate_master_password_with_params(
        &mut self,
        current_secret_key_b64: &str,
        new_master_password: &SecretString,
        params: KdfParams,
    ) -> Result<(), VaultError> {
        let provided_secret_key = locked_key_from_base64(current_secret_key_b64)?;
        if !bool::from(provided_secret_key.expose().ct_eq(self.secret_key.expose())) {
            return Err(VaultError::AuthenticationFailed);
        }
        let new_kek = derive_kek(new_master_password, &self.secret_key, &params)?;
        let wrapped_dek = wrap_dek(
            &new_kek,
            &self.dek,
            FORMAT_VERSION,
            &params,
            &self.public_key.x25519_pk,
            &self.public_key.mlkem1024_pk,
        )?;
        drop(new_kek);
        let kdf_params_json =
            serde_json::to_string(&params).map_err(|_| VaultError::Serialization)?;

        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.execute(
            "UPDATE vault_header
             SET kdf_params_json = ?1, dek_salt = ?2, dek_nonce = ?3, wrapped_dek = ?4
             WHERE id = 1",
            params![
                kdf_params_json,
                wrapped_dek.salt.as_slice(),
                wrapped_dek.nonce.as_slice(),
                wrapped_dek.ciphertext
            ],
        )?;
        transaction.commit()?;
        self.conn
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
        Ok(())
    }

    pub fn public_key(&self) -> &HybridPublicKey {
        &self.public_key
    }

    pub fn open_shared_payload(
        &self,
        envelope: &SealedShareEnvelope,
        context_aad: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        open_share_payload(&self.hybrid_seed, &self.public_key, envelope, context_aad)
    }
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

fn initialize_created_vault(
    path: &Path,
    master_password: &SecretString,
    params: &KdfParams,
) -> Result<(Vault, Zeroizing<String>), VaultError> {
    let secret_key = LockedKey::generate()?;
    let secret_key_b64 = Zeroizing::new(STANDARD_NO_PAD.encode(secret_key.expose()));
    let dek = LockedKey::generate()?;
    let hybrid_seed = LockedHybridSeed::generate()?;
    let public_key = derive_public_key_from_seed(&hybrid_seed);
    let kek = derive_kek(master_password, &secret_key, params)?;
    let wrapped_identity = wrap_hybrid_seed(
        &dek,
        &hybrid_seed,
        FORMAT_VERSION,
        &public_key.x25519_pk,
        &public_key.mlkem1024_pk,
    )?;
    let wrapped_dek = wrap_dek(
        &kek,
        &dek,
        FORMAT_VERSION,
        params,
        &public_key.x25519_pk,
        &public_key.mlkem1024_pk,
    )?;
    drop(kek);
    let kdf_params_json = serde_json::to_string(params).map_err(|_| VaultError::Serialization)?;

    let mut conn = open_connection(path, true)?;
    let transaction = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    transaction.execute_batch(SCHEMA)?;
    insert_header(
        &transaction,
        &kdf_params_json,
        &wrapped_dek,
        &wrapped_identity,
        &public_key,
    )?;
    transaction.commit()?;

    Ok((
        Vault {
            conn,
            dek,
            hybrid_seed,
            public_key,
            secret_key,
        },
        secret_key_b64,
    ))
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

fn generate_uuid() -> Result<Uuid, VaultError> {
    let mut random_bytes = [0u8; 16];
    getrandom::fill(&mut random_bytes).map_err(|_| VaultError::Rng)?;
    Ok(uuid::Builder::from_random_bytes(random_bytes).into_uuid())
}

fn insert_header(
    transaction: &Transaction<'_>,
    kdf_params_json: &str,
    wrapped_dek: &DerivedAeadEnvelope,
    wrapped_identity: &DerivedAeadEnvelope,
    public_key: &HybridPublicKey,
) -> Result<(), VaultError> {
    transaction.execute(
        "INSERT INTO vault_header (
            id, version, kdf_params_json,
            dek_salt, dek_nonce, wrapped_dek,
            identity_salt, identity_nonce, wrapped_identity_seed,
            x25519_public_key, mlkem1024_public_key
         ) VALUES (1, 2, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            kdf_params_json,
            wrapped_dek.salt.as_slice(),
            wrapped_dek.nonce.as_slice(),
            wrapped_dek.ciphertext,
            wrapped_identity.salt.as_slice(),
            wrapped_identity.nonce.as_slice(),
            wrapped_identity.ciphertext,
            public_key.x25519_pk.as_slice(),
            public_key.mlkem1024_pk.as_slice()
        ],
    )?;
    Ok(())
}

fn read_header(conn: &Connection) -> Result<Header, VaultError> {
    let row = conn
        .query_row(
            "SELECT version, kdf_params_json,
                    dek_salt, dek_nonce, wrapped_dek,
                    identity_salt, identity_nonce, wrapped_identity_seed,
                    x25519_public_key, mlkem1024_public_key
             FROM vault_header WHERE id = 1",
            [],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                    row.get::<_, Vec<u8>>(3)?,
                    row.get::<_, Vec<u8>>(4)?,
                    row.get::<_, Vec<u8>>(5)?,
                    row.get::<_, Vec<u8>>(6)?,
                    row.get::<_, Vec<u8>>(7)?,
                    row.get::<_, Vec<u8>>(8)?,
                    row.get::<_, Vec<u8>>(9)?,
                ))
            },
        )
        .optional()?
        .ok_or(VaultError::AuthenticationFailed)?;
    let (
        version,
        kdf_params_json,
        dek_salt,
        dek_nonce,
        wrapped_dek,
        identity_salt,
        identity_nonce,
        wrapped_identity_seed,
        x25519_public_key,
        mlkem1024_public_key,
    ) = row;
    if version != i64::from(FORMAT_VERSION)
        || kdf_params_json.len() > 1024
        || wrapped_dek.len() != 32 + 16
        || wrapped_identity_seed.len() != 96 + 16
    {
        return Err(VaultError::AuthenticationFailed);
    }
    let params: KdfParams =
        serde_json::from_str(&kdf_params_json).map_err(|_| VaultError::AuthenticationFailed)?;
    params
        .validate()
        .map_err(|_| VaultError::AuthenticationFailed)?;
    let public_key = HybridPublicKey {
        x25519_pk: bytes_to_array::<X25519_PK_LEN>(&x25519_public_key)?,
        mlkem1024_pk: Box::new(bytes_to_array::<MLKEM1024_PK_LEN>(&mlkem1024_public_key)?),
    };
    Ok(Header {
        wrapped_dek: DerivedAeadEnvelope {
            salt: bytes_to_array(&dek_salt)?,
            nonce: bytes_to_array(&dek_nonce)?,
            ciphertext: wrapped_dek,
        },
        wrapped_identity: DerivedAeadEnvelope {
            salt: bytes_to_array(&identity_salt)?,
            nonce: bytes_to_array(&identity_nonce)?,
            ciphertext: wrapped_identity_seed,
        },
        params,
        public_key,
    })
}
