// Copyright 2026 Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

use std::{fs, path::Path};

use rusqlite::{Connection, params, types::Value};
use secrecy::SecretString;
use tempfile::TempDir;
use uuid::Uuid;
use vault_core::{
    VaultError,
    crypto::{DEFAULT_M_COST_KIB, DEFAULT_P_COST, DEFAULT_T_COST, KdfParams},
    envelope::VaultRecord,
    pqc::{HybridPublicKey, seal_share_payload},
    storage::Vault,
};
use zeroize::Zeroizing;

const OLD_PASSWORD: &str = "correct horse battery staple";
const NEW_PASSWORD: &str = "new master password with entropy";
const SHARE_CONTEXT: &[u8] = b"org:engineering:folder:1";

fn password(value: &str) -> SecretString {
    SecretString::from(value)
}

fn fast_params() -> KdfParams {
    KdfParams::new_for_testing().unwrap()
}

fn record(title: &str, username: &str, password: &str) -> VaultRecord {
    VaultRecord {
        title: title.to_owned(),
        username: username.to_owned(),
        password: password.to_owned(),
        url: Some("https://example.test".to_owned()),
        notes: Some("test note".to_owned()),
        updated_at_unix: 1_700_000_000,
    }
}

fn init_vault(path: &Path, master_password: &str) -> (Vault, Zeroizing<String>) {
    Vault::init_with_params(path, &password(master_password), fast_params()).unwrap()
}

fn open_vault(path: &Path, master_password: &str, key: &str) -> Result<Vault, VaultError> {
    Vault::open(path, &password(master_password), key)
}

fn assert_authentication_failed<T>(result: Result<T, VaultError>) {
    assert!(matches!(result, Err(VaultError::AuthenticationFailed)));
}

fn assert_record_eq(actual: &VaultRecord, expected: &VaultRecord) {
    assert_eq!(actual.title, expected.title);
    assert_eq!(actual.username, expected.username);
    assert_eq!(actual.password, expected.password);
    assert_eq!(actual.url, expected.url);
    assert_eq!(actual.notes, expected.notes);
    assert_eq!(actual.updated_at_unix, expected.updated_at_unix);
}

#[test]
fn test_crud_and_password_rotation_preserves_items_and_pqc_identity() {
    let default_params = KdfParams::new_default().unwrap();
    assert_eq!(default_params.m_cost_kib, DEFAULT_M_COST_KIB);
    assert_eq!(default_params.t_cost, DEFAULT_T_COST);
    assert_eq!(default_params.p_cost, DEFAULT_P_COST);
    assert_eq!(default_params.salt.len(), 16);

    let directory = TempDir::new().unwrap();
    let path = directory.path().join("rotation.vault");
    let (mut vault, key) = init_vault(&path, OLD_PASSWORD);

    let first_original = record("first", "alice", "first-password");
    let second_original = record("second", "bob", "second-password");
    let first_id = vault.add_item(&first_original).unwrap();
    let second_id = vault.add_item(&second_original).unwrap();

    let first_updated = record("first-updated", "alice-admin", "rotated-entry-password");
    assert_eq!(vault.update_item(&first_id, &first_updated).unwrap(), 2);
    let public_key_before = vault.public_key().clone();

    vault
        .rotate_master_password_with_params(&key, &password(NEW_PASSWORD), fast_params())
        .unwrap();
    drop(vault);

    assert_authentication_failed(open_vault(&path, OLD_PASSWORD, &key));
    let reopened = open_vault(&path, NEW_PASSWORD, &key).unwrap();
    assert_record_eq(&reopened.get_item(&first_id).unwrap(), &first_updated);
    assert_record_eq(&reopened.get_item(&second_id).unwrap(), &second_original);
    assert_eq!(reopened.public_key(), &public_key_before);

    let summaries = reopened.list_summaries().unwrap();
    assert_eq!(summaries.len(), 2);
    let first_summary = summaries
        .iter()
        .find(|summary| summary.id == first_id)
        .unwrap();
    let second_summary = summaries
        .iter()
        .find(|summary| summary.id == second_id)
        .unwrap();
    assert_eq!(first_summary.revision, 2);
    assert_eq!(second_summary.revision, 1);
    assert_record_eq(&first_summary.record, &first_updated);
    assert_record_eq(&second_summary.record, &second_original);
}

#[test]
fn test_per_write_subkey_uniqueness_and_512b_padding_quantization() {
    let directory = TempDir::new().unwrap();
    let path = directory.path().join("padding.vault");
    let (mut vault, _key) = init_vault(&path, OLD_PASSWORD);
    let identical = record("same", "same-user", "same-password");
    let first_id = vault.add_item(&identical).unwrap();
    let second_id = vault.add_item(&identical).unwrap();

    let mut long_note = record("long", "long-user", "long-password");
    long_note.notes = Some("N".repeat(600));
    let long_id = vault.add_item(&long_note).unwrap();
    drop(vault);

    let conn = Connection::open(&path).unwrap();
    let load = |id: Uuid| {
        conn.query_row(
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
        .unwrap()
    };
    let first = load(first_id);
    let second = load(second_id);
    let long = load(long_id);

    assert_eq!(first.0.len(), 32);
    assert_eq!(second.0.len(), 32);
    assert_eq!(first.1.len(), 12);
    assert_eq!(second.1.len(), 12);
    assert_ne!(first.0, second.0);
    assert_ne!(first.1, second.1);
    assert_ne!(first.2, second.2);
    assert_eq!(first.2.len(), 528);
    assert_eq!(second.2.len(), 528);
    assert_eq!(long.2.len(), 1040);
}

#[test]
fn test_every_header_and_item_column_tamper_fails_closed() {
    let directory = TempDir::new().unwrap();
    let path = directory.path().join("tamper.vault");
    let (mut vault, key) = init_vault(&path, OLD_PASSWORD);
    let item_id = vault.add_item(&record("target", "user", "pass")).unwrap();
    drop(vault);

    let header_columns = [
        "kdf_params_json",
        "dek_salt",
        "dek_nonce",
        "wrapped_dek",
        "identity_salt",
        "identity_nonce",
        "wrapped_identity_seed",
        "x25519_public_key",
        "mlkem1024_public_key",
    ];
    for column in header_columns {
        let conn = Connection::open(&path).unwrap();
        let select = format!("SELECT {column} FROM vault_header WHERE id = 1");
        let original: Value = conn.query_row(&select, [], |row| row.get(0)).unwrap();
        let tampered = flip_one_bit(&original);
        let update = format!("UPDATE vault_header SET {column} = ?1 WHERE id = 1");
        conn.execute(&update, params![tampered]).unwrap();
        drop(conn);

        assert_authentication_failed(open_vault(&path, OLD_PASSWORD, &key));

        let conn = Connection::open(&path).unwrap();
        conn.execute(&update, params![original]).unwrap();
    }

    let item_columns = ["record_salt", "nonce", "ciphertext"];
    for column in item_columns {
        let conn = Connection::open(&path).unwrap();
        let select = format!("SELECT {column} FROM vault_items WHERE id = ?1");
        let original: Value = conn
            .query_row(&select, params![item_id.to_string()], |row| row.get(0))
            .unwrap();
        let tampered = flip_one_bit(&original);
        let update = format!("UPDATE vault_items SET {column} = ?1 WHERE id = ?2");
        conn.execute(&update, params![tampered, item_id.to_string()])
            .unwrap();
        drop(conn);

        let vault = open_vault(&path, OLD_PASSWORD, &key).unwrap();
        assert_authentication_failed(vault.get_item(&item_id));
        drop(vault);

        let conn = Connection::open(&path).unwrap();
        conn.execute(&update, params![original, item_id.to_string()])
            .unwrap();
    }
}

#[test]
fn test_cross_row_swap_and_revision_rollback_rejected() {
    let directory = TempDir::new().unwrap();
    let path = directory.path().join("binding.vault");
    let (mut vault, key) = init_vault(&path, OLD_PASSWORD);
    let first_id = vault.add_item(&record("first", "alice", "one")).unwrap();
    let second_id = vault.add_item(&record("second", "bob", "two")).unwrap();
    assert_eq!(
        vault
            .update_item(&first_id, &record("first-v2", "alice", "three"))
            .unwrap(),
        2
    );
    drop(vault);

    let conn = Connection::open(&path).unwrap();
    let load = |id: Uuid| {
        conn.query_row(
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
        .unwrap()
    };
    let first = load(first_id);
    let second = load(second_id);
    let transaction = conn.unchecked_transaction().unwrap();
    transaction
        .execute(
            "UPDATE vault_items SET record_salt = ?1, nonce = ?2, ciphertext = ?3 WHERE id = ?4",
            params![&second.0, &second.1, &second.2, first_id.to_string()],
        )
        .unwrap();
    transaction
        .execute(
            "UPDATE vault_items SET record_salt = ?1, nonce = ?2, ciphertext = ?3 WHERE id = ?4",
            params![&first.0, &first.1, &first.2, second_id.to_string()],
        )
        .unwrap();
    transaction.commit().unwrap();
    drop(conn);

    let vault = open_vault(&path, OLD_PASSWORD, &key).unwrap();
    assert_authentication_failed(vault.get_item(&first_id));
    assert_authentication_failed(vault.get_item(&second_id));
    drop(vault);

    let conn = Connection::open(&path).unwrap();
    conn.execute(
        "UPDATE vault_items SET record_salt = ?1, nonce = ?2, ciphertext = ?3 WHERE id = ?4",
        params![&first.0, &first.1, &first.2, first_id.to_string()],
    )
    .unwrap();
    conn.execute(
        "UPDATE vault_items SET record_salt = ?1, nonce = ?2, ciphertext = ?3 WHERE id = ?4",
        params![&second.0, &second.1, &second.2, second_id.to_string()],
    )
    .unwrap();
    conn.execute(
        "UPDATE vault_items SET revision = 1 WHERE id = ?1",
        params![first_id.to_string()],
    )
    .unwrap();
    drop(conn);

    let vault = open_vault(&path, OLD_PASSWORD, &key).unwrap();
    assert_authentication_failed(vault.get_item(&first_id));
    assert_record_eq(
        &vault.get_item(&second_id).unwrap(),
        &record("second", "bob", "two"),
    );
}

#[test]
fn test_hybrid_x25519_mlkem1024_share_roundtrip_and_tamper_rejection() {
    let directory = TempDir::new().unwrap();
    let alice_path = directory.path().join("alice.vault");
    let bob_path = directory.path().join("bob.vault");
    let (alice, _alice_key) = init_vault(&alice_path, OLD_PASSWORD);
    let (bob, _bob_key) = init_vault(&bob_path, OLD_PASSWORD);
    let plaintext = [0x5au8; 32];

    let envelope = seal_share_payload(bob.public_key(), &plaintext, SHARE_CONTEXT).unwrap();
    let opened = bob.open_shared_payload(&envelope, SHARE_CONTEXT).unwrap();
    assert_eq!(opened.as_slice(), &plaintext);

    let mut bad_ephemeral = envelope.clone();
    if let Some(byte) = bad_ephemeral.encapsulation.ephemeral_x25519_pk.first_mut() {
        *byte ^= 1;
    }
    assert_authentication_failed(bob.open_shared_payload(&bad_ephemeral, SHARE_CONTEXT));

    let mut bad_ciphertext = envelope.clone();
    if let Some(byte) = bad_ciphertext
        .encapsulation
        .mlkem1024_ciphertext
        .first_mut()
    {
        *byte ^= 1;
    }
    assert_authentication_failed(bob.open_shared_payload(&bad_ciphertext, SHARE_CONTEXT));

    let mut bad_context = SHARE_CONTEXT.to_vec();
    if let Some(byte) = bad_context.first_mut() {
        *byte ^= 1;
    }
    assert_authentication_failed(bob.open_shared_payload(&envelope, &bad_context));
    assert_authentication_failed(alice.open_shared_payload(&envelope, SHARE_CONTEXT));

    let malformed = HybridPublicKey {
        x25519_pk: bob.public_key().x25519_pk,
        mlkem1024_pk: Box::new([0xff; 1568]),
    };
    assert!(matches!(
        seal_share_payload(&malformed, &plaintext, SHARE_CONTEXT),
        Err(VaultError::InvalidPublicKey)
    ));
}

#[test]
fn test_zero_plaintext_leakage_on_disk_after_crud_and_delete() {
    let directory = TempDir::new().unwrap();
    let path = directory.path().join("no-leak.vault");
    let (mut vault, _key) = init_vault(&path, OLD_PASSWORD);

    let mut target = record(
        "SENTINEL_TITLE_9941",
        "SENTINEL_USER_8821",
        "SENTINEL_PASS_7731",
    );
    target.url = Some("https://sentinel-internal.example".to_owned());
    target.notes = Some("SENTINEL_NOTES_5512".to_owned());
    let target_id = vault.add_item(&target).unwrap();
    vault
        .add_item(&record("ordinary", "ordinary-user", "ordinary-pass"))
        .unwrap();
    target.password = "SENTINEL_PASS_7731-updated".to_owned();
    vault.update_item(&target_id, &target).unwrap();
    vault.delete_item(&target_id).unwrap();
    drop(vault);

    let wal_path = directory.path().join("no-leak.vault-wal");
    let mut artifacts = vec![fs::read(&path).unwrap()];
    if wal_path.exists() {
        artifacts.push(fs::read(&wal_path).unwrap());
    }
    let sentinels = [
        "SENTINEL_TITLE_9941",
        "SENTINEL_USER_8821",
        "SENTINEL_PASS_7731",
        "https://sentinel-internal.example",
        "SENTINEL_NOTES_5512",
    ];
    for artifact in artifacts {
        for sentinel in sentinels {
            assert!(
                !artifact
                    .windows(sentinel.len())
                    .any(|window| window == sentinel.as_bytes()),
                "plaintext sentinel leaked into an on-disk artifact"
            );
        }
    }
}

fn flip_one_bit(value: &Value) -> Value {
    match value {
        Value::Blob(bytes) => {
            let mut tampered = bytes.clone();
            if let Some(byte) = tampered.first_mut() {
                *byte ^= 1;
            }
            Value::Blob(tampered)
        }
        Value::Text(text) => {
            let mut tampered = text.as_bytes().to_vec();
            if let Some(byte) = tampered.first_mut() {
                *byte ^= 1;
            }
            Value::Text(String::from_utf8(tampered).unwrap())
        }
        _ => panic!("test only mutates TEXT and BLOB columns"),
    }
}
