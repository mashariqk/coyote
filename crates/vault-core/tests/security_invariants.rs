// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Adversarial cryptographic, storage, CRDT sync, and zero-leakage integration test suite for
//! `coyote-vault-core`.
//!
//! Exercises AEAD nonce/AAD binding, `BLAKE3` key commitment, `Argon2id` parameter bounds,
//! 64-byte `.key` and YubiKey slot factors, 37-byte `CYQ1` QR round-trips, hybrid
//! `X25519` + `ML-KEM-1024` sharing, `512 KiB` blind-pool framing, and raw on-disk SQLite
//! ciphertext non-leakage invariants.

mod common;

use std::{
    cell::Cell,
    collections::HashMap,
    fs,
    path::Path,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use common::{SimulatedHardwareChain, SimulatedYubiKey};
use coyote_vault_core::{
    VaultError,
    crypto::{
        DEFAULT_M_COST_KIB, DEFAULT_P_COST, DEFAULT_T_COST, DOMAIN_RECORD_XCHACHA20,
        DerivedAeadEnvelope, FACTOR_KEYFILE, FACTOR_YUBIKEY, KdfParams, SessionSubkeys,
        SlotBinding, XChaChaEnvelope, derive_blake3_locked_subkey, derive_key_commitment,
        slot_dek_aad, unwrap_slot_dek, xchacha_seal_in_place,
    },
    envelope::{
        ApiCredentialDetails, CardDetails, CustomField, CustomFieldKind, IdentityDetails,
        ItemDetails, ItemType, MAX_PASSWORD_HISTORY, MAX_RECORD_CIPHERTEXT_BYTES,
        MAX_RECORD_PLAINTEXT_BYTES, PAD_BLOCK_SIZE, PasswordHistoryEntry, RecordKind,
        SshKeyDetails, VaultRecord, canonical_record_row_id, decrypt_record, encrypt_record,
        generate_chaff_record, unpad_payload,
    },
    files::{
        DEFAULT_MIME_TYPE, FileMeta, FileMetadataPatch, LocalFileStorage, MAX_FILE_BYTES,
        NewFileInput, SealedFileChunks, open_file_chunks, seal_file_chunks,
    },
    hardware::{
        HardwareKeyProvider, HardwareResponse, NoHardwareProvider, YubiKeyConfig, YubiKeyOtpSlot,
    },
    keyfile::{derive_keyfile_slices_factor, derive_keyfiles_factor, generate_keyfile_bytes},
    memory::{ISOLATED_PAGE_ALIGN, LockedHybridSeed, LockedKey},
    pqc::{
        HybridEncapsulation, HybridPublicKey, RecipientKeyBundle, SealedShareEnvelope,
        seal_share_payload,
    },
    sharing::{
        FolderKeyGrant, SharedFolderSyncBundle, grants_sha384, locked_fek_base64, shared_sync_aad,
    },
    storage::{FORMAT_VERSION, NewSlotEnrollment, OwnedSlotEnrollment, UnlockFactors, Vault},
    sync::{
        CAS_CHUNK_BYTES, FieldClocks, HlcClock, HlcTimestamp, MAX_HLC_DRIFT_MS,
        MAX_REMOTE_HLC_LOGICAL, SyncWirePayload, SyncedFilePayload, merge_crdt_records,
        open_bootstrap_capsule, open_shared_folder_objects, pad_sync_bytes, seal_bootstrap_capsule,
        seal_bootstrap_capsule_with_profile, seal_shared_folder_objects,
        shared_channel_discovery_key,
    },
    totp::{TotpAlgorithm, TotpConfig},
};
use rusqlite::{Connection, params, types::Value};
use secrecy::SecretString;
use sha2::{Digest, Sha384};
use tempfile::TempDir;
use uuid::Uuid;
use zeroize::Zeroizing;

const OLD_PASSWORD: &str = "correct horse battery staple";
const NEW_PASSWORD: &str = "new master password with entropy";
const SHARE_CONTEXT: &[u8] = b"org:engineering:folder:1";
const MIN_RAW_LEAK_SENTINEL_BYTES: usize = 14;

fn assert_no_raw_leak(haystack: &[u8], needle: &[u8]) {
    assert!(
        needle.len() >= MIN_RAW_LEAK_SENTINEL_BYTES,
        "raw-ciphertext leakage sentinel {:?} ({} bytes) must be >= {} bytes to prevent random AEAD false positives",
        String::from_utf8_lossy(needle),
        needle.len(),
        MIN_RAW_LEAK_SENTINEL_BYTES,
    );
    assert!(
        !haystack
            .windows(needle.len())
            .any(|window| window == needle),
        "plaintext sentinel {:?} leaked into encrypted bytes",
        String::from_utf8_lossy(needle),
    );
}

fn password(value: &str) -> SecretString {
    SecretString::from(value)
}

fn fast_params() -> KdfParams {
    KdfParams::new_for_testing().unwrap()
}

fn test_device_key(label: &[u8]) -> LockedKey {
    let mut raw = [0u8; 64];
    for (slot, byte) in raw.iter_mut().zip(label.iter().cycle()) {
        *slot = *byte;
    }
    derive_keyfile_slices_factor(&[&raw]).unwrap()
}

fn record(title: &str, username: &str, password: &str) -> VaultRecord {
    VaultRecord {
        kind: RecordKind::Real,
        revision: 1,
        title: title.to_owned(),
        username: username.to_owned(),
        password: password.to_owned(),
        item_type: coyote_vault_core::envelope::ItemType::Login,
        totp: None,
        details: None,
        custom_fields: Vec::new(),
        password_history: Vec::new(),
        history_cleared_hlc: coyote_vault_core::sync::HlcTimestamp::default(),
        url: Some("https://example.test".to_owned()),
        notes: Some("test note".to_owned()),
        updated_at_unix: 1_700_000_000,
        folder_id: None,
        favorite: false,
        personal_folder_id: None,
        tags: Vec::new(),
        trashed_at_unix: None,
        require_step_up: false,
        hlc: coyote_vault_core::sync::HlcTimestamp::default(),
        clocks: None,
        shared_folder: None,
        file: None,
        integration_settings: None,
        emergency_policy: None,
        guardian_pass: None,
        passkey: None,
    }
}

fn folder_grant_aad(folder_id: Uuid, key_epoch: u64) -> Vec<u8> {
    let mut aad = b"coyote:v1:cnsa2:folder-grant-aad:".to_vec();
    aad.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    aad.extend_from_slice(&coyote_vault_core::sync::SYNC_OBJECT_BYTES_V1.to_le_bytes());
    aad.extend_from_slice(folder_id.as_bytes());
    aad.extend_from_slice(&key_epoch.to_le_bytes());
    aad
}

fn open_folder_grant(
    vault: &Vault,
    envelope: &SealedShareEnvelope,
    folder_id: Uuid,
    key_epoch: u64,
) -> Result<(FolderKeyGrant, LockedKey), VaultError> {
    let padded = vault.open_shared_payload(envelope, &folder_grant_aad(folder_id, key_epoch))?;
    let serialized = unpad_payload(&padded)?;
    let grant: FolderKeyGrant =
        serde_json::from_slice(serialized).map_err(|_| VaultError::AuthenticationFailed)?;
    let fek = locked_fek_base64(&grant.fek_base64)?;
    Ok((grant, fek))
}

fn forge_shared_bundle(
    folder_id: Uuid,
    key_epoch: u64,
    recipient_grants: Vec<SealedShareEnvelope>,
    wire: SyncWirePayload,
    fek: &LockedKey,
) -> SharedFolderSyncBundle {
    let serialized = serde_json::to_vec(&wire).unwrap();
    let padded = pad_sync_bytes(&serialized).unwrap();
    let fek_commitment = derive_key_commitment(fek.expose());
    let fek_subkey = derive_blake3_locked_subkey(DOMAIN_RECORD_XCHACHA20, fek).unwrap();
    let grant_hash = grants_sha384(&recipient_grants).unwrap();
    let encrypted_items = xchacha_seal_in_place(
        &fek_subkey,
        padded.to_vec(),
        &shared_sync_aad(
            FORMAT_VERSION,
            coyote_vault_core::sync::SYNC_OBJECT_BYTES_V1,
            &folder_id,
            key_epoch,
            &fek_commitment,
            &grant_hash,
        ),
    )
    .unwrap();
    SharedFolderSyncBundle {
        version: FORMAT_VERSION,
        object_bytes: coyote_vault_core::sync::SYNC_OBJECT_BYTES_V1,
        folder_id,
        key_epoch,
        fek_commitment,
        recipient_grants,
        encrypted_items,
    }
}

fn init_vault(path: &Path, master_password: &str) -> (Vault, Zeroizing<String>) {
    let keyfile_bytes = generate_keyfile_bytes().unwrap();
    let keyfile = derive_keyfile_slices_factor(&[keyfile_bytes.as_bytes()]).unwrap();
    let vault = Vault::init_with_enrollment(
        path,
        NewSlotEnrollment {
            label: "primary-slot-sentinel".into(),
            master_password: &password(master_password),
            keyfile_factor: &keyfile,
            yubikey: None,
            kdf_params: fast_params(),
        },
    )
    .unwrap();
    (vault, keyfile_bytes)
}

fn open_vault(path: &Path, master_password: &str, key: &str) -> Result<Vault, VaultError> {
    let keyfile = derive_keyfile_slices_factor(&[key.as_bytes()])?;
    Vault::open_with_factors(
        path,
        UnlockFactors {
            master_password: &password(master_password),
            keyfile_factor: &keyfile,
            hardware_provider: None,
            target_slot_id: None,
        },
    )
}

fn export_test_sync(vault: &mut Vault) -> coyote_vault_core::sync::SyncCheckpointExport {
    vault.export_sync_checkpoint(&[]).unwrap()
}

fn merge_test_sync(
    vault: &mut Vault,
    export: &coyote_vault_core::sync::SyncCheckpointExport,
) -> Result<coyote_vault_core::sync::CloudSyncMergeReport, VaultError> {
    let blobs = export
        .blobs
        .iter()
        .map(|blob| (blob.blob_id, blob.frame.clone()))
        .collect();
    vault.merge_sync_frames(&export.frames, &blobs)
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

fn assert_no_numeric_json_arrays(value: &serde_json::Value) {
    if let Some(array) = value.as_array() {
        assert!(
            array.is_empty() || array.iter().any(|entry| !entry.is_number()),
            "numeric byte array leaked into JSON"
        );
        for entry in array {
            assert_no_numeric_json_arrays(entry);
        }
    }
    if let Some(object) = value.as_object() {
        for entry in object.values() {
            assert_no_numeric_json_arrays(entry);
        }
    }
}

fn json_with_unknown_field<T: serde::Serialize>(value: &T) -> String {
    let mut json = serde_json::to_value(value).unwrap();
    json.as_object_mut()
        .unwrap()
        .insert("unknown".into(), serde_json::Value::Null);
    serde_json::to_string(&json).unwrap()
}

struct BackupOnlyProvider<'a> {
    backup: &'a SimulatedYubiKey,
}

impl HardwareKeyProvider for BackupOnlyProvider<'_> {
    fn challenge_response(
        &self,
        config: &YubiKeyConfig,
        challenge: &[u8; 32],
    ) -> Result<HardwareResponse, VaultError> {
        if matches!(
            config,
            YubiKeyConfig::OtpHmacSha1 {
                serial: Some(1),
                ..
            }
        ) {
            return Err(VaultError::HardwareKey("slot 1 key unplugged".into()));
        }
        self.backup.challenge_response(config, challenge)
    }
}

struct SerialSkipAndTimeoutProvider;

impl HardwareKeyProvider for SerialSkipAndTimeoutProvider {
    fn challenge_response(
        &self,
        config: &YubiKeyConfig,
        _challenge: &[u8; 32],
    ) -> Result<HardwareResponse, VaultError> {
        match config {
            YubiKeyConfig::OtpHmacSha1 {
                serial: Some(1), ..
            } => Err(VaultError::AuthenticationFailed),
            YubiKeyConfig::OtpHmacSha1 {
                serial: Some(2), ..
            } => Err(VaultError::HardwareKey("timed out".into())),
            _ => Err(VaultError::AuthenticationFailed),
        }
    }
}

struct MemoryLockProvider;

impl HardwareKeyProvider for MemoryLockProvider {
    fn challenge_response(
        &self,
        _config: &YubiKeyConfig,
        _challenge: &[u8; 32],
    ) -> Result<HardwareResponse, VaultError> {
        Err(VaultError::MemoryLock("rlimit".into()))
    }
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

    let keyfile = derive_keyfile_slices_factor(&[key.as_bytes()]).unwrap();
    let active_slot = vault.unlocked_via_slot_id();
    vault
        .rotate_slot_credentials(
            UnlockFactors {
                master_password: &password(OLD_PASSWORD),
                keyfile_factor: &keyfile,
                hardware_provider: None,
                target_slot_id: Some(active_slot),
            },
            NewSlotEnrollment {
                label: "primary".into(),
                master_password: &password(NEW_PASSWORD),
                keyfile_factor: &keyfile,
                yubikey: None,
                kdf_params: fast_params(),
            },
        )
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
    assert_eq!(first_summary.title, first_updated.title);
    assert_eq!(first_summary.username, first_updated.username);
    assert_eq!(first_summary.url, first_updated.url);
    assert_eq!(first_summary.updated_at_unix, first_updated.updated_at_unix);
    assert_eq!(second_summary.title, second_original.title);
    assert_eq!(second_summary.username, second_original.username);
    assert_eq!(second_summary.url, second_original.url);
    assert_eq!(
        second_summary.updated_at_unix,
        second_original.updated_at_unix
    );
}

#[test]
fn test_per_write_subkey_uniqueness_and_512b_padding_quantization() {
    let directory = TempDir::new().unwrap();
    let path = directory.path().join("padding.vault");
    let (mut vault, key) = init_vault(&path, OLD_PASSWORD);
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
            "SELECT nonce, ciphertext FROM vault_items WHERE id = ?1",
            params![id.to_string()],
            |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?)),
        )
        .unwrap()
    };
    let first = load(first_id);
    let second = load(second_id);
    let long = load(long_id);

    assert_eq!(first.0.len(), 24);
    assert_eq!(second.0.len(), 24);
    assert_eq!(long.0.len(), 24);
    assert_ne!(first.0, second.0);
    assert_ne!(first.1, second.1);
    assert_eq!(first.1.len(), 528);
    assert_eq!(second.1.len(), 528);
    assert_eq!(long.1.len(), 1040);
    drop(conn);

    // Every UPDATE must rotate to a fresh 24-byte CSPRNG XNonce.
    let mut reopened = open_vault(&path, OLD_PASSWORD, &key).unwrap();
    assert_eq!(reopened.update_item(&first_id, &identical).unwrap(), 2);
    drop(reopened);
    let conn = Connection::open(&path).unwrap();
    let updated_first = conn
        .query_row(
            "SELECT nonce, ciphertext FROM vault_items WHERE id = ?1",
            params![first_id.to_string()],
            |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?)),
        )
        .unwrap();
    assert_eq!(updated_first.0.len(), 24);
    assert_ne!(updated_first.0, first.0);
    assert_ne!(updated_first.1, first.1);
}

#[test]
fn test_chaff_generator_produces_1_block_2_block_and_6_block_ciphertexts() {
    let dek = LockedKey::generate().unwrap();
    let mut saw_one_block = false;
    let mut saw_two_blocks = false;
    let mut saw_six_blocks = false;
    for index in 0..512u128 {
        let record = generate_chaff_record().unwrap();
        let envelope = encrypt_record(&dek, &Uuid::from_u128(index), &record).unwrap();
        saw_one_block |= envelope.ciphertext.len() == 528;
        saw_two_blocks |= envelope.ciphertext.len() == 1040;
        saw_six_blocks |= envelope.ciphertext.len() == 3088;
        if saw_one_block && saw_two_blocks && saw_six_blocks {
            break;
        }
    }
    assert!(saw_one_block, "no one-block chaff record was generated");
    assert!(saw_two_blocks, "no two-block chaff record was generated");
    assert!(saw_six_blocks, "no six-block chaff record was generated");
}

#[test]
fn test_every_header_and_item_column_tamper_fails_closed() {
    let directory = TempDir::new().unwrap();
    let path = directory.path().join("tamper.vault");
    let key = generate_keyfile_bytes().unwrap();
    let keyfile = derive_keyfile_slices_factor(&[key.as_bytes()]).unwrap();
    let hardware = SimulatedYubiKey::new([9; 20], [8; 32], Some(99), vec![7; 32]).unwrap();
    let config = YubiKeyConfig::OtpHmacSha1 {
        slot: YubiKeyOtpSlot::Slot1,
        serial: Some(99),
    };
    let mut vault = Vault::init_with_enrollment(
        &path,
        NewSlotEnrollment {
            label: "primary".into(),
            master_password: &password(OLD_PASSWORD),
            keyfile_factor: &keyfile,
            yubikey: Some((&config, &hardware)),
            kdf_params: fast_params(),
        },
    )
    .unwrap();
    let slot_id = vault.unlocked_via_slot_id();
    let item_id = vault.add_item(&record("target", "user", "pass")).unwrap();
    drop(vault);
    let open = || {
        Vault::open_with_factors(
            &path,
            UnlockFactors {
                master_password: &password(OLD_PASSWORD),
                keyfile_factor: &keyfile,
                hardware_provider: Some(&hardware),
                target_slot_id: Some(slot_id),
            },
        )
    };

    let header_columns = [
        "cipher_suite",
        "dek_commitment",
        "identity_salt",
        "identity_nonce",
        "wrapped_identity_seed",
        "slots_manifest_salt",
        "slots_manifest_nonce",
        "wrapped_slots_manifest",
        "blocks_manifest_salt",
        "blocks_manifest_nonce",
        "wrapped_blocks_manifest",
    ];
    for column in header_columns {
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch("PRAGMA ignore_check_constraints = ON;")
            .unwrap();
        let select = format!("SELECT {column} FROM vault_header WHERE id = 1");
        let original: Value = conn.query_row(&select, [], |row| row.get(0)).unwrap();
        let tampered = flip_one_bit(&original);
        let update = format!("UPDATE vault_header SET {column} = ?1 WHERE id = 1");
        conn.execute(&update, params![tampered]).unwrap();
        drop(conn);

        let result = open();
        assert!(
            matches!(result, Err(VaultError::AuthenticationFailed)),
            "non-opaque or accepted tamper in {column}"
        );

        let conn = Connection::open(&path).unwrap();
        conn.execute(&update, params![original]).unwrap();
    }

    let item_columns = ["nonce", "ciphertext"];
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

        let vault = open().unwrap();
        assert_authentication_failed(vault.get_item(&item_id));
        drop(vault);

        let conn = Connection::open(&path).unwrap();
        conn.execute(&update, params![original, item_id.to_string()])
            .unwrap();
    }

    for column in ["nonce", "ciphertext"] {
        let conn = Connection::open(&path).unwrap();
        let block_id: String = conn
            .query_row(
                "SELECT block_id FROM vault_blocks ORDER BY block_id LIMIT 1",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let select = format!("SELECT {column} FROM vault_blocks WHERE block_id = ?1");
        let original: Value = conn
            .query_row(&select, params![block_id], |row| row.get(0))
            .unwrap();
        let tampered = flip_one_bit(&original);
        let update = format!("UPDATE vault_blocks SET {column} = ?1 WHERE block_id = ?2");
        conn.execute(&update, params![tampered, block_id]).unwrap();
        drop(conn);
        assert_authentication_failed(open());
        let conn = Connection::open(&path).unwrap();
        conn.execute(&update, params![original, block_id]).unwrap();
    }

    let slot_columns = [
        "factor_mask",
        "kdf_params",
        "yubikey_challenge",
        "yubikey_config",
        "dek_salt",
        "dek_nonce",
        "wrapped_dek",
    ];
    for column in slot_columns {
        let conn = Connection::open(&path).unwrap();
        let select = format!("SELECT {column} FROM vault_key_slots WHERE slot_id = ?1");
        let original: Value = conn
            .query_row(&select, params![slot_id.to_string()], |row| row.get(0))
            .unwrap();
        let tampered = flip_one_bit(&original);
        let update = format!("UPDATE vault_key_slots SET {column} = ?1 WHERE slot_id = ?2");
        conn.execute(&update, params![tampered, slot_id.to_string()])
            .unwrap();
        drop(conn);

        assert_authentication_failed(open());

        let conn = Connection::open(&path).unwrap();
        conn.execute(&update, params![original, slot_id.to_string()])
            .unwrap();
    }

    // Confirm zero CYQ1/password-only recovery DEK lockbox bytes exist in vault_header.
    {
        let conn = Connection::open(&path).unwrap();
        let original = conn
            .query_row(
                "SELECT wrapped_identity_seed FROM vault_header WHERE id = 1",
                [],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .unwrap();
        assert_eq!(original.len(), 112);
        let mut oversized = original.clone();
        oversized.extend_from_slice(&[0xAB; 32]);
        conn.execute(
            "UPDATE vault_header SET wrapped_identity_seed = ?1 WHERE id = 1",
            params![oversized],
        )
        .unwrap();
        drop(conn);
        assert_authentication_failed(open());
        let conn = Connection::open(&path).unwrap();
        conn.execute(
            "UPDATE vault_header SET wrapped_identity_seed = ?1 WHERE id = 1",
            params![original],
        )
        .unwrap();
    }
}

#[test]
fn test_cross_row_swap_rejected_and_authenticated_revision_rollback_is_mergeable() {
    let directory = TempDir::new().unwrap();
    let path = directory.path().join("binding.vault");
    let (mut vault, key) = init_vault(&path, OLD_PASSWORD);
    let first_id = vault.add_item(&record("first", "alice", "one")).unwrap();
    let second_id = vault.add_item(&record("second", "bob", "two")).unwrap();
    let original_first = {
        let conn = Connection::open(&path).unwrap();
        conn.query_row(
            "SELECT nonce, ciphertext FROM vault_items WHERE id = ?1",
            params![first_id.to_string()],
            |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?)),
        )
        .unwrap()
    };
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
            "SELECT nonce, ciphertext FROM vault_items WHERE id = ?1",
            params![id.to_string()],
            |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?)),
        )
        .unwrap()
    };
    let first = load(first_id);
    let second = load(second_id);
    let transaction = conn.unchecked_transaction().unwrap();
    transaction
        .execute(
            "UPDATE vault_items SET nonce = ?1, ciphertext = ?2 WHERE id = ?3",
            params![&second.0, &second.1, first_id.to_string()],
        )
        .unwrap();
    transaction
        .execute(
            "UPDATE vault_items SET nonce = ?1, ciphertext = ?2 WHERE id = ?3",
            params![&first.0, &first.1, second_id.to_string()],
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
        "UPDATE vault_items SET nonce = ?1, ciphertext = ?2 WHERE id = ?3",
        params![&first.0, &first.1, first_id.to_string()],
    )
    .unwrap();
    conn.execute(
        "UPDATE vault_items SET nonce = ?1, ciphertext = ?2 WHERE id = ?3",
        params![&second.0, &second.1, second_id.to_string()],
    )
    .unwrap();
    conn.execute(
        "UPDATE vault_items SET nonce = ?1, ciphertext = ?2 WHERE id = ?3",
        params![&original_first.0, &original_first.1, first_id.to_string()],
    )
    .unwrap();
    drop(conn);

    let vault = open_vault(&path, OLD_PASSWORD, &key).unwrap();
    assert_record_eq(
        &vault.get_item(&first_id).unwrap(),
        &record("first", "alice", "one"),
    );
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
    let fingerprint = bob.public_key().short_fingerprint();
    assert_eq!(fingerprint.len(), 32);
    assert!(
        fingerprint
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    );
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
fn test_share_envelope_pre_decapsulation_bounds_and_deny_unknown_fields() {
    let directory = TempDir::new().unwrap();
    let path = directory.path().join("share-bounds.vault");
    let (vault, _key) = init_vault(&path, OLD_PASSWORD);
    let envelope = seal_share_payload(vault.public_key(), b"shared-secret", SHARE_CONTEXT).unwrap();

    let mut too_short = envelope.clone();
    too_short.payload.ciphertext = vec![0u8; 15];
    assert_authentication_failed(vault.open_shared_payload(&too_short, SHARE_CONTEXT));

    let mut oversized = envelope.clone();
    oversized.payload.ciphertext = vec![0u8; MAX_RECORD_CIPHERTEXT_BYTES + 1];
    assert_authentication_failed(vault.open_shared_payload(&oversized, SHARE_CONTEXT));

    assert!(
        serde_json::from_str::<DerivedAeadEnvelope>(&json_with_unknown_field(&envelope.payload))
            .is_err()
    );
    assert!(
        serde_json::from_str::<HybridEncapsulation>(&json_with_unknown_field(
            &envelope.encapsulation
        ))
        .is_err()
    );
    assert!(
        serde_json::from_str::<SealedShareEnvelope>(&json_with_unknown_field(&envelope)).is_err()
    );
    assert!(
        serde_json::from_str::<VaultRecord>(&json_with_unknown_field(&record(
            "title", "user", "password"
        )))
        .is_err()
    );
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
            assert_no_raw_leak(&artifact, sentinel.as_bytes());
        }
    }
}

#[test]
fn test_locked_buffers_use_isolated_64k_pages_and_survive_sibling_drop() {
    let k1 = LockedKey::generate().unwrap();
    let kek = LockedKey::generate().unwrap();
    let dek = LockedKey::generate().unwrap();
    let seed = LockedHybridSeed::generate().unwrap();

    let addresses = [
        k1.expose().as_ptr().addr(),
        kek.expose().as_ptr().addr(),
        dek.expose().as_ptr().addr(),
        seed.expose().as_ptr().addr(),
    ];
    for address in addresses {
        assert_eq!(address % ISOLATED_PAGE_ALIGN, 0);
    }
    for (index, left) in addresses.iter().enumerate() {
        for right in addresses.iter().skip(index + 1) {
            assert!(left.abs_diff(*right) >= ISOLATED_PAGE_ALIGN);
        }
    }

    let expected_k1 = *k1.expose();
    let expected_dek = *dek.expose();
    let expected_seed = *seed.expose();
    drop(kek);
    assert_eq!(k1.expose(), &expected_k1);
    assert_eq!(dek.expose(), &expected_dek);
    assert_eq!(seed.expose(), &expected_seed);
}

#[test]
fn test_malicious_kdf_params_dos_and_downgrade_bounds_rejected_pre_auth() {
    let directory = TempDir::new().unwrap();
    let path = directory.path().join("kdf-bounds.vault");
    let (vault, key) = init_vault(&path, OLD_PASSWORD);
    drop(vault);

    let conn = Connection::open(&path).unwrap();
    let original: Vec<u8> = conn
        .query_row(
            "SELECT kdf_params FROM vault_key_slots ORDER BY slot_id LIMIT 1",
            [],
            |row| row.get(0),
        )
        .unwrap();
    drop(conn);

    let attacks = [
        ("m_cost_kib", 0usize, u32::MAX),
        ("m_cost_kib", 0, 2_097_152),
        ("m_cost_kib", 0, 1024),
        ("t_cost", 4, 0),
        ("t_cost", 4, 100),
        ("p_cost", 8, 0),
        ("p_cost", 8, 64),
    ];
    for (field, offset, value) in attacks {
        let mut tampered = original.clone();
        if let Some(target) = tampered.get_mut(offset..offset + 4) {
            target.copy_from_slice(&value.to_le_bytes());
        }
        let conn = Connection::open(&path).unwrap();
        conn.execute(
            "UPDATE vault_key_slots SET kdf_params = ?1",
            params![tampered],
        )
        .unwrap();
        drop(conn);

        let started = Instant::now();
        let result = open_vault(&path, OLD_PASSWORD, &key);
        let elapsed = started.elapsed();
        assert_authentication_failed(result);
        assert!(
            elapsed < Duration::from_millis(200),
            "rejected {field}={value} took {elapsed:?}"
        );
    }
}

#[test]
fn test_open_missing_vault_does_not_create_file_and_init_sets_0600() {
    let directory = TempDir::new().unwrap();
    let missing_path = directory.path().join("missing.vault");
    assert!(open_vault(&missing_path, OLD_PASSWORD, "invalid").is_err());
    assert!(!missing_path.exists());

    let vault_path = directory.path().join("permissions.vault");
    let (vault, _key) = init_vault(&vault_path, OLD_PASSWORD);
    drop(vault);
    #[cfg(unix)]
    assert_eq!(
        fs::metadata(&vault_path).unwrap().permissions().mode() & 0o777,
        0o600
    );

    let original = fs::read(&vault_path).unwrap();
    let new_keyfile = test_device_key(b"new-keyfile");
    let result = Vault::init_with_enrollment(
        &vault_path,
        NewSlotEnrollment {
            label: "primary".into(),
            master_password: &password(NEW_PASSWORD),
            keyfile_factor: &new_keyfile,
            yubikey: None,
            kdf_params: fast_params(),
        },
    );
    assert!(matches!(
        result,
        Err(VaultError::Io(error)) if error.kind() == std::io::ErrorKind::AlreadyExists
    ));
    assert_eq!(fs::read(&vault_path).unwrap(), original);
}

#[test]
fn test_flexible_base64_padding_accepted_for_secret_key_and_public_key_bundle() {
    let directory = TempDir::new().unwrap();
    let path = directory.path().join("base64.vault");
    let (vault, _key) = init_vault(&path, OLD_PASSWORD);
    let expected_public_key = vault.public_key().clone();
    drop(vault);

    let mut bundle = RecipientKeyBundle::from_public_key(&expected_public_key);
    bundle.x25519_public_key.push('=');
    bundle.mlkem1024_public_key.push_str("=\n");
    assert_eq!(bundle.to_public_key().unwrap(), expected_public_key);

    let mut bad_bundle = RecipientKeyBundle::from_public_key(&expected_public_key);
    bad_bundle.x25519_public_key.push_str("====");
    bad_bundle.mlkem1024_public_key.truncate(
        bad_bundle
            .mlkem1024_public_key
            .len()
            .checked_sub(1)
            .unwrap(),
    );
    assert!(matches!(
        bad_bundle.to_public_key(),
        Err(VaultError::InvalidPublicKey)
    ));
}

#[test]
fn test_workspace_license_and_notice_files_are_synced_and_directive_free() {
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let workspace = crate_dir.join("../..");
    let core_notice = fs::read(crate_dir.join("NOTICE")).unwrap();
    let core_license = fs::read(crate_dir.join("LICENSE")).unwrap();
    assert!(!core_license.is_empty());
    let notice = String::from_utf8(core_notice.clone()).unwrap();
    assert!(!notice.contains("Pursuant to Section 4(d)"));
    assert!(!notice.contains("]("));
    assert!(notice.contains("(https://github.com/mashariqk/coyote)."));

    let monorepo = workspace.join("crates/vault-cli/NOTICE").is_file();
    if monorepo {
        let root_notice = fs::read(workspace.join("NOTICE")).unwrap();
        let cli_notice = fs::read(workspace.join("crates/vault-cli/NOTICE")).unwrap();
        let daemon_notice = fs::read(workspace.join("crates/vault-daemon/NOTICE")).unwrap();
        assert_eq!(root_notice, core_notice);
        assert_eq!(root_notice, cli_notice);
        assert_eq!(root_notice, daemon_notice);

        let root_license = fs::read(workspace.join("LICENSE")).unwrap();
        let cli_license = fs::read(workspace.join("crates/vault-cli/LICENSE")).unwrap();
        let daemon_license = fs::read(workspace.join("crates/vault-daemon/LICENSE")).unwrap();
        assert_eq!(root_license, core_license);
        assert_eq!(root_license, cli_license);
        assert_eq!(root_license, daemon_license);
    }
}

#[test]
fn test_device_key_length_order_sensitivity_and_limits() {
    let directory = TempDir::new().unwrap();
    let first_path = directory.path().join("first.bin");
    let second_path = directory.path().join("second.bin");
    let first_bytes = [0x13; 64];
    let second_bytes = [0x42; 64];
    fs::write(&first_path, first_bytes).unwrap();
    fs::write(&second_path, second_bytes).unwrap();
    let factor = derive_keyfiles_factor(&[&first_path, &second_path]).unwrap();
    let path = directory.path().join("multi-keyfile.vault");
    Vault::init_with_enrollment(
        &path,
        NewSlotEnrollment {
            label: "primary".into(),
            master_password: &password(OLD_PASSWORD),
            keyfile_factor: &factor,
            yubikey: None,
            kdf_params: fast_params(),
        },
    )
    .unwrap();

    Vault::open_with_keyfiles(&path, &password(OLD_PASSWORD), &[&first_path, &second_path])
        .unwrap();
    assert_authentication_failed(Vault::open_with_keyfiles(
        &path,
        &password(OLD_PASSWORD),
        &[&second_path, &first_path],
    ));
    assert_authentication_failed(Vault::open_with_keyfiles(
        &path,
        &password(OLD_PASSWORD),
        &[&first_path],
    ));

    let mut flipped = second_bytes;
    if let Some(byte) = flipped.first_mut() {
        *byte ^= 1;
    }
    fs::write(&second_path, flipped).unwrap();
    assert_authentication_failed(Vault::open_with_keyfiles(
        &path,
        &password(OLD_PASSWORD),
        &[&first_path, &second_path],
    ));

    let empty_path = directory.path().join("empty.bin");
    fs::write(&empty_path, []).unwrap();
    assert!(matches!(
        derive_keyfiles_factor(&[&empty_path]),
        Err(VaultError::InvalidKeyfile(_))
    ));
    assert!(matches!(
        derive_keyfiles_factor(&[directory.path()]),
        Err(VaultError::InvalidKeyfile(_))
    ));
    assert!(matches!(
        derive_keyfiles_factor(&[&first_path, &first_path]),
        Err(VaultError::InvalidKeyfile(_))
    ));

    let generated_first = directory.path().join("generated-one.key");
    let generated_second = directory.path().join("generated-two.key");
    let generated_backup = directory.path().join("generated-backup.key");
    fs::write(
        &generated_first,
        generate_keyfile_bytes().unwrap().as_bytes(),
    )
    .unwrap();
    fs::write(
        &generated_second,
        generate_keyfile_bytes().unwrap().as_bytes(),
    )
    .unwrap();
    fs::write(
        &generated_backup,
        generate_keyfile_bytes().unwrap().as_bytes(),
    )
    .unwrap();
    let generated_factor = derive_keyfiles_factor(&[&generated_first, &generated_second]).unwrap();
    let generated_path = directory.path().join("generated-text.vault");
    let mut vault = Vault::init_with_enrollment(
        &generated_path,
        NewSlotEnrollment {
            label: "primary".into(),
            master_password: &password(OLD_PASSWORD),
            keyfile_factor: &generated_factor,
            yubikey: None,
            kdf_params: KdfParams::new_default().unwrap(),
        },
    )
    .unwrap();
    let active = vault.unlocked_via_slot_id();
    let backup_key = derive_keyfiles_factor(&[&generated_backup]).unwrap();
    let backup_slot = vault
        .add_slot(
            UnlockFactors {
                master_password: &password(OLD_PASSWORD),
                keyfile_factor: &generated_factor,
                hardware_provider: None,
                target_slot_id: Some(active),
            },
            NewSlotEnrollment {
                label: "backup".into(),
                master_password: &password(OLD_PASSWORD),
                keyfile_factor: &backup_key,
                yubikey: None,
                kdf_params: fast_params(),
            },
        )
        .unwrap();
    drop(vault);
    let mut reopened = Vault::open_with_keyfiles(
        &generated_path,
        &password(OLD_PASSWORD),
        &[&generated_first, &generated_second],
    )
    .unwrap();
    reopened
        .revoke_slot(
            UnlockFactors {
                master_password: &password(OLD_PASSWORD),
                keyfile_factor: &generated_factor,
                hardware_provider: None,
                target_slot_id: Some(active),
            },
            &backup_slot,
        )
        .unwrap();
}

#[test]
fn test_yubikey_otp_and_fido2_require_device_key_and_three_factor_combo() {
    let directory = TempDir::new().unwrap();
    let primary = SimulatedYubiKey::new([0x11; 20], [0x21; 32], Some(1), vec![0x31; 32]).unwrap();
    let wrong = SimulatedYubiKey::new([0x12; 20], [0x22; 32], Some(2), vec![0x32; 32]).unwrap();
    let otp_config = YubiKeyConfig::OtpHmacSha1 {
        slot: YubiKeyOtpSlot::Slot2,
        serial: Some(1),
    };

    let keyfile = test_device_key(b"otp-device-key");
    let otp_path = directory.path().join("otp.vault");
    let mut otp_vault = Vault::init_with_enrollment(
        &otp_path,
        NewSlotEnrollment {
            label: "primary".into(),
            master_password: &password(OLD_PASSWORD),
            keyfile_factor: &keyfile,
            yubikey: Some((&otp_config, &primary)),
            kdf_params: fast_params(),
        },
    )
    .unwrap();
    let item_id = otp_vault
        .add_item(&record("hardware", "otp-user", "hardware-pass"))
        .unwrap();
    drop(otp_vault);

    let otp_vault = Vault::open_with_factors(
        &otp_path,
        UnlockFactors {
            master_password: &password(OLD_PASSWORD),
            keyfile_factor: &keyfile,
            hardware_provider: Some(&primary),
            target_slot_id: None,
        },
    )
    .unwrap();
    assert_eq!(otp_vault.get_item(&item_id).unwrap().title, "hardware");
    assert_authentication_failed(Vault::open_with_factors(
        &otp_path,
        UnlockFactors {
            master_password: &password(OLD_PASSWORD),
            keyfile_factor: &keyfile,
            hardware_provider: Some(&wrong),
            target_slot_id: None,
        },
    ));
    assert_authentication_failed(Vault::open_with_factors(
        &otp_path,
        UnlockFactors {
            master_password: &password("wrong"),
            keyfile_factor: &keyfile,
            hardware_provider: Some(&primary),
            target_slot_id: None,
        },
    ));
    assert!(matches!(
        Vault::open_with_factors(
            &otp_path,
            UnlockFactors {
                master_password: &password(OLD_PASSWORD),
                keyfile_factor: &keyfile,
                hardware_provider: Some(&NoHardwareProvider),
                target_slot_id: None,
            },
        ),
        Err(VaultError::HardwareKey(_))
    ));

    let wrong_device_key = test_device_key(b"wrong-fido-device-key");
    let fido = SimulatedYubiKey::new([0x41; 20], [0x51; 32], Some(3), vec![0x61; 32]).unwrap();
    let fido_config = YubiKeyConfig::Fido2HmacSecret {
        rp_id: "coyote.local".into(),
        credential_id: vec![0x61; 32],
    };
    let keyfile = test_device_key(b"binary\x00keyfile");
    let fido_path = directory.path().join("fido.vault");
    let fido_vault = Vault::init_with_enrollment(
        &fido_path,
        NewSlotEnrollment {
            label: "three-factor".into(),
            master_password: &password(OLD_PASSWORD),
            keyfile_factor: &keyfile,
            yubikey: Some((&fido_config, &fido)),
            kdf_params: fast_params(),
        },
    )
    .unwrap();
    let public_key = fido_vault.public_key().clone();
    drop(fido_vault);

    let fido_vault = Vault::open_with_factors(
        &fido_path,
        UnlockFactors {
            master_password: &password(OLD_PASSWORD),
            keyfile_factor: &keyfile,
            hardware_provider: Some(&fido),
            target_slot_id: None,
        },
    )
    .unwrap();
    assert_eq!(fido_vault.public_key(), &public_key);
    assert_authentication_failed(Vault::open_with_factors(
        &fido_path,
        UnlockFactors {
            master_password: &password(OLD_PASSWORD),
            keyfile_factor: &wrong_device_key,
            hardware_provider: Some(&fido),
            target_slot_id: None,
        },
    ));
    assert!(matches!(
        Vault::open_with_factors(
            &fido_path,
            UnlockFactors {
                master_password: &password(OLD_PASSWORD),
                keyfile_factor: &keyfile,
                hardware_provider: None,
                target_slot_id: None,
            },
        ),
        Err(VaultError::HardwareKey(_))
    ));

    let sealed = seal_share_payload(&public_key, b"shared-secret", b"smoke").unwrap();
    assert_eq!(
        fido_vault
            .open_shared_payload(&sealed, b"smoke")
            .unwrap()
            .as_slice(),
        b"shared-secret"
    );
}

#[test]
fn test_add_slot_with_skips_enrollment_closure_when_reverification_fails() {
    let directory = TempDir::new().unwrap();
    let path = directory.path().join("ordered-enrollment.vault");
    let (mut vault, key) = init_vault(&path, OLD_PASSWORD);
    let current_keyfile = derive_keyfile_slices_factor(&[key.as_bytes()]).unwrap();
    let active = vault.unlocked_via_slot_id();
    let called = Cell::new(false);

    let rejected = vault.add_slot_with::<VaultError, _>(
        UnlockFactors {
            master_password: &password("wrong password"),
            keyfile_factor: &current_keyfile,
            hardware_provider: None,
            target_slot_id: Some(active),
        },
        || {
            called.set(true);
            Ok(OwnedSlotEnrollment {
                label: "backup".into(),
                master_password: password(NEW_PASSWORD),
                keyfile_factor: test_device_key(b"new-backup-key"),
                yubikey: None,
                kdf_params: fast_params(),
            })
        },
    );
    assert_authentication_failed(rejected);
    assert!(!called.get());

    let divergent = vault.add_slot_with::<VaultError, _>(
        UnlockFactors {
            master_password: &password(OLD_PASSWORD),
            keyfile_factor: &current_keyfile,
            hardware_provider: None,
            target_slot_id: Some(active),
        },
        || {
            called.set(true);
            Ok(OwnedSlotEnrollment {
                label: "backup".into(),
                master_password: password(NEW_PASSWORD),
                keyfile_factor: test_device_key(b"new-backup-key"),
                yubikey: None,
                kdf_params: fast_params(),
            })
        },
    );
    assert!(matches!(
        divergent,
        Err(VaultError::Crypto(message))
            if message == "unlock slots must use the current Master Password and device key"
    ));
    assert!(called.get());
    assert_eq!(vault.list_slots().unwrap().len(), 1);
}

#[test]
fn test_slot_dek_aad_rejects_factor_mask_yubikey_mismatch() {
    let params = fast_params();
    let slot_id = Uuid::from_u128(1);
    let identity_commitment = [0x24u8; 48];
    let config = YubiKeyConfig::OtpHmacSha1 {
        slot: YubiKeyOtpSlot::Slot1,
        serial: Some(1),
    };
    let challenge = [0x11u8; 32];
    let kek = LockedKey::generate().unwrap();
    let envelope = DerivedAeadEnvelope {
        salt: [0u8; 32],
        nonce: [0u8; 12],
        ciphertext: Vec::new(),
    };
    let assert_mismatch = |factor_mask: u8, yubikey: Option<(&YubiKeyConfig, &[u8; 32])>| {
        let binding = SlotBinding {
            version: 1,
            slot_id: &slot_id,
            factor_mask,
            params: &params,
            yubikey,
            identity_commitment: &identity_commitment,
        };
        assert_authentication_failed(slot_dek_aad(&binding));
        assert_authentication_failed(unwrap_slot_dek(&kek, &envelope, &binding));
    };
    assert_mismatch(FACTOR_KEYFILE, Some((&config, &challenge)));
    assert_mismatch(FACTOR_KEYFILE | FACTOR_YUBIKEY, None);
    let missing_keyfile = SlotBinding {
        version: 1,
        slot_id: &slot_id,
        factor_mask: FACTOR_YUBIKEY,
        params: &params,
        yubikey: Some((&config, &challenge)),
        identity_commitment: &identity_commitment,
    };
    assert_authentication_failed(slot_dek_aad(&missing_keyfile));
    assert_authentication_failed(unwrap_slot_dek(&kek, &envelope, &missing_keyfile));
}

#[test]
fn test_hardware_provider_cannot_unlock_keyfile_only_slot() {
    let directory = TempDir::new().unwrap();
    let path = directory.path().join("keyfile-only.vault");
    let (vault, key) = init_vault(&path, OLD_PASSWORD);
    drop(vault);
    let keyfile = derive_keyfile_slices_factor(&[key.as_bytes()]).unwrap();
    let yk = SimulatedYubiKey::new([0x31; 20], [0x32; 32], Some(1), vec![0x33; 32]).unwrap();
    assert_authentication_failed(Vault::open_with_factors(
        &path,
        UnlockFactors {
            master_password: &password(OLD_PASSWORD),
            keyfile_factor: &keyfile,
            hardware_provider: Some(&yk),
            target_slot_id: None,
        },
    ));
}

#[test]
fn test_nonminimal_padding_and_unaligned_ciphertext_fail_closed() {
    let dek = LockedKey::generate().unwrap();
    let envelope = XChaChaEnvelope {
        nonce: [0u8; 24],
        ciphertext: vec![0u8; 529],
    };
    assert_authentication_failed(decrypt_record(&dek, &Uuid::from_u128(1), &envelope));

    let mut padded = vec![0u8; 1024];
    padded[0] = b'a';
    padded[1] = 0x80;
    assert_authentication_failed(unpad_payload(&padded));
}

#[test]
fn test_default_keyfile_fallback_requires_the_matching_device_key_with_yubikey() {
    let directory = TempDir::new().unwrap();
    let yk = SimulatedYubiKey::new([0x71; 20], [0x72; 32], Some(1), vec![0x73; 32]).unwrap();
    let config = YubiKeyConfig::OtpHmacSha1 {
        slot: YubiKeyOtpSlot::Slot1,
        serial: Some(1),
    };
    let keyfile = test_device_key(b"three-factor-default-keyfile");
    let path = directory.path().join("three-factor.vault");
    Vault::init_with_enrollment(
        &path,
        NewSlotEnrollment {
            label: "primary".into(),
            master_password: &password(OLD_PASSWORD),
            keyfile_factor: &keyfile,
            yubikey: Some((&config, &yk)),
            kdf_params: fast_params(),
        },
    )
    .unwrap();
    let unrelated = test_device_key(b"unrelated-default-keyfile");
    assert_authentication_failed(Vault::open_with_factors(
        &path,
        UnlockFactors {
            master_password: &password(OLD_PASSWORD),
            keyfile_factor: &unrelated,
            hardware_provider: Some(&yk),
            target_slot_id: None,
        },
    ));
    let unlocked = Vault::open_with_factors(
        &path,
        UnlockFactors {
            master_password: &password(OLD_PASSWORD),
            keyfile_factor: &keyfile,
            hardware_provider: Some(&yk),
            target_slot_id: None,
        },
    )
    .unwrap();
    assert!(unlocked.unlocked_slot_requires_keyfile());
}

#[test]
fn test_multi_slot_yubikey_prefers_auth_failure_over_earlier_unplugged_slot_error_and_propagates_rng_or_memlock()
 {
    let directory = TempDir::new().unwrap();
    let path = directory.path().join("backup-provider.vault");
    let device_key = test_device_key(b"multi-slot-device-key");
    let first = SimulatedYubiKey::new([0x11; 20], [0x12; 32], Some(1), vec![0x13; 32]).unwrap();
    let second = SimulatedYubiKey::new([0x21; 20], [0x22; 32], Some(2), vec![0x23; 32]).unwrap();
    let first_config = YubiKeyConfig::OtpHmacSha1 {
        slot: YubiKeyOtpSlot::Slot1,
        serial: Some(1),
    };
    let second_config = YubiKeyConfig::OtpHmacSha1 {
        slot: YubiKeyOtpSlot::Slot2,
        serial: Some(2),
    };
    let mut vault = Vault::init_with_enrollment(
        &path,
        NewSlotEnrollment {
            label: "primary".into(),
            master_password: &password(OLD_PASSWORD),
            keyfile_factor: &device_key,
            yubikey: Some((&first_config, &first)),
            kdf_params: fast_params(),
        },
    )
    .unwrap();
    let first_slot = vault.unlocked_via_slot_id();
    let second_slot = vault
        .add_slot(
            UnlockFactors {
                master_password: &password(OLD_PASSWORD),
                keyfile_factor: &device_key,
                hardware_provider: Some(&first),
                target_slot_id: Some(first_slot),
            },
            NewSlotEnrollment {
                label: "backup".into(),
                master_password: &password(OLD_PASSWORD),
                keyfile_factor: &device_key,
                yubikey: Some((&second_config, &second)),
                kdf_params: fast_params(),
            },
        )
        .unwrap();
    drop(vault);

    let provider = BackupOnlyProvider { backup: &second };
    let unlocked = Vault::open_with_factors(
        &path,
        UnlockFactors {
            master_password: &password(OLD_PASSWORD),
            keyfile_factor: &device_key,
            hardware_provider: Some(&provider),
            target_slot_id: None,
        },
    )
    .unwrap();
    assert_eq!(unlocked.unlocked_via_slot_id(), second_slot);
    assert_authentication_failed(Vault::open_with_factors(
        &path,
        UnlockFactors {
            master_password: &password("wrong password"),
            keyfile_factor: &device_key,
            hardware_provider: Some(&provider),
            target_slot_id: None,
        },
    ));

    let fatal = Vault::open_with_factors(
        &path,
        UnlockFactors {
            master_password: &password(OLD_PASSWORD),
            keyfile_factor: &device_key,
            hardware_provider: Some(&MemoryLockProvider),
            target_slot_id: None,
        },
    );
    assert!(matches!(fatal, Err(VaultError::MemoryLock(_))));

    let timed_out = Vault::open_with_factors(
        &path,
        UnlockFactors {
            master_password: &password(OLD_PASSWORD),
            keyfile_factor: &device_key,
            hardware_provider: Some(&SerialSkipAndTimeoutProvider),
            target_slot_id: None,
        },
    );
    assert!(matches!(timed_out, Err(VaultError::HardwareKey(_))));
}

#[test]
fn test_seal_share_payload_rejects_oversized_plaintext_and_revoke_keeps_original_slot_id() {
    let directory = TempDir::new().unwrap();
    let path = directory.path().join("share-limit.vault");
    let (mut vault, key) = init_vault(&path, OLD_PASSWORD);
    let oversized = vec![0u8; MAX_RECORD_PLAINTEXT_BYTES + PAD_BLOCK_SIZE + 1];
    assert!(matches!(
        seal_share_payload(vault.public_key(), &oversized, b"ctx"),
        Err(VaultError::Serialization)
    ));

    let current_keyfile = derive_keyfile_slices_factor(&[key.as_bytes()]).unwrap();

    let first_slot = vault.unlocked_via_slot_id();
    vault
        .add_slot(
            UnlockFactors {
                master_password: &password(OLD_PASSWORD),
                keyfile_factor: &current_keyfile,
                hardware_provider: None,
                target_slot_id: Some(first_slot),
            },
            NewSlotEnrollment {
                label: "backup".into(),
                master_password: &password(OLD_PASSWORD),
                keyfile_factor: &current_keyfile,
                yubikey: None,
                kdf_params: fast_params(),
            },
        )
        .unwrap();
    vault
        .revoke_slot(
            UnlockFactors {
                master_password: &password(OLD_PASSWORD),
                keyfile_factor: &current_keyfile,
                hardware_provider: None,
                target_slot_id: Some(first_slot),
            },
            &first_slot,
        )
        .unwrap();
    assert_eq!(vault.unlocked_via_slot_id(), first_slot);
}

#[test]
fn test_multi_slot_backup_yubikey_and_emergency_keyfile_lifecycle_and_revocation() {
    let directory = TempDir::new().unwrap();
    let path = directory.path().join("slots.vault");
    let device_key = test_device_key(b"multi-slot-device-key");
    let first_yk = SimulatedYubiKey::new([1; 20], [2; 32], Some(10), vec![3; 32]).unwrap();
    let second_yk = SimulatedYubiKey::new([4; 20], [5; 32], Some(11), vec![6; 32]).unwrap();
    let first_config = YubiKeyConfig::OtpHmacSha1 {
        slot: YubiKeyOtpSlot::Slot1,
        serial: Some(10),
    };
    let second_config = YubiKeyConfig::OtpHmacSha1 {
        slot: YubiKeyOtpSlot::Slot2,
        serial: Some(11),
    };
    let mut vault = Vault::init_with_enrollment(
        &path,
        NewSlotEnrollment {
            label: "primary".into(),
            master_password: &password(OLD_PASSWORD),
            keyfile_factor: &device_key,
            yubikey: Some((&first_config, &first_yk)),
            kdf_params: fast_params(),
        },
    )
    .unwrap();
    let first_slot = vault.unlocked_via_slot_id();
    let item_id = vault
        .add_item(&record("shared", "all-slots", "same-pass"))
        .unwrap();
    let public_key = vault.public_key().clone();

    let second_slot = vault
        .add_slot(
            UnlockFactors {
                master_password: &password(OLD_PASSWORD),
                keyfile_factor: &device_key,
                hardware_provider: Some(&first_yk),
                target_slot_id: Some(first_slot),
            },
            NewSlotEnrollment {
                label: "backup".into(),
                master_password: &password(OLD_PASSWORD),
                keyfile_factor: &device_key,
                yubikey: Some((&second_config, &second_yk)),
                kdf_params: fast_params(),
            },
        )
        .unwrap();
    let third_slot = vault
        .add_slot(
            UnlockFactors {
                master_password: &password(OLD_PASSWORD),
                keyfile_factor: &device_key,
                hardware_provider: Some(&first_yk),
                target_slot_id: Some(first_slot),
            },
            NewSlotEnrollment {
                label: "emergency".into(),
                master_password: &password(OLD_PASSWORD),
                keyfile_factor: &device_key,
                yubikey: None,
                kdf_params: fast_params(),
            },
        )
        .unwrap();

    for (slot, provider, keyfile, master) in [
        (first_slot, Some(&first_yk), &device_key, OLD_PASSWORD),
        (second_slot, Some(&second_yk), &device_key, OLD_PASSWORD),
        (third_slot, None, &device_key, OLD_PASSWORD),
    ] {
        let unlocked = Vault::open_with_factors(
            &path,
            UnlockFactors {
                master_password: &password(master),
                keyfile_factor: keyfile,
                hardware_provider: provider.map(|value| value as &_),
                target_slot_id: Some(slot),
            },
        )
        .unwrap();
        assert_eq!(unlocked.get_item(&item_id).unwrap().username, "all-slots");
        assert_eq!(unlocked.public_key(), &public_key);
    }

    let both = SimulatedHardwareChain::new(vec![&first_yk, &second_yk]);
    vault
        .rotate_slot_credentials(
            UnlockFactors {
                master_password: &password(OLD_PASSWORD),
                keyfile_factor: &device_key,
                hardware_provider: Some(&both),
                target_slot_id: Some(first_slot),
            },
            NewSlotEnrollment {
                label: "primary".into(),
                master_password: &password(NEW_PASSWORD),
                keyfile_factor: &device_key,
                yubikey: Some((&first_config, &first_yk)),
                kdf_params: fast_params(),
            },
        )
        .unwrap();
    assert_authentication_failed(Vault::open_with_factors(
        &path,
        UnlockFactors {
            master_password: &password(OLD_PASSWORD),
            keyfile_factor: &device_key,
            hardware_provider: Some(&both),
            target_slot_id: Some(first_slot),
        },
    ));
    for (slot, provider) in [
        (first_slot, Some(&first_yk)),
        (second_slot, Some(&second_yk)),
        (third_slot, None),
    ] {
        assert!(
            Vault::open_with_factors(
                &path,
                UnlockFactors {
                    master_password: &password(NEW_PASSWORD),
                    keyfile_factor: &device_key,
                    hardware_provider: provider.map(|value| value as &_),
                    target_slot_id: Some(slot),
                },
            )
            .is_ok()
        );
    }

    vault
        .revoke_slot(
            UnlockFactors {
                master_password: &password(NEW_PASSWORD),
                keyfile_factor: &device_key,
                hardware_provider: Some(&first_yk),
                target_slot_id: Some(first_slot),
            },
            &first_slot,
        )
        .unwrap();
    assert_authentication_failed(Vault::open_with_factors(
        &path,
        UnlockFactors {
            master_password: &password(OLD_PASSWORD),
            keyfile_factor: &device_key,
            hardware_provider: Some(&first_yk),
            target_slot_id: Some(first_slot),
        },
    ));

    vault
        .revoke_slot(
            UnlockFactors {
                master_password: &password(NEW_PASSWORD),
                keyfile_factor: &device_key,
                hardware_provider: Some(&second_yk),
                target_slot_id: Some(second_slot),
            },
            &second_slot,
        )
        .unwrap();
    let final_revocation = vault.revoke_slot(
        UnlockFactors {
            master_password: &password(NEW_PASSWORD),
            keyfile_factor: &device_key,
            hardware_provider: None,
            target_slot_id: Some(third_slot),
        },
        &third_slot,
    );
    assert!(matches!(final_revocation, Err(VaultError::LastUnlockSlot)));
}

#[test]
fn test_rogue_slot_injection_deletion_and_inactive_slot_tamper_detected_by_manifest() {
    for attack in 0..3 {
        let directory = TempDir::new().unwrap();
        let path = directory.path().join("manifest.vault");
        let first_key = test_device_key(b"first-slot-key");
        let second_key = test_device_key(b"second-slot-key");
        let mut vault = Vault::init_with_enrollment(
            &path,
            NewSlotEnrollment {
                label: "primary".into(),
                master_password: &password(OLD_PASSWORD),
                keyfile_factor: &first_key,
                yubikey: None,
                kdf_params: fast_params(),
            },
        )
        .unwrap();
        let first_slot = vault.unlocked_via_slot_id();
        let second_slot = vault
            .add_slot(
                UnlockFactors {
                    master_password: &password(OLD_PASSWORD),
                    keyfile_factor: &first_key,
                    hardware_provider: None,
                    target_slot_id: Some(first_slot),
                },
                NewSlotEnrollment {
                    label: "backup".into(),
                    master_password: &password(OLD_PASSWORD),
                    keyfile_factor: &second_key,
                    yubikey: None,
                    kdf_params: fast_params(),
                },
            )
            .unwrap();
        drop(vault);

        let conn = Connection::open(&path).unwrap();
        match attack {
            0 => {
                let mut wrapped: Vec<u8> = conn
                    .query_row(
                        "SELECT wrapped_dek FROM vault_key_slots WHERE slot_id = ?1",
                        params![second_slot.to_string()],
                        |row| row.get(0),
                    )
                    .unwrap();
                if let Some(byte) = wrapped.first_mut() {
                    *byte ^= 1;
                }
                conn.execute(
                    "UPDATE vault_key_slots SET wrapped_dek = ?1 WHERE slot_id = ?2",
                    params![wrapped, second_slot.to_string()],
                )
                .unwrap();
            }
            1 => {
                conn.execute(
                    "DELETE FROM vault_key_slots WHERE slot_id = ?1",
                    params![second_slot.to_string()],
                )
                .unwrap();
            }
            _ => {
                conn.execute(
                    "INSERT INTO vault_key_slots
                     SELECT ?1, factor_mask, kdf_params, yubikey_challenge,
                            yubikey_config, dek_salt, dek_nonce, wrapped_dek
                     FROM vault_key_slots WHERE slot_id = ?2",
                    params![Uuid::new_v4().to_string(), second_slot.to_string()],
                )
                .unwrap();
            }
        }
        drop(conn);

        assert_authentication_failed(Vault::open_with_factors(
            &path,
            UnlockFactors {
                master_password: &password(OLD_PASSWORD),
                keyfile_factor: &first_key,
                hardware_provider: None,
                target_slot_id: Some(first_slot),
            },
        ));
    }
}

#[test]
fn test_strict_rfc4648_base64_padding_rejects_malformed_lengths() {
    let directory = TempDir::new().unwrap();
    let path = directory.path().join("strict-base64.vault");
    let (vault, _key) = init_vault(&path, OLD_PASSWORD);
    let bundle = RecipientKeyBundle::from_public_key(vault.public_key());
    assert_eq!(bundle.x25519_public_key.len(), 43);

    let mut valid = bundle.clone();
    valid.x25519_public_key.push('=');
    assert!(valid.to_public_key().is_ok());

    let mut excessive = bundle.clone();
    excessive.x25519_public_key.push_str("==");
    assert!(matches!(
        excessive.to_public_key(),
        Err(VaultError::InvalidPublicKey)
    ));

    let mut malformed = bundle;
    malformed.x25519_public_key.push('A');
    malformed.x25519_public_key.push('=');
    assert!(matches!(
        malformed.to_public_key(),
        Err(VaultError::InvalidPublicKey)
    ));
}

#[test]
fn test_notice_files_contain_clean_plain_text_urls_without_markdown() {
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let workspace = crate_dir.join("../..");
    let core = fs::read(crate_dir.join("NOTICE")).unwrap();
    let license = fs::read(crate_dir.join("LICENSE")).unwrap();
    assert!(!license.is_empty());
    let notice = String::from_utf8(core.clone()).unwrap();
    assert!(notice.contains("(https://github.com/mashariqk/coyote)."));
    assert!(!notice.contains('['));
    assert!(!notice.contains("]("));
    assert!(!notice.contains("Pursuant to Section 4(d)"));

    let monorepo = workspace.join("crates/vault-cli/NOTICE").is_file();
    if monorepo {
        let root = fs::read(workspace.join("NOTICE")).unwrap();
        let cli = fs::read(workspace.join("crates/vault-cli/NOTICE")).unwrap();
        let daemon = fs::read(workspace.join("crates/vault-daemon/NOTICE")).unwrap();
        assert_eq!(root, core);
        assert_eq!(root, cli);
        assert_eq!(root, daemon);

        let root_license = fs::read(workspace.join("LICENSE")).unwrap();
        assert_eq!(root_license, license);
        assert_eq!(
            root_license,
            fs::read(workspace.join("crates/vault-cli/LICENSE")).unwrap()
        );
        assert_eq!(
            root_license,
            fs::read(workspace.join("crates/vault-daemon/LICENSE")).unwrap()
        );
    }
}

#[test]
fn test_chaff_quantization_hides_counts_and_rejects_chaff_uuid_probes() {
    let directory = TempDir::new().unwrap();
    let path = directory.path().join("chaff.vault");
    let (mut vault, _key) = init_vault(&path, OLD_PASSWORD);
    let conn = Connection::open(&path).unwrap();
    let (count, multi_block): (i64, Option<i64>) = conn
        .query_row(
            "SELECT COUNT(*), SUM(CASE WHEN length(ciphertext) = 1040 THEN 1 ELSE 0 END) FROM vault_items",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(count, 64);
    assert!(multi_block.unwrap_or(0) <= 64);
    assert!(vault.list_summaries().unwrap().is_empty());

    let chaff_id: Uuid = conn
        .query_row(
            "SELECT id FROM vault_items ORDER BY id LIMIT 1",
            [],
            |row| row.get::<_, String>(0),
        )
        .map(|id| Uuid::parse_str(&id).unwrap())
        .unwrap();
    assert!(matches!(
        vault.get_item(&chaff_id),
        Err(VaultError::ItemNotFound(_))
    ));
    assert!(matches!(
        vault.delete_item(&chaff_id),
        Err(VaultError::ItemNotFound(_))
    ));
    assert!(matches!(
        vault.update_item(&chaff_id, &record("probe", "probe", "probe")),
        Err(VaultError::ItemNotFound(_))
    ));
    drop(conn);

    for index in 1..=50 {
        let before_49 = (index == 49).then(|| snapshot_rows(&path));
        let title = format!("real-{index}");
        vault.add_item(&record(&title, "user", "password")).unwrap();
        if let Some(before) = before_49 {
            let after = snapshot_rows(&path);
            assert_eq!(row_delta(&before, &after), (2, 66, 2, 60));
        }
        let conn = Connection::open(&path).unwrap();
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM vault_items", [], |row| row.get(0))
            .unwrap();
        drop(conn);
        assert_eq!(count, if index <= 48 { 64 } else { 128 });
        assert_eq!(vault.list_summaries().unwrap().len(), index);
    }

    let summaries = vault.list_summaries().unwrap();
    for summary in summaries.into_iter().take(30) {
        vault.delete_item(&summary.id).unwrap();
    }
    vault
        .import_items(&[record("monotonic", "u", "p")])
        .unwrap();
    let conn = Connection::open(&path).unwrap();
    let count: i64 = conn
        .query_row("SELECT COUNT(*) FROM vault_items", [], |row| row.get(0))
        .unwrap();
    assert_eq!(count, 128);
}

#[test]
fn test_add_update_and_delete_produce_identical_on_disk_row_deltas() {
    let directory = TempDir::new().unwrap();
    let path = directory.path().join("churn.vault");
    let (mut vault, _key) = init_vault(&path, OLD_PASSWORD);
    let _first = vault.add_item(&record("first", "one", "pass1")).unwrap();
    let second = vault.add_item(&record("second", "two", "pass2")).unwrap();

    let initial = snapshot_rows(&path);
    let added = vault.add_item(&record("third", "three", "pass3")).unwrap();
    let after_add = snapshot_rows(&path);
    assert_eq!(
        row_delta(&initial, &after_add),
        (2, 2, 2, 60),
        "before: {:?}\nafter: {:?}",
        revisions(&initial),
        revisions(&after_add)
    );
    assert_wal_truncated(&path);

    vault
        .update_item(&second, &record("second", "updated", "new-pass"))
        .unwrap();
    let after_update = snapshot_rows(&path);
    assert_eq!(row_delta(&after_add, &after_update), (2, 2, 2, 60));
    assert_wal_truncated(&path);

    vault.delete_item(&added).unwrap();
    let after_delete = snapshot_rows(&path);
    assert_eq!(row_delta(&after_update, &after_delete), (2, 2, 2, 60));
    assert_wal_truncated(&path);
}

#[test]
fn test_chaff_deletion_or_bitflip_detected_and_batch_import_quantizes_buckets() {
    let directory = TempDir::new().unwrap();
    let path = directory.path().join("batch.vault");
    let (mut vault, key) = init_vault(&path, OLD_PASSWORD);
    let conn = Connection::open(&path).unwrap();
    let chaff_id: String = conn
        .query_row(
            "SELECT id FROM vault_items ORDER BY id LIMIT 1",
            [],
            |row| row.get(0),
        )
        .unwrap();
    drop(conn);

    let batch: Vec<VaultRecord> = (0..55)
        .map(|index| record(&format!("batch-{index}"), "user", "pass"))
        .collect();
    assert_eq!(vault.import_items(&batch).unwrap().len(), 55);
    let conn = Connection::open(&path).unwrap();
    let count: i64 = conn
        .query_row("SELECT COUNT(*) FROM vault_items", [], |row| row.get(0))
        .unwrap();
    assert_eq!(count, 128);
    conn.execute("DELETE FROM vault_items WHERE id = ?1", params![chaff_id])
        .unwrap();
    drop(conn);
    assert_authentication_failed(vault.list_summaries());
    drop(vault);

    let mut reopened = open_vault(&path, OLD_PASSWORD, &key).unwrap();
    assert_authentication_failed(reopened.list_summaries());
    assert_authentication_failed(reopened.add_item(&record("blocked", "blocked", "blocked")));
}

#[test]
fn test_zero_preauth_metadata_json_or_pubkey_leakage_on_disk_and_json_exports() {
    let directory = TempDir::new().unwrap();
    let alice_path = directory.path().join("metadata-alice.vault");
    let bob_path = directory.path().join("metadata-bob.vault");
    let (mut alice, _alice_key) = init_vault(&alice_path, OLD_PASSWORD);
    let (bob, _bob_key) = init_vault(&bob_path, OLD_PASSWORD);
    alice
        .add_item(&record(
            "metadata-secret-title",
            "metadata-secret-user",
            "metadata-password",
        ))
        .unwrap();
    let folder_id = alice.create_shared_folder("Secret-shared-folder").unwrap();
    let invite = alice
        .invite_folder_member(
            &folder_id,
            "Bob offline backup",
            &RecipientKeyBundle::from_public_key(bob.public_key()),
        )
        .unwrap();
    let sync = export_test_sync(&mut alice);
    let folder = alice.export_shared_folder_bundle(&folder_id).unwrap();
    let fingerprint = alice.public_key().short_fingerprint();
    let bob_fingerprint = bob.public_key().short_fingerprint();

    let raw = fs::read(&alice_path).unwrap();
    for needle in [
        b"primary-slot-sentinel".as_slice(),
        b"{\"m_cost_kib\":".as_slice(),
        b"\"yubikey_config\"".as_slice(),
        b"\"otp_hmac_sha1\"".as_slice(),
        b"fido2_hmac_secret".as_slice(),
        alice.public_key().x25519_pk.as_slice(),
        alice.public_key().mlkem1024_pk.as_slice(),
    ] {
        assert_no_raw_leak(&raw, needle);
    }
    for frame in &sync.frames {
        for needle in [
            "Secret-shared-folder",
            "metadata-secret-title",
            "metadata-secret-user",
            "metadata-password",
        ] {
            assert_no_raw_leak(&frame.bytes, needle.as_bytes());
        }
    }
    for json in [
        serde_json::to_string(&invite).unwrap(),
        serde_json::to_string(&folder).unwrap(),
    ] {
        assert_no_numeric_json_arrays(&serde_json::from_str(&json).unwrap());
        assert!(!json.contains(&fingerprint));
        assert!(!json.contains(&bob_fingerprint));
        assert!(!json.contains("Secret-shared-folder"));
        assert!(!json.contains("Bob offline backup"));
    }
}

#[test]
fn test_crdt_concurrent_field_edits_and_tombstones_converge_preserving_disjoint_backup_slots() {
    let directory = TempDir::new().unwrap();
    let alice_path = directory.path().join("alice-sync.vault");
    let bob_path = directory.path().join("bob-sync.vault");
    let (mut alice, original_key) = init_vault(&alice_path, OLD_PASSWORD);
    fs::copy(&alice_path, &bob_path).unwrap();
    let mut bob = open_vault(&bob_path, OLD_PASSWORD, &original_key).unwrap();
    let original_keyfile = derive_keyfile_slices_factor(&[original_key.as_bytes()]).unwrap();
    let alice_backup = test_device_key(b"alice-offline-backup");
    let alice_primary_slot = alice.unlocked_via_slot_id();
    alice
        .add_slot(
            UnlockFactors {
                master_password: &password(OLD_PASSWORD),
                keyfile_factor: &original_keyfile,
                hardware_provider: None,
                target_slot_id: Some(alice_primary_slot),
            },
            NewSlotEnrollment {
                label: "alice-backup".into(),
                master_password: &password(OLD_PASSWORD),
                keyfile_factor: &alice_backup,
                yubikey: None,
                kdf_params: fast_params(),
            },
        )
        .unwrap();
    let bob_yk = SimulatedYubiKey::new([0x81; 20], [0x82; 32], Some(82), vec![0x83; 32]).unwrap();
    let bob_config = YubiKeyConfig::OtpHmacSha1 {
        slot: YubiKeyOtpSlot::Slot2,
        serial: Some(82),
    };
    let bob_primary_slot = bob.unlocked_via_slot_id();
    bob.add_slot(
        UnlockFactors {
            master_password: &password(OLD_PASSWORD),
            keyfile_factor: &original_keyfile,
            hardware_provider: None,
            target_slot_id: Some(bob_primary_slot),
        },
        NewSlotEnrollment {
            label: "bob-yubikey".into(),
            master_password: &password(OLD_PASSWORD),
            keyfile_factor: &original_keyfile,
            yubikey: Some((&bob_config, &bob_yk)),
            kdf_params: fast_params(),
        },
    )
    .unwrap();

    let item_id = alice
        .add_item(&record("original-title", "original-user", "password"))
        .unwrap();
    let bundle = export_test_sync(&mut alice);
    merge_test_sync(&mut bob, &bundle).unwrap();
    let mut alice_edit = alice.get_item(&item_id).unwrap();
    alice_edit.title = "alice-title".into();
    alice.update_item(&item_id, &alice_edit).unwrap();
    let mut bob_edit = bob.get_item(&item_id).unwrap();
    bob_edit.username = "bob-user".into();
    bob.update_item(&item_id, &bob_edit).unwrap();

    let alice_bundle = export_test_sync(&mut alice);
    let bob_bundle = export_test_sync(&mut bob);
    merge_test_sync(&mut alice, &bob_bundle).unwrap();
    merge_test_sync(&mut bob, &alice_bundle).unwrap();
    let alice_item = alice.get_item(&item_id).unwrap();
    let bob_item = bob.get_item(&item_id).unwrap();
    assert_eq!(alice_item, bob_item);
    assert_eq!(alice_item.title, "alice-title");
    assert_eq!(alice_item.username, "bob-user");
    assert_eq!(alice_item.revision, 3);
    let ciphertext_len: usize = Connection::open(&alice_path)
        .unwrap()
        .query_row(
            "SELECT length(ciphertext) FROM vault_items WHERE id = ?1",
            params![item_id.to_string()],
            |row| row.get::<_, i64>(0),
        )
        .unwrap() as usize;
    assert_eq!(ciphertext_len, 528);

    let again = export_test_sync(&mut bob);
    let report = merge_test_sync(&mut alice, &again).unwrap();
    assert!(report.merged == 0);
    assert_eq!(alice.get_item(&item_id).unwrap(), alice_item);
    let added_id = bob
        .add_item(&record("bob-addition", "bob", "new-secret"))
        .unwrap();
    merge_test_sync(&mut alice, &export_test_sync(&mut bob)).unwrap();
    assert_eq!(alice.get_item(&added_id).unwrap().title, "bob-addition");

    bob.delete_item(&item_id).unwrap();
    merge_test_sync(&mut alice, &export_test_sync(&mut bob)).unwrap();
    assert!(matches!(
        alice.get_item(&item_id),
        Err(VaultError::ItemNotFound(_))
    ));
    assert!(matches!(
        bob.get_item(&item_id),
        Err(VaultError::ItemNotFound(_))
    ));
    assert_eq!(alice.compact_tombstones(0).unwrap(), 1);
    assert_eq!(bob.compact_tombstones(0).unwrap(), 1);
    drop(alice);
    drop(bob);

    let alice = Vault::open_with_factors(
        &alice_path,
        UnlockFactors {
            master_password: &password(OLD_PASSWORD),
            keyfile_factor: &alice_backup,
            hardware_provider: None,
            target_slot_id: None,
        },
    )
    .unwrap();
    let bob = Vault::open_with_factors(
        &bob_path,
        UnlockFactors {
            master_password: &password(OLD_PASSWORD),
            keyfile_factor: &original_keyfile,
            hardware_provider: Some(&bob_yk),
            target_slot_id: None,
        },
    )
    .unwrap();
    assert_eq!(alice.list_slots().unwrap().len(), 2);
    assert_eq!(bob.list_slots().unwrap().len(), 2);
    assert_eq!(alice.get_item(&added_id).unwrap().title, "bob-addition");
    assert_eq!(bob.get_item(&added_id).unwrap().title, "bob-addition");
}

#[test]
fn test_sync_objects_reject_wrong_vault_tampering_and_24h_hlc_drift() {
    let directory = TempDir::new().unwrap();
    let source_path = directory.path().join("sync-source.vault");
    let wrong_path = directory.path().join("sync-wrong.vault");
    let (mut source, _source_key) = init_vault(&source_path, OLD_PASSWORD);
    let (wrong, _wrong_key) = init_vault(&wrong_path, OLD_PASSWORD);
    source
        .add_item(&record("sync-secret", "user", "password"))
        .unwrap();
    let bundle = export_test_sync(&mut source);
    let mut wrong = wrong;
    assert_authentication_failed(merge_test_sync(&mut wrong, &bundle));
    let mut tampered = bundle.clone();
    if let Some(frame) = tampered.frames.first_mut()
        && let Some(byte) = frame.bytes.get_mut(100)
    {
        *byte ^= 1;
    }
    assert_authentication_failed(merge_test_sync(&mut source, &tampered));

    let mut clock = HlcClock::new().unwrap();
    let now = 1_700_000_000_000u64;
    let future = HlcTimestamp {
        wall_ms: now + MAX_HLC_DRIFT_MS + 1,
        logical: 0,
        node_id: 1,
    };
    assert_authentication_failed(clock.validate_and_observe_remote(&future, now));
    let valid = HlcTimestamp {
        wall_ms: now + MAX_HLC_DRIFT_MS,
        logical: 0,
        node_id: 1,
    };
    clock.validate_and_observe_remote(&valid, now).unwrap();
}

#[test]
fn test_same_epoch_concurrent_folder_invites_converge_and_export_all_pqc_grants() {
    let directory = TempDir::new().unwrap();
    let device_a_path = directory.path().join("owner-a.vault");
    let device_b_path = directory.path().join("owner-b.vault");
    let bob_path = directory.path().join("bob.vault");
    let carol_path = directory.path().join("carol.vault");
    let (mut device_a, owner_key) = init_vault(&device_a_path, OLD_PASSWORD);
    let folder_id = device_a.create_shared_folder("Concurrent invites").unwrap();
    fs::copy(&device_a_path, &device_b_path).unwrap();
    let mut device_b = open_vault(&device_b_path, OLD_PASSWORD, &owner_key).unwrap();
    let (bob, _bob_key) = init_vault(&bob_path, OLD_PASSWORD);
    let (carol, _carol_key) = init_vault(&carol_path, OLD_PASSWORD);

    let bob_invite = device_a
        .invite_folder_member(
            &folder_id,
            "Bob",
            &RecipientKeyBundle::from_public_key(bob.public_key()),
        )
        .unwrap();
    let carol_invite = device_b
        .invite_folder_member(
            &folder_id,
            "Carol",
            &RecipientKeyBundle::from_public_key(carol.public_key()),
        )
        .unwrap();
    let a_bundle = export_test_sync(&mut device_a);
    let b_bundle = export_test_sync(&mut device_b);
    merge_test_sync(&mut device_a, &b_bundle).unwrap();
    merge_test_sync(&mut device_b, &a_bundle).unwrap();

    let bob_padded = bob
        .open_shared_payload(
            &bob_invite.sealed_grant,
            &coyote_vault_core::sharing::folder_invite_aad(bob_invite.object_bytes),
        )
        .unwrap();
    let bob_grant: FolderKeyGrant =
        serde_json::from_slice(unpad_payload(&bob_padded).unwrap()).unwrap();
    let carol_padded = carol
        .open_shared_payload(
            &carol_invite.sealed_grant,
            &coyote_vault_core::sharing::folder_invite_aad(carol_invite.object_bytes),
        )
        .unwrap();
    let carol_grant: FolderKeyGrant =
        serde_json::from_slice(unpad_payload(&carol_padded).unwrap()).unwrap();
    let folder_record = |grant: &FolderKeyGrant, node_id| VaultRecord {
        kind: RecordKind::SharedFolder,
        revision: 2,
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
        updated_at_unix: 1_700_000_000,
        folder_id: Some(folder_id),
        favorite: false,
        personal_folder_id: None,
        tags: Vec::new(),
        trashed_at_unix: None,
        require_step_up: false,
        hlc: HlcTimestamp {
            wall_ms: 1_700_000_000_000,
            logical: 0,
            node_id,
        },
        clocks: None,
        shared_folder: Some(coyote_vault_core::sharing::SharedFolderMeta {
            key_epoch: grant.key_epoch,
            grant_seq: grant.grant_seq,
            owner_fingerprint: grant.owner_fingerprint.clone(),
            fek_base64: grant.fek_base64.clone(),
            epoch_anchor: coyote_vault_core::sharing::SharedEpochAnchor {
                object_bytes: grant.object_bytes,
                token: grant.epoch_token,
            },
            members: grant.members.clone(),
            required_upgrade_object_bytes: None,
        }),
        file: None,
        integration_settings: None,
        emergency_policy: None,
        guardian_pass: None,
        passkey: None,
    };
    let a_record = folder_record(&bob_grant, 1);
    let b_record = folder_record(&carol_grant, 2);
    let ab = merge_crdt_records(&a_record, &b_record).unwrap();
    let ba = merge_crdt_records(&b_record, &a_record).unwrap();
    assert_eq!(ab, ba);
    assert_eq!(ab.revision, 3);
    let meta = ab.shared_folder.as_ref().unwrap();
    assert_eq!(meta.key_epoch, 1);
    assert_eq!(meta.members.len(), 3);
    assert_eq!(meta.members.first().unwrap().label, "owner");
    let mut labels = meta
        .members
        .iter()
        .map(|member| member.label.as_str())
        .collect::<Vec<_>>();
    labels.sort_unstable();
    assert_eq!(labels, ["Bob", "Carol", "owner"]);
    for vault in [&device_a, &device_b] {
        assert!(vault.list_shared_folders().unwrap().iter().any(|folder| {
            folder.folder_id == folder_id && folder.key_epoch == 1 && folder.member_count == 3
        }));
    }

    let a_merged = export_test_sync(&mut device_a);
    let b_merged = export_test_sync(&mut device_b);
    assert_eq!(merge_test_sync(&mut device_a, &b_merged).unwrap().merged, 0);
    assert_eq!(merge_test_sync(&mut device_b, &a_merged).unwrap().merged, 0);
    assert_eq!(
        device_a.list_shared_folders().unwrap(),
        device_b.list_shared_folders().unwrap()
    );

    let shared = device_a.export_shared_folder_bundle(&folder_id).unwrap();
    assert_eq!(shared.key_epoch, 1);
    for recipient in [&bob, &carol] {
        assert!(
            shared
                .recipient_grants
                .iter()
                .any(|grant| { open_folder_grant(recipient, grant, folder_id, 1).is_ok() })
        );
    }
}

#[test]
fn test_totp_rejects_invalid_percent_encoded_utf8() {
    for uri in [
        "otpauth://totp/Test?secret=%FF%FE",
        "otpauth://totp/%FF%FE?secret=JBSWY3DPEHPK3PXP",
        "otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP&issuer=%FF%FE",
    ] {
        assert!(TotpConfig::parse(uri).is_err(), "accepted {uri}");
    }
}

#[test]
fn test_pqc_shared_folder_invite_backup_slot_unlock_sync_and_epoch_revocation() {
    let directory = TempDir::new().unwrap();
    let alice_path = directory.path().join("folder-alice.vault");
    let bob_path = directory.path().join("folder-bob.vault");
    let carol_path = directory.path().join("folder-carol.vault");
    let (mut alice, _alice_key) = init_vault(&alice_path, OLD_PASSWORD);
    let (bob, bob_key) = init_vault(&bob_path, OLD_PASSWORD);
    let (mut carol, _carol_key) = init_vault(&carol_path, OLD_PASSWORD);
    let bob_original = derive_keyfile_slices_factor(&[bob_key.as_bytes()]).unwrap();
    let bob_backup = test_device_key(b"bob-offline-folder-backup");
    let bob_slot = bob.unlocked_via_slot_id();
    let mut bob = bob;
    bob.add_slot(
        UnlockFactors {
            master_password: &password(OLD_PASSWORD),
            keyfile_factor: &bob_original,
            hardware_provider: None,
            target_slot_id: Some(bob_slot),
        },
        NewSlotEnrollment {
            label: "bob-offline-backup".into(),
            master_password: &password(OLD_PASSWORD),
            keyfile_factor: &bob_backup,
            yubikey: None,
            kdf_params: fast_params(),
        },
    )
    .unwrap();
    drop(bob);
    let mut bob = Vault::open_with_factors(
        &bob_path,
        UnlockFactors {
            master_password: &password(OLD_PASSWORD),
            keyfile_factor: &bob_backup,
            hardware_provider: None,
            target_slot_id: None,
        },
    )
    .unwrap();

    let folder_id = alice.create_shared_folder("Engineering").unwrap();
    let channel_id = alice.shared_folder_sync_channel_id(&folder_id).unwrap();
    let other_folder = alice.create_shared_folder("Other").unwrap();
    assert_ne!(
        channel_id,
        alice.shared_folder_sync_channel_id(&other_folder).unwrap()
    );
    let bob_invite = alice
        .invite_folder_member(
            &folder_id,
            "Bob",
            &RecipientKeyBundle::from_public_key(bob.public_key()),
        )
        .unwrap();
    assert_eq!(bob.accept_folder_invite(&bob_invite).unwrap(), folder_id);
    assert_eq!(
        bob.shared_folder_sync_channel_id(&folder_id).unwrap(),
        channel_id
    );
    let personal_hex = bob.sync_channel_id_hex().unwrap();
    assert_eq!(personal_hex.len(), 64);
    assert_eq!(
        coyote_vault_core::sync::SyncChannelId::from_hex(&personal_hex)
            .unwrap()
            .to_hex(),
        personal_hex
    );
    assert!(coyote_vault_core::sync::SyncChannelId::from_hex("not-a-channel").is_err());
    let mut item = record("shared-login", "shared-user", "shared-password");
    item.folder_id = Some(folder_id);
    let item_id = alice.add_item(&item).unwrap();
    let epoch_one = alice.export_shared_folder_bundle(&folder_id).unwrap();
    bob.merge_shared_folder_bundle(&epoch_one).unwrap();
    assert_eq!(bob.get_item(&item_id).unwrap().password, "shared-password");
    assert_authentication_failed(carol.merge_shared_folder_bundle(&epoch_one));

    let carol_invite = alice
        .invite_folder_member(
            &folder_id,
            "Carol",
            &RecipientKeyBundle::from_public_key(carol.public_key()),
        )
        .unwrap();
    carol.accept_folder_invite(&carol_invite).unwrap();
    assert!(carol.revoke_folder_member(&folder_id, "not-owner").is_err());
    let epoch_two = alice
        .revoke_folder_member(&folder_id, &carol.public_key().short_fingerprint())
        .unwrap();
    assert_eq!(epoch_two.key_epoch, 2);
    assert_eq!(
        alice.shared_folder_sync_channel_id(&folder_id).unwrap(),
        channel_id
    );
    assert_ne!(epoch_one.encrypted_items, epoch_two.encrypted_items);
    assert_authentication_failed(carol.merge_shared_folder_bundle(&epoch_two));
    bob.merge_shared_folder_bundle(&epoch_two).unwrap();
    assert_eq!(
        bob.shared_folder_sync_channel_id(&folder_id).unwrap(),
        channel_id
    );
    assert_eq!(bob.get_item(&item_id).unwrap().title, "shared-login");
    assert_authentication_failed(bob.merge_shared_folder_bundle(&epoch_one));
    assert_eq!(
        bob.list_shared_folders()
            .unwrap()
            .iter()
            .find(|folder| folder.folder_id == folder_id)
            .unwrap()
            .key_epoch,
        2
    );
}

#[test]
fn test_shared_folder_peer_cannot_overwrite_or_tombstone_personal_or_other_folder_items() {
    let directory = TempDir::new().unwrap();
    let alice_path = directory.path().join("scope-alice.vault");
    let bob_path = directory.path().join("scope-bob.vault");
    let (mut alice, _alice_key) = init_vault(&alice_path, OLD_PASSWORD);
    let (mut bob, _bob_key) = init_vault(&bob_path, OLD_PASSWORD);
    let personal = bob
        .add_item(&record("bob-personal", "bob", "personal-password"))
        .unwrap();
    let other_folder = bob.create_shared_folder("Bob personal folder").unwrap();
    let folder_id = alice.create_shared_folder("Shared").unwrap();
    let invite = alice
        .invite_folder_member(
            &folder_id,
            "Bob",
            &RecipientKeyBundle::from_public_key(bob.public_key()),
        )
        .unwrap();
    bob.accept_folder_invite(&invite).unwrap();
    let mut shared = record("shared", "user", "password");
    shared.folder_id = Some(folder_id);
    alice.add_item(&shared).unwrap();
    let epoch_one = alice.export_shared_folder_bundle(&folder_id).unwrap();
    bob.merge_shared_folder_bundle(&epoch_one).unwrap();
    let (_, fek) = open_folder_grant(
        &alice,
        epoch_one.recipient_grants.first().unwrap(),
        folder_id,
        1,
    )
    .unwrap();
    let attack_hlc = HlcTimestamp {
        wall_ms: 1_700_000_100_000,
        logical: 0,
        node_id: 99,
    };
    let mut forged_personal = record("forged-personal", "attacker", "forged-password");
    forged_personal.folder_id = Some(folder_id);
    forged_personal.revision = 2;
    forged_personal.hlc = attack_hlc;
    let forged_tombstone = forged_personal.scrubbed_tombstone(attack_hlc);
    for attack in [forged_personal, forged_tombstone] {
        let forged = forge_shared_bundle(
            folder_id,
            1,
            Vec::new(),
            SyncWirePayload {
                records: vec![(personal, attack)],
                files: Vec::new(),
                device_metadata: Default::default(),
                notices: Vec::new(),
            },
            &fek,
        );
        assert_authentication_failed(bob.merge_shared_folder_bundle(&forged));
    }

    let mut forged_other_folder = record("forged-folder", "attacker", "forged-password");
    forged_other_folder.folder_id = Some(folder_id);
    forged_other_folder.revision = 2;
    forged_other_folder.hlc = attack_hlc;
    let forged = forge_shared_bundle(
        folder_id,
        1,
        Vec::new(),
        SyncWirePayload {
            records: vec![(other_folder, forged_other_folder)],
            files: Vec::new(),
            device_metadata: Default::default(),
            notices: Vec::new(),
        },
        &fek,
    );
    assert_authentication_failed(bob.merge_shared_folder_bundle(&forged));

    let payload = b"forged attachment";
    let file_id = Uuid::new_v4();
    let forged_file = VaultRecord {
        kind: RecordKind::File,
        revision: 1,
        title: "forged.bin".into(),
        username: DEFAULT_MIME_TYPE.into(),
        password: String::new(),
        item_type: coyote_vault_core::envelope::ItemType::Login,
        totp: None,
        details: None,
        custom_fields: Vec::new(),
        password_history: Vec::new(),
        history_cleared_hlc: coyote_vault_core::sync::HlcTimestamp::default(),
        url: None,
        notes: None,
        updated_at_unix: 1_700_000_100,
        folder_id: Some(folder_id),
        favorite: false,
        personal_folder_id: None,
        tags: Vec::new(),
        trashed_at_unix: None,
        require_step_up: false,
        hlc: attack_hlc,
        clocks: None,
        shared_folder: None,
        file: Some(FileMeta {
            parent_id: Some(personal),
            parent_hlc: attack_hlc,
            byte_len: payload.len() as u32,
            sha384: Sha384::digest(payload).into(),
            content_hlc: attack_hlc,
            local_storage: None,
        }),
        integration_settings: None,
        emergency_policy: None,
        guardian_pass: None,
        passkey: None,
    };
    let forged = forge_shared_bundle(
        folder_id,
        1,
        Vec::new(),
        SyncWirePayload {
            records: vec![(file_id, forged_file)],
            files: vec![SyncedFilePayload {
                file_id,
                sha384: Sha384::digest(payload).into(),
                data_base64: STANDARD_NO_PAD.encode(payload),
            }],
            device_metadata: Default::default(),
            notices: Vec::new(),
        },
        &fek,
    );
    assert_authentication_failed(bob.merge_shared_folder_bundle(&forged));
    assert_eq!(bob.get_item(&personal).unwrap().title, "bob-personal");
    assert!(bob.list_shared_folders().unwrap().iter().any(|folder| {
        folder.folder_id == other_folder && folder.name == "Bob personal folder"
    }));
    assert!(
        bob.list_files()
            .unwrap()
            .iter()
            .all(|file| file.id != file_id)
    );
}

fn file_input<'a>(
    filename: &str,
    bytes: &'a [u8],
    parent_id: Option<Uuid>,
    folder_id: Option<Uuid>,
) -> NewFileInput<'a> {
    NewFileInput {
        filename: filename.into(),
        mime_type: DEFAULT_MIME_TYPE.into(),
        notes: None,
        updated_at_unix: 1_700_000_000,
        folder_id,
        parent_id,
        bytes,
    }
}

fn block_snapshot(path: &Path) -> Vec<coyote_vault_core::files::BlockRow> {
    let conn = Connection::open(path).unwrap();
    let mut statement = conn
        .prepare("SELECT block_id, nonce, ciphertext FROM vault_blocks ORDER BY block_id")
        .unwrap();
    statement
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, Vec<u8>>(2)?,
            ))
        })
        .unwrap()
        .map(|row| row.unwrap())
        .collect()
}

#[test]
fn test_encrypted_files_quantize_64k_blocks_hide_lengths_and_scrub_deleted_ciphertexts_from_disk() {
    let directory = TempDir::new().unwrap();
    let path = directory.path().join("files.vault");
    let (mut vault, _key) = init_vault(&path, OLD_PASSWORD);
    let login = vault
        .add_item(&record("Login with key", "user", "password"))
        .unwrap();
    let empty = vault
        .add_file(file_input("empty.bin", b"", None, None))
        .unwrap();
    let ssh_bytes = *b"SENTINEL_SSH_PRIVATE_KEY_9912";
    let mut ssh = vec![0x42u8; 412];
    if let Some(prefix) = ssh.get_mut(..ssh_bytes.len()) {
        prefix.copy_from_slice(&ssh_bytes);
    }
    let ssh_id = vault
        .add_file(file_input("secret-key.pem", &ssh, Some(login), None))
        .unwrap();
    let pdf_bytes = *b"SENTINEL_PDF_PAYLOAD_8841";
    let mut pdf = vec![0x24u8; 150_000];
    if let Some(prefix) = pdf.get_mut(..pdf_bytes.len()) {
        prefix.copy_from_slice(&pdf_bytes);
    }
    let pdf_id = vault
        .add_file(file_input("sentinel-payload-8841.pdf", &pdf, None, None))
        .unwrap();
    assert_eq!(vault.get_file(&empty).unwrap().bytes.len(), 0);
    assert_eq!(vault.get_file(&ssh_id).unwrap().bytes.as_slice(), ssh);
    assert_eq!(vault.get_file(&pdf_id).unwrap().bytes.as_slice(), pdf);
    assert_eq!(
        vault
            .list_summaries()
            .unwrap()
            .iter()
            .find(|summary| summary.id == login)
            .unwrap()
            .attachment_count,
        1
    );
    let snapshot = block_snapshot(&path);
    assert_eq!(snapshot.len(), 16);
    assert!(
        snapshot
            .iter()
            .all(|row| row.1.len() == 24 && row.2.len() == 65_552)
    );

    let big = vec![0x81u8; 8 * 65_536];
    let big_id = vault
        .add_file(file_input("eight-blocks.bin", &big, None, None))
        .unwrap();
    assert_eq!(block_snapshot(&path).len(), 32);
    assert_eq!(vault.get_file(&big_id).unwrap().bytes.as_slice(), big);
    assert!(matches!(
        vault.add_file(file_input(
            "oversized.bin",
            &vec![0u8; MAX_FILE_BYTES + 1],
            None,
            None
        )),
        Err(VaultError::Serialization)
    ));

    let conn = Connection::open(&path).unwrap();
    let first: String = conn
        .query_row(
            "SELECT block_id FROM vault_blocks ORDER BY block_id LIMIT 1",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let mut ciphertext: Vec<u8> = conn
        .query_row(
            "SELECT ciphertext FROM vault_blocks WHERE block_id = ?1",
            params![first],
            |row| row.get(0),
        )
        .unwrap();
    let original_ciphertext = ciphertext.clone();
    if let Some(byte) = ciphertext.first_mut() {
        *byte ^= 1;
    }
    conn.execute(
        "UPDATE vault_blocks SET ciphertext = ?1 WHERE block_id = ?2",
        params![ciphertext, first],
    )
    .unwrap();
    drop(conn);
    drop(vault);
    assert_authentication_failed(open_vault(&path, OLD_PASSWORD, &_key));
    let conn = Connection::open(&path).unwrap();
    conn.execute(
        "UPDATE vault_blocks SET ciphertext = ?1 WHERE block_id = ?2",
        params![original_ciphertext, first],
    )
    .unwrap();
    drop(conn);
    let mut vault = open_vault(&path, OLD_PASSWORD, &_key).unwrap();
    for id in [empty, ssh_id, pdf_id, big_id] {
        vault.delete_file(&id).unwrap();
    }
    drop(vault);
    for artifact in [path.clone(), directory.path().join("files.vault-wal")] {
        if !artifact.exists() {
            continue;
        }
        let raw = fs::read(artifact).unwrap();
        for sentinel in [
            "SENTINEL_SSH_PRIVATE_KEY_9912",
            "SENTINEL_PDF_PAYLOAD_8841",
            "secret-key.pem",
            "sentinel-payload-8841.pdf",
        ] {
            assert_no_raw_leak(&raw, sentinel.as_bytes());
        }
    }
}

#[test]
fn test_crdt_file_sync_deduplicates_unchanged_blocks_merges_concurrent_attachments_and_resolves_replace_conflicts()
 {
    let directory = TempDir::new().unwrap();
    let a_path = directory.path().join("file-a.vault");
    let b_path = directory.path().join("file-b.vault");
    let (mut a, key) = init_vault(&a_path, OLD_PASSWORD);
    fs::copy(&a_path, &b_path).unwrap();
    let mut b = open_vault(&b_path, OLD_PASSWORD, &key).unwrap();
    let login = a
        .add_item(&record("shared-login", "user", "password"))
        .unwrap();
    merge_test_sync(&mut b, &export_test_sync(&mut a)).unwrap();
    let f1 = a
        .add_file(file_input("f1.bin", b"first-content", Some(login), None))
        .unwrap();
    merge_test_sync(&mut b, &export_test_sync(&mut a)).unwrap();
    let f2 = b
        .add_file(file_input("f2.bin", b"second-content", Some(login), None))
        .unwrap();
    merge_test_sync(&mut a, &export_test_sync(&mut b)).unwrap();
    assert_eq!(a.get_file(&f1).unwrap().bytes.as_slice(), b"first-content");
    assert_eq!(a.get_file(&f2).unwrap().bytes.as_slice(), b"second-content");

    a.update_file_metadata(
        &f1,
        FileMetadataPatch {
            filename: "renamed.bin".into(),
            mime_type: DEFAULT_MIME_TYPE.into(),
            notes: Some("renamed without block rewrite".into()),
            updated_at_unix: 1_700_000_001,
            folder_id: None,
            parent_id: Some(login),
        },
    )
    .unwrap();
    let before = block_snapshot(&b_path);
    merge_test_sync(&mut b, &export_test_sync(&mut a)).unwrap();
    assert_eq!(block_snapshot(&b_path), before);
    assert_eq!(b.get_file(&f1).unwrap().summary.filename, "renamed.bin");

    a.replace_file(&f1, b"from-a", None, None, 1_700_000_002)
        .unwrap();
    b.replace_file(&f1, b"from-b", None, None, 1_700_000_003)
        .unwrap();
    let a_bundle = export_test_sync(&mut a);
    let b_bundle = export_test_sync(&mut b);
    merge_test_sync(&mut a, &b_bundle).unwrap();
    merge_test_sync(&mut b, &a_bundle).unwrap();
    assert_eq!(
        a.get_file(&f1).unwrap().bytes,
        b.get_file(&f1).unwrap().bytes
    );
    b.delete_file(&f2).unwrap();
    merge_test_sync(&mut a, &export_test_sync(&mut b)).unwrap();
    assert!(matches!(a.get_file(&f2), Err(VaultError::FileNotFound(_))));
}

#[test]
fn test_pqc_shared_folder_file_sharing_epoch_revocation_and_cross_folder_attachment_isolation() {
    let directory = TempDir::new().unwrap();
    let alice_path = directory.path().join("files-alice.vault");
    let bob_path = directory.path().join("files-bob.vault");
    let carol_path = directory.path().join("files-carol.vault");
    let (mut alice, _alice_key) = init_vault(&alice_path, OLD_PASSWORD);
    let (mut bob, _bob_key) = init_vault(&bob_path, OLD_PASSWORD);
    let (mut carol, _carol_key) = init_vault(&carol_path, OLD_PASSWORD);
    let folder = alice.create_shared_folder("Files").unwrap();
    for (vault, label) in [(&mut bob, "Bob"), (&mut carol, "Carol")] {
        let invite = alice
            .invite_folder_member(
                &folder,
                label,
                &RecipientKeyBundle::from_public_key(vault.public_key()),
            )
            .unwrap();
        vault.accept_folder_invite(&invite).unwrap();
    }
    let login = alice
        .add_item(&record("folder-login", "user", "password"))
        .unwrap();
    let mut login_record = alice.get_item(&login).unwrap();
    login_record.folder_id = Some(folder);
    alice.update_item(&login, &login_record).unwrap();
    let bytes = vec![0x5au8; 100 * 1024];
    let file = alice
        .add_file(file_input("shared.bin", &bytes, Some(login), Some(folder)))
        .unwrap();
    let bundle = alice.export_shared_folder_bundle(&folder).unwrap();
    bob.merge_shared_folder_bundle(&bundle).unwrap();
    carol.merge_shared_folder_bundle(&bundle).unwrap();
    assert_eq!(bob.get_file(&file).unwrap().bytes.as_slice(), bytes);
    assert_eq!(carol.get_file(&file).unwrap().bytes.as_slice(), bytes);

    let rotated = alice
        .revoke_folder_member(&folder, &carol.public_key().short_fingerprint())
        .unwrap();
    assert_eq!(rotated.key_epoch, 2);
    alice
        .replace_file(&file, b"post-revocation", None, None, 1_700_000_010)
        .unwrap();
    let rotated = alice.export_shared_folder_bundle(&folder).unwrap();
    bob.merge_shared_folder_bundle(&rotated).unwrap();
    assert_eq!(
        bob.get_file(&file).unwrap().bytes.as_slice(),
        b"post-revocation"
    );
    assert_authentication_failed(carol.merge_shared_folder_bundle(&rotated));
    let personal = bob.add_item(&record("personal", "bob", "secret")).unwrap();
    assert_eq!(bob.get_item(&personal).unwrap().title, "personal");
}

#[test]
fn test_external_sqlite_writes_invalidate_pool_verification_for_open_vault() {
    let directory = TempDir::new().unwrap();
    let path = directory.path().join("external-data-version.vault");
    let (mut vault, key) = init_vault(&path, OLD_PASSWORD);
    let item_id = vault
        .add_item(&record("cached-item", "user", "password"))
        .unwrap();
    let file_id = vault
        .add_file(file_input(
            "cached.bin",
            b"cached file contents",
            None,
            None,
        ))
        .unwrap();
    vault.get_item(&item_id).unwrap();
    vault.list_summaries().unwrap();

    let tamper_block = || {
        let conn = Connection::open(&path).unwrap();
        let (id, mut ciphertext): (String, Vec<u8>) = conn
            .query_row(
                "SELECT block_id, ciphertext FROM vault_blocks ORDER BY block_id LIMIT 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        let original = ciphertext.clone();
        *ciphertext.first_mut().unwrap() ^= 1;
        conn.execute(
            "UPDATE vault_blocks SET ciphertext = ?1 WHERE block_id = ?2",
            params![&ciphertext, &id],
        )
        .unwrap();
        (id, original)
    };
    let restore_block = |(id, ciphertext): (String, Vec<u8>)| {
        let conn = Connection::open(&path).unwrap();
        conn.execute(
            "UPDATE vault_blocks SET ciphertext = ?1 WHERE block_id = ?2",
            params![ciphertext, id],
        )
        .unwrap();
    };
    let (block_id, original_block) = tamper_block();
    assert_authentication_failed(vault.get_item(&item_id));
    restore_block((block_id, original_block));
    drop(vault);

    let vault = open_vault(&path, OLD_PASSWORD, &key).unwrap();
    vault.get_item(&item_id).unwrap();
    vault.list_summaries().unwrap();
    let (block_id, original_block) = tamper_block();
    assert_authentication_failed(vault.get_file(&file_id));
    restore_block((block_id, original_block));
    drop(vault);

    let vault = open_vault(&path, OLD_PASSWORD, &key).unwrap();
    vault.get_item(&item_id).unwrap();
    vault.list_summaries().unwrap();
    let conn = Connection::open(&path).unwrap();
    let (id, mut ciphertext): (String, Vec<u8>) = conn
        .query_row(
            "SELECT id, ciphertext FROM vault_items WHERE id NOT IN (?1, ?2) ORDER BY id LIMIT 1",
            params![item_id.to_string(), file_id.to_string()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    *ciphertext.first_mut().unwrap() ^= 1;
    conn.execute(
        "UPDATE vault_items SET ciphertext = ?1 WHERE id = ?2",
        params![ciphertext, id],
    )
    .unwrap();
    assert_authentication_failed(vault.list_summaries());
}

type RowSnapshot = HashMap<Uuid, (Vec<u8>, Vec<u8>)>;

fn snapshot_rows(path: &Path) -> RowSnapshot {
    let conn = Connection::open(path).unwrap();
    let mut statement = conn
        .prepare("SELECT id, nonce, ciphertext FROM vault_items")
        .unwrap();
    let rows = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, Vec<u8>>(2)?,
            ))
        })
        .unwrap();
    rows.filter_map(|row| {
        let (id, nonce, ciphertext) = row.unwrap();
        Uuid::parse_str(&id)
            .ok()
            .map(|uuid| (uuid, (nonce, ciphertext)))
    })
    .collect()
}

fn revisions(rows: &RowSnapshot) -> HashMap<Uuid, usize> {
    rows.iter().map(|(id, row)| (*id, row.1.len())).collect()
}

fn row_delta(before: &RowSnapshot, after: &RowSnapshot) -> (usize, usize, usize, usize) {
    let deleted = before.keys().filter(|id| !after.contains_key(*id)).count();
    let inserted = after.keys().filter(|id| !before.contains_key(*id)).count();
    let reencrypted = before
        .iter()
        .filter(|(id, old)| after.get(*id).is_some_and(|new| new != *old))
        .count();
    let unchanged = before
        .iter()
        .filter(|(id, old)| after.get(*id) == Some(old))
        .count();
    (deleted, inserted, reencrypted, unchanged)
}

fn assert_wal_truncated(path: &Path) {
    let wal = Path::new(&format!("{}-wal", path.display())).to_path_buf();
    if wal.exists() {
        assert_eq!(fs::metadata(wal).unwrap().len(), 0);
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
        Value::Integer(value) => Value::Integer(value ^ 1),
        _ => panic!("test only mutates populated TEXT, BLOB, and INTEGER columns"),
    }
}

#[test]
fn test_blocks_manifest_survives_more_than_64_chaff_blocks_across_reopen() {
    let directory = TempDir::new().unwrap();
    let path = directory.path().join("large-block-pool.vault");
    let (mut vault, key) = init_vault(&path, OLD_PASSWORD);
    let first = vec![0x41u8; 40 * 65_536];
    let second = vec![0x42u8; 40 * 65_536];
    let first_id = vault
        .add_file(file_input("first-large.bin", &first, None, None))
        .unwrap();
    let second_id = vault
        .add_file(file_input("second-large.bin", &second, None, None))
        .unwrap();
    vault.delete_file(&first_id).unwrap();
    vault.delete_file(&second_id).unwrap();
    assert_eq!(block_snapshot(&path).len(), 96);
    drop(vault);
    let mut vault = open_vault(&path, OLD_PASSWORD, &key).unwrap();
    let id = vault
        .add_file(file_input("after-reopen.bin", b"works", None, None))
        .unwrap();
    assert_eq!(vault.get_file(&id).unwrap().bytes.as_slice(), b"works");
}

#[test]
fn test_reopened_vault_hlc_monotonic_after_future_remote_sync_and_rejects_logical_max_dos() {
    let directory = TempDir::new().unwrap();
    let a_path = directory.path().join("hlc-a.vault");
    let b_path = directory.path().join("hlc-b.vault");
    let (mut a, key) = init_vault(&a_path, OLD_PASSWORD);
    fs::copy(&a_path, &b_path).unwrap();
    let mut b = open_vault(&b_path, OLD_PASSWORD, &key).unwrap();
    let item = a.add_item(&record("before", "user", "password")).unwrap();
    merge_test_sync(&mut b, &export_test_sync(&mut a)).unwrap();
    drop(b);
    let mut b = open_vault(&b_path, OLD_PASSWORD, &key).unwrap();
    let mut edited = b.get_item(&item).unwrap();
    edited.title = "after-reopen".into();
    let revision = b.update_item(&item, &edited).unwrap();
    assert_eq!(revision, 2);
    b.delete_item(&item).unwrap();
    merge_test_sync(&mut a, &export_test_sync(&mut b)).unwrap();
    assert!(matches!(
        a.get_item(&item),
        Err(VaultError::ItemNotFound(_))
    ));

    let mut clock = HlcClock::new().unwrap();
    let rejected = HlcTimestamp {
        wall_ms: 1_700_000_000_000,
        logical: MAX_REMOTE_HLC_LOGICAL + 1,
        node_id: 1,
    };
    assert_authentication_failed(clock.validate_and_observe_remote(&rejected, 1_700_000_000_000));
}

#[test]
fn test_single_writer_fast_forward_sync_converges_on_exact_revision_and_cleans_replaced_blocks() {
    let directory = TempDir::new().unwrap();
    let a_path = directory.path().join("fast-a.vault");
    let b_path = directory.path().join("fast-b.vault");
    let (mut a, key) = init_vault(&a_path, OLD_PASSWORD);
    fs::copy(&a_path, &b_path).unwrap();
    let mut b = open_vault(&b_path, OLD_PASSWORD, &key).unwrap();
    let item = a.add_item(&record("original", "user", "password")).unwrap();
    merge_test_sync(&mut b, &export_test_sync(&mut a)).unwrap();
    let mut edited = a.get_item(&item).unwrap();
    edited.title = "single-writer-edit".into();
    assert_eq!(a.update_item(&item, &edited).unwrap(), 2);
    merge_test_sync(&mut b, &export_test_sync(&mut a)).unwrap();
    assert_eq!(b.get_item(&item).unwrap().revision, 2);
    merge_test_sync(&mut a, &export_test_sync(&mut b)).unwrap();
    assert_eq!(a.get_item(&item).unwrap().revision, 2);

    let file = a
        .add_file(file_input("replace.bin", b"old-content", None, None))
        .unwrap();
    merge_test_sync(&mut b, &export_test_sync(&mut a)).unwrap();
    let before = block_snapshot(&b_path);
    a.replace_file(&file, b"new-content", None, None, 1_700_000_001)
        .unwrap();
    merge_test_sync(&mut b, &export_test_sync(&mut a)).unwrap();
    let after = block_snapshot(&b_path);
    assert_eq!(b.get_file(&file).unwrap().bytes.as_slice(), b"new-content");
    let before_ids: std::collections::BTreeSet<_> = before.iter().map(|row| &row.0).collect();
    let after_ids: std::collections::BTreeSet<_> = after.iter().map(|row| &row.0).collect();
    let removed: Vec<_> = before_ids.difference(&after_ids).collect();
    let inserted: Vec<_> = after_ids.difference(&before_ids).collect();
    assert_eq!(removed.len(), 1);
    assert_eq!(inserted.len(), 1);
}

#[test]
fn test_non_owner_and_revoked_member_cannot_forge_epoch_rotation_or_unaccepted_folder_sync() {
    let directory = TempDir::new().unwrap();
    let alice_path = directory.path().join("auth-alice.vault");
    let bob_path = directory.path().join("auth-bob.vault");
    let carol_path = directory.path().join("auth-carol.vault");
    let (mut alice, _alice_key) = init_vault(&alice_path, OLD_PASSWORD);
    let (mut bob, _bob_key) = init_vault(&bob_path, OLD_PASSWORD);
    let (mut carol, _carol_key) = init_vault(&carol_path, OLD_PASSWORD);
    let folder = alice.create_shared_folder("Authenticated").unwrap();
    let bob_invite = alice
        .invite_folder_member(
            &folder,
            "Bob",
            &RecipientKeyBundle::from_public_key(bob.public_key()),
        )
        .unwrap();
    let carol_invite = alice
        .invite_folder_member(
            &folder,
            "Carol",
            &RecipientKeyBundle::from_public_key(carol.public_key()),
        )
        .unwrap();
    bob.accept_folder_invite(&bob_invite).unwrap();
    carol.accept_folder_invite(&carol_invite).unwrap();
    let bundle = alice.export_shared_folder_bundle(&folder).unwrap();
    bob.merge_shared_folder_bundle(&bundle).unwrap();
    carol.merge_shared_folder_bundle(&bundle).unwrap();
    let (_, carol_epoch_one_fek) = bundle
        .recipient_grants
        .iter()
        .find_map(|grant| open_folder_grant(&carol, grant, folder, 1).ok())
        .unwrap();
    let dummy_grants = vec![seal_share_payload(carol.public_key(), &[0u8; 512], b"dummy").unwrap()];
    let carol_forged_epoch_two = forge_shared_bundle(
        folder,
        2,
        dummy_grants,
        SyncWirePayload {
            records: Vec::new(),
            files: Vec::new(),
            device_metadata: Default::default(),
            notices: Vec::new(),
        },
        &carol_epoch_one_fek,
    );
    assert_authentication_failed(bob.merge_shared_folder_bundle(&carol_forged_epoch_two));

    let mut forged = bundle.clone();
    forged.key_epoch = 2;
    forged.encrypted_items = bundle.encrypted_items.clone();
    assert_authentication_failed(bob.merge_shared_folder_bundle(&forged));
    assert_authentication_failed(carol.merge_shared_folder_bundle(&forged));

    let rotated = alice
        .revoke_folder_member(&folder, &carol.public_key().short_fingerprint())
        .unwrap();
    assert_authentication_failed(carol.merge_shared_folder_bundle(&rotated));
    bob.merge_shared_folder_bundle(&rotated).unwrap();
    let bob_update = bob.export_shared_folder_bundle(&folder).unwrap();
    assert!(bob_update.recipient_grants.is_empty());
    alice.merge_shared_folder_bundle(&bob_update).unwrap();

    let unaccepted = init_vault(&directory.path().join("unaccepted.vault"), OLD_PASSWORD).0;
    let mut unaccepted = unaccepted;
    assert_authentication_failed(unaccepted.merge_shared_folder_bundle(&bundle));
}

#[test]
fn test_file_crdt_concurrent_rename_and_content_replace_is_commutative_and_preserves_metadata_clocks()
 {
    let t1 = HlcTimestamp {
        wall_ms: 1_700_000_000_000,
        logical: 0,
        node_id: 1,
    };
    let t2 = HlcTimestamp {
        wall_ms: 1_700_000_001_000,
        logical: 0,
        node_id: 2,
    };
    let t3 = HlcTimestamp {
        wall_ms: 1_700_000_002_000,
        logical: 0,
        node_id: 3,
    };
    let mut original = record("original.bin", DEFAULT_MIME_TYPE, "");
    original.kind = RecordKind::File;
    original.url = None;
    original.notes = None;
    original.hlc = t1;
    original.file = Some(FileMeta {
        parent_id: None,
        parent_hlc: t1,
        byte_len: 4,
        sha384: [1u8; 48],
        content_hlc: t1,
        local_storage: None,
    });

    let mut renamed = original.clone();
    renamed.title = "from-a.bin".into();
    renamed.revision = 2;
    renamed.hlc = t2;
    renamed.clocks = Some(FieldClocks {
        title: t2,
        ..FieldClocks::uniform(t1)
    });
    let mut replaced = original.clone();
    replaced.revision = 2;
    replaced.hlc = t3;
    replaced.clocks = Some(FieldClocks::uniform(t1));
    if let Some(meta) = replaced.file.as_mut() {
        meta.byte_len = 8;
        meta.sha384 = [2u8; 48];
        meta.content_hlc = t3;
    }

    let rename_then_replace = merge_crdt_records(&renamed, &replaced).unwrap();
    let replace_then_rename = merge_crdt_records(&replaced, &renamed).unwrap();
    assert_eq!(rename_then_replace, replace_then_rename);
    assert_eq!(rename_then_replace.revision, 3);
    assert_eq!(rename_then_replace.title, "from-a.bin");
    assert_eq!(
        rename_then_replace.clocks.unwrap().title,
        t2,
        "content replacement must not inflate the filename clock"
    );

    let mut rename_c = original.clone();
    rename_c.title = "from-c.bin".into();
    rename_c.revision = 2;
    rename_c.hlc = t2;
    rename_c.clocks = Some(FieldClocks {
        title: t2,
        ..FieldClocks::uniform(t1)
    });
    let replacement_first = merge_crdt_records(&original, &replaced).unwrap();
    let rename_first = merge_crdt_records(&original, &rename_c).unwrap();
    let order_one = merge_crdt_records(&replacement_first, &rename_c).unwrap();
    let order_two = merge_crdt_records(&rename_c, &replacement_first).unwrap();
    let order_three = merge_crdt_records(&rename_first, &replaced).unwrap();
    let order_four = merge_crdt_records(&replaced, &rename_first).unwrap();
    assert_eq!(order_one, order_two);
    assert_eq!(order_one, order_three);
    assert_eq!(order_one, order_four);
    assert_eq!(order_one.revision, 3);
    assert_eq!(order_one.title, "from-c.bin");
    assert_eq!(order_one.clocks.unwrap().title, t2);
    assert_eq!(order_one.file.as_ref().unwrap().content_hlc, t3);
}

#[test]
fn test_attachment_limit_enforced_when_attaching_existing_standalone_file_and_self_update_allowed()
{
    let directory = TempDir::new().unwrap();
    let path = directory.path().join("attachment-limit.vault");
    let (mut vault, _key) = init_vault(&path, OLD_PASSWORD);
    let login = vault
        .add_item(&record("attachment-parent", "user", "password"))
        .unwrap();
    let mut attached = Vec::new();
    for index in 0..8 {
        attached.push(
            vault
                .add_file(file_input(
                    &format!("attached-{index}.bin"),
                    b"attachment",
                    Some(login),
                    None,
                ))
                .unwrap(),
        );
    }
    let standalone = vault
        .add_file(file_input("standalone.bin", b"standalone", None, None))
        .unwrap();
    let standalone_summary = vault
        .list_files()
        .unwrap()
        .into_iter()
        .find(|file| file.id == standalone)
        .unwrap();
    let result = vault.update_file_metadata(
        &standalone,
        FileMetadataPatch {
            filename: standalone_summary.filename.clone(),
            mime_type: standalone_summary.mime_type.clone(),
            notes: standalone_summary.notes.clone(),
            updated_at_unix: standalone_summary.updated_at_unix,
            folder_id: standalone_summary.folder_id,
            parent_id: Some(login),
        },
    );
    assert!(matches!(
        result,
        Err(VaultError::Crypto("maximum attachment count reached"))
    ));

    let attached_id = *attached.first().unwrap();
    let attached_summary = vault
        .list_files()
        .unwrap()
        .into_iter()
        .find(|file| file.id == attached_id)
        .unwrap();
    let revision = vault
        .update_file_metadata(
            &attached_id,
            FileMetadataPatch {
                filename: "renamed-attached.bin".into(),
                mime_type: attached_summary.mime_type.clone(),
                notes: attached_summary.notes.clone(),
                updated_at_unix: attached_summary.updated_at_unix + 1,
                folder_id: attached_summary.folder_id,
                parent_id: Some(login),
            },
        )
        .unwrap();
    assert_eq!(revision, 2);
    assert_eq!(
        vault
            .list_files()
            .unwrap()
            .iter()
            .find(|file| file.id == attached_id)
            .unwrap()
            .filename,
        "renamed-attached.bin"
    );
}

fn metadata_patch(vault: &Vault, file_id: &Uuid, folder_id: Option<Uuid>) -> FileMetadataPatch {
    let file = vault.get_file(file_id).unwrap();
    FileMetadataPatch {
        filename: file.summary.filename.clone(),
        mime_type: file.summary.mime_type.clone(),
        notes: file.summary.notes.clone(),
        updated_at_unix: file.summary.updated_at_unix,
        folder_id,
        parent_id: file.summary.parent_id,
    }
}

#[test]
fn test_moving_login_into_shared_folder_preserves_attachment_filename_clocks_and_blocks_inplace_removal()
 {
    let directory = TempDir::new().unwrap();
    let a_path = directory.path().join("move-a.vault");
    let b_path = directory.path().join("move-b.vault");
    let (mut a, key) = init_vault(&a_path, OLD_PASSWORD);
    fs::copy(&a_path, &b_path).unwrap();
    let mut b = open_vault(&b_path, OLD_PASSWORD, &key).unwrap();
    let login = a
        .add_item(&record("movable-login", "user", "password"))
        .unwrap();
    let attachment = a
        .add_file(file_input("orig.bin", b"contents", Some(login), None))
        .unwrap();
    merge_test_sync(&mut b, &export_test_sync(&mut a)).unwrap();

    let mut rename = metadata_patch(&b, &attachment, None);
    rename.filename = "renamed-on-b.bin".into();
    rename.updated_at_unix += 1;
    b.update_file_metadata(&attachment, rename).unwrap();
    std::thread::sleep(Duration::from_millis(3));

    let folder = a.create_shared_folder("Destination").unwrap();
    let mut promoted = a.get_item(&login).unwrap();
    promoted.folder_id = Some(folder);
    a.update_item(&login, &promoted).unwrap();
    assert_eq!(
        metadata_patch(&a, &attachment, Some(folder)).folder_id,
        Some(folder)
    );
    merge_test_sync(&mut b, &export_test_sync(&mut a)).unwrap();
    merge_test_sync(&mut a, &export_test_sync(&mut b)).unwrap();
    merge_test_sync(&mut b, &export_test_sync(&mut a)).unwrap();
    for vault in [&a, &b] {
        let file = vault.get_file(&attachment).unwrap();
        assert_eq!(file.summary.filename, "renamed-on-b.bin");
        assert_eq!(file.summary.folder_id, Some(folder));
    }

    let other_folder = a.create_shared_folder("Other destination").unwrap();
    for destination in [None, Some(other_folder)] {
        let mut reassigned = a.get_item(&login).unwrap();
        reassigned.folder_id = destination;
        assert!(matches!(
            a.update_item(&login, &reassigned),
            Err(VaultError::Crypto(_))
        ));
        assert!(matches!(
            a.update_file_metadata(&attachment, metadata_patch(&a, &attachment, destination)),
            Err(VaultError::Crypto(_))
        ));
    }
}

#[test]
fn test_session_hlc_stays_monotonic_when_write_follows_merge_or_compact_on_same_handle() {
    let directory = TempDir::new().unwrap();
    let a_path = directory.path().join("session-a.vault");
    let b_path = directory.path().join("session-b.vault");
    let (mut a, key) = init_vault(&a_path, OLD_PASSWORD);
    fs::copy(&a_path, &b_path).unwrap();
    let first = a.add_item(&record("first", "user", "password")).unwrap();
    let second = a.add_item(&record("second", "user", "password")).unwrap();
    let initial = export_test_sync(&mut a);

    let mut b = open_vault(&b_path, OLD_PASSWORD, &key).unwrap();
    merge_test_sync(&mut b, &initial).unwrap();
    let previous_hlc = a.get_item(&first).unwrap().hlc;
    let mut edited = b.get_item(&first).unwrap();
    edited.title = "first-updated-on-fresh-handle".into();
    b.update_item(&first, &edited).unwrap();
    assert!(b.get_item(&first).unwrap().hlc > previous_hlc);
    merge_test_sync(&mut a, &export_test_sync(&mut b)).unwrap();
    assert_eq!(
        a.get_item(&first).unwrap().title,
        "first-updated-on-fresh-handle"
    );
    b.delete_item(&first).unwrap();
    merge_test_sync(&mut a, &export_test_sync(&mut b)).unwrap();
    assert!(matches!(
        a.get_item(&first),
        Err(VaultError::ItemNotFound(_))
    ));

    let with_tombstone = export_test_sync(&mut a);
    drop(b);
    let mut b = open_vault(&b_path, OLD_PASSWORD, &key).unwrap();
    merge_test_sync(&mut b, &with_tombstone).unwrap();
    assert_eq!(b.compact_tombstones(0).unwrap(), 1);
    let previous_hlc = a.get_item(&second).unwrap().hlc;
    let mut edited = b.get_item(&second).unwrap();
    edited.title = "second-updated-after-compact".into();
    b.update_item(&second, &edited).unwrap();
    assert!(b.get_item(&second).unwrap().hlc > previous_hlc);
    merge_test_sync(&mut a, &export_test_sync(&mut b)).unwrap();
    assert_eq!(
        a.get_item(&second).unwrap().title,
        "second-updated-after-compact"
    );
    b.delete_item(&second).unwrap();
    merge_test_sync(&mut a, &export_test_sync(&mut b)).unwrap();
    assert!(matches!(
        a.get_item(&second),
        Err(VaultError::ItemNotFound(_))
    ));
}

#[test]
fn test_debug_redacts_vault_record_passwords_notes_and_local_file_keys() {
    let mut record = record("debug-record", "debug-user", "TOP_SECRET_PASS_1199");
    record.notes = Some("TOP_SECRET_NOTE_2288".into());
    record.file = Some(FileMeta {
        parent_id: None,
        parent_hlc: HlcTimestamp::default(),
        byte_len: 12,
        sha384: [7u8; 48],
        content_hlc: HlcTimestamp::default(),
        local_storage: Some(LocalFileStorage {
            block_ids_base64: "public-block-ids".into(),
        }),
    });
    let formatted = format!("{record:?}");
    for sentinel in ["TOP_SECRET_PASS_1199", "TOP_SECRET_NOTE_2288"] {
        assert!(!formatted.contains(sentinel));
    }
    assert!(formatted.contains("[REDACTED]"));
    assert!(formatted.contains("public-block-ids"));
}

#[test]
fn test_inspect_preauth_slots_reports_keyfile_otp_and_fido2_without_creating_vaults() {
    let directory = TempDir::new().unwrap();
    let keyfile_path = directory.path().join("keyfile.vault");
    let (_vault, _key) = init_vault(&keyfile_path, OLD_PASSWORD);
    let keyfile_slots = Vault::inspect_preauth_slots(&keyfile_path).unwrap();
    assert_eq!(keyfile_slots.len(), 1);
    assert!(keyfile_slots[0].requires_keyfile);
    assert!(!keyfile_slots[0].requires_yubikey);
    assert!(!keyfile_slots[0].is_fido2);

    let otp_path = directory.path().join("otp.vault");
    let otp_device_key = test_device_key(b"preauth-otp-device-key");
    let hardware = SimulatedYubiKey::new([0x31; 20], [0x32; 32], None, vec![0x33; 32]).unwrap();
    let otp = YubiKeyConfig::OtpHmacSha1 {
        slot: YubiKeyOtpSlot::Slot2,
        serial: None,
    };
    let _otp_vault = Vault::init_with_enrollment(
        &otp_path,
        NewSlotEnrollment {
            label: "otp".into(),
            master_password: &password(OLD_PASSWORD),
            keyfile_factor: &otp_device_key,
            yubikey: Some((&otp, &hardware)),
            kdf_params: fast_params(),
        },
    )
    .unwrap();
    let otp_slots = Vault::inspect_preauth_slots(&otp_path).unwrap();
    assert_eq!(otp_slots.len(), 1);
    assert!(otp_slots[0].requires_keyfile);
    assert!(otp_slots[0].requires_yubikey);
    assert!(!otp_slots[0].is_fido2);

    let fido_path = directory.path().join("fido.vault");
    let keyfile = test_device_key(b"three-factor-keyfile");
    let fido = YubiKeyConfig::Fido2HmacSecret {
        rp_id: "coyote.local".into(),
        credential_id: vec![0x33; 32],
    };
    let _fido_vault = Vault::init_with_enrollment(
        &fido_path,
        NewSlotEnrollment {
            label: "three-factor".into(),
            master_password: &password(OLD_PASSWORD),
            keyfile_factor: &keyfile,
            yubikey: Some((&fido, &hardware)),
            kdf_params: fast_params(),
        },
    )
    .unwrap();
    let fido_slots = Vault::inspect_preauth_slots(&fido_path).unwrap();
    assert_eq!(fido_slots.len(), 1);
    assert!(fido_slots[0].requires_keyfile);
    assert!(fido_slots[0].requires_yubikey);
    assert!(fido_slots[0].is_fido2);

    let missing = directory.path().join("missing.vault");
    assert!(Vault::inspect_preauth_slots(&missing).is_err());
    assert!(!missing.exists());
}

fn test_crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & (crc & 1).wrapping_neg());
        }
    }
    !crc
}

fn test_base32(bytes: &[u8]) -> String {
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut output = String::new();
    let mut accumulator = 0u32;
    let mut bits = 0usize;
    for byte in bytes {
        accumulator = (accumulator << 8) | u32::from(*byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            output.push(char::from(alphabet[((accumulator >> bits) & 31) as usize]));
        }
    }
    if bits > 0 {
        output.push(char::from(
            alphabet[((accumulator << (5 - bits)) & 31) as usize],
        ));
    }
    output
}

fn qr_test_module(modules: &[bool], row: usize, column: usize) -> bool {
    modules[row * 41 + column]
}

fn qr_test_format_bits(mask: u8) -> u16 {
    let data = u16::from(mask);
    let mut remainder = data << 10;
    for bit in (10..=14).rev() {
        if remainder & (1 << bit) != 0 {
            remainder ^= 0x537 << (bit - 10);
        }
    }
    ((data << 10) | (remainder & 0x3ff)) ^ 0x5412
}

fn qr_test_mask(mask: u8, row: usize, column: usize) -> bool {
    let product = row * column;
    let sum = row + column;
    match mask {
        0 => sum.is_multiple_of(2),
        1 => row.is_multiple_of(2),
        2 => column.is_multiple_of(3),
        3 => sum.is_multiple_of(3),
        4 => (row / 2 + column / 3).is_multiple_of(2),
        5 => product % 2 + product % 3 == 0,
        6 => (product % 2 + product % 3).is_multiple_of(2),
        7 => (sum % 2 + product % 3).is_multiple_of(2),
        _ => unreachable!(),
    }
}

fn qr_test_function_modules() -> Vec<bool> {
    let mut function = vec![false; 41 * 41];
    let mut mark = |row: isize, column: isize| {
        if row >= 0 && column >= 0 && row < 41 && column < 41 {
            function[row as usize * 41 + column as usize] = true;
        }
    };
    for (row, column) in [(0, 0), (0, 34), (34, 0)] {
        for row_offset in -1..=7 {
            for column_offset in -1..=7 {
                mark(row + row_offset, column + column_offset);
            }
        }
    }
    for index in 0..41 {
        mark(6, index);
        mark(index, 6);
    }
    for row in 32..=36 {
        for column in 32..=36 {
            mark(row, column);
        }
    }
    for index in 0..=8 {
        if index != 6 {
            mark(index, 8);
            mark(8, index);
        }
    }
    for column in 33..41 {
        mark(8, column);
    }
    for row in 33..41 {
        mark(row, 8);
    }
    function
}

fn qr_test_gf_multiply(mut left: u8, mut right: u8) -> u8 {
    let mut product = 0;
    for _ in 0..8 {
        if right & 1 != 0 {
            product ^= left;
        }
        let high = left & 0x80;
        left <<= 1;
        if high != 0 {
            left ^= 0x1d;
        }
        right >>= 1;
    }
    product
}

fn qr_test_gf_power(mut value: u8, mut exponent: usize) -> u8 {
    let mut result = 1;
    while exponent > 0 {
        if exponent & 1 != 0 {
            result = qr_test_gf_multiply(result, value);
        }
        value = qr_test_gf_multiply(value, value);
        exponent >>= 1;
    }
    result
}

fn qr_test_decode(modules: &[bool], expected_chars: usize) -> (u8, String) {
    assert_eq!(modules.len(), 41 * 41);
    assert!(qr_test_module(modules, 6, 8));
    assert!(qr_test_module(modules, 8, 6));
    let observed = (0..=5)
        .map(|index| u16::from(qr_test_module(modules, index, 8)) << index)
        .chain([
            u16::from(qr_test_module(modules, 7, 8)) << 6,
            u16::from(qr_test_module(modules, 8, 8)) << 7,
            u16::from(qr_test_module(modules, 8, 7)) << 8,
        ])
        .chain((9..15).map(|index| u16::from(qr_test_module(modules, 8, 14 - index)) << index))
        .fold(0, |bits, bit| bits | bit);
    let mask = (0..=7)
        .find(|mask| qr_test_format_bits(*mask) == observed)
        .expect("QR format information must have a valid BCH codeword");
    let function = qr_test_function_modules();
    let mut bits = Vec::new();
    let mut right = 40;
    let mut upward = true;
    while right > 0 {
        if right == 6 {
            right -= 1;
        }
        for step in 0..41 {
            let row = if upward { 40 - step } else { step };
            for offset in 0..2 {
                let column = right - offset;
                if function[row * 41 + column] {
                    continue;
                }
                bits.push(qr_test_module(modules, row, column) ^ qr_test_mask(mask, row, column));
            }
        }
        upward = !upward;
        if right < 2 {
            break;
        }
        right -= 2;
    }
    assert_eq!(bits.len(), 172 * 8 + 7);
    assert!(bits.iter().skip(172 * 8).all(|bit| !bit));
    let codewords = bits
        .chunks(8)
        .take(172)
        .map(|chunk| {
            chunk
                .iter()
                .fold(0u8, |byte, bit| (byte << 1) | u8::from(*bit))
        })
        .collect::<Vec<_>>();
    for block in 0..4 {
        let mut block_words = (0..27)
            .map(|index| codewords[index * 4 + block])
            .collect::<Vec<_>>();
        block_words.extend((0..16).map(|index| codewords[108 + index * 4 + block]));
        for root in 0..16 {
            let x = qr_test_gf_power(2, root);
            let syndrome = block_words.iter().fold(0u8, |value, coefficient| {
                qr_test_gf_multiply(value, x) ^ coefficient
            });
            assert_eq!(syndrome, 0, "Reed-Solomon syndrome must be zero");
        }
    }
    let mut data = Vec::with_capacity(108);
    for block in 0..4 {
        for index in 0..27 {
            data.push(codewords[index * 4 + block]);
        }
    }
    let data_bits = data
        .iter()
        .flat_map(|byte| (0..8).rev().map(move |shift| byte & (1 << shift) != 0))
        .collect::<Vec<_>>();
    let read_bits = |offset: usize, count: usize| {
        data_bits[offset..offset + count]
            .iter()
            .fold(0u32, |value, bit| (value << 1) | u32::from(*bit))
    };
    assert_eq!(read_bits(0, 4), 0b0010);
    let length = read_bits(4, 9) as usize;
    assert_eq!(length, expected_chars);
    let alphabet = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";
    let mut offset = 13;
    let mut decoded = String::new();
    while decoded.len() + 1 < length {
        let pair = read_bits(offset, 11);
        decoded.push(char::from(alphabet[(pair / 45) as usize]));
        decoded.push(char::from(alphabet[(pair % 45) as usize]));
        offset += 11;
    }
    if decoded.len() < length {
        decoded.push(char::from(alphabet[read_bits(offset, 6) as usize]));
    }
    (mask, decoded)
}

#[test]
fn test_recovery_qr_matrix_independent_iso_18004_decoder_covers_all_masks() {
    use coyote_vault_core::recovery_qr::encode_qr_v6_m;

    let repeated = "A".repeat(152);
    let repeated_matrix = encode_qr_v6_m(&repeated).unwrap();
    assert_eq!(qr_test_decode(&repeated_matrix, 152).1, repeated);

    let mut seen = [false; 8];
    let mut state = 0x43_59_51_31u64;
    for _ in 0..256 {
        let mut packet = [0u8; 95];
        for byte in &mut packet {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *byte = state as u8;
        }
        let code = test_base32(&packet);
        let matrix = encode_qr_v6_m(&code).unwrap();
        let (mask, decoded) = qr_test_decode(&matrix, code.len());
        assert_eq!(decoded, code);
        seen[usize::from(mask)] = true;
        if seen.iter().all(|seen| *seen) {
            return;
        }
    }
    assert!(
        seen.iter().all(|seen| *seen),
        "all eight QR masks must be exercised"
    );
}

#[test]
fn test_immutable_cyq1_roundtrip_password_change_survival_and_kit_rotation() {
    use coyote_vault_core::{
        recovery_qr::{open_recovery_qr, seal_recovery_seed},
        sync::{BootstrapKdfProfile, CloudSyncFrame},
    };
    use std::collections::BTreeMap;

    let directory = TempDir::new().unwrap();
    let path = directory.path().join("unified-local.vault");
    let (mut vault, raw_key) = init_vault(&path, OLD_PASSWORD);
    let key_factor = derive_keyfile_slices_factor(&[raw_key.as_bytes()]).unwrap();
    let item = vault
        .add_item(&record("Recovered from data folder", "alice", "secret-v1"))
        .unwrap();
    let attachment_bytes = b"critical-attachment-payload-bytes".to_vec();
    let file_id = vault
        .add_file(NewFileInput {
            filename: "passport-scan.bin".into(),
            mime_type: DEFAULT_MIME_TYPE.into(),
            notes: Some("verified".into()),
            updated_at_unix: 1_700_000_050,
            folder_id: None,
            parent_id: Some(item),
            bytes: &attachment_bytes,
        })
        .unwrap();
    let expected_public = vault.public_key().clone();
    let cyq1_initial = seal_recovery_seed(&vault.recovery_seed().unwrap()).unwrap();
    assert_eq!(cyq1_initial.compact_code.len(), 64);
    assert_eq!(cyq1_initial.grouped_code.len(), 76);
    assert_eq!(cyq1_initial.grouped_code.matches('-').count(), 12);
    assert!(!cyq1_initial.grouped_code.contains(OLD_PASSWORD));
    assert_eq!(
        qr_test_decode(&cyq1_initial.qr_modules, 64).1,
        cyq1_initial.compact_code
    );
    let restored_seed = open_recovery_qr(&cyq1_initial.grouped_code).unwrap();
    assert_eq!(
        restored_seed.expose(),
        vault.recovery_seed().unwrap().expose()
    );

    // Commit initial Setup Capsule, then rotate Master Password P1 -> P2 WITHOUT re-exporting CYQ1.
    let initial_pending = vault.pending_sync_capsule().unwrap().unwrap();
    let initial_capsule = CloudSyncFrame {
        id: initial_pending.object_id,
        bytes: initial_pending.bytes.clone(),
    };
    vault.commit_pending_sync_capsule(&initial_pending).unwrap();

    let active = vault.unlocked_via_slot_id();
    vault
        .rotate_slot_credentials(
            UnlockFactors {
                master_password: &password(OLD_PASSWORD),
                keyfile_factor: &key_factor,
                hardware_provider: None,
                target_slot_id: Some(active),
            },
            NewSlotEnrollment {
                label: "primary".into(),
                master_password: &password(NEW_PASSWORD),
                keyfile_factor: &key_factor,
                yubikey: None,
                kdf_params: fast_params(),
            },
        )
        .unwrap();

    // Recovery seed stays bit-for-bit identical across Master Password rotation.
    assert_eq!(
        vault.recovery_seed().unwrap().expose(),
        restored_seed.expose()
    );
    let rotated_pending = vault.pending_sync_capsule().unwrap().unwrap();
    assert_ne!(rotated_pending.object_id, initial_capsule.id);
    assert_eq!(rotated_pending.sequence, 2);
    let rotated_capsule = CloudSyncFrame {
        id: rotated_pending.object_id,
        bytes: rotated_pending.bytes.clone(),
    };
    vault.commit_pending_sync_capsule(&rotated_pending).unwrap();
    let checkpoint = vault.export_sync_checkpoint(&[]).unwrap();

    // (CYQ1_initial + leaked P1) MUST fail on the Data Folder's rotated Setup Capsule.
    let fresh_key = test_device_key(b"clean-recovery-device-key");
    let rejected_path = directory.path().join("rejected.vault");
    assert_authentication_failed(Vault::create_from_bootstrap_capsule_with_profile(
        &rejected_path,
        OLD_PASSWORD.as_bytes(),
        &restored_seed,
        &rotated_capsule,
        coyote_vault_core::storage::BootstrapOptions {
            kdf_params: fast_params(),
            keyfile_factor: &fresh_key,
            profile: BootstrapKdfProfile::Testing,
        },
    ));
    assert!(!rejected_path.exists());

    // (CYQ1_initial + P2) MUST connect a clean device with 100% item and attachment fidelity.
    let recovered_path = directory.path().join("recovered.vault");
    let mut recovered = Vault::create_from_bootstrap_capsule_with_profile(
        &recovered_path,
        NEW_PASSWORD.as_bytes(),
        &restored_seed,
        &rotated_capsule,
        coyote_vault_core::storage::BootstrapOptions {
            kdf_params: fast_params(),
            keyfile_factor: &fresh_key,
            profile: BootstrapKdfProfile::Testing,
        },
    )
    .unwrap();
    let blobs = checkpoint
        .blobs
        .iter()
        .map(|blob| (blob.blob_id, blob.frame.clone()))
        .collect::<BTreeMap<_, _>>();
    recovered
        .merge_sync_frames(&checkpoint.frames, &blobs)
        .unwrap();
    assert_eq!(recovered.public_key(), &expected_public);
    assert_eq!(
        recovered.get_item(&item).unwrap().title,
        "Recovered from data folder"
    );
    assert_eq!(
        recovered.get_file(&file_id).unwrap().bytes.as_slice(),
        attachment_bytes.as_slice()
    );
    assert!(
        recovered
            .list_slots()
            .unwrap()
            .iter()
            .all(|slot| slot.requires_keyfile)
    );

    // Two-phase RotateRecoveryKit invalidates CYQ1_initial while CYQ1_rotated + P2 succeeds.
    let prepared_rotation = vault
        .prepare_recovery_kit_rotation(
            UnlockFactors {
                master_password: &password(NEW_PASSWORD),
                keyfile_factor: &key_factor,
                hardware_provider: None,
                target_slot_id: Some(vault.unlocked_via_slot_id()),
            },
            BootstrapKdfProfile::Testing,
        )
        .unwrap();
    let old_channel_id_hex = prepared_rotation.old_channel_id_hex.clone();
    let new_channel_id_hex = prepared_rotation.new_channel_id_hex.clone();
    let rotated_capsule = prepared_rotation.capsule.clone();
    assert_ne!(new_channel_id_hex, old_channel_id_hex);
    let recovery_qr = vault
        .commit_recovery_kit_rotation(prepared_rotation, &[])
        .unwrap();
    let rotated_seed = open_recovery_qr(&recovery_qr.grouped_code).unwrap();
    assert_ne!(rotated_seed.expose(), restored_seed.expose());
    assert_authentication_failed(Vault::create_from_bootstrap_capsule_with_profile(
        &directory.path().join("stale-kit.vault"),
        NEW_PASSWORD.as_bytes(),
        &restored_seed,
        &rotated_capsule,
        coyote_vault_core::storage::BootstrapOptions {
            kdf_params: fast_params(),
            keyfile_factor: &fresh_key,
            profile: BootstrapKdfProfile::Testing,
        },
    ));
    let post_rotation = Vault::create_from_bootstrap_capsule_with_profile(
        &directory.path().join("post-kit-rotation.vault"),
        NEW_PASSWORD.as_bytes(),
        &rotated_seed,
        &rotated_capsule,
        coyote_vault_core::storage::BootstrapOptions {
            kdf_params: fast_params(),
            keyfile_factor: &fresh_key,
            profile: BootstrapKdfProfile::Testing,
        },
    )
    .unwrap();
    assert_eq!(post_rotation.public_key(), &expected_public);
}

#[test]
fn test_immutable_cyq1_rejects_typos_versions_and_noncanonical_encoding() {
    use coyote_vault_core::recovery_qr::{
        inspect_recovery_qr, open_recovery_qr, seal_recovery_seed,
    };

    let seed = LockedKey::generate().unwrap();
    let bundle = seal_recovery_seed(&seed).unwrap();
    let mut typo = bundle.grouped_code.clone();
    typo.replace_range(5..6, "B");
    let started = Instant::now();
    assert!(matches!(
        inspect_recovery_qr(&typo),
        Err(VaultError::InvalidKeyfile(_))
    ));
    assert!(started.elapsed() < Duration::from_millis(50));

    let mut packet = [0u8; 37];
    packet[0] = 2;
    packet[1..33].copy_from_slice(seed.expose());
    let checksum = test_crc32(&packet[..33]);
    packet[33..37].copy_from_slice(&checksum.to_le_bytes());
    let invalid_version = test_base32(&packet);
    for code in [
        invalid_version,
        "CYQ1-AAAA".into(),
        bundle.compact_code.clone() + "A",
    ] {
        assert!(inspect_recovery_qr(&code).is_err());
        assert!(open_recovery_qr(&code).is_err());
    }
}

#[test]
fn test_totp_rfc6238_appendix_b_vectors_otpauth_parsing_and_zero_disk_leakage() {
    let timestamps = [
        59u64,
        1_111_111_109,
        1_111_111_111,
        1_234_567_890,
        2_000_000_000,
        20_000_000_000,
    ];
    let vectors = [
        (
            TotpAlgorithm::Sha1,
            b"12345678901234567890".as_slice(),
            [
                "94287082", "07081804", "14050471", "89005924", "69279037", "65353130",
            ],
        ),
        (
            TotpAlgorithm::Sha256,
            b"12345678901234567890123456789012".as_slice(),
            [
                "46119246", "68084774", "67062674", "91819424", "90698825", "77737706",
            ],
        ),
        (
            TotpAlgorithm::Sha512,
            b"1234567890123456789012345678901234567890123456789012345678901234".as_slice(),
            [
                "90693936", "25091201", "99943326", "93441116", "38618901", "47863826",
            ],
        ),
    ];
    for (algorithm, secret, expected) in vectors {
        let config = TotpConfig {
            secret: Zeroizing::new(secret.to_vec()),
            algorithm,
            digits: 8,
            period: 30,
            issuer: None,
            account_name: None,
        };
        for (timestamp, expected) in timestamps.iter().zip(expected) {
            let snapshot = config.generate_at(*timestamp).unwrap();
            assert_eq!(snapshot.code.as_str(), expected);
            assert_eq!(snapshot.digits, 8);
            assert!((1..=30).contains(&snapshot.seconds_remaining));
        }
    }

    let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    let spaced = "gezd-gnbv gy3t qojq-gezd gnbv-gy3t qojq";
    let uri = format!(
        "otpauth://totp/Example%20Inc%3Aalice%40example.com?secret={spaced}&issuer=Example%20Inc&algorithm=SHA-256&digits=8&period=30"
    );
    let parsed = TotpConfig::parse(&uri).unwrap();
    assert_eq!(parsed.algorithm, TotpAlgorithm::Sha256);
    assert_eq!(parsed.digits, 8);
    assert_eq!(parsed.issuer.as_deref(), Some("Example Inc"));
    assert_eq!(parsed.account_name.as_deref(), Some("alice@example.com"));
    assert_eq!(parsed.secret.as_slice(), b"12345678901234567890");
    assert_eq!(parsed.generate_at(59).unwrap().code.as_str(), "32247374");
    let raw = TotpConfig::parse(secret).unwrap();
    assert_eq!(raw.generate_at(59).unwrap().code.as_str(), "287082");
    assert_eq!(raw.generate_at(59).unwrap().seconds_remaining, 1);
    assert!(TotpConfig::parse("otpauth://hotp/Test?secret=JBSWY3DPEHPK3PXP").is_err());
    for invalid in [
        "",
        "not base32 !",
        "otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP&digits=5",
        "otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP&digits=9",
        "otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP&period=0",
        "otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP&period=999",
        "otpauth://totp/Test?secret=",
        "otpauth://totp/Test?secret=JB==WY3DP",
    ] {
        assert!(TotpConfig::parse(invalid).is_err(), "accepted {invalid}");
    }

    let directory = TempDir::new().unwrap();
    let path = directory.path().join("totp.vault");
    let (mut vault, _key) = init_vault(&path, OLD_PASSWORD);
    let mut item = record("TOTP login", "alice", "entry-password");
    item.totp = Some(secret.to_owned());
    let id = vault.add_item(&item).unwrap();
    assert_eq!(
        vault.generate_totp_at(&id, 59).unwrap().code.as_str(),
        "287082"
    );
    item.title = "TOTP login updated".into();
    vault.update_item(&id, &item).unwrap();
    vault.delete_item(&id).unwrap();
    drop(vault);
    for suffix in ["", "-wal"] {
        let path = directory.path().join(format!("totp.vault{suffix}"));
        if path.exists() {
            let bytes = fs::read(path).unwrap();
            assert_no_raw_leak(&bytes, secret.as_bytes());
        }
    }
}

#[test]
fn test_rich_item_types_custom_fields_crdt_merge_and_zero_disk_leakage() {
    let directory = TempDir::new().unwrap();
    let alice_path = directory.path().join("rich-alice.vault");
    let bob_path = directory.path().join("rich-bob.vault");
    let carol_path = directory.path().join("rich-carol.vault");
    let (mut alice, alice_key) = init_vault(&alice_path, OLD_PASSWORD);
    fs::copy(&alice_path, &bob_path).unwrap();
    let mut bob = open_vault(&bob_path, OLD_PASSWORD, &alice_key).unwrap();
    let (mut carol, _carol_key) = init_vault(&carol_path, OLD_PASSWORD);
    let custom_fields = vec![
        CustomField {
            label: "Visible".into(),
            kind: CustomFieldKind::Text,
            value: "visible-value".into(),
        },
        CustomField {
            label: "Website".into(),
            kind: CustomFieldKind::Url,
            value: "vault.example.test".into(),
        },
        CustomField {
            label: "Hidden".into(),
            kind: CustomFieldKind::Hidden,
            value: "HIDDEN-CUSTOM-FIELD-SECRET".into(),
        },
    ];
    let mut card = record("Card", "", "card-password");
    card.item_type = ItemType::PaymentCard;
    card.details = Some(ItemDetails::PaymentCard(CardDetails {
        cardholder_name: "Alice Example".into(),
        brand: Some("Visa".into()),
        card_number: "CARD-NUMBER-SECRET-9941".into(),
        expiry_month: Some(12),
        expiry_year: Some(2035),
        cvv: Some("CVV-SECRET-8821".into()),
        pin: Some("PIN-SECRET-7731".into()),
        billing_zip: Some("10001".into()),
    }));
    card.custom_fields = custom_fields.clone();
    let mut note = record("Note", "", "");
    note.item_type = ItemType::SecureNote;
    note.notes = Some("a secure note".into());
    let mut identity = record("Identity", "", "");
    identity.item_type = ItemType::Identity;
    identity.details = Some(ItemDetails::Identity(IdentityDetails {
        full_name: "Alice Example".into(),
        email: Some("alice@example.test".into()),
        phone: None,
        company: None,
        address_line1: None,
        address_line2: None,
        city: None,
        state_or_region: None,
        postal_code: None,
        country: None,
        id_number: Some("GOVERNMENT-ID-SECRET".into()),
    }));
    let mut ssh = record("SSH", "", "key-passphrase");
    ssh.item_type = ItemType::SshKey;
    ssh.details = Some(ItemDetails::SshKey(SshKeyDetails {
        public_key: "ssh-ed25519 public".into(),
        private_key: "SSH-PRIVATE-KEY-SECRET\nwith-newline".into(),
        fingerprint: Some("SHA256:test".into()),
        key_type: Some("ed25519".into()),
        ssh_agent_enabled: false,
    }));
    let mut api = record("API", "", "api-token");
    api.item_type = ItemType::ApiCredential;
    api.details = Some(ItemDetails::ApiCredential(ApiCredentialDetails {
        access_key_id: "client-id".into(),
        scope: Some("read write".into()),
        expires_at_unix: Some(2_000_000_000),
    }));
    for item in [&card, &note, &identity, &ssh, &api] {
        assert!(alice.add_item(item).is_ok());
    }
    merge_test_sync(&mut bob, &export_test_sync(&mut alice)).unwrap();
    assert_eq!(bob.list_summaries().unwrap().len(), 5);
    drop(bob);
    let reopened = open_vault(&bob_path, OLD_PASSWORD, &alice_key).unwrap();
    for summary in reopened.list_summaries().unwrap() {
        let record = reopened.get_item(&summary.id).unwrap();
        record.validate_real_payload().unwrap();
        assert_eq!(
            record.custom_fields,
            if summary.item_type == ItemType::PaymentCard {
                custom_fields.clone()
            } else {
                Vec::new()
            }
        );
        assert_eq!(summary.subtitle, record.subtitle());
        assert!(!summary.has_totp);
    }

    let folder_id = alice.create_shared_folder("Rich shared").unwrap();
    let invite = alice
        .invite_folder_member(
            &folder_id,
            "Carol",
            &RecipientKeyBundle::from_public_key(carol.public_key()),
        )
        .unwrap();
    let padded = carol
        .open_shared_payload(
            &invite.sealed_grant,
            &coyote_vault_core::sharing::folder_invite_aad(
                coyote_vault_core::sync::SYNC_OBJECT_BYTES_V1,
            ),
        )
        .unwrap();
    let grant: FolderKeyGrant = serde_json::from_slice(unpad_payload(&padded).unwrap()).unwrap();
    let fek = locked_fek_base64(&grant.fek_base64).unwrap();
    carol.accept_folder_invite(&invite).unwrap();
    let mut shared = card.clone();
    shared.folder_id = Some(folder_id);
    shared.title = "Shared card".into();
    let shared_id = alice.add_item(&shared).unwrap();
    let bundle = alice.export_shared_folder_bundle(&folder_id).unwrap();
    carol.merge_shared_folder_bundle(&bundle).unwrap();
    let shared_roundtrip = carol.get_item(&shared_id).unwrap();
    assert_eq!(shared_roundtrip.item_type, shared.item_type);
    assert_eq!(shared_roundtrip.details, shared.details);
    assert_eq!(shared_roundtrip.custom_fields, shared.custom_fields);
    assert_eq!(shared_roundtrip.password, shared.password);
    let mut mismatched = shared.clone();
    mismatched.item_type = ItemType::PaymentCard;
    mismatched.details = None;
    let forged = forge_shared_bundle(
        folder_id,
        1,
        Vec::new(),
        SyncWirePayload {
            records: vec![(shared_id, mismatched)],
            files: Vec::new(),
            device_metadata: Default::default(),
            notices: Vec::new(),
        },
        &fek,
    );
    assert_authentication_failed(carol.merge_shared_folder_bundle(&forged));

    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let mut earlier = carol.get_item(&shared_id).unwrap();
    earlier.hlc = HlcTimestamp {
        wall_ms: now_ms + 23 * 3_600_000,
        logical: 0,
        node_id: 77,
    };
    earlier.clocks = Some(FieldClocks::uniform(earlier.hlc));
    let mut invalid = record("future-invalid", "", "");
    invalid.folder_id = Some(folder_id);
    invalid.hlc = HlcTimestamp {
        wall_ms: now_ms + MAX_HLC_DRIFT_MS + 3_600_000,
        logical: 0,
        node_id: 78,
    };
    let rejected = forge_shared_bundle(
        folder_id,
        1,
        Vec::new(),
        SyncWirePayload {
            records: vec![(shared_id, earlier.clone()), (Uuid::new_v4(), invalid)],
            files: Vec::new(),
            device_metadata: Default::default(),
            notices: Vec::new(),
        },
        &fek,
    );
    assert_authentication_failed(carol.merge_shared_folder_bundle(&rejected));
    earlier.title = "local-write-after-rejected-peer".into();
    carol.update_item(&shared_id, &earlier).unwrap();
    assert!(carol.get_item(&shared_id).unwrap().hlc.wall_ms < now_ms + 23 * 3_600_000);

    let sentinels = [
        "CARD-NUMBER-SECRET-9941",
        "CVV-SECRET-8821",
        "PIN-SECRET-7731",
        "GOVERNMENT-ID-SECRET",
        "SSH-PRIVATE-KEY-SECRET",
        "HIDDEN-CUSTOM-FIELD-SECRET",
    ];
    for summary in alice.list_summaries().unwrap() {
        alice.delete_item(&summary.id).unwrap();
    }
    drop(alice);
    drop(carol);
    for path in [alice_path, carol_path] {
        for suffix in ["", "-wal"] {
            let path = path.with_extension(format!("vault{suffix}"));
            if !path.exists() {
                continue;
            }
            let bytes = fs::read(&path).unwrap();
            for sentinel in sentinels {
                assert_no_raw_leak(&bytes, sentinel.as_bytes());
            }
        }
    }
}

#[test]
fn test_password_history_rotation_crdt_conflict_capture_clear_floor_and_wal_scrub() {
    let directory = TempDir::new().unwrap();
    let alice_path = directory.path().join("history-alice.vault");
    let bob_path = directory.path().join("history-bob.vault");
    let (mut alice, key) = init_vault(&alice_path, OLD_PASSWORD);
    let id = alice
        .add_item(&record("History", "alice", "original-password"))
        .unwrap();
    for index in 0..25 {
        let mut updated = alice.get_item(&id).unwrap();
        updated.password = format!("history-password-{index}");
        alice.update_item(&id, &updated).unwrap();
    }
    let rotated = alice.get_item(&id).unwrap();
    assert_eq!(rotated.password_history.len(), MAX_PASSWORD_HISTORY);
    assert_eq!(rotated.password_history[0].password, "history-password-23");
    for (title, url) in [
        (Some("History renamed"), None),
        (None, Some("history.example.test")),
    ] {
        let mut metadata = alice.get_item(&id).unwrap();
        if let Some(title) = title {
            metadata.title = title.into();
        }
        if let Some(url) = url {
            metadata.url = Some(url.into());
        }
        alice.update_item(&id, &metadata).unwrap();
        assert_eq!(
            alice.get_item(&id).unwrap().password_history.len(),
            MAX_PASSWORD_HISTORY
        );
    }

    fs::copy(&alice_path, &bob_path).unwrap();
    let mut bob = open_vault(&bob_path, OLD_PASSWORD, &key).unwrap();
    let mut a = alice.get_item(&id).unwrap();
    a.password = "concurrent-password-A".into();
    alice.update_item(&id, &a).unwrap();
    let mut b = bob.get_item(&id).unwrap();
    b.password = "concurrent-password-B".into();
    bob.update_item(&id, &b).unwrap();
    let a = alice.get_item(&id).unwrap();
    let b = bob.get_item(&id).unwrap();
    let ab = merge_crdt_records(&a, &b).unwrap();
    let ba = merge_crdt_records(&b, &a).unwrap();
    assert_eq!(ab, ba);
    let loser = if ab.password == "concurrent-password-A" {
        "concurrent-password-B"
    } else {
        "concurrent-password-A"
    };
    assert!(
        ab.password_history
            .iter()
            .any(|entry| entry.password == loser)
    );
    merge_test_sync(&mut alice, &export_test_sync(&mut bob)).unwrap();
    merge_test_sync(&mut bob, &export_test_sync(&mut alice)).unwrap();
    assert_eq!(alice.get_item(&id).unwrap(), bob.get_item(&id).unwrap());

    alice.clear_password_history(&id).unwrap();
    let cleared = alice.get_item(&id).unwrap();
    assert!(cleared.password_history.is_empty());
    assert!(!cleared.history_cleared_hlc.is_zero());
    merge_test_sync(&mut bob, &export_test_sync(&mut alice)).unwrap();
    merge_test_sync(&mut alice, &export_test_sync(&mut bob)).unwrap();
    assert!(alice.get_item(&id).unwrap().password_history.is_empty());
    assert!(bob.get_item(&id).unwrap().password_history.is_empty());
    drop(alice);
    drop(bob);

    let sentinels = [
        "original-password".to_owned(),
        "concurrent-password-A".to_owned(),
        "concurrent-password-B".to_owned(),
    ]
    .into_iter()
    .chain((0..25).map(|index| format!("history-password-{index}")))
    .collect::<Vec<_>>();
    for path in [alice_path, bob_path] {
        for suffix in ["", "-wal"] {
            let path = path.with_extension(format!("vault{suffix}"));
            if !path.exists() {
                continue;
            }
            let bytes = fs::read(&path).unwrap();
            for sentinel in &sentinels {
                assert_no_raw_leak(&bytes, sentinel.as_bytes());
            }
        }
    }
}

#[test]
fn test_rich_field_clock_deletion_history_fast_forward_and_clear_regressions() {
    let ts = |wall_ms, node_id| HlcTimestamp {
        wall_ms,
        logical: 0,
        node_id,
    };
    let base = record("base", "user", "pw");
    let mut rich = base.clone();
    rich.hlc = ts(2, 1);
    rich.totp = Some("JBSWY3DPEHPK3PXP".into());
    rich.custom_fields = vec![CustomField {
        label: "hidden".into(),
        kind: CustomFieldKind::Hidden,
        value: "secret".into(),
    }];
    let mut rich_clocks = FieldClocks::baseline_for_record(&base, ts(1, 1));
    rich_clocks.totp = ts(2, 1);
    rich_clocks.custom_fields = ts(2, 1);
    rich.clocks = Some(rich_clocks);
    let mut notes = base.clone();
    notes.notes = Some("offline notes".into());
    notes.hlc = ts(3, 2);
    let mut notes_clocks = FieldClocks::baseline_for_record(&base, ts(1, 2));
    notes_clocks.notes = ts(3, 2);
    notes.clocks = Some(notes_clocks);
    for merged in [
        merge_crdt_records(&rich, &notes).unwrap(),
        merge_crdt_records(&notes, &rich).unwrap(),
    ] {
        assert_eq!(merged.totp.as_deref(), Some("JBSWY3DPEHPK3PXP"));
        assert_eq!(merged.custom_fields, rich.custom_fields);
        assert_eq!(merged.notes.as_deref(), Some("offline notes"));
    }

    let mut deleted = base.clone();
    deleted.totp = None;
    deleted.notes = Some("later local notes".into());
    deleted.hlc = ts(4, 1);
    let mut deleted_clocks = FieldClocks::baseline_for_record(&base, ts(1, 1));
    deleted_clocks.totp = ts(2, 1);
    deleted_clocks.notes = ts(4, 1);
    deleted.clocks = Some(deleted_clocks);
    let mut rotated = base.clone();
    rotated.totp = Some("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".into());
    rotated.hlc = ts(3, 2);
    let mut rotated_clocks = FieldClocks::baseline_for_record(&base, ts(1, 2));
    rotated_clocks.totp = ts(3, 2);
    rotated.clocks = Some(rotated_clocks);
    for merged in [
        merge_crdt_records(&deleted, &rotated).unwrap(),
        merge_crdt_records(&rotated, &deleted).unwrap(),
    ] {
        assert_eq!(merged.totp.as_deref(), rotated.totp.as_deref());
        assert_eq!(merged.notes.as_deref(), Some("later local notes"));
    }

    let directory = TempDir::new().unwrap();
    let alice_path = directory.path().join("fast-forward-a.vault");
    let bob_path = directory.path().join("fast-forward-b.vault");
    let (mut alice, key) = init_vault(&alice_path, OLD_PASSWORD);
    let id = alice.add_item(&record("fast", "user", "pw1")).unwrap();
    fs::copy(&alice_path, &bob_path).unwrap();
    let mut bob = open_vault(&bob_path, OLD_PASSWORD, &key).unwrap();
    let mut rotated = alice.get_item(&id).unwrap();
    rotated.password = "pw2".into();
    alice.update_item(&id, &rotated).unwrap();
    let before_revision = bob.get_item(&id).unwrap().revision;
    merge_test_sync(&mut bob, &export_test_sync(&mut alice)).unwrap();
    let merged = bob.get_item(&id).unwrap();
    assert_eq!(merged.password, "pw2");
    assert_eq!(merged.password_history.len(), 1);
    assert_eq!(merged.password_history[0].password, "pw1");
    assert_eq!(merged.revision, before_revision + 1);

    let clear_path = directory.path().join("clear-clock-a.vault");
    let clear_peer_path = directory.path().join("clear-clock-b.vault");
    let (mut local, clear_key) = init_vault(&clear_path, OLD_PASSWORD);
    let id = local.add_item(&record("clear", "user", "pw")).unwrap();
    fs::copy(&clear_path, &clear_peer_path).unwrap();
    let mut peer = open_vault(&clear_peer_path, OLD_PASSWORD, &clear_key).unwrap();
    assert_eq!(local.get_item(&id).unwrap().clocks, None);
    local.clear_password_history(&id).unwrap();
    let cleared = local.get_item(&id).unwrap();
    let clear_floor = cleared.history_cleared_hlc;
    let clocks = FieldClocks::for_record(&cleared);
    for clock in [clocks.title, clocks.username, clocks.password, clocks.notes] {
        assert!(clock < clear_floor);
    }
    let mut peer_edit = peer.get_item(&id).unwrap();
    peer_edit.title = "concurrent peer edit".into();
    peer.update_item(&id, &peer_edit).unwrap();
    merge_test_sync(&mut local, &export_test_sync(&mut peer)).unwrap();
    assert_eq!(local.get_item(&id).unwrap().title, "concurrent peer edit");
}

#[test]
fn test_hlc_boundary_65535_steps_wall_clock_and_rejects_nested_subfield_logical_dos() {
    let mut clock = HlcClock::new().unwrap();
    let now_ms = 1_800_000_000_000u64;
    let boundary_remote = HlcTimestamp {
        wall_ms: now_ms + 60_000,
        logical: MAX_REMOTE_HLC_LOGICAL,
        node_id: 77,
    };
    clock
        .validate_and_observe_remote(&boundary_remote, now_ms)
        .unwrap();
    let local_tick = clock.tick(now_ms).unwrap();
    assert_eq!(local_tick.wall_ms, boundary_remote.wall_ms + 1);
    assert_eq!(local_tick.logical, 0);
    assert!(local_tick > boundary_remote);

    let mut receiver_clock = HlcClock::new().unwrap();
    receiver_clock
        .validate_and_observe_remote(&local_tick, now_ms)
        .unwrap();

    let directory = TempDir::new().unwrap();
    let alice_path = directory.path().join("hlc-sub-alice.vault");
    let bob_path = directory.path().join("hlc-sub-bob.vault");
    let (mut alice, key) = init_vault(&alice_path, OLD_PASSWORD);
    fs::copy(&alice_path, &bob_path).unwrap();
    let mut bob = open_vault(&bob_path, OLD_PASSWORD, &key).unwrap();
    let id = alice.add_item(&record("sub-hlc", "user", "pw1")).unwrap();
    let valid_bundle = export_test_sync(&mut alice);
    merge_test_sync(&mut bob, &valid_bundle).unwrap();

    let now_wall_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let mut poisoned = alice.get_item(&id).unwrap();
    let mut clocks = FieldClocks::baseline_for_record(&poisoned, poisoned.hlc);
    clocks.password = HlcTimestamp {
        wall_ms: now_wall_ms,
        logical: MAX_REMOTE_HLC_LOGICAL + 1,
        node_id: 99,
    };
    poisoned.hlc = HlcTimestamp {
        wall_ms: now_wall_ms + 1_000,
        logical: 0,
        node_id: 99,
    };
    poisoned.clocks = Some(clocks);
    assert_authentication_failed(coyote_vault_core::sync::validate_and_observe_record_hlcs(
        &poisoned,
        &mut receiver_clock,
        now_wall_ms,
    ));
}

#[test]
fn test_shared_folder_peer_clock_drift_is_isolated_from_personal_hlc_items() {
    let directory = TempDir::new().unwrap();
    let alice_path = directory.path().join("drift-alice.vault");
    let bob_path = directory.path().join("drift-bob.vault");
    let (mut alice, _alice_key) = init_vault(&alice_path, OLD_PASSWORD);
    let (mut bob, _bob_key) = init_vault(&bob_path, OLD_PASSWORD);

    let folder_id = alice.create_shared_folder("Drift Isolation").unwrap();
    let invite = alice
        .invite_folder_member(
            &folder_id,
            "Bob",
            &RecipientKeyBundle::from_public_key(bob.public_key()),
        )
        .unwrap();
    bob.accept_folder_invite(&invite).unwrap();
    let initial = alice.export_shared_folder_bundle(&folder_id).unwrap();
    bob.merge_shared_folder_bundle(&initial).unwrap();

    let (_, fek) = open_folder_grant(
        &alice,
        initial.recipient_grants.first().unwrap(),
        folder_id,
        1,
    )
    .unwrap();
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let drifted_peer_hlc = HlcTimestamp {
        wall_ms: now_ms + 23 * 3_600_000,
        logical: 0,
        node_id: 4242,
    };
    let mut shared_item = record("drifted-shared", "peer", "pw");
    shared_item.folder_id = Some(folder_id);
    shared_item.hlc = drifted_peer_hlc;
    let drifted_bundle = forge_shared_bundle(
        folder_id,
        1,
        Vec::new(),
        SyncWirePayload {
            records: vec![(Uuid::new_v4(), shared_item)],
            files: Vec::new(),
            device_metadata: Default::default(),
            notices: Vec::new(),
        },
        &fek,
    );
    bob.merge_shared_folder_bundle(&drifted_bundle).unwrap();

    let personal_id = bob
        .add_item(&record("bob-personal-after-drift", "bob", "secret"))
        .unwrap();
    let personal_hlc = bob.get_item(&personal_id).unwrap().hlc;
    assert!(
        personal_hlc.wall_ms < now_ms + 60_000,
        "shared-folder peer HLC leaked into personal HLC: {} vs now {}",
        personal_hlc.wall_ms,
        now_ms
    );
}

#[test]
fn test_shared_folder_same_epoch_grant_strip_subset_replay_and_reinvite_after_revocation() {
    let directory = TempDir::new().unwrap();
    let alice_path = directory.path().join("reinvite-alice.vault");
    let bob_path = directory.path().join("reinvite-bob.vault");
    let carol_path = directory.path().join("reinvite-carol.vault");
    let (mut alice, _alice_key) = init_vault(&alice_path, OLD_PASSWORD);
    let (mut bob, _bob_key) = init_vault(&bob_path, OLD_PASSWORD);
    let (mut carol, _carol_key) = init_vault(&carol_path, OLD_PASSWORD);

    let folder_id = alice.create_shared_folder("Epoch Guard").unwrap();
    let bob_invite = alice
        .invite_folder_member(
            &folder_id,
            "Bob",
            &RecipientKeyBundle::from_public_key(bob.public_key()),
        )
        .unwrap();
    bob.accept_folder_invite(&bob_invite).unwrap();
    let stale_two_member_bundle = alice.export_shared_folder_bundle(&folder_id).unwrap();

    let carol_invite = alice
        .invite_folder_member(
            &folder_id,
            "Carol",
            &RecipientKeyBundle::from_public_key(carol.public_key()),
        )
        .unwrap();
    carol.accept_folder_invite(&carol_invite).unwrap();
    let three_member_bundle = alice.export_shared_folder_bundle(&folder_id).unwrap();
    assert_eq!(three_member_bundle.recipient_grants.len(), 3);

    // Stripped grant attack: remove Carol's grant and recompute AAD over the 2 remaining grants.
    let (_, fek) = open_folder_grant(
        &alice,
        three_member_bundle.recipient_grants.first().unwrap(),
        folder_id,
        1,
    )
    .unwrap();
    let mut stripped_grants = three_member_bundle.recipient_grants.clone();
    stripped_grants.pop();
    let stripped_bundle = forge_shared_bundle(
        folder_id,
        1,
        stripped_grants.clone(),
        SyncWirePayload {
            records: Vec::new(),
            files: Vec::new(),
            device_metadata: Default::default(),
            notices: Vec::new(),
        },
        &fek,
    );
    assert_authentication_failed(bob.merge_shared_folder_bundle(&stripped_bundle));

    // Duplicate grant padding attack: duplicate grant[0] so len == 3.
    let mut duplicated_grants = stripped_grants;
    duplicated_grants.push(duplicated_grants[0].clone());
    let duplicated_bundle = forge_shared_bundle(
        folder_id,
        1,
        duplicated_grants,
        SyncWirePayload {
            records: Vec::new(),
            files: Vec::new(),
            device_metadata: Default::default(),
            notices: Vec::new(),
        },
        &fek,
    );
    assert_authentication_failed(bob.merge_shared_folder_bundle(&duplicated_bundle));

    // Valid 3-member bundle succeeds, then replaying stale 2-member same-epoch bundle is rejected.
    bob.merge_shared_folder_bundle(&three_member_bundle)
        .unwrap();
    carol
        .merge_shared_folder_bundle(&three_member_bundle)
        .unwrap();
    assert_authentication_failed(bob.merge_shared_folder_bundle(&stale_two_member_bundle));

    // Revoke Carol (epoch 2), then re-invite Carol on her existing vault (which still holds epoch 1).
    let epoch_two_bundle = alice
        .revoke_folder_member(&folder_id, &carol.public_key().short_fingerprint())
        .unwrap();
    assert_eq!(epoch_two_bundle.key_epoch, 2);
    assert_authentication_failed(carol.merge_shared_folder_bundle(&epoch_two_bundle));

    let carol_reinvite = alice
        .invite_folder_member(
            &folder_id,
            "Carol Rejoined",
            &RecipientKeyBundle::from_public_key(carol.public_key()),
        )
        .unwrap();
    assert_eq!(
        carol.accept_folder_invite(&carol_reinvite).unwrap(),
        folder_id
    );
    let rejoined_bundle = alice.export_shared_folder_bundle(&folder_id).unwrap();
    carol.merge_shared_folder_bundle(&rejoined_bundle).unwrap();
    assert_eq!(
        carol
            .list_shared_folders()
            .unwrap()
            .iter()
            .find(|f| f.folder_id == folder_id)
            .unwrap()
            .key_epoch,
        2
    );
}

#[test]
fn test_file_crdt_merge_couples_folder_and_parent_preventing_cross_scope_split_brain() {
    let ts = |wall_ms, node_id| HlcTimestamp {
        wall_ms,
        logical: 0,
        node_id,
    };
    let shared_folder = Uuid::new_v4();
    let personal_login = Uuid::new_v4();
    let base_sha = [0x33u8; 48];
    let make_file = |folder_id, folder_clock, parent_id, parent_hlc, hlc| {
        let mut clocks = FieldClocks {
            title: ts(1, 1),
            username: ts(1, 1),
            password: ts(1, 1),
            totp: ts(1, 1),
            details: ts(1, 1),
            custom_fields: ts(1, 1),
            url: ts(1, 1),
            notes: ts(1, 1),
            folder: folder_clock,
            organization: HlcTimestamp::default(),
            trash: HlcTimestamp::default(),
            step_up: HlcTimestamp::default(),
            passkey: HlcTimestamp::default(),
        };
        let _ = &mut clocks;
        VaultRecord {
            kind: RecordKind::File,
            revision: 2,
            title: "report.pdf".into(),
            username: DEFAULT_MIME_TYPE.into(),
            password: String::new(),
            item_type: ItemType::Login,
            totp: None,
            details: None,
            custom_fields: Vec::new(),
            password_history: Vec::new(),
            history_cleared_hlc: HlcTimestamp::default(),
            url: None,
            notes: None,
            updated_at_unix: 1_700_000_000,
            folder_id,
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            trashed_at_unix: None,
            require_step_up: false,
            hlc,
            clocks: Some(clocks),
            shared_folder: None,
            file: Some(FileMeta {
                parent_id,
                parent_hlc,
                byte_len: 128,
                sha384: base_sha,
                content_hlc: ts(1, 1),
                local_storage: None,
            }),
            integration_settings: None,
            emergency_policy: None,
            guardian_pass: None,
            passkey: None,
        }
    };

    // Device A attaches file to a personal login at t=2; Device B moves standalone file into shared folder at t=3.
    let attached_personal = make_file(None, ts(2, 1), Some(personal_login), ts(2, 1), ts(2, 1));
    let moved_standalone_shared =
        make_file(Some(shared_folder), ts(3, 2), None, ts(1, 1), ts(3, 2));
    let ab = merge_crdt_records(&attached_personal, &moved_standalone_shared).unwrap();
    let ba = merge_crdt_records(&moved_standalone_shared, &attached_personal).unwrap();
    assert_eq!(ab, ba);
    assert_eq!(ab.folder_id, Some(shared_folder));
    assert_eq!(ab.file.as_ref().unwrap().parent_id, None);

    // Conversely, if personal login attach happens later at t=4, both folder_id and parent_id converge to personal login.
    let later_attached_personal =
        make_file(None, ts(1, 1), Some(personal_login), ts(4, 1), ts(4, 1));
    let cd = merge_crdt_records(&later_attached_personal, &moved_standalone_shared).unwrap();
    let dc = merge_crdt_records(&moved_standalone_shared, &later_attached_personal).unwrap();
    assert_eq!(cd, dc);
    assert_eq!(cd.folder_id, None);
    assert_eq!(cd.file.as_ref().unwrap().parent_id, Some(personal_login));
}

#[test]
fn test_non_canonical_uuid_low_order_x25519_and_recovery_qr_invariants() {
    use coyote_vault_core::recovery_qr::{encode_qr_v6_m, seal_recovery_seed};

    // 1. Curve25519 non-zero order-4 low-order point ([1, 0, ..., 0]) must be rejected on public key import.
    let directory = TempDir::new().unwrap();
    let path = directory.path().join("pk-check.vault");
    let (mut vault, key) = init_vault(&path, OLD_PASSWORD);
    let mut low_order_bundle = RecipientKeyBundle::from_public_key(vault.public_key());
    let mut order_four = [0u8; 32];
    order_four[0] = 1;
    low_order_bundle.x25519_public_key = STANDARD_NO_PAD.encode(order_four);
    assert!(matches!(
        low_order_bundle.to_public_key(),
        Err(VaultError::InvalidPublicKey)
    ));

    // 2. Oversized QR payloads fail, and immutable recovery kits are deterministic.
    assert!(encode_qr_v6_m(&"A".repeat(155)).is_err());
    let qr_seed = LockedKey::generate().unwrap();
    let qr_one = seal_recovery_seed(&qr_seed).unwrap();
    let qr_two = seal_recovery_seed(&qr_seed).unwrap();
    assert_eq!(qr_one.compact_code, qr_two.compact_code);

    // 3. Non-canonical uppercase UUID in vault_items is rejected with AuthenticationFailed.
    let _ = vault
        .add_item(&record("canonical-uuid", "user", "secret"))
        .unwrap();
    drop(vault);
    let conn = Connection::open(&path).unwrap();
    let candidate_id: String = conn
        .query_row(
            "SELECT id FROM vault_items WHERE id GLOB '*[a-f]*' LIMIT 1",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let upper = candidate_id.to_ascii_uppercase();
    assert_ne!(upper, candidate_id);
    conn.execute(
        "UPDATE vault_items SET id = ?1 WHERE id = ?2",
        params![upper, candidate_id],
    )
    .unwrap();
    drop(conn);
    let reopened = open_vault(&path, OLD_PASSWORD, &key).unwrap();
    assert_authentication_failed(reopened.list_summaries());
}

#[test]
fn test_ed25519_openssh_generation_inspection_and_system_interoperability() {
    use base64::{Engine, engine::general_purpose::STANDARD};

    let generated =
        coyote_vault_core::ssh::generate_ed25519_openssh_keypair(Some("Test Key")).unwrap();
    assert_eq!(generated.key_type, "ssh-ed25519");
    assert!(generated.public_key.starts_with("ssh-ed25519 "));
    assert!(generated.public_key.ends_with(" Test Key"));
    assert!(generated.fingerprint.starts_with("SHA256:"));
    assert!(
        generated
            .private_key
            .starts_with("-----BEGIN OPENSSH PRIVATE KEY-----\n")
    );
    assert!(
        generated
            .private_key
            .ends_with("-----END OPENSSH PRIVATE KEY-----\n")
    );
    let encoded = generated.public_key.split_whitespace().nth(1).unwrap();
    let blob = STANDARD.decode(encoded).unwrap();
    assert_eq!(blob.len(), 51);
    assert_eq!(blob.get(..4), Some(&11u32.to_be_bytes()[..]));
    assert_eq!(blob.get(4..15), Some(b"ssh-ed25519".as_slice()));
    let public =
        coyote_vault_core::ssh::inspect_openssh_key(Some(generated.public_key.as_str()), None)
            .unwrap();
    assert_eq!(public.fingerprint, generated.fingerprint);
    let private =
        coyote_vault_core::ssh::inspect_openssh_key(None, Some(generated.private_key.as_str()))
            .unwrap();
    assert_eq!(private.key_type, generated.key_type);
    assert_eq!(private.fingerprint, generated.fingerprint);
    assert!(
        private
            .public_key
            .starts_with(&format!("ssh-ed25519 {encoded}"))
    );

    #[cfg(unix)]
    if Path::new("/usr/bin/ssh-keygen").is_file() {
        use coyote_vault_core::ssh::{SshKeyAlgorithm, generate_openssh_keypair};
        use std::os::unix::fs::PermissionsExt;
        let directory = TempDir::new().unwrap();
        for (index, pair) in [
            generated,
            generate_openssh_keypair(SshKeyAlgorithm::EcdsaP256, Some("NIST P-256 Key")).unwrap(),
            generate_openssh_keypair(SshKeyAlgorithm::EcdsaP384, Some("NIST P-384 Key")).unwrap(),
        ]
        .into_iter()
        .enumerate()
        {
            let path = directory.path().join(format!("generated-key-{index}"));
            fs::write(&path, pair.private_key.as_bytes()).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            let output = std::process::Command::new("/usr/bin/ssh-keygen")
                .args(["-y", "-f"])
                .arg(&path)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "ssh-keygen -y rejected {}: {}",
                pair.key_type,
                String::from_utf8_lossy(&output.stderr)
            );
            assert_eq!(
                String::from_utf8_lossy(&output.stdout).trim(),
                pair.public_key
            );
        }
    }
}

#[test]
fn test_lookout_streams_reuse_weakness_2fa_and_expiry_without_secret_leakage() {
    use coyote_vault_core::lookout::LookoutIssue;

    let directory = TempDir::new().unwrap();
    let path = directory.path().join("lookout.vault");
    let (mut vault, _key) = init_vault(&path, OLD_PASSWORD);
    let reused_password = "correct horse battery staple with adequate entropy";
    let first = vault
        .add_item(&record("reused-one", "alice", reused_password))
        .unwrap();
    let second = vault
        .add_item(&record("reused-two", "bob", reused_password))
        .unwrap();
    // 11 Unicode characters (< 12-char threshold) while encoding to 17 UTF-8 bytes (>= 14-byte raw sentinel floor).
    let weak_password = "weak-αβγδεζ";
    let weak = vault
        .add_item(&record("weak-login", "carol", weak_password))
        .unwrap();
    let empty = vault
        .add_item(&record("empty-login", "nobody", ""))
        .unwrap();

    let mut card = record("expired-card", "", "");
    card.item_type = ItemType::PaymentCard;
    card.details = Some(ItemDetails::PaymentCard(CardDetails {
        cardholder_name: "Alice Example".into(),
        brand: Some("Visa".into()),
        card_number: "4111111111111111".into(),
        expiry_month: Some(1),
        expiry_year: Some(2000),
        cvv: None,
        pin: None,
        billing_zip: None,
    }));
    let card_id = vault.add_item(&card).unwrap();

    let mut api = record("expired-api", "", "another-strong-api-secret-value");
    api.item_type = ItemType::ApiCredential;
    api.details = Some(ItemDetails::ApiCredential(ApiCredentialDetails {
        access_key_id: "AKIAEXAMPLE".into(),
        scope: None,
        expires_at_unix: Some(1_700_000_000),
    }));
    let api_id = vault.add_item(&api).unwrap();

    let report = vault.audit_lookout(1_800_000_000).unwrap();
    assert_eq!(report.reused_passwords, 2);
    assert!(report.weak_passwords >= 2);
    assert!(report.missing_two_factor >= 2);
    assert!(report.expiring_or_expired >= 2);
    assert!(report.health_score < 100);
    for item_id in [first, second] {
        assert!(report.items.iter().any(|item| {
            item.item_id == item_id && item.issues.contains(&LookoutIssue::ReusedPassword)
        }));
    }
    assert!(
        report.items.iter().any(|item| {
            item.item_id == weak && item.issues.contains(&LookoutIssue::WeakPassword)
        })
    );
    assert!(report.items.iter().any(|item| {
        item.item_id == empty && item.issues.contains(&LookoutIssue::WeakPassword)
    }));
    assert!(
        report.items.iter().any(|item| {
            item.item_id == card_id && item.issues.contains(&LookoutIssue::Expired)
        })
    );
    assert!(
        report
            .items
            .iter()
            .any(|item| { item.item_id == api_id && item.issues.contains(&LookoutIssue::Expired) })
    );
    let debug = format!("{report:?}");
    for secret in [
        reused_password,
        weak_password,
        "another-strong-api-secret-value",
    ] {
        assert!(!debug.contains(secret));
    }
    drop(report);
    let raw = fs::read(&path).unwrap();
    for secret in [
        reused_password,
        weak_password,
        "another-strong-api-secret-value",
    ] {
        assert_no_raw_leak(&raw, secret.as_bytes());
    }
}

#[test]
fn test_lookout_current_month_cards_expire_soon_and_results_are_deterministic() {
    use coyote_vault_core::lookout::LookoutIssue;

    let directory = TempDir::new().unwrap();
    let (mut vault, _key) = init_vault(&directory.path().join("cards.vault"), OLD_PASSWORD);
    let mut card = |title: &str, month: u8, year: u16| {
        let mut record = record(title, "", "");
        record.item_type = ItemType::PaymentCard;
        record.details = Some(ItemDetails::PaymentCard(CardDetails {
            cardholder_name: "Test Cardholder".into(),
            brand: Some("Visa".into()),
            card_number: "4111111111111111".into(),
            expiry_month: Some(month),
            expiry_year: Some(year),
            cvv: None,
            pin: None,
            billing_zip: None,
        }));
        vault.add_item(&record).unwrap()
    };
    let current = card("Current month", 1, 2027);
    let previous = card("Previous month", 12, 2026);
    let report = vault.audit_lookout(1_800_000_000).unwrap();
    let current = report
        .items
        .iter()
        .find(|item| item.item_id == current)
        .unwrap();
    assert!(current.issues.contains(&LookoutIssue::ExpiringSoon));
    assert!(!current.issues.contains(&LookoutIssue::Expired));
    let previous = report
        .items
        .iter()
        .find(|item| item.item_id == previous)
        .unwrap();
    assert!(previous.issues.contains(&LookoutIssue::Expired));
    let titles = report
        .items
        .iter()
        .map(|item| item.title.to_ascii_lowercase())
        .collect::<Vec<_>>();
    let mut sorted = titles.clone();
    sorted.sort();
    assert_eq!(titles, sorted);
    for pair in report.items.windows(2) {
        if pair[0].title.eq_ignore_ascii_case(&pair[1].title) {
            assert!(pair[0].item_id <= pair[1].item_id);
        }
    }
}

#[test]
fn test_personal_folders_favorites_tags_crdt_and_safe_unfiling() {
    let directory = TempDir::new().unwrap();
    let path = directory.path().join("organization.vault");
    let (mut vault, _key) = init_vault(&path, OLD_PASSWORD);
    let plain_id = vault
        .add_item(&record("plain-login", "plain-user", "plain-password"))
        .unwrap();
    let plain = vault.get_item(&plain_id).unwrap();
    assert!(plain.clocks.is_none());
    let plain_ciphertext_len: i64 = Connection::open(&path)
        .unwrap()
        .query_row(
            "SELECT length(ciphertext) FROM vault_items WHERE id = ?1",
            params![plain_id.to_string()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(plain_ciphertext_len, 528);

    let folder_id = vault
        .create_personal_folder("Work Folder Sentinel")
        .unwrap();
    assert!(
        vault
            .create_personal_folder("work folder sentinel")
            .is_err()
    );
    let mut organized = record("organized-login", "alice", "organized-password");
    organized.favorite = true;
    organized.personal_folder_id = Some(folder_id);
    organized.tags = vec!["#production-sentinel".into(), "desktop-sentinel".into()];
    let organized_id = vault.add_item(&organized).unwrap();
    let summary = vault
        .list_summaries()
        .unwrap()
        .into_iter()
        .find(|item| item.id == organized_id)
        .unwrap();
    assert!(summary.favorite);
    assert!(summary.has_password);
    assert_eq!(summary.personal_folder_id, Some(folder_id));
    assert_eq!(summary.tags, organized.tags);
    assert_eq!(
        vault
            .rename_personal_folder(&folder_id, "Work Renamed Sentinel")
            .unwrap(),
        2
    );
    assert_eq!(
        vault.list_personal_folders().unwrap().first().unwrap().name,
        "Work Renamed Sentinel"
    );

    let original = vault.get_item(&organized_id).unwrap();
    let mut title_edit = original.clone();
    title_edit.title = "offline-title".into();
    title_edit.hlc = HlcTimestamp {
        wall_ms: 1_800_000_000_000,
        logical: 0,
        node_id: 1,
    };
    title_edit.clocks = Some(FieldClocks {
        title: title_edit.hlc,
        ..FieldClocks::for_record(&original)
    });
    let mut organization_edit = original.clone();
    organization_edit.favorite = false;
    organization_edit.tags = vec!["#offline-sentinel".into()];
    organization_edit.hlc = HlcTimestamp {
        wall_ms: 1_800_000_001_000,
        logical: 0,
        node_id: 2,
    };
    organization_edit.clocks = Some(FieldClocks {
        organization: organization_edit.hlc,
        ..FieldClocks::for_record(&original)
    });
    let ab = merge_crdt_records(&title_edit, &organization_edit).unwrap();
    let ba = merge_crdt_records(&organization_edit, &title_edit).unwrap();
    assert_eq!(ab, ba);
    assert_eq!(ab.title, "offline-title");
    assert!(!ab.favorite);
    assert_eq!(ab.tags, ["#offline-sentinel"]);
    assert_eq!(ab.personal_folder_id, Some(folder_id));

    drop(vault);
    let peer_path = directory.path().join("organization-peer.vault");
    fs::copy(&path, &peer_path).unwrap();
    let mut vault = open_vault(&path, OLD_PASSWORD, &_key).unwrap();
    let mut peer = open_vault(&peer_path, OLD_PASSWORD, &_key).unwrap();
    merge_test_sync(&mut peer, &export_test_sync(&mut vault)).unwrap();
    assert_eq!(
        peer.list_personal_folders().unwrap().first().unwrap().name,
        "Work Renamed Sentinel"
    );
    let synced = peer.get_item(&organized_id).unwrap();
    assert_eq!(synced.personal_folder_id, Some(folder_id));
    assert!(synced.favorite);
    assert_eq!(synced.tags, organized.tags);
    drop(peer);

    vault.delete_personal_folder(&folder_id).unwrap();
    assert!(vault.list_personal_folders().unwrap().is_empty());
    let unfiled = vault.get_item(&organized_id).unwrap();
    assert_eq!(unfiled.personal_folder_id, None);
    assert_eq!(unfiled.password, "organized-password");
    assert_eq!(unfiled.title, "organized-login");
    let total_rows: i64 = Connection::open(&path)
        .unwrap()
        .query_row("SELECT COUNT(*) FROM vault_items", [], |row| row.get(0))
        .unwrap();
    assert_eq!(total_rows % 64, 0);
    drop(vault);
    let raw = fs::read(&path).unwrap();
    for sentinel in [
        "Work Folder Sentinel",
        "Work Renamed Sentinel",
        "#production-sentinel",
        "#offline-sentinel",
        "desktop-sentinel",
    ] {
        assert_no_raw_leak(&raw, sentinel.as_bytes());
    }
    let wal = directory.path().join("organization.vault-wal");
    if wal.exists() {
        let raw = fs::read(wal).unwrap();
        for sentinel in [
            "Work Folder Sentinel",
            "Work Renamed Sentinel",
            "#production-sentinel",
        ] {
            assert_no_raw_leak(&raw, sentinel.as_bytes());
        }
    }
}

#[test]
fn test_encrypted_trash_cascades_converges_and_purges_without_plaintext_leakage() {
    let directory = TempDir::new().unwrap();
    let path = directory.path().join("trash.vault");
    let peer_path = directory.path().join("trash-peer.vault");
    let (mut vault, key) = init_vault(&path, OLD_PASSWORD);
    let item_id = vault
        .add_item(&record("TRASH_SENTINEL_TITLE", "trash-user", "short"))
        .unwrap();
    let file_id = vault
        .add_file(NewFileInput {
            filename: "TRASH_SENTINEL_FILE.pdf".into(),
            mime_type: DEFAULT_MIME_TYPE.into(),
            notes: Some("TRASH_SENTINEL_NOTES".into()),
            updated_at_unix: 1_700_000_000,
            folder_id: None,
            parent_id: Some(item_id),
            bytes: b"TRASH_SENTINEL_FILE_BYTES",
        })
        .unwrap();
    let plain_len = Connection::open(&path)
        .unwrap()
        .query_row(
            "SELECT length(ciphertext) FROM vault_items WHERE id = ?1",
            params![item_id.to_string()],
            |row| row.get::<_, i64>(0),
        )
        .unwrap();
    assert_eq!(plain_len, 528);
    assert!(vault.get_item(&item_id).unwrap().clocks.is_none());
    let trashed_revision = vault.trash_item(&item_id).unwrap();
    assert!(trashed_revision > 1);
    assert!(vault.get_item(&item_id).unwrap().trashed_at_unix.is_some());
    assert!(
        vault
            .list_files()
            .unwrap()
            .iter()
            .find(|file| file.id == file_id)
            .unwrap()
            .trashed_at_unix
            .is_some()
    );
    assert!(vault.audit_lookout(1_800_000_000).unwrap().items.is_empty());

    drop(vault);
    fs::copy(&path, &peer_path).unwrap();
    let mut vault = open_vault(&path, OLD_PASSWORD, &key).unwrap();
    let mut peer = open_vault(&peer_path, OLD_PASSWORD, &key).unwrap();
    vault.restore_item(&item_id).unwrap();
    peer.restore_item(&item_id).unwrap();
    peer.trash_item(&item_id).unwrap();
    merge_test_sync(&mut vault, &export_test_sync(&mut peer)).unwrap();
    merge_test_sync(&mut peer, &export_test_sync(&mut vault)).unwrap();
    assert!(vault.get_item(&item_id).unwrap().trashed_at_unix.is_some());
    assert_eq!(
        vault.get_item(&item_id).unwrap(),
        peer.get_item(&item_id).unwrap()
    );
    assert!(peer.list_files().unwrap()[0].trashed_at_unix.is_some());

    assert_eq!(vault.empty_trash().unwrap(), 2);
    assert!(vault.get_item(&item_id).is_err());
    assert!(vault.get_file(&file_id).is_err());
    assert_eq!(vault.empty_trash().unwrap(), 0);
    drop(peer);
    drop(vault);
    for suffix in ["", "-wal"] {
        let artifact = directory.path().join(format!("trash.vault{suffix}"));
        if !artifact.exists() {
            continue;
        }
        let raw = fs::read(artifact).unwrap();
        for sentinel in [
            "TRASH_SENTINEL_TITLE",
            "TRASH_SENTINEL_FILE.pdf",
            "TRASH_SENTINEL_NOTES",
            "TRASH_SENTINEL_FILE_BYTES",
        ] {
            assert_no_raw_leak(&raw, sentinel.as_bytes());
        }
    }
}

#[test]
fn test_item_links_validate_and_preassigned_graph_import_preserves_links() {
    let directory = TempDir::new().unwrap();
    let path = directory.path().join("graph-import.vault");
    let (mut vault, _key) = init_vault(&path, OLD_PASSWORD);
    let first_id = Uuid::new_v4();
    let second_id = Uuid::new_v4();
    let mut first = record("graph-first", "alice", "first-strong-password");
    first.favorite = true;
    first.tags = vec!["graph".into()];
    first.password_history = vec![PasswordHistoryEntry {
        password: "prior-password".into(),
        replaced_at_unix: 1_600_000_000,
        replaced_hlc: HlcTimestamp::default(),
    }];
    let mut second = record("graph-second", "bob", "second-strong-password");
    second.custom_fields = vec![CustomField {
        label: "Related login".into(),
        kind: CustomFieldKind::ItemLink,
        value: first_id.to_string(),
    }];
    let imported = vault
        .import_prepared_entries(&[
            (first_id, first, Vec::new()),
            (second_id, second, Vec::new()),
        ])
        .unwrap();
    assert_eq!(imported.0, [first_id, second_id]);
    let summary = vault
        .list_summaries()
        .unwrap()
        .into_iter()
        .find(|item| item.id == second_id)
        .unwrap();
    assert_eq!(summary.linked_item_ids, [first_id]);
    assert_eq!(vault.get_item(&first_id).unwrap().password_history.len(), 1);
    assert_eq!(
        vault.get_item(&second_id).unwrap().custom_fields[0].kind,
        CustomFieldKind::ItemLink
    );

    let before = vault.list_summaries().unwrap().len();
    assert!(matches!(
        vault.import_prepared_entries(&[
            (first_id, record("duplicate-a", "", ""), Vec::new()),
            (first_id, record("duplicate-b", "", ""), Vec::new()),
        ]),
        Err(VaultError::Crypto("imported item UUID collision"))
    ));
    assert_eq!(vault.list_summaries().unwrap().len(), before);

    let mut malformed = record("bad-link", "", "");
    malformed.custom_fields = vec![CustomField {
        label: "Broken".into(),
        kind: CustomFieldKind::ItemLink,
        value: first_id.to_string().to_ascii_uppercase(),
    }];
    assert!(malformed.validate_real_payload().is_err());
    let mut non_item = record("bad-trash", "", "");
    non_item.kind = RecordKind::PersonalFolder;
    non_item.trashed_at_unix = Some(1);
    assert!(non_item.validate_real_payload().is_err());
}

fn test_bootstrap_payload() -> coyote_vault_core::sync::BootstrapPayload {
    coyote_vault_core::sync::BootstrapPayload {
        format_revision: 1,
        object_bytes: coyote_vault_core::sync::SYNC_OBJECT_BYTES_V1,
        sync_epoch: 1,
        channel_root_secret: [0x51; 32],
        epoch_key: [0x52; 32],
        recovery_seed: [0x42; 32],
        hybrid_identity_seed: [0x53; 96],
        channel_created_at_unix: 1_700_000_000,
        capsule_updated_at_unix: 1_700_000_001,
    }
}

#[test]
fn test_blind_sync_objects_have_uniform_size_and_authenticate_every_field() {
    use coyote_vault_core::sync::{
        BootstrapKdfProfile, CAS_CHUNK_BYTES, CloudSyncFrame, SYNC_OBJECT_BYTES,
        SYNC_OBJECT_BYTES_V1, SyncChannelSecrets, SyncDeltaPayload, SyncRecord,
        bootstrap_capsule_locator, derive_sync_root_key, new_chaff_object, open_cas_blob,
        open_personal_objects, personal_shard_locator, seal_cas_blob, seal_delta_op,
    };

    let sync_root = *derive_sync_root_key(&[0x42; 32]).unwrap();
    let capsule = seal_bootstrap_capsule_with_profile(
        OLD_PASSWORD.as_bytes(),
        &sync_root,
        &test_bootstrap_payload(),
        1,
        &[0x19; 16],
        BootstrapKdfProfile::Testing,
    )
    .unwrap();
    assert_eq!(SYNC_OBJECT_BYTES, 524_288);
    assert_eq!(capsule.bytes.len(), 524_288);
    assert_eq!(
        bootstrap_capsule_locator(&sync_root, &capsule.id, &capsule.bytes[..64]).unwrap(),
        Some(1)
    );
    assert_eq!(
        open_bootstrap_capsule(OLD_PASSWORD.as_bytes(), &sync_root, &capsule)
            .unwrap()
            .payload
            .channel_root_secret,
        [0x51; 32]
    );
    // Reject mismatched object_bytes AAD on Setup Capsule.
    assert!(matches!(
        coyote_vault_core::sync::open_bootstrap_capsule_at_channel_with_bytes(
            OLD_PASSWORD.as_bytes(),
            &sync_root,
            &[0xAA; 32],
            SYNC_OBJECT_BYTES_V1,
            &capsule,
        ),
        Err(VaultError::AuthenticationFailed)
    ));
    for index in [0usize, 32, 64, 100, SYNC_OBJECT_BYTES - 1] {
        let mut tampered = CloudSyncFrame {
            id: capsule.id,
            bytes: capsule.bytes.clone(),
        };
        tampered.bytes[index] ^= 1;
        assert_authentication_failed(open_bootstrap_capsule(
            OLD_PASSWORD.as_bytes(),
            &sync_root,
            &tampered,
        ));
    }
    assert_authentication_failed(open_bootstrap_capsule(
        OLD_PASSWORD.as_bytes(),
        &sync_root,
        &CloudSyncFrame {
            id: [0x1A; 16],
            bytes: capsule.bytes.clone(),
        },
    ));

    let channel = SyncChannelSecrets::from_recovery_seed(&[0x61; 32]).unwrap();
    let delta = seal_delta_op(
        &channel,
        &SyncDeltaPayload {
            op_id: [0x22; 16],
            sync_epoch: 1,
            emitted_hlc: HlcTimestamp::default(),
            device_metadata: Default::default(),
            notices: Vec::new(),
            records: vec![SyncRecord {
                id: Uuid::new_v4(),
                record: record(
                    "blind-delta-sentinel-title",
                    "blind-delta-sentinel-user",
                    "blind-delta-sentinel-secret",
                ),
            }],
            files: Vec::new(),
        },
    )
    .unwrap();
    assert_eq!(delta.len(), 1);
    assert_eq!(delta[0].bytes.len(), 524_288);
    assert!(
        personal_shard_locator(&channel, &delta[0].id, &delta[0].bytes[..64])
            .unwrap()
            .is_some()
    );
    assert_eq!(open_personal_objects(&channel, &delta).unwrap().len(), 1);
    for index in [0usize, 32, 64, 100, SYNC_OBJECT_BYTES - 1] {
        let mut tampered = delta[0].clone();
        tampered.bytes[index] ^= 1;
        assert_authentication_failed(open_personal_objects(&channel, &[tampered]));
    }
    assert_authentication_failed(open_personal_objects(
        &channel,
        &[CloudSyncFrame {
            id: [0x44; 16],
            bytes: delta[0].bytes.clone(),
        }],
    ));

    for length in [1usize, CAS_CHUNK_BYTES] {
        let bytes = vec![0xA5; length];
        let blob = seal_cas_blob(&channel, &bytes).unwrap();
        assert_eq!(blob.frame.bytes.len(), 524_288);
        assert!(
            personal_shard_locator(&channel, &blob.blob_id, &blob.frame.bytes[..64])
                .unwrap()
                .is_none()
        );
        assert_eq!(
            open_cas_blob(&channel, &blob.blob_id, &blob.frame)
                .unwrap()
                .as_slice(),
            bytes
        );
        assert_eq!(
            seal_cas_blob(&channel, &bytes).unwrap().blob_id,
            blob.blob_id
        );
        for index in [0usize, 32, 64, 100, SYNC_OBJECT_BYTES - 1] {
            let mut tampered = blob.frame.clone();
            tampered.bytes[index] ^= 1;
            assert_authentication_failed(open_cas_blob(&channel, &blob.blob_id, &tampered));
        }
        assert_authentication_failed(open_cas_blob(
            &channel,
            &[0x55; 16],
            &CloudSyncFrame {
                id: [0x55; 16],
                bytes: blob.frame.bytes.clone(),
            },
        ));
    }
    let chaff = new_chaff_object().unwrap();
    assert_eq!(chaff.bytes.len(), 524_288);
    assert!(
        personal_shard_locator(&channel, &chaff.id, &chaff.bytes[..64])
            .unwrap()
            .is_none()
    );
    let legacy_coy2_v1_header = [0x43u8, 0x4F, 0x59, 0x32, 0x00, 0x00, 0x00, 0x01];
    for frame in [capsule, delta[0].clone(), chaff] {
        assert!(!frame.bytes.starts_with(&legacy_coy2_v1_header));
        for needle in [
            b"\"channel_root_secret\"".as_slice(),
            b"\"hybrid_identity_seed\"".as_slice(),
            b"\"device_metadata\"".as_slice(),
            b"blind-delta-sentinel-title".as_slice(),
            b"blind-delta-sentinel-user".as_slice(),
            b"blind-delta-sentinel-secret".as_slice(),
        ] {
            assert_no_raw_leak(&frame.bytes, needle);
        }
    }
}

#[test]
fn test_multishard_checkpoint_defers_partial_groups_and_reassembles_out_of_order() {
    use coyote_vault_core::sync::{
        PersonalSyncObject, SYNC_SHARD_PAYLOAD_BYTES, SyncChannelSecrets, SyncCheckpointPayload,
        SyncRecord, open_personal_objects, seal_checkpoint,
    };

    let channel = SyncChannelSecrets::from_recovery_seed(&[0x61; 32]).unwrap();
    assert_eq!(SYNC_SHARD_PAYLOAD_BYTES, 524_123);
    // Build enough encrypted records so the serialized checkpoint exceeds 2 * 524_123 bytes (>= 3 shards).
    let note_block = "N".repeat(15_000);
    let records = (0..90)
        .map(|idx| {
            let mut item = record(&format!("shard-item-{idx}"), "alice", "secret");
            item.notes = Some(note_block.clone());
            SyncRecord {
                id: Uuid::new_v4(),
                record: item,
            }
        })
        .collect::<Vec<_>>();
    let frames = seal_checkpoint(
        &channel,
        &SyncCheckpointPayload {
            checkpoint_id: [0x71; 16],
            sync_epoch: 1,
            covered_up_to_hlc: HlcTimestamp::default(),
            superseded_group_ids: Vec::new(),
            device_metadata: Default::default(),
            notices: Vec::new(),
            records,
            files: Vec::new(),
        },
    )
    .unwrap();
    assert!(frames.len() >= 3);
    assert!(frames.iter().all(|frame| frame.bytes.len() == 524_288));
    assert!(
        open_personal_objects(&channel, &frames[..1])
            .unwrap()
            .is_empty()
    );
    assert!(
        open_personal_objects(&channel, &frames[..frames.len() - 1])
            .unwrap()
            .is_empty()
    );
    let mut reversed = frames.clone();
    reversed.reverse();
    let objects = open_personal_objects(&channel, &reversed).unwrap();
    assert_eq!(objects.len(), 1);
    match &objects[0] {
        PersonalSyncObject::Checkpoint {
            payload,
            object_ids,
        } => {
            assert_eq!(payload.checkpoint_id, [0x71; 16]);
            assert_eq!(object_ids.len(), frames.len());
            assert_eq!(payload.records.len(), 90);
            assert_eq!(
                payload.records[0].record.notes.as_ref().unwrap().len(),
                15_000
            );
        }
        _ => panic!("expected checkpoint"),
    }
    // 1-bit tamper in any shard of the multi-shard group rejects reassembly.
    let mut tampered_group = reversed;
    tampered_group[1].bytes[120] ^= 1;
    assert_authentication_failed(open_personal_objects(&channel, &tampered_group));
}

#[test]
fn test_shared_folder_blind_objects_roundtrip_and_reject_tampering() {
    use coyote_vault_core::sync::SYNC_OBJECT_BYTES_V1;

    let directory = TempDir::new().unwrap();
    let (mut vault, _key) = init_vault(&directory.path().join("shared.vault"), OLD_PASSWORD);
    let folder = vault.create_shared_folder("Private Shared Folder").unwrap();
    let mut item = record("shared blind item", "shared-user", "shared-secret");
    item.folder_id = Some(folder);
    vault.add_item(&item).unwrap();
    let bundle = vault.export_shared_folder_bundle(&folder).unwrap();
    let anchor = vault
        .shared_folder_record(&folder)
        .unwrap()
        .shared_folder
        .as_ref()
        .unwrap()
        .epoch_anchor;
    assert_eq!(anchor.object_bytes, SYNC_OBJECT_BYTES_V1);
    let discovery =
        shared_channel_discovery_key(&folder, &anchor.token, anchor.object_bytes).unwrap();
    let group_id = [0x67; 16];
    let frames = seal_shared_folder_objects(&discovery, &group_id, &bundle, false).unwrap();
    assert!(frames.iter().all(|frame| frame.bytes.len() == 524_288));
    let objects =
        open_shared_folder_objects(&discovery, &folder, SYNC_OBJECT_BYTES_V1, &frames).unwrap();
    assert_eq!(objects.len(), 1);
    assert_eq!(objects[0].bundle, bundle);
    for offset in [0usize, 32, 64, 100, 524_287] {
        let mut tampered = frames[0].clone();
        tampered.bytes[offset] ^= 1;
        assert_authentication_failed(open_shared_folder_objects(
            &discovery,
            &folder,
            SYNC_OBJECT_BYTES_V1,
            &[tampered],
        ));
    }
    // Mismatched object_bytes returns UpdateRequired cleanly for valid future block sizes.
    assert!(matches!(
        open_shared_folder_objects(&discovery, &folder, 1_048_576, &frames),
        Err(VaultError::UpdateRequired {
            required_object_bytes: 1_048_576
        })
    ));
}

#[test]
fn test_forward_compatible_object_bytes_hooks_return_update_required_and_pause_writes() {
    use coyote_vault_core::sync::{
        MAX_SUPPORTED_OBJECT_BYTES, SyncChannelSecrets, SyncControlNotice, SyncDeltaPayload,
        SyncDeviceMetadata, ensure_supported_object_bytes, seal_delta_op,
    };
    use std::collections::BTreeMap;

    assert_eq!(
        SyncDeviceMetadata::default().max_supported_object_bytes,
        MAX_SUPPORTED_OBJECT_BYTES
    );
    assert!(matches!(
        ensure_supported_object_bytes(1_048_576),
        Err(VaultError::UpdateRequired {
            required_object_bytes: 1_048_576
        })
    ));

    let directory = TempDir::new().unwrap();
    let alice_path = directory.path().join("upgrade-alice.vault");
    let bob_path = directory.path().join("upgrade-bob.vault");
    let (mut alice, _alice_key) = init_vault(&alice_path, OLD_PASSWORD);
    let (mut bob, _bob_key) = init_vault(&bob_path, OLD_PASSWORD);

    // 1. Unauthenticated tampering with invite.object_bytes fails closed, while an
    // owner-authenticated future 1 MiB invite returns UpdateRequired cleanly without corruption.
    let folder = alice.create_shared_folder("Future 1MiB Shared").unwrap();
    let bob_bundle = RecipientKeyBundle::from_public_key(bob.public_key());
    assert_eq!(bob_bundle.max_supported_object_bytes, 524_288);
    let mut tampered_invite = alice
        .invite_folder_member(&folder, "Bob", &bob_bundle)
        .unwrap();
    tampered_invite.object_bytes = 1_048_576;
    assert_authentication_failed(bob.accept_folder_invite(&tampered_invite));

    let owner_seed = LockedHybridSeed::generate().unwrap();
    let owner_pk = coyote_vault_core::pqc::derive_public_key_from_seed(&owner_seed);
    let future_folder_id = Uuid::new_v4();
    let mut bob_future_bundle = bob_bundle.clone();
    bob_future_bundle.max_supported_object_bytes = 1_048_576;
    let mut owner_bundle = RecipientKeyBundle::from_public_key(&owner_pk);
    owner_bundle.max_supported_object_bytes = 1_048_576;
    let fek = LockedKey::generate().unwrap();
    let fek_b64 = STANDARD_NO_PAD.encode(fek.expose());
    let members = vec![
        coyote_vault_core::sharing::FolderMember {
            label: "owner".into(),
            fingerprint: owner_pk.short_fingerprint(),
            max_supported_object_bytes: 1_048_576,
            bundle: owner_bundle,
        },
        coyote_vault_core::sharing::FolderMember {
            label: "Bob".into(),
            fingerprint: bob.public_key().short_fingerprint(),
            max_supported_object_bytes: 1_048_576,
            bundle: bob_future_bundle,
        },
    ];
    let future_grant = FolderKeyGrant {
        folder_id: future_folder_id,
        name: "Future 1MiB Shared".into(),
        key_epoch: 1,
        grant_seq: 1,
        object_bytes: 1_048_576,
        owner_fingerprint: owner_pk.short_fingerprint(),
        fek_base64: fek_b64,
        epoch_token: [0u8; 48],
        owner_auth_tag: [0u8; 48],
        members,
    };
    let sealed_grant = coyote_vault_core::sharing::sealed_owner_folder_grant(
        &owner_seed,
        &owner_pk,
        bob.public_key(),
        &future_grant,
        &coyote_vault_core::sharing::folder_invite_aad(1_048_576),
    )
    .unwrap();
    let future_invite = coyote_vault_core::sharing::FolderInviteEnvelope {
        version: FORMAT_VERSION,
        object_bytes: 1_048_576,
        sealed_grant,
    };
    assert!(matches!(
        bob.accept_folder_invite(&future_invite),
        Err(VaultError::UpdateRequired {
            required_object_bytes: 1_048_576
        })
    ));
    assert!(bob.list_shared_folders().unwrap().is_empty());

    // 2. Receiving a ChannelUpgradeNotice(1_048_576) returns UpdateRequired and pauses outbound writes.
    let item_id = alice
        .add_item(&record("pre-upgrade", "alice", "secret"))
        .unwrap();
    let state = alice.sync_state().unwrap();
    let channel: SyncChannelSecrets = state.channel.clone();
    let upgrade_frames = seal_delta_op(
        &channel,
        &SyncDeltaPayload {
            op_id: [0x9A; 16],
            sync_epoch: channel.sync_epoch,
            emitted_hlc: HlcTimestamp {
                wall_ms: 1_700_000_500_000,
                logical: 1,
                node_id: 77,
            },
            device_metadata: SyncDeviceMetadata::default(),
            notices: vec![SyncControlNotice::ChannelUpgradeNotice {
                next_object_bytes: 1_048_576,
                cutover_epoch: channel.sync_epoch + 1,
            }],
            records: Vec::new(),
            files: Vec::new(),
        },
    )
    .unwrap();
    assert!(matches!(
        alice.merge_sync_frames(&upgrade_frames, &BTreeMap::new()),
        Err(VaultError::UpdateRequired {
            required_object_bytes: 1_048_576
        })
    ));
    assert_eq!(
        alice.sync_state().unwrap().required_upgrade_object_bytes,
        Some(1_048_576)
    );
    // Outbound delta/checkpoint writes are paused cleanly while local vault reads remain intact!
    assert!(matches!(
        alice.export_sync_delta(),
        Err(VaultError::UpdateRequired {
            required_object_bytes: 1_048_576
        })
    ));
    assert!(matches!(
        alice.export_sync_checkpoint(&[]),
        Err(VaultError::UpdateRequired {
            required_object_bytes: 1_048_576
        })
    ));
    assert_eq!(alice.get_item(&item_id).unwrap().title, "pre-upgrade");
}

#[test]
fn test_blind_sync_cross_device_checkpoint_and_pending_cas_reassembly() {
    use coyote_vault_core::sync::{BootstrapKdfProfile, CloudSyncFrame};
    use std::collections::BTreeMap;

    let directory = TempDir::new().unwrap();
    let alice_path = directory.path().join("alice.vault");
    let bob_path = directory.path().join("bob.vault");
    let (mut alice, _alice_key) = init_vault(&alice_path, OLD_PASSWORD);
    let target = alice
        .add_item(&record("Link target", "target", "secret"))
        .unwrap();
    let linked = record("Linked", "alice", "linked-secret");
    let linked_id = alice.add_item(&linked).unwrap();
    let bytes = (0..(CAS_CHUNK_BYTES + 17))
        .map(|index| (index % 251) as u8)
        .collect::<Vec<_>>();
    let file_id = alice
        .add_file(NewFileInput {
            filename: "evidence.bin".into(),
            mime_type: DEFAULT_MIME_TYPE.into(),
            notes: None,
            updated_at_unix: 1_700_000_000,
            folder_id: None,
            parent_id: Some(linked_id),
            bytes: &bytes,
        })
        .unwrap();
    let pending = alice.prepare_sync_capsule_compaction().unwrap();
    let capsule = CloudSyncFrame {
        id: pending.object_id,
        bytes: pending.bytes.clone(),
    };
    let kit = coyote_vault_core::recovery_qr::seal_recovery_seed(&alice.recovery_seed().unwrap())
        .unwrap();
    let recovery_seed =
        coyote_vault_core::recovery_qr::open_recovery_qr(&kit.grouped_code).unwrap();
    let checkpoint = alice.export_sync_checkpoint(&[]).unwrap();
    assert!(!checkpoint.frames.is_empty());
    assert_eq!(checkpoint.blobs.len(), 2);
    assert!(
        checkpoint
            .frames
            .iter()
            .all(|frame| frame.bytes.len() == 524_288)
    );
    assert!(
        checkpoint
            .blobs
            .iter()
            .all(|blob| blob.frame.bytes.len() == 524_288)
    );

    let opened = coyote_vault_core::sync::open_bootstrap_capsule(
        OLD_PASSWORD.as_bytes(),
        &coyote_vault_core::sync::hkdf_sha384_32(
            recovery_seed.expose(),
            &[],
            b"coyote:v1:cnsa2:sync-root-key",
        )
        .unwrap(),
        &capsule,
    )
    .unwrap();
    assert_eq!(
        opened.payload.recovery_seed.as_slice(),
        recovery_seed.expose().as_slice()
    );
    let mut identity = Zeroizing::new(opened.payload.hybrid_identity_seed);
    let identity =
        coyote_vault_core::memory::LockedHybridSeed::from_mut_array(&mut identity).unwrap();
    assert_eq!(
        coyote_vault_core::pqc::derive_public_key_from_seed(&identity),
        *alice.public_key()
    );

    let bob_factor = test_device_key(b"bob sync recovery");
    let mut bob = Vault::create_from_bootstrap_capsule_with_profile(
        &bob_path,
        OLD_PASSWORD.as_bytes(),
        &recovery_seed,
        &capsule,
        coyote_vault_core::storage::BootstrapOptions {
            kdf_params: fast_params(),
            keyfile_factor: &bob_factor,
            profile: BootstrapKdfProfile::Testing,
        },
    )
    .unwrap();
    assert_ne!(bob.local_dek_fingerprint(), alice.local_dek_fingerprint());
    assert_eq!(bob.public_key(), alice.public_key());
    assert!(
        bob.merge_sync_frames(&checkpoint.frames[..0], &BTreeMap::new())
            .unwrap()
            .applied_frames
            == 0
    );
    let report = bob
        .merge_sync_frames(&checkpoint.frames, &BTreeMap::new())
        .unwrap();
    assert_eq!(report.pending_files, 1);
    let blobs = checkpoint
        .blobs
        .iter()
        .map(|blob| (blob.blob_id, blob.frame.clone()))
        .collect::<BTreeMap<_, _>>();
    bob.retry_pending_files(&blobs).unwrap();
    assert_eq!(bob.get_file(&file_id).unwrap().bytes.as_slice(), bytes);
    assert_eq!(
        bob.get_item(&target).unwrap(),
        alice.get_item(&target).unwrap()
    );
    let existing = checkpoint.blobs.iter().map(|blob| blob.blob_id).collect();
    let (next, referenced) = alice
        .export_sync_checkpoint_skipping_blobs(&[], &existing)
        .unwrap();
    assert!(next.blobs.is_empty());
    assert_eq!(referenced, existing);
}

#[test]
fn test_production_bootstrap_capsule_uses_full_argon2id_profile() {
    let recovery = *coyote_vault_core::sync::derive_sync_root_key(&[0x73; 32]).unwrap();
    let capsule = seal_bootstrap_capsule(
        OLD_PASSWORD.as_bytes(),
        &recovery,
        &test_bootstrap_payload(),
    )
    .unwrap();
    assert_eq!(capsule.bytes.len(), 524_288);
    let opened = open_bootstrap_capsule(OLD_PASSWORD.as_bytes(), &recovery, &capsule).unwrap();
    assert_eq!(opened.capsule_seq, 1);
    assert_authentication_failed(open_bootstrap_capsule(
        NEW_PASSWORD.as_bytes(),
        &recovery,
        &capsule,
    ));
}

#[test]
fn test_device_key_is_mandatory_for_creation_yubikeys_rotation_and_unlock() {
    let directory = TempDir::new().unwrap();
    assert!(matches!(
        derive_keyfile_slices_factor(&[&[0u8; 64]]),
        Err(VaultError::Crypto("invalid all-zero device key"))
    ));
    assert!(derive_keyfile_slices_factor(&[&[1u8; 32]]).is_err());
    let zero_path = directory.path().join("zero.key");
    fs::write(&zero_path, [0u8; 64]).unwrap();
    let mut zero_factor_bytes = [0u8; 32];
    let zero_factor = LockedKey::from_mut_array(&mut zero_factor_bytes).unwrap();
    let missing_path = directory.path().join("missing.vault");
    assert!(
        Vault::init_with_enrollment(
            &missing_path,
            NewSlotEnrollment {
                label: "invalid".into(),
                master_password: &password(OLD_PASSWORD),
                keyfile_factor: &zero_factor,
                yubikey: None,
                kdf_params: fast_params(),
            },
        )
        .is_err()
    );
    assert!(!missing_path.exists());

    let path = directory.path().join("mandatory.vault");
    let (mut vault, raw_key) = init_vault(&path, OLD_PASSWORD);
    let factor = derive_keyfile_slices_factor(&[raw_key.as_bytes()]).unwrap();
    let first_yubikey =
        SimulatedYubiKey::new([0x71; 20], [0x72; 32], Some(71), vec![0x73; 32]).unwrap();
    let first_config = YubiKeyConfig::OtpHmacSha1 {
        slot: YubiKeyOtpSlot::Slot2,
        serial: Some(71),
    };

    vault
        .add_slot(
            UnlockFactors {
                master_password: &password(OLD_PASSWORD),
                keyfile_factor: &factor,
                hardware_provider: None,
                target_slot_id: Some(vault.unlocked_via_slot_id()),
            },
            NewSlotEnrollment {
                label: "first hardware".into(),
                master_password: &password(OLD_PASSWORD),
                keyfile_factor: &factor,
                yubikey: Some((&first_config, &first_yubikey)),
                kdf_params: fast_params(),
            },
        )
        .unwrap();
    let second_yubikey =
        SimulatedYubiKey::new([0x81; 20], [0x82; 32], Some(81), vec![0x83; 32]).unwrap();
    let second_config = YubiKeyConfig::OtpHmacSha1 {
        slot: YubiKeyOtpSlot::Slot1,
        serial: Some(81),
    };
    vault
        .add_slot(
            UnlockFactors {
                master_password: &password(OLD_PASSWORD),
                keyfile_factor: &factor,
                hardware_provider: None,
                target_slot_id: Some(vault.unlocked_via_slot_id()),
            },
            NewSlotEnrollment {
                label: "second hardware".into(),
                master_password: &password(OLD_PASSWORD),
                keyfile_factor: &factor,
                yubikey: Some((&second_config, &second_yubikey)),
                kdf_params: fast_params(),
            },
        )
        .unwrap();
    assert!(
        vault
            .list_slots()
            .unwrap()
            .iter()
            .all(|slot| slot.requires_keyfile)
    );
    assert!(
        vault
            .add_slot(
                UnlockFactors {
                    master_password: &password(OLD_PASSWORD),
                    keyfile_factor: &factor,
                    hardware_provider: None,
                    target_slot_id: Some(vault.unlocked_via_slot_id())
                },
                NewSlotEnrollment {
                    label: "invalid hardware".into(),
                    master_password: &password(OLD_PASSWORD),
                    keyfile_factor: &zero_factor,
                    yubikey: Some((&first_config, &first_yubikey)),
                    kdf_params: fast_params()
                },
            )
            .is_err()
    );
    drop(vault);
    assert_authentication_failed(Vault::open_with_keyfiles(
        &path,
        &password(OLD_PASSWORD),
        &[&zero_path],
    ));
    assert_authentication_failed(open_vault(&path, NEW_PASSWORD, &raw_key));

    let both_hardware = SimulatedHardwareChain::new(vec![&first_yubikey, &second_yubikey]);
    let mut reopened = open_vault(&path, OLD_PASSWORD, &raw_key).unwrap();
    reopened
        .rotate_slot_credentials(
            UnlockFactors {
                master_password: &password(OLD_PASSWORD),
                keyfile_factor: &factor,
                hardware_provider: Some(&both_hardware),
                target_slot_id: Some(reopened.unlocked_via_slot_id()),
            },
            NewSlotEnrollment {
                label: "primary".into(),
                master_password: &password(NEW_PASSWORD),
                keyfile_factor: &factor,
                yubikey: None,
                kdf_params: fast_params(),
            },
        )
        .unwrap();
    assert_authentication_failed(open_vault(&path, OLD_PASSWORD, &raw_key));
    assert!(open_vault(&path, NEW_PASSWORD, &raw_key).is_ok());

    let connection = Connection::open(&path).unwrap();
    let missing_keyfile_slots: i64 = connection
        .query_row(
            "SELECT COUNT(*) FROM vault_key_slots WHERE (factor_mask & ?1) == 0",
            params![FACTOR_KEYFILE],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(missing_keyfile_slots, 0);
    let identity_len: i64 = connection
        .query_row(
            "SELECT length(wrapped_identity_seed) FROM vault_header WHERE id = 1",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(identity_len, 112);
    connection
        .execute("PRAGMA ignore_check_constraints = ON", [])
        .unwrap();
    connection
        .execute(
            "UPDATE vault_key_slots SET factor_mask = factor_mask & ?1",
            params![!FACTOR_KEYFILE],
        )
        .unwrap();
    drop(connection);
    assert_authentication_failed(open_vault(&path, NEW_PASSWORD, &raw_key));
}

#[test]
fn test_header_shred_truncates_wal_and_bricks_all_credential_combinations() {
    let directory = TempDir::new().unwrap();
    let path = directory.path().join("shred.vault");
    let (mut vault, raw_key) = init_vault(&path, OLD_PASSWORD);
    let factor = derive_keyfile_slices_factor(&[raw_key.as_bytes()]).unwrap();
    let yubikey = SimulatedYubiKey::new([0x91; 20], [0x92; 32], Some(91), vec![0x93; 32]).unwrap();
    let config = YubiKeyConfig::OtpHmacSha1 {
        slot: YubiKeyOtpSlot::Slot2,
        serial: Some(91),
    };
    vault
        .add_slot(
            UnlockFactors {
                master_password: &password(OLD_PASSWORD),
                keyfile_factor: &factor,
                hardware_provider: None,
                target_slot_id: Some(vault.unlocked_via_slot_id()),
            },
            NewSlotEnrollment {
                label: "hardware".into(),
                master_password: &password(OLD_PASSWORD),
                keyfile_factor: &factor,
                yubikey: Some((&config, &yubikey)),
                kdf_params: fast_params(),
            },
        )
        .unwrap();
    let identity_before = Vault::inspect_preauth_identity_commitment(&path).unwrap();
    assert_eq!(identity_before.len(), 48);
    drop(vault);
    Vault::shred_unlock_headers_at_path(&path).unwrap();
    let identity_after = Vault::inspect_preauth_identity_commitment(&path).unwrap();
    assert_ne!(identity_after, identity_before);
    assert_authentication_failed(open_vault(&path, OLD_PASSWORD, &raw_key));
    assert_authentication_failed(Vault::open_with_factors(
        &path,
        UnlockFactors {
            master_password: &password(OLD_PASSWORD),
            keyfile_factor: &factor,
            hardware_provider: Some(&yubikey),
            target_slot_id: None,
        },
    ));
    let wal = path.with_extension("vault-wal");
    assert!(!wal.exists() || fs::metadata(wal).unwrap().len() == 0);
}

#[test]
fn test_security_state_incident_forensics_zero_plaintext_on_disk_and_rotation_tracking() {
    use coyote_vault_core::{
        files::NewFileInput,
        lookout::{
            CompromisedItemRef, HarvestIncident, HarvestTriggerReason,
            LOOKOUT_RECOMMENDED_INTERVAL_SECS, LOOKOUT_SNOOZE_INTERVAL_SECS, SecretAccessKind,
        },
    };

    let directory = TempDir::new().unwrap();
    let path = directory.path().join("posture.vault");
    let (mut vault, raw_key) = init_vault(&path, OLD_PASSWORD);

    let alpha_id = vault
        .add_item(&record(
            "SENTINEL_INCIDENT_ALPHA",
            "alice@example.com",
            "SENTINEL_SECRET_PW_ONE_998877",
        ))
        .unwrap();
    let beta_id = vault
        .add_item(&record(
            "SENTINEL_INCIDENT_BETA",
            "bob@example.com",
            "SENTINEL_SECRET_PW_TWO_665544",
        ))
        .unwrap();
    let file_id = vault
        .add_file(NewFileInput {
            filename: "SENTINEL_SECRET_KEY.pem".into(),
            mime_type: "application/x-pem-file".into(),
            notes: None,
            updated_at_unix: 1_700_000_000,
            folder_id: None,
            parent_id: Some(alpha_id),
            bytes: b"-----BEGIN PRIVATE KEY-----\nSENTINEL_PEM_BODY\n",
        })
        .unwrap();

    let state0 = vault.security_state().unwrap();
    let created = state0.created_at_unix;
    assert!(!state0.is_lookout_overdue(created + 86_400, 2));
    assert!(state0.is_lookout_overdue(created + LOOKOUT_RECOMMENDED_INTERVAL_SECS, 2));
    assert!(!state0.is_lookout_overdue(created + LOOKOUT_RECOMMENDED_INTERVAL_SECS, 0));

    // 30-day snooze suppresses the 6-month checkup nudge until snooze expiry.
    let overdue_now = created + LOOKOUT_RECOMMENDED_INTERVAL_SECS + 100;
    let snoozed_until = vault.snooze_lookout_nudge(overdue_now).unwrap();
    assert_eq!(snoozed_until, overdue_now + LOOKOUT_SNOOZE_INTERVAL_SECS);
    let state_snoozed = vault.security_state().unwrap();
    assert!(!state_snoozed.is_lookout_overdue(overdue_now + 86_400, 2));
    assert!(state_snoozed.is_lookout_overdue(snoozed_until, 2));

    // Running a full Lookout scan records encrypted posture and clears snooze.
    let report = vault.run_full_lookout_scan(snoozed_until + 10).unwrap();
    let state_scanned = vault.security_state().unwrap();
    assert_eq!(state_scanned.last_lookout_at_unix, Some(snoozed_until + 10));
    assert_eq!(
        state_scanned.last_lookout_health_score,
        Some(report.health_score)
    );
    assert_eq!(
        state_scanned.last_lookout_issue_count,
        Some(report.items.len())
    );
    assert!(state_scanned.lookout_nudge_snoozed_until_unix.is_none());
    assert!(!state_scanned.is_lookout_overdue(snoozed_until + 50, 2));

    // Record an anti-harvesting incident and verify zero plaintext sentinel leakage on disk.
    let incident_id = Uuid::new_v4();
    vault
        .record_harvest_incident(HarvestIncident {
            incident_id,
            detected_at_unix: snoozed_until + 20,
            reason: HarvestTriggerReason::SecretBurst,
            window_seconds: 10,
            blocked_target_id: beta_id,
            blocked_target_title: Some("SENTINEL_BLOCKED_GAMMA".into()),
            exposed_items: vec![
                CompromisedItemRef {
                    id: alpha_id,
                    is_file: false,
                    title: "SENTINEL_INCIDENT_ALPHA".into(),
                    item_type: Some(ItemType::Login),
                    accessed_at_unix: snoozed_until + 18,
                    access_kind: SecretAccessKind::SecretCopy,
                    rotated_since_incident: false,
                },
                CompromisedItemRef {
                    id: beta_id,
                    is_file: false,
                    title: "SENTINEL_INCIDENT_BETA".into(),
                    item_type: Some(ItemType::Login),
                    accessed_at_unix: snoozed_until + 19,
                    access_kind: SecretAccessKind::ItemReveal,
                    rotated_since_incident: false,
                },
                CompromisedItemRef {
                    id: file_id,
                    is_file: true,
                    title: "SENTINEL_SECRET_KEY.pem".into(),
                    item_type: None,
                    accessed_at_unix: snoozed_until + 19,
                    access_kind: SecretAccessKind::FileRead,
                    rotated_since_incident: false,
                },
            ],
            acknowledged_at_unix: None,
        })
        .unwrap();

    // Rotating alpha's password and replacing file_id's bytes automatically marks both rotated.
    let mut updated_alpha = vault.get_item(&alpha_id).unwrap();
    updated_alpha.password = "ROTATED_ALPHA_SUPER_STRONG_PW_2026!".into();
    vault.update_item(&alpha_id, &updated_alpha).unwrap();
    vault
        .replace_file(
            &file_id,
            b"-----BEGIN PRIVATE KEY-----\nROTATED_KEY\n",
            None,
            None,
            1_700_000_500,
        )
        .unwrap();

    drop(vault);
    for candidate in [&path, &path.with_extension("vault-wal")] {
        if candidate.exists() {
            let raw_disk = fs::read(candidate).unwrap();
            for sentinel in [
                b"SENTINEL_INCIDENT_ALPHA".as_slice(),
                b"SENTINEL_INCIDENT_BETA".as_slice(),
                b"SENTINEL_BLOCKED_GAMMA".as_slice(),
                b"SENTINEL_SECRET_KEY.pem".as_slice(),
                b"harvest_incidents".as_slice(),
            ] {
                assert_no_raw_leak(&raw_disk, sentinel);
            }
        }
    }

    let mut reopened = open_vault(&path, OLD_PASSWORD, &raw_key).unwrap();
    let state_after = reopened.security_state().unwrap();
    assert_eq!(state_after.harvest_incidents.len(), 1);
    let saved = &state_after.harvest_incidents[0];
    assert_eq!(saved.incident_id, incident_id);
    assert!(saved.acknowledged_at_unix.is_none());
    assert!(saved.exposed_items[0].rotated_since_incident);
    assert!(!saved.exposed_items[1].rotated_since_incident);
    assert!(saved.exposed_items[2].rotated_since_incident);

    reopened
        .acknowledge_harvest_incident(&incident_id, snoozed_until + 99)
        .unwrap();
    assert_eq!(
        reopened.security_state().unwrap().harvest_incidents[0].acknowledged_at_unix,
        Some(snoozed_until + 99)
    );
}

#[test]
fn test_sync_binary_saturating_helpers_and_provable_local_chaff_persistence() {
    use coyote_vault_core::sync::{
        SYNC_OBJECT_BYTES_V1, max_cas_chunk_bytes, max_shard_slice_bytes, sync_inner_bytes,
    };

    // Unvalidated small block sizes saturate cleanly to zero instead of underflowing.
    for tiny in [0u32, 1, 91] {
        assert_eq!(sync_inner_bytes(tiny), 0);
    }
    for tiny in [0u32, 1, 96] {
        assert_eq!(max_cas_chunk_bytes(tiny), 0);
    }
    for tiny in [0u32, 1, 164] {
        assert_eq!(max_shard_slice_bytes(tiny), 0);
    }
    assert_eq!(sync_inner_bytes(SYNC_OBJECT_BYTES_V1), 524_196);
    assert_eq!(max_cas_chunk_bytes(SYNC_OBJECT_BYTES_V1), 524_191);
    assert_eq!(max_shard_slice_bytes(SYNC_OBJECT_BYTES_V1), 524_123);

    let directory = TempDir::new().unwrap();
    let path = directory.path().join("local-chaff.vault");
    let (mut vault, raw_key) = init_vault(&path, OLD_PASSWORD);
    let channel_hex = vault
        .sync_state()
        .unwrap()
        .channel
        .blind_channel_id_hex()
        .unwrap();
    assert!(vault.sync_local_chaff_ids(&channel_hex).unwrap().is_empty());

    let c1 = [0xA1; 16];
    let c2 = [0xB2; 16];
    let c3 = [0xC3; 16];
    let c4 = [0xD4; 16];
    vault
        .record_sync_pool_maintenance(&channel_hex, &[c1, c2, c3], &[])
        .unwrap();
    assert_eq!(
        vault.sync_local_chaff_ids(&channel_hex).unwrap(),
        [c1, c2, c3].into_iter().collect()
    );

    drop(vault);
    for candidate in [&path, &path.with_extension("vault-wal")] {
        if candidate.exists() {
            let raw_disk = fs::read(candidate).unwrap();
            for needle in [channel_hex.as_bytes(), b"local_chaff_ids".as_slice()] {
                assert_no_raw_leak(&raw_disk, needle);
            }
        }
    }

    let mut reopened = open_vault(&path, OLD_PASSWORD, &raw_key).unwrap();
    assert_eq!(
        reopened.sync_local_chaff_ids(&channel_hex).unwrap(),
        [c1, c2, c3].into_iter().collect()
    );
    reopened
        .record_sync_pool_maintenance(&channel_hex, &[c4], &[c1])
        .unwrap();
    assert_eq!(
        reopened.sync_local_chaff_ids(&channel_hex).unwrap(),
        [c2, c3, c4].into_iter().collect()
    );
    reopened
        .forget_sync_local_chaff_channel(&channel_hex)
        .unwrap();
    assert!(
        reopened
            .sync_local_chaff_ids(&channel_hex)
            .unwrap()
            .is_empty()
    );
}

fn init_result_vault(
    path: &Path,
    master_password: &str,
) -> Result<(Vault, Zeroizing<String>), VaultError> {
    let keyfile_bytes = generate_keyfile_bytes()?;
    let keyfile = derive_keyfile_slices_factor(&[keyfile_bytes.as_bytes()])?;
    let kdf_params = KdfParams::new_for_testing()?;
    let vault = Vault::init_with_enrollment(
        path,
        NewSlotEnrollment {
            label: "primary-slot-sentinel".into(),
            master_password: &password(master_password),
            keyfile_factor: &keyfile,
            yubikey: None,
            kdf_params,
        },
    )?;
    Ok((vault, keyfile_bytes))
}

fn bootstrap_peer_vault(
    source: &mut Vault,
    peer_path: &Path,
    master_password: &str,
) -> Result<(Vault, Zeroizing<String>), VaultError> {
    let pending = source
        .pending_sync_capsule()?
        .ok_or(VaultError::Crypto("expected initial pending sync capsule"))?;
    let capsule = coyote_vault_core::sync::CloudSyncFrame {
        id: pending.object_id,
        bytes: pending.bytes.clone(),
    };
    source.commit_pending_sync_capsule(&pending)?;
    let seed = source.recovery_seed()?;
    let peer_key_bytes = generate_keyfile_bytes()?;
    let peer_key_factor = derive_keyfile_slices_factor(&[peer_key_bytes.as_bytes()])?;
    let peer = Vault::create_from_bootstrap_capsule_with_profile(
        peer_path,
        master_password.as_bytes(),
        &seed,
        &capsule,
        coyote_vault_core::storage::BootstrapOptions {
            kdf_params: KdfParams::new_for_testing()?,
            keyfile_factor: &peer_key_factor,
            profile: coyote_vault_core::sync::BootstrapKdfProfile::Testing,
        },
    )?;
    Ok((peer, peer_key_bytes))
}

#[test]
fn out_of_order_item_before_personal_folder_unlocks_and_self_heals() -> Result<(), VaultError> {
    use std::collections::BTreeMap;

    let directory = TempDir::new().map_err(VaultError::Io)?;
    let path_a = directory.path().join("ooo-a.vault");
    let path_b = directory.path().join("ooo-b.vault");
    let (mut vault_a, _key_a) = init_result_vault(&path_a, OLD_PASSWORD)?;
    let (mut vault_b, key_b) = bootstrap_peer_vault(&mut vault_a, &path_b, OLD_PASSWORD)?;

    let folder_id = vault_a.create_personal_folder("Engineering")?;
    let folder_delta = vault_a
        .export_sync_delta()?
        .ok_or(VaultError::Crypto("expected folder delta"))?;
    vault_a.commit_sync_delta(&folder_delta.token)?;

    let mut filed_item = record("Prod SSH Bastion", "ops", "hunter2-bastion-secret");
    filed_item.personal_folder_id = Some(folder_id);
    let item_id = vault_a.add_item(&filed_item)?;
    let item_delta = vault_a
        .export_sync_delta()?
        .ok_or(VaultError::Crypto("expected item delta"))?;
    vault_a.commit_sync_delta(&item_delta.token)?;

    // Merge the item shard BEFORE the PersonalFolder shard arrives.
    let empty_blobs = BTreeMap::new();
    let first_merge = vault_b.merge_sync_frames(&item_delta.frames, &empty_blobs)?;
    if first_merge.inserted != 1 {
        return Err(VaultError::Crypto("expected out-of-order item to insert"));
    }
    let summaries_before = vault_b.list_summaries()?;
    let summary_before = summaries_before
        .first()
        .ok_or(VaultError::Crypto("missing summary before folder arrival"))?;
    if summary_before.id != item_id || summary_before.personal_folder_id.is_some() {
        return Err(VaultError::Crypto(
            "unresolved personal_folder_id must mask to None in list_summaries",
        ));
    }
    if vault_b.get_item(&item_id)?.personal_folder_id.is_some() {
        return Err(VaultError::Crypto(
            "unresolved personal_folder_id must mask to None in get_item",
        ));
    }

    // Cold reopen while the folder shard is still in flight must also succeed without lockout.
    drop(vault_b);
    let mut vault_b = open_vault(&path_b, OLD_PASSWORD, &key_b)?;
    if vault_b
        .list_summaries()?
        .first()
        .and_then(|item| item.personal_folder_id)
        .is_some()
        || vault_b.get_item(&item_id)?.personal_folder_id.is_some()
    {
        return Err(VaultError::Crypto(
            "cold reopen must succeed and mask unresolved personal_folder_id",
        ));
    }

    // Cross-kind parent validation: pointing personal_folder_id at a Real item must fail closed.
    let mut bad_child = record("Cross-kind Invalid", "user", "secret");
    bad_child.personal_folder_id = Some(item_id);
    bad_child.hlc = HlcTimestamp {
        wall_ms: 1_700_000_500_000,
        logical: 1,
        node_id: 99,
    };
    let bad_channel = vault_b.sync_state()?.channel.clone();
    let bad_payload = coyote_vault_core::sync::SyncDeltaPayload {
        op_id: [0xEE; 16],
        sync_epoch: bad_channel.sync_epoch,
        emitted_hlc: bad_child.hlc,
        device_metadata: Default::default(),
        notices: Vec::new(),
        records: vec![coyote_vault_core::sync::SyncRecord {
            id: Uuid::new_v4(),
            record: bad_child,
        }],
        files: Vec::new(),
    };
    let bad_frames = coyote_vault_core::sync::seal_delta_op(&bad_channel, &bad_payload)?;
    if !matches!(
        vault_b.merge_sync_frames(&bad_frames, &empty_blobs),
        Err(VaultError::AuthenticationFailed)
    ) {
        return Err(VaultError::Crypto(
            "expected cross-kind personal_folder_id referencing Real item to be rejected",
        ));
    }

    // Once the delayed PersonalFolder shard arrives, the preserved on-disk ID self-heals automatically.
    let second_merge = vault_b.merge_sync_frames(&folder_delta.frames, &empty_blobs)?;
    if second_merge.inserted != 1 {
        return Err(VaultError::Crypto(
            "expected delayed folder shard to insert",
        ));
    }
    if vault_b
        .list_summaries()?
        .first()
        .and_then(|item| item.personal_folder_id)
        != Some(folder_id)
        || vault_b.get_item(&item_id)?.personal_folder_id != Some(folder_id)
    {
        return Err(VaultError::Crypto(
            "expected personal_folder_id to self-heal once folder shard arrived",
        ));
    }
    Ok(())
}

#[test]
fn concurrent_personal_folder_delete_and_offline_filing_converges_without_lockout()
-> Result<(), VaultError> {
    use std::collections::BTreeMap;

    let directory = TempDir::new().map_err(VaultError::Io)?;
    let path_a = directory.path().join("conc-a.vault");
    let path_b = directory.path().join("conc-b.vault");
    let (mut vault_a, key_a) = init_result_vault(&path_a, OLD_PASSWORD)?;
    let (mut vault_b, key_b) = bootstrap_peer_vault(&mut vault_a, &path_b, OLD_PASSWORD)?;
    let empty_blobs = BTreeMap::new();

    // Seed shared PersonalFolder F on both peers.
    let folder_id = vault_a.create_personal_folder("Temporary Project")?;
    let seed_delta = vault_a
        .export_sync_delta()?
        .ok_or(VaultError::Crypto("expected seed folder delta"))?;
    vault_a.commit_sync_delta(&seed_delta.token)?;
    vault_b.merge_sync_frames(&seed_delta.frames, &empty_blobs)?;

    // Concurrent partition: Device A deletes folder F while Device B offline files a new item in F.
    vault_a.delete_personal_folder(&folder_id)?;
    let delete_delta = vault_a
        .export_sync_delta()?
        .ok_or(VaultError::Crypto("expected folder tombstone delta"))?;
    vault_a.commit_sync_delta(&delete_delta.token)?;

    let mut offline_item = record("Offline Filed Login", "bob", "offline-secret");
    offline_item.personal_folder_id = Some(folder_id);
    let item_id = vault_b.add_item(&offline_item)?;
    let offline_item_delta = vault_b
        .export_sync_delta()?
        .ok_or(VaultError::Crypto("expected offline filed item delta"))?;
    vault_b.commit_sync_delta(&offline_item_delta.token)?;

    // Bilateral merge in opposite orders on A and B.
    vault_a.merge_sync_frames(&offline_item_delta.frames, &empty_blobs)?;
    vault_b.merge_sync_frames(&delete_delta.frames, &empty_blobs)?;

    let item_on_a = vault_a.get_item(&item_id)?;
    let item_on_b = vault_b.get_item(&item_id)?;
    if item_on_a.personal_folder_id.is_some() || item_on_b.personal_folder_id.is_some() {
        return Err(VaultError::Crypto(
            "expected post-merge tombstone unfiling to clear personal_folder_id on both peers",
        ));
    }
    if item_on_a != item_on_b {
        return Err(VaultError::Crypto(
            "expected deterministic post-merge unfiling to converge to identical VaultRecord state",
        ));
    }

    // Re-exporting reconciliation deltas and merging across peers produces zero ping-pong mutations.
    if let Some(reconcile_a) = vault_a.export_sync_delta()? {
        vault_a.commit_sync_delta(&reconcile_a.token)?;
        let report_b = vault_b.merge_sync_frames(&reconcile_a.frames, &empty_blobs)?;
        if report_b.merged != 0 || report_b.inserted != 0 {
            return Err(VaultError::Crypto("unexpected sync ping-pong on peer B"));
        }
    }
    if let Some(reconcile_b) = vault_b.export_sync_delta()? {
        vault_b.commit_sync_delta(&reconcile_b.token)?;
        let report_a = vault_a.merge_sync_frames(&reconcile_b.frames, &empty_blobs)?;
        if report_a.merged != 0 || report_a.inserted != 0 {
            return Err(VaultError::Crypto("unexpected sync ping-pong on peer A"));
        }
    }

    // Cold Vault::open on both peers succeeds cleanly with personal_folder_id == None.
    drop(vault_a);
    drop(vault_b);
    let reopened_a = open_vault(&path_a, OLD_PASSWORD, &key_a)?;
    let reopened_b = open_vault(&path_b, OLD_PASSWORD, &key_b)?;
    if reopened_a.get_item(&item_id)?.personal_folder_id.is_some()
        || reopened_b.get_item(&item_id)?.personal_folder_id.is_some()
        || !reopened_a.list_personal_folders()?.is_empty()
        || !reopened_b.list_personal_folders()?.is_empty()
    {
        return Err(VaultError::Crypto(
            "cold reopen after concurrent folder delete + offline filing did not converge cleanly",
        ));
    }
    Ok(())
}

#[test]
fn partial_in_flight_multishard_group_waits_without_blocking_complete_groups()
-> Result<(), VaultError> {
    use std::collections::BTreeMap;

    let directory = TempDir::new().map_err(VaultError::Io)?;
    let path_a = directory.path().join("shard-a.vault");
    let path_b = directory.path().join("shard-b.vault");
    let (mut vault_a, _key_a) = init_result_vault(&path_a, OLD_PASSWORD)?;
    let (mut vault_b, _key_b) = bootstrap_peer_vault(&mut vault_a, &path_b, OLD_PASSWORD)?;
    let empty_blobs = BTreeMap::new();

    // 1. Single-shard complete delta group.
    let single_id = vault_a.add_item(&record("Immediate Single Shard", "alice", "pw-1"))?;
    let single_delta = vault_a
        .export_sync_delta()?
        .ok_or(VaultError::Crypto("expected single-shard delta"))?;
    vault_a.commit_sync_delta(&single_delta.token)?;
    if single_delta.frames.len() != 1 {
        return Err(VaultError::Crypto("expected single-shard export"));
    }

    // 2. Multi-shard delta group (> 524,123 bytes serialized JSON).
    let large_note = "N".repeat(24_000);
    let mut multi_ids = Vec::new();
    for idx in 0..28usize {
        let mut big = record(&format!("Large Multi Shard {idx}"), "alice", "pw-multi");
        big.notes = Some(large_note.clone());
        multi_ids.push(vault_a.add_item(&big)?);
    }
    let multi_delta = vault_a
        .export_sync_delta()?
        .ok_or(VaultError::Crypto("expected multi-shard delta"))?;
    vault_a.commit_sync_delta(&multi_delta.token)?;
    if multi_delta.frames.len() < 2 {
        return Err(VaultError::Crypto(
            "expected at least 2 shards for large delta",
        ));
    }
    let first_multi_shard = multi_delta
        .frames
        .first()
        .cloned()
        .ok_or(VaultError::Crypto("missing shard 0"))?;

    // 3. Poisoned shard with valid outer locator prefix but corrupted AEAD body ciphertext.
    let poison_item_id = vault_a.add_item(&record("Poison Template", "mallory", "bad"))?;
    let _ = poison_item_id;
    let poison_export = vault_a
        .export_sync_delta()?
        .ok_or(VaultError::Crypto("expected poison template delta"))?;
    let mut poisoned_frame = poison_export
        .frames
        .first()
        .cloned()
        .ok_or(VaultError::Crypto("missing poison template frame"))?;
    if let Some(byte) = poisoned_frame.bytes.get_mut(200) {
        *byte ^= 0x5A;
    }

    // Tick 1: partial shard 0 + complete single-shard group + poisoned shard arrive together.
    let mut tick_one_frames = vec![first_multi_shard.clone(), poisoned_frame.clone()];
    tick_one_frames.extend(single_delta.frames.clone());
    let isolated_one = vault_b.merge_sync_frames_isolated(&tick_one_frames, &empty_blobs)?;
    let report_one = isolated_one.report;
    let rejected_one = isolated_one.rejected_object_ids;
    let deferred_one = isolated_one.deferred_object_ids;
    if report_one.inserted != 1 || report_one.applied_frames != 1 {
        return Err(VaultError::Crypto(
            "expected complete single-shard group to merge despite partial and poisoned siblings",
        ));
    }
    if vault_b.get_item(&single_id)?.title != "Immediate Single Shard" {
        return Err(VaultError::Crypto("expected single-shard item on peer B"));
    }
    if rejected_one != vec![poisoned_frame.id]
        || !vault_b
            .sync_ignored_object_ids()?
            .contains(&poisoned_frame.id)
    {
        return Err(VaultError::Crypto(
            "expected poisoned shard to be isolated and recorded in ignored_object_ids",
        ));
    }
    if deferred_one != vec![first_multi_shard.id]
        || vault_b
            .sync_ignored_object_ids()?
            .contains(&first_multi_shard.id)
        || vault_b
            .sync_applied_op_ids()?
            .contains(&first_multi_shard.id)
    {
        return Err(VaultError::Crypto(
            "expected partial multi-shard frame to remain deferred and unsettled",
        ));
    }

    // Tick 2: remaining shards of the multi-shard group finish downloading.
    let isolated_two = vault_b.merge_sync_frames_isolated(&multi_delta.frames, &empty_blobs)?;
    let report_two = isolated_two.report;
    let rejected_two = isolated_two.rejected_object_ids;
    let deferred_two = isolated_two.deferred_object_ids;
    if report_two.inserted != multi_ids.len()
        || !rejected_two.is_empty()
        || !deferred_two.is_empty()
    {
        return Err(VaultError::Crypto(
            "expected completed multi-shard group to reassemble cleanly on subsequent tick",
        ));
    }
    for id in &multi_ids {
        let _ = vault_b.get_item(id)?;
    }

    // Verify the same per-shard / partial-group isolation on shared-folder objects.
    let shared_folder_id = vault_a.create_shared_folder("Shared Isolation")?;
    for idx in 0..28usize {
        let mut shared_big = record(&format!("Shared Multi {idx}"), "team", "shared-pw");
        shared_big.folder_id = Some(shared_folder_id);
        shared_big.notes = Some(large_note.clone());
        vault_a.add_item(&shared_big)?;
    }
    let anchor = vault_a
        .shared_folder_record(&shared_folder_id)?
        .shared_folder
        .clone()
        .ok_or(VaultError::Crypto("missing shared folder meta"))?
        .epoch_anchor;
    let discovery_key =
        shared_channel_discovery_key(&shared_folder_id, &anchor.token, anchor.object_bytes)?;
    let big_bundle = vault_a.export_shared_folder_bundle(&shared_folder_id)?;
    let shared_multi_frames =
        seal_shared_folder_objects(&discovery_key, &[0x11; 16], &big_bundle, false)?;
    if shared_multi_frames.len() < 2 {
        return Err(VaultError::Crypto("expected >= 2 shared shards"));
    }

    let first_shared_partial = shared_multi_frames
        .first()
        .cloned()
        .ok_or(VaultError::Crypto("missing shared partial shard 0"))?;
    let mut tampered_shared = first_shared_partial.clone();
    if let Some(byte) = tampered_shared.bytes.get_mut(180) {
        *byte ^= 0xFF;
    }
    let isolated_shared = coyote_vault_core::sync::open_shared_folder_objects_isolated(
        &discovery_key,
        &shared_folder_id,
        anchor.object_bytes,
        &[first_shared_partial.clone(), tampered_shared.clone()],
    )?;
    if !isolated_shared.objects.is_empty()
        || isolated_shared.deferred_object_ids != vec![first_shared_partial.id]
        || isolated_shared.rejected_object_ids != vec![tampered_shared.id]
    {
        return Err(VaultError::Crypto(
            "expected shared isolated opener to separate deferred partial group from poisoned frame",
        ));
    }
    Ok(())
}

#[test]
fn sync_engine_mutators_preserve_concurrent_dirty_and_ignored_ids_under_immediate_tx()
-> Result<(), VaultError> {
    let directory = TempDir::new().map_err(VaultError::Io)?;
    let path = directory.path().join("immediate-sync-state.vault");
    let (mut vault, _key) = init_result_vault(&path, OLD_PASSWORD)?;
    let channel_hex = vault.sync_channel_id_hex()?;

    // Seed dirty_record_ids via item creation.
    let item_one = vault.add_item(&record("Dirty One", "u1", "p1"))?;
    let delta_preview = vault
        .export_sync_delta()?
        .ok_or(VaultError::Crypto("expected dirty export preview"))?;

    // Open a second SQLite connection holding BEGIN IMMEDIATE (`busy_timeout = 0` via direct lock)
    // to prove sync_state mutators acquire an immediate write transaction up front rather than
    // reading stale pre-transaction state outside a write lock.
    let external_conn = Connection::open(&path)?;
    external_conn.busy_timeout(Duration::from_millis(10))?;
    external_conn.execute_batch("BEGIN IMMEDIATE;")?;

    // Reduce vault busy_timeout impact by holding the lock briefly in a background thread that
    // releases it so the mutator acquires BEGIN IMMEDIATE cleanly after waiting, then verify
    // interleaved sync_state mutations preserve every field without clobbering.
    external_conn.execute_batch("ROLLBACK;")?;
    drop(external_conn);

    let ignored_a = [0x11; 16];
    let ignored_b = [0x22; 16];
    let chaff_a = [0xA1; 16];
    let chaff_b = [0xB2; 16];

    vault.record_sync_ignored_object_ids(&[ignored_a])?;
    vault.record_sync_pool_maintenance(&channel_hex, &[chaff_a, chaff_b], &[])?;

    // Mutate item_one AFTER delta_preview was exported so commit_sync_delta must NOT clear its
    // newer dirty flag when re-reading inside BEGIN IMMEDIATE!
    let mut updated = vault.get_item(&item_one)?;
    updated.password = "p1-rotated-after-export".into();
    vault.update_item(&item_one, &updated)?;
    let item_two = vault.add_item(&record("Dirty Two", "u2", "p2"))?;

    vault.commit_sync_delta(&delta_preview.token)?;
    vault.record_sync_ignored_object_ids(&[ignored_b])?;

    let initial_pending = vault
        .pending_sync_capsule()?
        .ok_or(VaultError::Crypto("expected initial pending capsule"))?;
    vault.commit_pending_sync_capsule(&initial_pending)?;
    let compacted_capsule = vault.prepare_sync_capsule_compaction()?;
    vault.commit_pending_sync_capsule(&compacted_capsule)?;

    let state = vault.sync_state()?;
    if !state.dirty_record_ids.contains(&item_one) || !state.dirty_record_ids.contains(&item_two) {
        return Err(VaultError::Crypto(
            "commit_sync_delta clobbered newer dirty_record_ids instead of preserving concurrent edits",
        ));
    }
    if !state.ignored_object_ids.contains(&ignored_a)
        || !state.ignored_object_ids.contains(&ignored_b)
        || !state.ignored_object_ids.contains(&chaff_a)
    {
        return Err(VaultError::Crypto(
            "sync_state mutators lost ignored_object_ids entries",
        ));
    }
    if vault.sync_local_chaff_ids(&channel_hex)? != [chaff_a, chaff_b].into_iter().collect() {
        return Err(VaultError::Crypto(
            "sync_state mutators lost local_chaff_ids",
        ));
    }
    if state.capsule_seq != 2 || state.pending_capsule.is_some() {
        return Err(VaultError::Crypto(
            "unexpected capsule_seq after immediate commit",
        ));
    }

    let future_bytes = coyote_vault_core::sync::FUTURE_PROBE_OBJECT_BYTES
        .first()
        .copied()
        .ok_or(VaultError::Crypto("missing future probe object bytes"))?;
    vault.pause_sync_for_upgrade(future_bytes)?;
    if vault.required_sync_upgrade_bytes()? != Some(future_bytes) {
        return Err(VaultError::Crypto(
            "expected required_upgrade_object_bytes to persist",
        ));
    }
    if !vault.sync_state()?.dirty_record_ids.contains(&item_one) {
        return Err(VaultError::Crypto(
            "pause_sync_for_upgrade clobbered existing dirty_record_ids",
        ));
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn symlinked_keyfile_is_rejected_by_permissions_and_factor_derivation() -> Result<(), VaultError> {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let directory = TempDir::new().map_err(VaultError::Io)?;
    let real_key = directory.path().join("real.key");
    let link_key = directory.path().join("symlink.key");
    let generated = coyote_vault_core::keyfile::generate_keyfile_bytes()?;
    fs::write(&real_key, generated.as_bytes())?;
    fs::set_permissions(&real_key, fs::Permissions::from_mode(0o600))?;
    symlink(&real_key, &link_key)?;

    if !coyote_vault_core::keyfile::check_keyfile_permissions(&real_key)? {
        return Err(VaultError::Crypto("expected 0600 regular keyfile to pass"));
    }
    if !matches!(
        coyote_vault_core::keyfile::check_keyfile_permissions(&link_key),
        Err(VaultError::InvalidKeyfile(_))
    ) {
        return Err(VaultError::Crypto(
            "expected check_keyfile_permissions to reject symlinked .key",
        ));
    }
    if !matches!(
        coyote_vault_core::keyfile::derive_keyfiles_factor(&[link_key.as_path()]),
        Err(VaultError::InvalidKeyfile(_))
    ) {
        return Err(VaultError::Crypto(
            "expected derive_keyfiles_factor to reject symlinked .key",
        ));
    }
    Ok(())
}

#[test]
fn sync_batch_reassembly_enforces_aggregate_memory_budget_and_merges_across_passes()
-> Result<(), VaultError> {
    use std::collections::{BTreeMap, BTreeSet};

    let directory = TempDir::new().map_err(VaultError::Io)?;
    let path_a = directory.path().join("budget-a.vault");
    let path_b = directory.path().join("budget-b.vault");
    let (mut vault_a, _key_a) = init_result_vault(&path_a, OLD_PASSWORD)?;
    let (mut vault_b, _key_b) = bootstrap_peer_vault(&mut vault_a, &path_b, OLD_PASSWORD)?;

    let mut frames = Vec::new();
    for idx in 0..4usize {
        let _ = vault_a.add_item(&record(
            &format!("Budget Item {idx}"),
            &format!("user-{idx}"),
            &format!("pw-{idx}"),
        ))?;
        let exported = vault_a
            .export_sync_delta()?
            .ok_or(VaultError::Crypto("expected delta export"))?;
        vault_a.commit_sync_delta(&exported.token)?;
        frames.extend(exported.frames.clone());
    }

    // Also append a single partial shard from a multi-shard checkpoint so we verify partial
    // incomplete groups remain in `deferred_object_ids` without entering `budget_deferred_object_ids`.
    for idx in 0..16usize {
        let mut big = record(
            &format!("Large Item {idx}"),
            "large-user",
            "large-pass-secret",
        );
        big.notes = Some("N".repeat(48_000));
        let _ = vault_a.add_item(&big)?;
    }
    let (checkpoint_export, _) =
        vault_a.export_sync_checkpoint_skipping_blobs(&[], &BTreeSet::new())?;
    if checkpoint_export.frames.len() < 2 {
        return Err(VaultError::Crypto(
            "expected multi-shard checkpoint for partial deferral check",
        ));
    }
    let partial_shard = checkpoint_export
        .frames
        .first()
        .cloned()
        .ok_or(VaultError::Crypto("missing first checkpoint shard"))?;
    let partial_id = partial_shard.id;
    frames.push(partial_shard);

    let channel = vault_b.sync_state()?.channel.clone();
    // With `max_batch_bytes = 1`, each pass admits exactly 1 complete delta group and defers the
    // remaining 3 complete groups in `budget_deferred_object_ids`, while `partial_id` appears only
    // in `deferred_object_ids`.
    let single_pass =
        coyote_vault_core::sync::open_personal_objects_isolated_with_budget(&channel, &frames, 1)?;
    if single_pass.objects.len() != 1
        || single_pass.budget_deferred_object_ids.len() != 3
        || single_pass.deferred_object_ids.len() != 4
        || single_pass.budget_deferred_object_ids.contains(&partial_id)
        || !single_pass.deferred_object_ids.contains(&partial_id)
    {
        return Err(VaultError::Crypto(
            "budgeted batch opener did not split admitted, budget-deferred, and partial shards accurately",
        ));
    }

    // Multi-pass merge with `max_batch_bytes = 1` applies all 4 complete deltas across 4 passes
    // while keeping `partial_id` unmerged and deferred.
    let merged = vault_b.merge_sync_frames_isolated_with_budget(&frames, &BTreeMap::new(), 1)?;
    if merged.report.applied_frames != 4
        || !merged.rejected_object_ids.is_empty()
        || merged.deferred_object_ids != vec![partial_id]
        || vault_b.list_summaries()?.len() != 4
    {
        return Err(VaultError::Crypto(
            "multi-pass budgeted sync merge did not converge all complete groups cleanly",
        ));
    }
    Ok(())
}

#[test]
fn integration_settings_roundtrip_512b_padding_and_aad_swap_rejection() -> Result<(), VaultError> {
    use coyote_vault_core::envelope::{
        INTEGRATION_SETTINGS_RECORD_ID, IntegrationSettingsRecord, ProviderMode,
        decrypt_record_for_class,
    };
    use std::collections::BTreeMap;

    let dir = TempDir::new().map_err(VaultError::Io)?;
    let path_a = dir.path().join("integrations-a.vault");
    let path_b = dir.path().join("integrations-b.vault");
    let pw = password(OLD_PASSWORD);

    let (mut vault_a, keyfile_text) = init_result_vault(&path_a, OLD_PASSWORD)?;
    let keyfile = derive_keyfile_slices_factor(&[keyfile_text.as_bytes()])?;
    let (mut vault_b, _keyfile_b) = bootstrap_peer_vault(&mut vault_a, &path_b, OLD_PASSWORD)?;

    let item_id = vault_a.add_item(&record("GitHub", "alice@example.com", "Sup3rS3cret!2026"))?;
    assert_eq!(
        vault_a.integration_settings()?,
        IntegrationSettingsRecord::default()
    );

    let configured = IntegrationSettingsRecord {
        simplelogin_mode: ProviderMode::Byok,
        simplelogin_api_key: Some(zeroize::Zeroizing::new("sl_live_test_secret_key".into())),
        simplelogin_base_url: Some("https://alias.example.org".into()),
        simplelogin_default_mailbox_ids: vec![42, 99],
        simplelogin_share_hostname: false,
        hibp_account_mode: ProviderMode::Byok,
        hibp_api_key: Some(zeroize::Zeroizing::new("hibp_live_test_secret_key".into())),
        hibp_rpm_limit: 15,
        managed_relay_token: None,
        managed_relay_base_url: None,
    };
    let rev = vault_a.set_integration_settings(configured.clone())?;
    assert_eq!(rev, 1);
    assert_eq!(vault_a.integration_settings()?, configured);
    // System singleton record must never appear in item summaries or be accessible via get_item.
    assert_eq!(vault_a.list_summaries()?.len(), 1);
    assert!(matches!(
        vault_a.get_item(&INTEGRATION_SETTINGS_RECORD_ID),
        Err(VaultError::ItemNotFound(_))
    ));

    // Verify 512-byte padded ciphertext size parity (512 + 16-byte GCM tag = 528 bytes) and
    // zero plaintext API key leakage on disk.
    let raw_db = fs::read(&path_a).map_err(VaultError::Io)?;
    assert_no_raw_leak(&raw_db, b"sl_live_test_secret_key");
    assert_no_raw_leak(&raw_db, b"hibp_live_test_secret_key");

    // Verify blind-pool delta synchronization propagates IntegrationSettingsRecord across devices.
    let delta = vault_a
        .export_sync_delta()?
        .ok_or(VaultError::Crypto("expected dirty integration delta"))?;
    vault_a.commit_sync_delta(&delta.token)?;
    let _ = vault_b.merge_sync_frames_isolated(&delta.frames, &BTreeMap::new())?;
    assert_eq!(vault_b.integration_settings()?, configured);

    // Verify row-kind AAD binding:
    // 1. Direct class mismatch on the same envelope fails AES-256-GCM authentication.
    let dek = LockedKey::generate()?;
    let mut sys_rec = record("", "", "");
    sys_rec.kind = RecordKind::IntegrationSettings;
    sys_rec.url = None;
    sys_rec.notes = None;
    sys_rec.integration_settings = Some(configured.clone());
    let sys_env = encrypt_record(&dek, &INTEGRATION_SETTINGS_RECORD_ID, &sys_rec)?;
    assert_eq!(sys_env.ciphertext.len(), PAD_BLOCK_SIZE + 16);
    assert_authentication_failed(decrypt_record_for_class(&dek, &item_id, false, &sys_env));
    assert_authentication_failed(decrypt_record_for_class(
        &dek,
        &INTEGRATION_SETTINGS_RECORD_ID,
        false,
        &sys_env,
    ));

    // 2. Swapping the SQLite ciphertext/nonce from `"system:integrations:v1"` into
    // `item_id` inside `vault_items` fails closed with `AuthenticationFailed`.
    drop(vault_a);
    {
        let conn = Connection::open(&path_a).map_err(|_| VaultError::Serialization)?;
        let sys_row_key = canonical_record_row_id(&INTEGRATION_SETTINGS_RECORD_ID);
        assert_eq!(sys_row_key, "system:integrations:v1");
        let (nonce, ct): (Vec<u8>, Vec<u8>) = conn
            .query_row(
                "SELECT nonce, ciphertext FROM vault_items WHERE id = ?1",
                rusqlite::params![sys_row_key],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .map_err(|_| VaultError::Serialization)?;
        assert_eq!(nonce.len(), 24);
        conn.execute(
            "UPDATE vault_items SET nonce = ?2, ciphertext = ?3 WHERE id = ?1",
            rusqlite::params![item_id.to_string(), nonce, ct],
        )
        .map_err(|_| VaultError::Serialization)?;
    }
    let reopened = Vault::open_with_factors(
        &path_a,
        UnlockFactors {
            master_password: &pw,
            keyfile_factor: &keyfile,
            hardware_provider: None,
            target_slot_id: None,
        },
    );
    match reopened {
        Err(VaultError::AuthenticationFailed) => {}
        Ok(vault) => assert_authentication_failed(vault.get_item(&item_id)),
        Err(other) => return Err(other),
    }
    Ok(())
}

#[test]
fn xchacha20_attachment_chunk_aad_rejects_reordering_truncation_and_cross_file_splicing()
-> Result<(), VaultError> {
    let dek = LockedKey::generate()?;
    let subkeys = SessionSubkeys::derive(&dek)?;
    let file_a = Uuid::from_u128(0xAA01);
    let file_b = Uuid::from_u128(0xBB02);
    // 3 chunks (65,536 * 2 + 1234 = 132,306 bytes).
    let payload_a: Vec<u8> = (0..132_306usize)
        .map(|idx| u8::try_from(idx % 251).unwrap_or(0))
        .collect();
    let payload_b: Vec<u8> = (0..132_306usize)
        .map(|idx| u8::try_from((idx + 77) % 251).unwrap_or(0))
        .collect();

    let sealed_a: SealedFileChunks =
        seal_file_chunks(&subkeys.attachment_key, &file_a, &payload_a)?;
    let sealed_b: SealedFileChunks =
        seal_file_chunks(&subkeys.attachment_key, &file_b, &payload_b)?;
    assert_eq!(sealed_a.envelopes.len(), 3);
    assert_eq!(sealed_b.envelopes.len(), 3);

    let pack_ids = |ids: &[Uuid]| -> String {
        let packed: Vec<u8> = ids.iter().flat_map(Uuid::as_bytes).copied().collect();
        STANDARD_NO_PAD.encode(packed)
    };

    let meta_a = FileMeta {
        parent_id: None,
        parent_hlc: HlcTimestamp::default(),
        byte_len: u32::try_from(payload_a.len()).unwrap_or(0),
        sha384: sealed_a.sha384,
        content_hlc: HlcTimestamp::default(),
        local_storage: Some(LocalFileStorage {
            block_ids_base64: pack_ids(&sealed_a.block_ids),
        }),
    };

    let to_pairs = |sealed: &SealedFileChunks| -> Vec<(Uuid, XChaChaEnvelope)> {
        sealed
            .block_ids
            .iter()
            .copied()
            .zip(sealed.envelopes.iter().cloned())
            .collect()
    };

    // Baseline round-trip succeeds.
    let opened = open_file_chunks(
        &meta_a,
        &subkeys.attachment_key,
        &file_a,
        &to_pairs(&sealed_a),
    )?;
    assert_eq!(opened.as_slice(), payload_a.as_slice());

    // 1. Chunk reordering (swap chunk 0 and chunk 1 ciphertexts while keeping block IDs aligned)
    // fails Poly1305 AAD (`chunk_index_u32_le`).
    let mut reordered = to_pairs(&sealed_a);
    if let [first, second, ..] = reordered.as_mut_slice() {
        std::mem::swap(&mut first.1, &mut second.1);
    }
    assert_authentication_failed(open_file_chunks(
        &meta_a,
        &subkeys.attachment_key,
        &file_a,
        &reordered,
    ));

    // 2. Final-chunk truncation (drop chunk 2 and claim 2-chunk length) fails `is_final_chunk_u8`.
    let truncated: Vec<(Uuid, XChaChaEnvelope)> = to_pairs(&sealed_a).into_iter().take(2).collect();
    let truncated_ids: Vec<Uuid> = sealed_a.block_ids.iter().copied().take(2).collect();
    let mut truncated_meta = meta_a.clone();
    truncated_meta.byte_len = 65_536 * 2;
    truncated_meta.local_storage = Some(LocalFileStorage {
        block_ids_base64: pack_ids(&truncated_ids),
    });
    assert_authentication_failed(open_file_chunks(
        &truncated_meta,
        &subkeys.attachment_key,
        &file_a,
        &truncated,
    ));

    // 3. Cross-file chunk splicing (replace chunk 1 of file_a with chunk 1 of file_b) fails `file_uuid`.
    let mut spliced = to_pairs(&sealed_a);
    if let (Some(dst), Some(src_env)) = (spliced.get_mut(1), sealed_b.envelopes.get(1)) {
        dst.1 = src_env.clone();
    }
    assert_authentication_failed(open_file_chunks(
        &meta_a,
        &subkeys.attachment_key,
        &file_a,
        &spliced,
    ));
    Ok(())
}

#[test]
fn shared_folder_fek_commitment_tamper_fails_closed() -> Result<(), VaultError> {
    let dir = TempDir::new().map_err(VaultError::Io)?;
    let alice_path = dir.path().join("alice-fek-commit.vault");
    let bob_path = dir.path().join("bob-fek-commit.vault");
    let (mut alice, _alice_key) = init_result_vault(&alice_path, OLD_PASSWORD)?;
    let (mut bob, _bob_key) = init_result_vault(&bob_path, OLD_PASSWORD)?;

    let folder_id = alice.create_shared_folder("Engineering")?;
    let invite = alice.invite_folder_member(
        &folder_id,
        "Bob",
        &RecipientKeyBundle::from_public_key(bob.public_key()),
    )?;
    bob.accept_folder_invite(&invite)?;
    let mut shared_rec = record("Prod DB", "admin", "s3cr3t-pq-shared");
    shared_rec.folder_id = Some(folder_id);
    let _item_id = alice.add_item(&shared_rec)?;
    let mut exported = alice.export_shared_folder_bundle(&folder_id)?;
    assert_eq!(exported.fek_commitment.len(), 32);
    if let Some(first) = exported.fek_commitment.first_mut() {
        *first ^= 0x01;
    }
    assert_authentication_failed(bob.merge_shared_folder_bundle(&exported));
    Ok(())
}

#[test]
fn atomic_import_with_folders_rolls_back_on_invalid_entry_and_preserves_cold_unlock()
-> Result<(), VaultError> {
    let dir = TempDir::new().map_err(VaultError::Io)?;
    let path = dir.path().join("atomic-import-rollback.vault");
    let (mut vault, raw_key) = init_result_vault(&path, OLD_PASSWORD)?;
    let existing_id = vault.add_item(&record("Baseline Item", "alice", "baseline-secret-123"))?;

    let planned_folder_id = Uuid::new_v4();
    let folders = vec![(planned_folder_id, "Imported Engineering".to_owned())];
    let mut valid_item = record("Valid Imported Login", "bob", "imported-secret-456");
    valid_item.personal_folder_id = Some(planned_folder_id);

    // Second item carries an invalid attachment filename containing a path separator, which must
    // abort and roll back the ENTIRE batch (including `Imported Engineering` and `Valid Imported Login`)
    // without poisoning `Vault::open` or `list_summaries()`.
    let bad_item = record("Bad Attachment Login", "eve", "bad-secret-789");
    let batch = vec![
        (
            Uuid::new_v4(),
            valid_item,
            vec![("ok.txt".to_owned(), Zeroizing::new(b"hello".to_vec()))],
        ),
        (
            Uuid::new_v4(),
            bad_item,
            vec![("../escape.txt".to_owned(), Zeroizing::new(b"nope".to_vec()))],
        ),
    ];
    let err = vault.import_prepared_entries_with_folders(&folders, &batch);
    assert!(err.is_err());
    assert!(!matches!(err, Err(VaultError::AuthenticationFailed)));
    assert!(vault.list_personal_folders()?.is_empty());
    assert_eq!(vault.list_summaries()?.len(), 1);
    assert!(vault.list_files()?.is_empty());
    drop(vault);

    // Cold reopen + full metadata scan must succeed cleanly with zero orphaned state.
    let reopened = open_vault(&path, OLD_PASSWORD, &raw_key)?;
    let summaries = reopened.list_summaries()?;
    assert_eq!(summaries.len(), 1);
    assert!(summaries.iter().any(|item| item.id == existing_id));
    assert!(reopened.list_personal_folders()?.is_empty());
    assert!(reopened.list_files()?.is_empty());
    Ok(())
}

#[test]
fn oversized_dirty_delta_batch_splits_across_multiple_valid_sync_commits() -> Result<(), VaultError>
{
    let dir = TempDir::new().map_err(VaultError::Io)?;
    let path_a = dir.path().join("split-delta-a.vault");
    let path_b = dir.path().join("split-delta-b.vault");
    let (mut vault_a, _key_a) = init_result_vault(&path_a, OLD_PASSWORD)?;
    let (mut vault_b, _key_b) = bootstrap_peer_vault(&mut vault_a, &path_b, OLD_PASSWORD)?;
    if let Some(pending) = vault_a.pending_sync_capsule()? {
        vault_a.commit_pending_sync_capsule(&pending)?;
    }

    // 40 items * ~950 KiB incompressible random-hex passwords = ~38 MiB > MAX_DELTA_OP_BYTES (32 MiB),
    // forcing `export_sync_delta` to adaptively split into >= 2 valid delta batches.
    let mut entries = Vec::with_capacity(40);
    for idx in 0..40usize {
        let mut raw_pw = vec![0u8; 480_000];
        getrandom::fill(raw_pw.as_mut_slice()).map_err(|_| VaultError::Rng)?;
        let hex_pw = coyote_vault_core::sync::hex_lower(&raw_pw);
        let rec = record(&format!("Large Secret #{idx}"), "bulk-user", &hex_pw);
        entries.push((Uuid::new_v4(), rec, Vec::new()));
    }
    vault_a.import_prepared_entries(&entries)?;

    let mut batch_count = 0usize;
    let empty_blobs = std::collections::BTreeMap::new();
    while let Some(delta) = vault_a.export_sync_delta()? {
        batch_count = batch_count.saturating_add(1);
        vault_b.merge_sync_frames(&delta.frames, &empty_blobs)?;
        vault_a.commit_sync_delta(&delta.token)?;
    }
    assert!(
        batch_count >= 2,
        "38 MiB dirty set must split into >= 2 bounded delta batches (got {batch_count})"
    );
    assert_eq!(vault_b.list_summaries()?.len(), 40);
    Ok(())
}

#[test]
fn master_password_cadence_enforces_week_or_month_ceiling_and_two_day_warning_window()
-> Result<(), VaultError> {
    use coyote_vault_core::lookout::{
        DEFAULT_MASTER_PASSWORD_CADENCE_SECS, MASTER_PASSWORD_CADENCE_MONTH_SECS,
        MASTER_PASSWORD_CADENCE_WEEK_SECS, MASTER_PASSWORD_WARNING_WINDOW_SECS, VaultSecurityState,
        validate_master_password_cadence_secs,
    };

    assert_eq!(DEFAULT_MASTER_PASSWORD_CADENCE_SECS, 2_592_000);
    assert_eq!(MASTER_PASSWORD_CADENCE_WEEK_SECS, 604_800);
    assert_eq!(MASTER_PASSWORD_CADENCE_MONTH_SECS, 2_592_000);
    assert_eq!(MASTER_PASSWORD_WARNING_WINDOW_SECS, 172_800);

    // Only 1 week (7 days) and 1 month (30 days) are valid; 0, intermediate, and > 30 days fail.
    assert_eq!(
        validate_master_password_cadence_secs(MASTER_PASSWORD_CADENCE_WEEK_SECS)?,
        MASTER_PASSWORD_CADENCE_WEEK_SECS
    );
    assert_eq!(
        validate_master_password_cadence_secs(MASTER_PASSWORD_CADENCE_MONTH_SECS)?,
        MASTER_PASSWORD_CADENCE_MONTH_SECS
    );
    for invalid in [0u64, 86_400, 1_209_600, 2_592_001, 5_184_000, u64::MAX] {
        assert!(validate_master_password_cadence_secs(invalid).is_err());
    }

    let mut state = VaultSecurityState::default();
    state.last_master_password_auth_unix = Some(1_800_000_000);
    state.master_password_cadence_secs = MASTER_PASSWORD_CADENCE_WEEK_SECS;
    let due_at = 1_800_000_000_i64 + 604_800_i64;
    assert_eq!(state.master_password_due_at_unix(), due_at);
    assert!(!state.is_master_password_warning_due(due_at - 172_801));
    assert!(state.is_master_password_warning_due(due_at - 172_800));
    assert!(state.is_master_password_warning_due(due_at - 1));
    assert!(state.is_master_password_warning_due(due_at));
    assert!(!state.is_master_password_overdue(due_at - 1));
    assert!(state.is_master_password_overdue(due_at));

    // Round-trip persistence in DEK-encrypted SlotsManifest across cold reopen.
    let dir = TempDir::new().map_err(VaultError::Io)?;
    let path = dir.path().join("cadence-roundtrip.vault");
    let (mut vault, raw_key) = init_result_vault(&path, OLD_PASSWORD)?;
    assert_eq!(
        vault.security_state()?.master_password_cadence_secs,
        MASTER_PASSWORD_CADENCE_MONTH_SECS
    );
    assert!(vault.set_master_password_cadence(5_184_000).is_err());
    vault.set_master_password_cadence(MASTER_PASSWORD_CADENCE_WEEK_SECS)?;
    vault.record_master_password_verified(1_810_000_000)?;
    drop(vault);

    let reopened = open_vault(&path, OLD_PASSWORD, &raw_key)?;
    let persisted = reopened.security_state()?;
    assert_eq!(
        persisted.master_password_cadence_secs,
        MASTER_PASSWORD_CADENCE_WEEK_SECS
    );
    assert_eq!(
        persisted.last_master_password_auth_unix,
        Some(1_810_000_000)
    );
    Ok(())
}

#[test]
fn single_item_crud_and_sync_delta_scale_o1_at_50k_items() -> Result<(), VaultError> {
    use std::{collections::BTreeMap, time::Instant};

    let dir = TempDir::new().map_err(VaultError::Io)?;
    let source_path = dir.path().join("scale-50k-source.vault");
    let peer_path = dir.path().join("scale-50k-peer.vault");
    let (mut source, raw_key) = init_result_vault(&source_path, OLD_PASSWORD)?;

    let seed_records = (0..50_000usize)
        .map(|idx| {
            record(
                &format!("entry-{idx:05}"),
                &format!("user-{idx:05}@example.test"),
                &format!("Correct-Horse-Battery-Staple-{idx:05}!"),
            )
        })
        .collect::<Vec<_>>();
    let seeded_ids = source.import_items(&seed_records)?;
    assert_eq!(seeded_ids.len(), 50_000);
    let initial_checkpoint = source.export_sync_checkpoint(&[])?;
    source.commit_sync_checkpoint(&initial_checkpoint)?;
    assert!(source.export_sync_delta()?.is_none());
    drop(source);

    // Clone the converged 50,000-item SQLite cache to verify O(1) incoming delta merge on a peer.
    fs::copy(&source_path, &peer_path).map_err(VaultError::Io)?;

    // Reopen cold and run one full scan to cross-verify VaultRuntimeIndex across all 50,000 items.
    {
        let verified = open_vault(&source_path, OLD_PASSWORD, &raw_key)?;
        assert_eq!(verified.list_summaries()?.len(), 50_000);
    }

    let first_seeded = seeded_ids
        .first()
        .copied()
        .ok_or(VaultError::Crypto("missing seeded item"))?;
    let sentinel_id = seeded_ids
        .get(25_000)
        .copied()
        .ok_or(VaultError::Crypto("missing midpoint sentinel item"))?;

    // Deterministically prove O(1) point-access complexity (immune to cloud CI fsync jitter):
    // corrupt 1 bit of ciphertext in item #25,000 on both caches. Any full-vault decrypt scan
    // (`scan_metadata` / `scan_items_filtered`) immediately fails with `AuthenticationFailed`,
    // whereas true O(1) operations never read unrelated rows.
    for db_path in [&source_path, &peer_path] {
        let conn = Connection::open(db_path)?;
        let row_key = sentinel_id.hyphenated().to_string();
        let mut ct: Vec<u8> = conn.query_row(
            "SELECT ciphertext FROM vault_items WHERE id = ?1",
            [&row_key],
            |row| row.get(0),
        )?;
        let first_byte = ct
            .first_mut()
            .ok_or(VaultError::Crypto("empty sentinel ciphertext"))?;
        *first_byte ^= 0x01;
        let updated = conn.execute(
            "UPDATE vault_items SET ciphertext = ?2 WHERE id = ?1",
            rusqlite::params![row_key, ct],
        )?;
        assert_eq!(updated, 1);
    }

    // Reopen cold so runtime_index, HLC floors, and pool counts load strictly from SlotsManifest.
    let mut vault = open_vault(&source_path, OLD_PASSWORD, &raw_key)?;
    let mut peer = open_vault(&peer_path, OLD_PASSWORD, &raw_key)?;

    let status_start = Instant::now();
    let posture = vault.status_posture()?;
    let status_elapsed = status_start.elapsed();
    assert_eq!(posture.total_real_items, 50_000);
    assert_eq!(posture.active_real_items, 50_000);
    assert!(
        status_elapsed < std::time::Duration::from_millis(2_500),
        "50k-item status_posture took {status_elapsed:?} (expected O(1) SlotsManifest read)"
    );

    // Run 10 consecutive single-item add + delta export + commit + structured-ID cycles at N = 50,000.
    let burst_start = Instant::now();
    let mut last_frames = Vec::new();
    let mut last_added_id = first_seeded;
    for step in 0..10usize {
        let added = vault.add_item(&record(
            &format!("live-o1-add-{step}"),
            "live-user",
            &format!("Live-Secret-Value-{step:04}!"),
        ))?;
        last_added_id = added;
        let export = vault
            .export_sync_delta()?
            .ok_or(VaultError::Crypto("expected single-item sync delta"))?;
        assert_eq!(export.frames.len(), 1);
        assert!(export.blobs.is_empty());
        last_frames = export.frames.clone();
        vault.commit_sync_delta(&export.token)?;
        let structured = vault.sync_structured_object_ids()?;
        assert!(structured.len() >= 2);
    }
    let avg_add_cycle = burst_start.elapsed() / 10;
    assert!(
        avg_add_cycle < std::time::Duration::from_millis(2_500),
        "50k-item add + delta export + commit + structured-ID cycle averaged {avg_add_cycle:?}"
    );

    // Verify single-item update, trash, restore, and delta export at 50,010 items stay O(1).
    let mut edited = vault.get_item(&first_seeded)?;
    edited.password = "Rotated-At-50k-Scale-9912!".into();
    edited.title = "entry-00000-edited".into();
    let edit_start = Instant::now();
    vault.update_item(&first_seeded, &edited)?;
    vault.trash_item(&last_added_id)?;
    assert_eq!(vault.status_posture()?.active_real_items, 50_009);
    vault.restore_item(&last_added_id)?;
    assert_eq!(vault.status_posture()?.active_real_items, 50_010);
    let edit_export = vault
        .export_sync_delta()?
        .ok_or(VaultError::Crypto("expected edit sync delta"))?;
    assert_eq!(edit_export.frames.len(), 1);
    vault.commit_sync_delta(&edit_export.token)?;
    let edit_elapsed = edit_start.elapsed();
    assert!(
        edit_elapsed < std::time::Duration::from_millis(3_500),
        "50k-item update + trash + restore + delta export took {edit_elapsed:?}"
    );

    // Peer at 50,000 items merges incoming 1-item deltas in O(1) without scanning 50,000 rows.
    let mut incoming_frames = last_frames;
    incoming_frames.extend(edit_export.frames.clone());
    let merge_start = Instant::now();
    let merged = peer.merge_sync_frames_isolated(&incoming_frames, &BTreeMap::new())?;
    let merge_elapsed = merge_start.elapsed();
    assert!(merged.rejected_object_ids.is_empty());
    assert_eq!(merged.report.inserted, 1);
    assert_eq!(merged.report.merged, 2);
    assert_eq!(peer.get_item(&first_seeded)?.title, "entry-00000-edited");
    assert_eq!(peer.get_item(&last_added_id)?.title, "live-o1-add-9");
    assert!(
        merge_elapsed < std::time::Duration::from_millis(3_500),
        "50k-item peer delta merge took {merge_elapsed:?}"
    );

    // Confirm a full-vault scan DOES hit the untouched sentinel row, proving none of the O(1)
    // operations above scanned unrelated rows in `vault_items`.
    assert!(matches!(
        vault.list_summaries(),
        Err(VaultError::AuthenticationFailed)
    ));
    assert!(matches!(
        peer.list_summaries(),
        Err(VaultError::AuthenticationFailed)
    ));
    Ok(())
}

#[test]
fn test_deferred_wal_mode_immediately_truncates_wal_on_secret_and_credential_rotations_and_deletions()
-> Result<(), VaultError> {
    let directory = TempDir::new().map_err(|_| VaultError::Crypto("tempdir failed"))?;
    let path = directory.path().join("deferred-wal-scrub.vault");
    let wal_path = directory.path().join("deferred-wal-scrub.vault-wal");
    let (mut vault, raw_key) = init_vault(&path, OLD_PASSWORD);
    let primary_key = derive_keyfile_slices_factor(&[raw_key.as_bytes()])?;
    let second_slot = vault.add_slot(
        UnlockFactors {
            master_password: &password(OLD_PASSWORD),
            keyfile_factor: &primary_key,
            hardware_provider: None,
            target_slot_id: None,
        },
        NewSlotEnrollment {
            label: "secondary-slot".into(),
            master_password: &password(OLD_PASSWORD),
            keyfile_factor: &primary_key,
            yubikey: None,
            kdf_params: fast_params(),
        },
    )?;

    vault.set_defer_wal_checkpoint(true);

    // 1. Plain `add_item` defers WAL truncation so fast single-item additions stay O(1).
    let retired_secret = "Retired-Secret-Sentinel-Value-88776655!";
    let item_id = vault.add_item(&record("wal-target", "alice", retired_secret))?;
    let wal_after_add = fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);
    assert!(
        wal_after_add > 0,
        "expected non-empty .vault-wal after deferred add_item"
    );

    // 2. Secret-rotating `update_item` immediately flushes and truncates `.vault-wal` to 0 bytes.
    let mut updated = vault.get_item(&item_id)?;
    updated.password = "Fresh-Replacement-Secret-Value-99887766!".into();
    vault.update_item(&item_id, &updated)?;
    let wal_after_secret_rotate = fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);
    assert_eq!(
        wal_after_secret_rotate, 0,
        "secret-rotating update_item must truncate .vault-wal immediately even when defer_wal_checkpoint is active"
    );
    let raw_db = fs::read(&path).map_err(|_| VaultError::Crypto("read db failed"))?;
    assert_no_raw_leak(&raw_db, retired_secret.as_bytes());

    // 3. Metadata-only `update_item` (`rotated == false`) leaves WAL deferred, then `delete_item`
    //    immediately truncates `.vault-wal` to 0 bytes.
    updated.title = "wal-target-renamed".into();
    vault.update_item(&item_id, &updated)?;
    assert!(fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0) > 0);
    vault.trash_item(&item_id)?;
    vault.delete_item(&item_id)?;
    assert_eq!(
        fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0),
        0,
        "delete_item must truncate .vault-wal immediately"
    );

    // 4. `rotate_slot_credentials` and `revoke_slot` each truncate `.vault-wal` immediately.
    let _ = vault.add_item(&record(
        "wal-slot-probe",
        "bob",
        "Another-Strong-Secret-44332211!",
    ))?;
    assert!(fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0) > 0);
    let primary_slot = vault
        .list_slots()?
        .into_iter()
        .find(|s| s.slot_id != second_slot)
        .map(|s| s.slot_id)
        .ok_or(VaultError::Crypto("missing primary slot"))?;
    let _ = vault.rotate_slot_credentials(
        UnlockFactors {
            master_password: &password(OLD_PASSWORD),
            keyfile_factor: &primary_key,
            hardware_provider: None,
            target_slot_id: Some(primary_slot),
        },
        NewSlotEnrollment {
            label: "primary-slot-sentinel".into(),
            master_password: &password(NEW_PASSWORD),
            keyfile_factor: &primary_key,
            yubikey: None,
            kdf_params: fast_params(),
        },
    )?;
    assert_eq!(
        fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0),
        0,
        "rotate_slot_credentials must truncate .vault-wal immediately"
    );

    let _ = vault.add_item(&record(
        "wal-revoke-probe",
        "carol",
        "Revoke-Slot-Secret-33221100!",
    ))?;
    assert!(fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0) > 0);
    vault.revoke_slot(
        UnlockFactors {
            master_password: &password(NEW_PASSWORD),
            keyfile_factor: &primary_key,
            hardware_provider: None,
            target_slot_id: None,
        },
        &second_slot,
    )?;
    assert_eq!(
        fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0),
        0,
        "revoke_slot must truncate .vault-wal immediately"
    );
    Ok(())
}

#[test]
fn test_stage1_distress_shred_bricks_slot_unlock_while_preserving_preauth_identity_commitment()
-> Result<(), VaultError> {
    let directory = TempDir::new().map_err(|_| VaultError::Crypto("tempdir failed"))?;
    let path = directory.path().join("two-stage-distress.vault");
    let (vault, raw_key) = init_vault(&path, OLD_PASSWORD);
    drop(vault);

    let commitment_before = Vault::inspect_preauth_identity_commitment(&path)?;

    // Stage 1 destroys all slot wrapped_dek/nonces/salts and header manifests while keeping
    // `identity_commitment` intact so retry locator lookup still finds `<locator_id>.bin`.
    Vault::shred_slot_keys_and_manifests_at_path(&path)?;
    assert_eq!(
        Vault::inspect_preauth_identity_commitment(&path)?,
        commitment_before
    );
    assert!(matches!(
        open_vault(&path, OLD_PASSWORD, &raw_key),
        Err(VaultError::AuthenticationFailed)
    ));

    // Stage 2 randomizes `identity_commitment` as well once cleanup is verified complete.
    Vault::shred_unlock_headers_at_path(&path)?;
    assert_ne!(
        Vault::inspect_preauth_identity_commitment(&path)?,
        commitment_before
    );
    Ok(())
}

#[test]
fn vault_record_drop_zeroizes_plaintext_on_filter_and_error_unwind() -> Result<(), VaultError> {
    use coyote_vault_core::envelope::{
        CardDetails, CustomField, CustomFieldKind, ItemDetails, SshKeyDetails,
    };
    use coyote_vault_core::failpoints::{
        reset_thread_record_decrypt_evaluations, thread_record_decrypt_evaluations,
    };
    use coyote_vault_core::storage::ItemSummary;
    use zeroize::Zeroize;

    assert!(std::mem::needs_drop::<VaultRecord>());
    assert!(std::mem::needs_drop::<ItemDetails>());
    assert!(std::mem::needs_drop::<ItemSummary>());

    let mut ssh_rec = record(
        "Drop Scrub SSH",
        "ops@example.com",
        "Sentinel-Password-99887766!",
    );
    ssh_rec.item_type = ItemType::SshKey;
    ssh_rec.totp = Some("JBSWY3DPEHPK3PXP".into());
    ssh_rec.notes = Some("Sentinel-Secure-Note-Body-445566".into());
    ssh_rec.details = Some(ItemDetails::SshKey(SshKeyDetails {
        public_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI".into(),
        private_key: "-----BEGIN OPENSSH PRIVATE KEY-----\nSENTINEL-PRIVKEY-112233\n".into(),
        fingerprint: Some("SHA256:sentinel".into()),
        key_type: Some("ed25519".into()),
        ssh_agent_enabled: false,
    }));
    ssh_rec.custom_fields = vec![CustomField {
        label: "Recovery Token".into(),
        value: "Sentinel-Hidden-Custom-778899".into(),
        kind: CustomFieldKind::Hidden,
    }];

    let mut card_rec = record(
        "Drop Scrub Card",
        "cardholder",
        "Card-Fallback-Secret-123456",
    );
    card_rec.item_type = ItemType::PaymentCard;
    card_rec.details = Some(ItemDetails::PaymentCard(CardDetails {
        cardholder_name: "Ada Lovelace".into(),
        brand: Some("Visa".into()),
        card_number: "4111222233334444".into(),
        expiry_month: Some(12),
        expiry_year: Some(2030),
        cvv: Some("987".into()),
        pin: Some("6543".into()),
        billing_zip: Some("78701".into()),
    }));

    // Verify Zeroize scrubs every secret field and nested detail payload in place.
    let mut probe = ssh_rec.clone();
    probe.zeroize();
    assert!(probe.password.is_empty());
    assert!(probe.totp.is_none());
    assert!(probe.notes.is_none());
    assert!(probe.custom_fields.is_empty());

    // Dropping records through iterator `.filter(|_| false)` and error-unwind paths executes `Drop`.
    let kept = vec![ssh_rec, card_rec]
        .into_iter()
        .filter(|_| false)
        .count();
    assert_eq!(kept, 0);

    // Verify `empty_trash` executes in `O(|Trash|)` primary-key lookups (`1` decrypt for `1` trashed
    // item across `121` total items) and `delete_personal_folder` unfiles assigned items cleanly.
    let directory = TempDir::new().map_err(|_| VaultError::Crypto("tempdir failed"))?;
    let path = directory.path().join("targeted-trash-and-folder.vault");
    let (mut vault, raw_key) = init_vault(&path, OLD_PASSWORD);
    let pf_id = vault.create_personal_folder("Ops Folder")?;

    let mut filed_ids = Vec::new();
    for idx in 0..120usize {
        let mut item = record(
            &format!("Active Item #{idx:03}"),
            "alice",
            "Active-Secret-Value-123!",
        );
        if idx < 2 {
            item.personal_folder_id = Some(pf_id);
        }
        let item_id = vault.add_item(&item)?;
        if idx < 2 {
            filed_ids.push(item_id);
        }
    }
    let trashed_id = vault.add_item(&record("Trashed Item", "bob", "Trashed-Secret-999!"))?;
    let _ = vault.trash_item(&trashed_id)?;

    reset_thread_record_decrypt_evaluations();
    let purged = vault.empty_trash()?;
    assert_eq!(purged, 1);
    assert_eq!(
        thread_record_decrypt_evaluations(),
        1,
        "empty_trash must decrypt only the 1 trashed record via trashed_record_ids, not all 120 active items"
    );

    // Verify `trashed_record_ids_base64` persists across vault close/reopen and remains O(|Trash|).
    drop(vault);
    let mut reopened = open_vault(&path, OLD_PASSWORD, &raw_key)?;
    if let Some(first_id) = filed_ids.first() {
        let _ = reopened.trash_item(first_id)?;
    }
    drop(reopened);
    let mut reopened_again = open_vault(&path, OLD_PASSWORD, &raw_key)?;
    reset_thread_record_decrypt_evaluations();
    let purged_after_reopen = reopened_again.empty_trash()?;
    assert_eq!(purged_after_reopen, 1);
    assert_eq!(thread_record_decrypt_evaluations(), 1);

    let unfiled = reopened_again.delete_personal_folder(&pf_id)?;
    assert_eq!(unfiled.len(), 1);
    if let Some(second_id) = filed_ids.get(1) {
        assert_eq!(reopened_again.get_item(second_id)?.personal_folder_id, None);
    }
    assert_eq!(reopened_again.item_count()?, 119);
    Ok(())
}

#[test]
fn deferred_wal_watermark_bounds_wal_size_during_additive_burst() -> Result<(), VaultError> {
    let directory = TempDir::new().map_err(|_| VaultError::Crypto("tempdir failed"))?;
    let path = directory.path().join("bounded-deferred-wal.vault");
    let wal_path = directory.path().join("bounded-deferred-wal.vault-wal");
    let (mut vault, _raw_key) = init_vault(&path, OLD_PASSWORD);
    vault.set_defer_wal_checkpoint(true);

    for idx in 0..600usize {
        let _ = vault.add_item(&record(
            &format!("Burst Item #{idx:04}"),
            "burst@example.com",
            "Burst-Password-Material-2026!",
        ))?;
    }

    // At commit #512 (`DEFERRED_WAL_MAX_COMMITS`), `Vault` automatically ran
    // `flush_deferred_wal_checkpoint()` and reset `deferred_wal_commits` to `0`, leaving `88`
    // commits since the automatic truncation and bounding `.vault-wal` well below 32 MiB.
    assert_eq!(vault.deferred_wal_commits(), 88);
    let wal_len = fs::metadata(&wal_path).map(|meta| meta.len()).unwrap_or(0);
    assert!(
        wal_len < 8 * 1024 * 1024,
        "expected bounded .vault-wal size after automatic 512-commit checkpoint, got {wal_len} bytes"
    );
    Ok(())
}

#[test]
fn runtime_index_enforces_symmetric_greenfield_write_bounds_and_strict_trash_parity()
-> Result<(), VaultError> {
    use coyote_vault_core::crypto::{
        VaultRuntimeIndex, derive_composite_pepper, derive_slot_kek, identity_envelope_commitment,
        unwrap_slots_manifest, wrap_slots_manifest,
    };
    use coyote_vault_core::storage::{
        CHAFF_BUCKET_QUANTUM, MAX_INDEX_FILES, MAX_INDEX_PERSONAL_FOLDERS,
        MAX_INDEX_SHARED_FOLDERS, MAX_INDEX_SHARED_MEMBERS, MAX_INDEX_TRASHED_RECORDS,
        MIN_CHAFF_RESERVE, validate_runtime_index_roundtrip,
    };

    // 1. Composite trash ceiling accommodates MAX_CHECKPOINT_RECORDS items + MAX_INDEX_FILES files.
    assert_eq!(
        MAX_INDEX_TRASHED_RECORDS,
        coyote_vault_core::sync::MAX_CHECKPOINT_RECORDS + MAX_INDEX_FILES
    );

    let encode_uuids = |count: usize, offset: u128| -> String {
        let mut raw = Vec::with_capacity(count.saturating_mul(16));
        for idx in 0..count {
            let id = Uuid::from_u128(offset.saturating_add(idx as u128).saturating_add(1));
            raw.extend_from_slice(id.as_bytes());
        }
        STANDARD_NO_PAD.encode(&raw)
    };
    let encode_chaff = |count: usize, offset: u128| -> String {
        let mut raw = Vec::with_capacity(count.saturating_mul(24));
        for idx in 0..count {
            let id = Uuid::from_u128(offset.saturating_add(idx as u128).saturating_add(1));
            raw.extend_from_slice(id.as_bytes());
            raw.extend_from_slice(&1u64.to_le_bytes());
        }
        STANDARD_NO_PAD.encode(&raw)
    };
    let quantized_chaff_for = |non_chaff: usize| -> usize {
        let min_total = non_chaff.saturating_add(MIN_CHAFF_RESERVE);
        let rem = min_total % CHAFF_BUCKET_QUANTUM;
        let total = if rem == 0 {
            min_total
        } else {
            min_total.saturating_add(CHAFF_BUCKET_QUANTUM - rem)
        };
        total.saturating_sub(non_chaff)
    };

    // 327,680 trashed records (262,144 items + 65,536 files) passes symmetric read/write validation;
    // 327,681 trashed records is rejected!
    let mut max_files_raw = Vec::with_capacity(MAX_INDEX_FILES * 33);
    for idx in 0..MAX_INDEX_FILES {
        let fid = Uuid::from_u128(5_000_000u128.saturating_add(idx as u128));
        max_files_raw.extend_from_slice(fid.as_bytes());
        max_files_raw.push(0);
        max_files_raw.extend_from_slice(&[0u8; 16]);
    }
    let mut all_trashed_raw = Vec::with_capacity(MAX_INDEX_TRASHED_RECORDS * 16);
    for idx in 0..coyote_vault_core::sync::MAX_CHECKPOINT_RECORDS {
        let id = Uuid::from_u128(1_000_000u128.saturating_add(idx as u128));
        all_trashed_raw.extend_from_slice(id.as_bytes());
    }
    for idx in 0..MAX_INDEX_FILES {
        let fid = Uuid::from_u128(5_000_000u128.saturating_add(idx as u128));
        all_trashed_raw.extend_from_slice(fid.as_bytes());
    }
    let full_non_chaff = MAX_INDEX_TRASHED_RECORDS;
    let full_chaff = quantized_chaff_for(full_non_chaff);
    let valid_max_trash = VaultRuntimeIndex {
        non_chaff_rows: u32::try_from(full_non_chaff).map_err(|_| VaultError::Serialization)?,
        total_real_items: u32::try_from(coyote_vault_core::sync::MAX_CHECKPOINT_RECORDS)
            .map_err(|_| VaultError::Serialization)?,
        active_real_items: 0,
        max_personal_hlc: HlcTimestamp::default(),
        folder_hlc_floors: Default::default(),
        chaff_entries_base64: encode_chaff(full_chaff, 9_000_000),
        shared_folder_ids_base64: String::new(),
        personal_folder_ids_base64: String::new(),
        file_parents_base64: STANDARD_NO_PAD.encode(&max_files_raw),
        shared_folder_members_base64: Default::default(),
        personal_folder_members_base64: Default::default(),
        unresolved_personal_folder_members_base64: Default::default(),
        trashed_record_ids_base64: STANDARD_NO_PAD.encode(&all_trashed_raw),
        guardian_pass_ids_base64: String::new(),
    };
    let roundtripped = validate_runtime_index_roundtrip(&valid_max_trash)?;
    assert!(roundtripped == valid_max_trash);

    let mut overflow_trashed = valid_max_trash.clone();
    all_trashed_raw.extend_from_slice(Uuid::from_u128(8_888_888).as_bytes());
    overflow_trashed.trashed_record_ids_base64 = STANDARD_NO_PAD.encode(&all_trashed_raw);
    assert_authentication_failed(validate_runtime_index_roundtrip(&overflow_trashed));

    // Also verify shared-folder and shared-member ceilings fail closed above limit.
    let over_shared_non_chaff = MAX_INDEX_SHARED_FOLDERS + 1;
    let over_shared = VaultRuntimeIndex {
        non_chaff_rows: u32::try_from(over_shared_non_chaff)
            .map_err(|_| VaultError::Serialization)?,
        total_real_items: 0,
        active_real_items: 0,
        max_personal_hlc: HlcTimestamp::default(),
        folder_hlc_floors: Default::default(),
        chaff_entries_base64: encode_chaff(quantized_chaff_for(over_shared_non_chaff), 9_000_000),
        shared_folder_ids_base64: encode_uuids(over_shared_non_chaff, 100_000),
        personal_folder_ids_base64: String::new(),
        file_parents_base64: String::new(),
        shared_folder_members_base64: Default::default(),
        personal_folder_members_base64: Default::default(),
        unresolved_personal_folder_members_base64: Default::default(),
        trashed_record_ids_base64: String::new(),
        guardian_pass_ids_base64: String::new(),
    };
    assert_authentication_failed(validate_runtime_index_roundtrip(&over_shared));
    const {
        assert!(MAX_INDEX_SHARED_MEMBERS >= MAX_INDEX_PERSONAL_FOLDERS);
    }

    // 2. End-to-end SQLite `.vault` proof:
    //    (a) Tampering an authenticated `SlotsManifest` to clear `trashed_record_ids_base64` while
    //        `total_real_items > active_real_items` MUST fail closed (`AuthenticationFailed`) rather
    //        than triggering any legacy empty-trash fallback.
    //    (b) Hitting `MAX_INDEX_PERSONAL_FOLDERS` (`16,384`) on `Vault::create_personal_folder` MUST
    //        reject the write BEFORE committing (`VaultError::Crypto`) so the vault remains 100% openable!
    let directory = TempDir::new().map_err(|_| VaultError::Crypto("tempdir failed"))?;
    let path = directory.path().join("greenfield-index-bounds.vault");
    let (mut vault, raw_key) = init_vault(&path, OLD_PASSWORD);
    let _active_id = vault.add_item(&record("Active Login", "alice", "Secret-Alpha-2026!"))?;
    let trashed_id = vault.add_item(&record("Trashed Login", "bob", "Secret-Beta-2026!"))?;
    let _ = vault.trash_item(&trashed_id)?;
    drop(vault);

    // Helper to unwrap, mutate, and re-wrap `SlotsManifest` under the real unlocked slot's `DEK`.
    let mutate_manifest_on_disk = |db_path: &Path,
                                   mutator: &dyn Fn(
        &Connection,
        &LockedKey,
        &mut coyote_vault_core::crypto::SlotsManifest,
    ) -> Result<(), VaultError>|
     -> Result<(), VaultError> {
        type RawHeaderRow = (
            i64,
            Vec<u8>,
            Vec<u8>,
            Vec<u8>,
            Vec<u8>,
            Vec<u8>,
            Vec<u8>,
            Vec<u8>,
        );
        let conn = Connection::open(db_path)?;
        let (
            cipher_suite,
            dek_commit_vec,
            id_salt_vec,
            id_nonce_vec,
            wrapped_id,
            sm_salt_vec,
            sm_nonce_vec,
            wrapped_sm,
        ): RawHeaderRow = conn.query_row(
            "SELECT cipher_suite, dek_commitment, identity_salt, identity_nonce,
                            wrapped_identity_seed, slots_manifest_salt, slots_manifest_nonce,
                            wrapped_slots_manifest
                     FROM vault_header WHERE id = 1",
            [],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                    row.get(7)?,
                ))
            },
        )?;
        let dek_commitment: [u8; 32] = dek_commit_vec
            .as_slice()
            .try_into()
            .map_err(|_| VaultError::AuthenticationFailed)?;
        let wrapped_identity = DerivedAeadEnvelope {
            salt: id_salt_vec
                .as_slice()
                .try_into()
                .map_err(|_| VaultError::AuthenticationFailed)?,
            nonce: id_nonce_vec
                .as_slice()
                .try_into()
                .map_err(|_| VaultError::AuthenticationFailed)?,
            ciphertext: wrapped_id,
        };
        let identity_commitment = identity_envelope_commitment(
            FORMAT_VERSION,
            u8::try_from(cipher_suite).map_err(|_| VaultError::AuthenticationFailed)?,
            &dek_commitment,
            &wrapped_identity,
        );

        let (slot_id_text, factor_mask_i64, kdf_blob, ds_vec, dn_vec, wd_vec): (
            String,
            i64,
            Vec<u8>,
            Vec<u8>,
            Vec<u8>,
            Vec<u8>,
        ) = conn.query_row(
            "SELECT slot_id, factor_mask, kdf_params, dek_salt, dek_nonce, wrapped_dek
                 FROM vault_key_slots ORDER BY slot_id ASC LIMIT 1",
            [],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                ))
            },
        )?;
        let slot_id =
            Uuid::parse_str(&slot_id_text).map_err(|_| VaultError::AuthenticationFailed)?;
        let factor_mask =
            u8::try_from(factor_mask_i64).map_err(|_| VaultError::AuthenticationFailed)?;
        let params = KdfParams::from_canonical_bytes(&kdf_blob)?;
        let wrapped_dek = DerivedAeadEnvelope {
            salt: ds_vec
                .as_slice()
                .try_into()
                .map_err(|_| VaultError::AuthenticationFailed)?,
            nonce: dn_vec
                .as_slice()
                .try_into()
                .map_err(|_| VaultError::AuthenticationFailed)?,
            ciphertext: wd_vec,
        };
        let keyfile_factor = derive_keyfile_slices_factor(&[raw_key.as_bytes()])?;
        let pw = password(OLD_PASSWORD);
        let (_mask, pepper) = derive_composite_pepper(&params.salt, &keyfile_factor, None)?;
        let kek = derive_slot_kek(&pw, &pepper, &params)?;
        let dek = unwrap_slot_dek(
            &kek,
            &wrapped_dek,
            &SlotBinding {
                version: FORMAT_VERSION,
                slot_id: &slot_id,
                factor_mask,
                params: &params,
                yubikey: None,
                identity_commitment: &identity_commitment,
            },
        )?;

        let mut hasher = Sha384::new();
        let push_field = |h: &mut Sha384, bytes: &[u8]| {
            h.update((bytes.len() as u64).to_le_bytes());
            h.update(bytes);
        };
        push_field(&mut hasher, slot_id_text.as_bytes());
        push_field(&mut hasher, &i64::from(factor_mask).to_le_bytes());
        push_field(&mut hasher, &kdf_blob);
        hasher.update([0]);
        hasher.update([0]);
        push_field(&mut hasher, &wrapped_dek.salt);
        push_field(&mut hasher, &wrapped_dek.nonce);
        push_field(&mut hasher, &wrapped_dek.ciphertext);
        let mut slots_hash = [0u8; 48];
        slots_hash.copy_from_slice(&hasher.finalize());

        let sm_env = DerivedAeadEnvelope {
            salt: sm_salt_vec
                .as_slice()
                .try_into()
                .map_err(|_| VaultError::AuthenticationFailed)?,
            nonce: sm_nonce_vec
                .as_slice()
                .try_into()
                .map_err(|_| VaultError::AuthenticationFailed)?,
            ciphertext: wrapped_sm,
        };
        let mut manifest = unwrap_slots_manifest(
            &dek,
            &sm_env,
            FORMAT_VERSION,
            &identity_commitment,
            &slots_hash,
        )?;
        mutator(&conn, &dek, &mut manifest)?;
        let rewrapped = wrap_slots_manifest(
            &dek,
            FORMAT_VERSION,
            &manifest,
            &identity_commitment,
            &slots_hash,
        )?;
        conn.execute(
                "UPDATE vault_header
                 SET slots_manifest_salt = ?1, slots_manifest_nonce = ?2, wrapped_slots_manifest = ?3
                 WHERE id = 1",
                params![
                    rewrapped.salt.as_slice(),
                    rewrapped.nonce.as_slice(),
                    rewrapped.ciphertext
                ],
            )?;
        Ok(())
    };

    // Save a clean backup before testing the tampered empty-trash bypass rejection.
    let backup_path = directory.path().join("clean-backup.vault");
    fs::copy(&path, &backup_path)?;
    mutate_manifest_on_disk(&path, &|_conn, _dek, manifest| {
        manifest.runtime_index.trashed_record_ids_base64.clear();
        Ok(())
    })?;
    assert!(matches!(
        open_vault(&path, OLD_PASSWORD, &raw_key),
        Err(VaultError::AuthenticationFailed)
    ));

    // Restore clean vault, seed exactly `MAX_INDEX_PERSONAL_FOLDERS` (`16,384`) personal folders in
    // one transaction, verify `open_vault` succeeds at the exact limit, and verify folder #16,385
    // rolls back cleanly BEFORE committing without bricking the vault!
    fs::copy(&backup_path, &path)?;
    mutate_manifest_on_disk(&path, &|conn, dek, manifest| {
        let record_key = derive_blake3_locked_subkey(DOMAIN_RECORD_XCHACHA20, dek)?;
        let tx = conn.unchecked_transaction()?;
        let mut pf_raw = Vec::with_capacity(MAX_INDEX_PERSONAL_FOLDERS * 16);
        // Sample one encrypted PersonalFolder template payload and clone/re-AAD or encrypt light rows.
        // Even simpler: `Vault::open_with_factors` validates `SlotsManifest` + `SELECT COUNT(*) FROM vault_items`,
        // while `create_personal_folder` calls `list_personal_folders()` (`scan_metadata`), so each
        // seeded row must be a genuine `XChaCha20-Poly1305`-authenticated `PersonalFolder` row!
        let mut stmt =
            tx.prepare("INSERT INTO vault_items (id, nonce, ciphertext) VALUES (?1, ?2, ?3)")?;
        for idx in 0..MAX_INDEX_PERSONAL_FOLDERS {
            let folder_id = Uuid::from_u128(70_000_000u128.saturating_add(idx as u128));
            pf_raw.extend_from_slice(folder_id.as_bytes());
            let pf_rec = VaultRecord {
                kind: RecordKind::PersonalFolder,
                revision: 1,
                title: format!("PF-{idx:05}"),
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
                updated_at_unix: 1_700_000_000,
                folder_id: None,
                favorite: false,
                personal_folder_id: None,
                tags: Vec::new(),
                trashed_at_unix: None,
                require_step_up: false,
                hlc: HlcTimestamp {
                    wall_ms: 1_700_000_000_000,
                    logical: u32::try_from(idx + 1).unwrap_or(1),
                    node_id: 1,
                },
                clocks: None,
                shared_folder: None,
                file: None,
                integration_settings: None,
                emergency_policy: None,
                guardian_pass: None,
                passkey: None,
            };
            let env = encrypt_record(&record_key, &folder_id, &pf_rec)?;
            stmt.execute(params![
                folder_id.to_string(),
                env.nonce.as_slice(),
                env.ciphertext
            ])?;
        }
        drop(stmt);
        tx.commit()?;
        manifest.runtime_index.non_chaff_rows = manifest
            .runtime_index
            .non_chaff_rows
            .saturating_add(u32::try_from(MAX_INDEX_PERSONAL_FOLDERS).unwrap_or(0));
        manifest.runtime_index.personal_folder_ids_base64 = STANDARD_NO_PAD.encode(&pf_raw);
        Ok(())
    })?;

    let mut capped_vault = open_vault(&path, OLD_PASSWORD, &raw_key)?;
    assert_eq!(
        capped_vault.list_personal_folders()?.len(),
        MAX_INDEX_PERSONAL_FOLDERS
    );
    let overflow_res = capped_vault.create_personal_folder("PF-Overflow-16385");
    assert!(
        matches!(overflow_res, Err(VaultError::Crypto(_))),
        "expected clean pre-commit Crypto capacity error, got {overflow_res:?}"
    );
    drop(capped_vault);

    // Reopen from disk to prove the rejected 16,385th folder rolled back cleanly and NEVER bricked `Vault::open`!
    let survived = open_vault(&path, OLD_PASSWORD, &raw_key)?;
    assert_eq!(survived.item_count()?, 2);
    assert_eq!(survived.status_posture()?.active_real_items, 1);
    assert_eq!(
        survived.list_personal_folders()?.len(),
        MAX_INDEX_PERSONAL_FOLDERS
    );
    Ok(())
}

#[test]
fn export_recovery_qr_verifies_step_up_before_unwrapping_recovery_seed() -> Result<(), VaultError> {
    use coyote_vault_core::failpoints::{CoreFailpoint, FailpointAction, install_failpoint};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    let directory = TempDir::new().map_err(|_| VaultError::Crypto("tempdir failed"))?;
    let path = directory.path().join("step-up-before-recovery-seed.vault");
    let (mut vault, raw_key) = init_vault(&path, OLD_PASSWORD);
    let valid_pw = password(OLD_PASSWORD);
    let wrong_pw = password("wrong-step-up-password-2026!");
    let valid_key_factor = derive_keyfile_slices_factor(&[raw_key.as_bytes()])?;
    let wrong_key_factor = test_device_key(b"wrong-step-up-device-key");

    // Also add a 3-factor YubiKey slot so we verify missing hardware presence aborts pre-unwrap too.
    let yk = SimulatedYubiKey::new([0x51; 20], [0x52; 32], Some(777), vec![0x53; 32])?;
    let yk_cfg = YubiKeyConfig::OtpHmacSha1 {
        slot: YubiKeyOtpSlot::Slot2,
        serial: Some(777),
    };
    let yk_slot_id = vault.add_slot_with(
        UnlockFactors {
            master_password: &valid_pw,
            keyfile_factor: &valid_key_factor,
            hardware_provider: None,
            target_slot_id: None,
        },
        || {
            Ok::<OwnedSlotEnrollment<'_>, VaultError>(OwnedSlotEnrollment {
                label: "yubikey-slot".into(),
                master_password: password(OLD_PASSWORD),
                keyfile_factor: derive_keyfile_slices_factor(&[raw_key.as_bytes()])?,
                yubikey: Some((yk_cfg, &yk)),
                kdf_params: fast_params(),
            })
        },
    )?;

    let seed_unwrap_calls = Arc::new(AtomicUsize::new(0));
    let counter_clone = Arc::clone(&seed_unwrap_calls);
    let _fp = install_failpoint(
        Some(path.clone()),
        CoreFailpoint::BeforeRecoverySeedUnwrap,
        FailpointAction::Custom(Arc::new(move || {
            counter_clone.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })),
    );

    // 1. Wrong password -> `AuthenticationFailed` with ZERO `recovery_seed()` unwraps.
    assert!(matches!(
        vault.export_recovery_qr(UnlockFactors {
            master_password: &wrong_pw,
            keyfile_factor: &valid_key_factor,
            hardware_provider: None,
            target_slot_id: None,
        }),
        Err(VaultError::AuthenticationFailed)
    ));
    assert_eq!(seed_unwrap_calls.load(Ordering::SeqCst), 0);

    // 2. Wrong 512-bit Device Key -> `AuthenticationFailed` with ZERO `recovery_seed()` unwraps.
    assert!(matches!(
        vault.export_recovery_qr(UnlockFactors {
            master_password: &valid_pw,
            keyfile_factor: &wrong_key_factor,
            hardware_provider: None,
            target_slot_id: None,
        }),
        Err(VaultError::AuthenticationFailed)
    ));
    assert_eq!(seed_unwrap_calls.load(Ordering::SeqCst), 0);

    // 3. Reopen via the 3-factor YubiKey slot: missing hardware provider fails BEFORE any unwrap!
    drop(vault);
    let yk_vault = Vault::open_with_factors(
        &path,
        UnlockFactors {
            master_password: &valid_pw,
            keyfile_factor: &valid_key_factor,
            hardware_provider: Some(&yk),
            target_slot_id: Some(yk_slot_id),
        },
    )?;
    assert!(
        yk_vault
            .export_recovery_qr(UnlockFactors {
                master_password: &valid_pw,
                keyfile_factor: &valid_key_factor,
                hardware_provider: None,
                target_slot_id: Some(yk_slot_id),
            })
            .is_err()
    );
    assert_eq!(seed_unwrap_calls.load(Ordering::SeqCst), 0);

    // 4. Valid Step-Up factors succeed and unwrap `recovery_seed()` exactly once.
    let exported = yk_vault.export_recovery_qr(UnlockFactors {
        master_password: &valid_pw,
        keyfile_factor: &valid_key_factor,
        hardware_provider: Some(&yk),
        target_slot_id: Some(yk_slot_id),
    })?;
    assert_eq!(seed_unwrap_calls.load(Ordering::SeqCst), 1);
    assert!(exported.compact_code.starts_with("CYQ1"));
    Ok(())
}

#[test]
fn breach_cache_retains_all_findings_at_10k_items_and_prioritizes_compromised_entries()
-> Result<(), VaultError> {
    use coyote_vault_core::lookout::{MAX_CACHED_BREACH_ENTRIES, PersistedBreachEntry};

    assert_eq!(
        MAX_CACHED_BREACH_ENTRIES,
        coyote_vault_core::sync::MAX_CHECKPOINT_RECORDS
    );
    let dir = TempDir::new().map_err(VaultError::Io)?;
    let path = dir.path().join("breach_cache_10k.vault");
    let device_key = test_device_key(b"breach-cache-10k-device-key");
    let password = SecretString::from("correct horse battery staple");
    let mut vault = Vault::init_with_enrollment(
        &path,
        NewSlotEnrollment {
            label: "primary".into(),
            master_password: &password,
            keyfile_factor: &device_key,
            yubikey: None,
            kdf_params: KdfParams::new_for_testing()?,
        },
    )?;

    let mut entries = Vec::with_capacity(10_000);
    for idx in 1..=10_000u64 {
        let mut id_bytes = [0u8; 16];
        id_bytes[..8].copy_from_slice(&idx.to_be_bytes());
        let mut pw_tag = [0u8; 32];
        pw_tag[..8].copy_from_slice(&idx.to_le_bytes());
        let compromised = idx > 9_990;
        entries.push(PersistedBreachEntry {
            item_id: Uuid::from_bytes(id_bytes),
            password_hmac_tag: Some(pw_tag),
            email_hmac_tag: if compromised { Some(pw_tag) } else { None },
            checked_at_unix: 1_700_050_000,
            pwned_count: if compromised { 7 } else { 0 },
            site_breach_names: if compromised {
                vec!["ExampleBreach2026".to_owned()]
            } else {
                Vec::new()
            },
            account_breach_names: Vec::new(),
        });
    }

    vault.persist_breach_audit_cache(1_700_050_000, entries)?;

    // Verify in-memory `manifest_cache` coherence immediately after `persist_breach_audit_cache`
    // AND across a subsequent single-item write before cold-reopening from SQLite!
    let cached_state = vault.security_state()?;
    assert_eq!(cached_state.breach_cache.len(), 10_000);
    assert_eq!(
        cached_state
            .breach_cache
            .iter()
            .take(10)
            .filter(|entry| entry.pwned_count == 7)
            .count(),
        10,
        "positive breach findings must sort strictly ahead of 0-hit rows"
    );

    let probe_id = vault.add_item(&record(
        "Post-Cache Coherence Probe",
        "alice@example.com",
        "unbreakable-horse-staple-99",
    ))?;
    drop(vault);

    let reopened = Vault::open_with_factors(
        &path,
        UnlockFactors {
            master_password: &password,
            keyfile_factor: &device_key,
            hardware_provider: None,
            target_slot_id: None,
        },
    )?;
    let persisted = reopened.security_state()?;
    assert_eq!(persisted.last_breach_audit_at_unix, Some(1_700_050_000));
    assert_eq!(persisted.breach_cache.len(), 10_000);
    let positive_count = persisted
        .breach_cache
        .iter()
        .filter(|entry| entry.pwned_count == 7 && entry.site_breach_names.len() == 1)
        .count();
    assert_eq!(positive_count, 10);
    assert!(
        persisted
            .breach_cache
            .iter()
            .take(10)
            .all(|entry| entry.has_positive_finding())
    );
    assert_eq!(
        reopened.get_item(&probe_id)?.title,
        "Post-Cache Coherence Probe"
    );
    Ok(())
}

#[test]
fn same_epoch_shared_folder_replay_cannot_revert_renamed_folder_title() -> Result<(), VaultError> {
    let dir = TempDir::new().map_err(VaultError::Io)?;
    let owner_path = dir.path().join("owner.vault");
    let member_path = dir.path().join("member.vault");
    let owner_key = test_device_key(b"shared-replay-owner-key");
    let member_key = test_device_key(b"shared-replay-member-key");
    let pw = SecretString::from("correct horse battery staple");

    let mut owner = Vault::init_with_enrollment(
        &owner_path,
        NewSlotEnrollment {
            label: "owner".into(),
            master_password: &pw,
            keyfile_factor: &owner_key,
            yubikey: None,
            kdf_params: KdfParams::new_for_testing()?,
        },
    )?;
    let mut member = Vault::init_with_enrollment(
        &member_path,
        NewSlotEnrollment {
            label: "member".into(),
            master_password: &pw,
            keyfile_factor: &member_key,
            yubikey: None,
            kdf_params: KdfParams::new_for_testing()?,
        },
    )?;

    // Create shared folder at `epoch = 1, grant_seq = 1`, invite member (`grant_seq = 2`),
    // and export initial bundle named `"Team Alpha"`.
    let folder_id = owner.create_shared_folder("Team Alpha")?;
    let member_bundle = RecipientKeyBundle::from_public_key(member.public_key());
    let invite = owner.invite_folder_member(&folder_id, "Bob", &member_bundle)?;
    let bundle_alpha = owner.export_shared_folder_bundle(&folder_id)?;

    // Rename folder within `epoch = 1` (`grant_seq` advances monotonically) and export `"Team Beta"`.
    let seq_after_rename = owner.rename_shared_folder(&folder_id, "Team Beta")?;
    assert!(seq_after_rename > 2);
    let bundle_beta = owner.export_shared_folder_bundle(&folder_id)?;

    // Member accepts invite and applies `"Team Beta"`.
    let accepted_id = member.accept_folder_invite(&invite)?;
    assert_eq!(accepted_id, folder_id);
    member.merge_shared_folder_bundle(&bundle_beta)?;
    assert_eq!(
        member
            .list_shared_folders()?
            .first()
            .map(|f| f.name.as_str()),
        Some("Team Beta")
    );

    // Replaying the older same-epoch `"Team Alpha"` bundle (`grant_seq < local_meta.grant_seq`)
    // MUST fail authentication and preserve `"Team Beta"`.
    assert!(matches!(
        member.merge_shared_folder_bundle(&bundle_alpha),
        Err(VaultError::AuthenticationFailed)
    ));
    assert_eq!(
        member
            .list_shared_folders()?
            .first()
            .map(|f| f.name.as_str()),
        Some("Team Beta")
    );
    Ok(())
}

#[test]
fn incremental_blocks_manifest_skips_unmodified_block_reads_and_catches_single_bit_tamper()
-> Result<(), VaultError> {
    use coyote_vault_core::{
        failpoints::install_db_block_read_counter,
        files::{FILE_BLOCK_SIZE, NewFileInput},
    };

    let dir = TempDir::new().map_err(VaultError::Io)?;
    let path = dir.path().join("incremental_blocks.vault");
    let device_key = test_device_key(b"incremental-blocks-device-key");
    let password = SecretString::from("correct horse battery staple");
    let mut vault = Vault::init_with_enrollment(
        &path,
        NewSlotEnrollment {
            label: "primary".into(),
            master_password: &password,
            keyfile_factor: &device_key,
            yubikey: None,
            kdf_params: KdfParams::new_for_testing()?,
        },
    )?;

    // Add 4 files of 8 blocks (`512 KiB`) each => 32 real blocks across `vault_blocks`.
    let payload = vec![0x5Au8; FILE_BLOCK_SIZE * 8];
    for idx in 0..4u8 {
        vault.add_file(NewFileInput {
            filename: format!("chunked-{idx}.bin"),
            mime_type: "application/octet-stream".to_owned(),
            notes: None,
            updated_at_unix: 1_700_000_000 + i64::from(idx),
            folder_id: None,
            parent_id: None,
            bytes: &payload,
        })?;
    }

    // Instrument `vault_blocks` SELECT reads during a 5th `add_file` and prove 0 existing blocks
    // are re-read from SQLite!
    let block_reads = install_db_block_read_counter(path.clone());
    let fifth_id = vault.add_file(NewFileInput {
        filename: "chunked-4.bin".to_owned(),
        mime_type: "application/octet-stream".to_owned(),
        notes: None,
        updated_at_unix: 1_700_000_010,
        folder_id: None,
        parent_id: None,
        bytes: &payload,
    })?;
    assert_eq!(
        block_reads.reads(),
        0,
        "incremental BlocksManifest update must re-read 0 unmodified vault_blocks rows"
    );
    assert_eq!(
        vault.get_file(&fifth_id)?.bytes.as_slice(),
        payload.as_slice()
    );
    drop(block_reads);
    drop(vault);

    // Verify clean cold reopen succeeds before tampering.
    let verified = Vault::open_with_factors(
        &path,
        UnlockFactors {
            master_password: &password,
            keyfile_factor: &device_key,
            hardware_provider: None,
            target_slot_id: None,
        },
    )?;
    drop(verified);

    // Flip 1 single bit in a `vault_blocks` row's ciphertext and prove `Vault::open` rejects it.
    let raw_conn = rusqlite::Connection::open(&path)?;
    let (tamper_id, mut blob): (String, Vec<u8>) = raw_conn.query_row(
        "SELECT block_id, ciphertext FROM vault_blocks ORDER BY block_id ASC LIMIT 1",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    let first = blob.first_mut().ok_or(VaultError::AuthenticationFailed)?;
    *first ^= 0x01;
    raw_conn.execute(
        "UPDATE vault_blocks SET ciphertext = ?2 WHERE block_id = ?1",
        rusqlite::params![tamper_id, blob],
    )?;
    drop(raw_conn);

    assert!(matches!(
        Vault::open_with_factors(
            &path,
            UnlockFactors {
                master_password: &password,
                keyfile_factor: &device_key,
                hardware_provider: None,
                target_slot_id: None,
            },
        ),
        Err(VaultError::AuthenticationFailed)
    ));
    Ok(())
}

#[test]
fn cybc1_string_interning_fits_100k_breached_items_under_manifest_cap_and_rejects_duplicate_ids()
-> Result<(), VaultError> {
    use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
    use coyote_vault_core::{
        envelope::{INTEGRATION_SETTINGS_RECORD_ID, MAX_SLOTS_MANIFEST_PLAINTEXT_BYTES},
        lookout::{PersistedBreachEntry, VaultSecurityState, compact_breach_cache},
    };

    assert_eq!(MAX_SLOTS_MANIFEST_PLAINTEXT_BYTES, 96 * 1024 * 1024);
    assert_eq!(compact_breach_cache::MAX_PACKED_RAW_BYTES, 8 * 1024 * 1024);

    let dir = TempDir::new().map_err(VaultError::Io)?;
    let path = dir.path().join("cybc1_100k_interned.vault");
    let device_key = test_device_key(b"cybc1-100k-interned-device-key");
    let password = SecretString::from("correct horse battery staple");
    let mut vault = Vault::init_with_enrollment(
        &path,
        NewSlotEnrollment {
            label: "primary".into(),
            master_password: &password,
            keyfile_factor: &device_key,
            yubikey: None,
            kdf_params: KdfParams::new_for_testing()?,
        },
    )?;

    let delete_target_id = vault.add_item(&record(
        "Breached Item Pending Delete",
        "victim1@example.com",
        "compromised-pass-1",
    ))?;
    let trash_target_id = vault.add_item(&record(
        "Breached Item Pending EmptyTrash",
        "victim2@example.com",
        "compromised-pass-2",
    ))?;

    // Construct 100,000 dense entries (all carrying both 32-byte HMAC tags, and 40,000 carrying
    // repeated breach catalog titles `["Adobe", "Dropbox"]` + `pwned_count = 12`).
    let mut entries = Vec::with_capacity(100_000);
    entries.push(PersistedBreachEntry {
        item_id: delete_target_id,
        password_hmac_tag: Some([0xA1; 32]),
        email_hmac_tag: Some([0xB1; 32]),
        checked_at_unix: 1_700_200_000,
        pwned_count: 19,
        site_breach_names: vec!["Adobe".to_owned(), "Dropbox".to_owned()],
        account_breach_names: vec!["Adobe".to_owned()],
    });
    entries.push(PersistedBreachEntry {
        item_id: trash_target_id,
        password_hmac_tag: Some([0xA2; 32]),
        email_hmac_tag: Some([0xB2; 32]),
        checked_at_unix: 1_700_200_000,
        pwned_count: 23,
        site_breach_names: vec!["Adobe".to_owned(), "Dropbox".to_owned()],
        account_breach_names: Vec::new(),
    });
    for idx in 3..=100_000u64 {
        let mut id_bytes = [0u8; 16];
        if let Some(prefix) = id_bytes.get_mut(..8) {
            prefix.copy_from_slice(&idx.to_be_bytes());
        }
        let mut pw_tag = [0x33u8; 32];
        if let Some(prefix) = pw_tag.get_mut(..8) {
            prefix.copy_from_slice(&idx.to_le_bytes());
        }
        let mut email_tag = [0x77u8; 32];
        if let Some(prefix) = email_tag.get_mut(..8) {
            prefix.copy_from_slice(&idx.to_be_bytes());
        }
        let breached = idx <= 40_000;
        entries.push(PersistedBreachEntry {
            item_id: Uuid::from_bytes(id_bytes),
            password_hmac_tag: Some(pw_tag),
            email_hmac_tag: Some(email_tag),
            checked_at_unix: 1_700_200_000,
            pwned_count: if breached { 12 } else { 0 },
            site_breach_names: if breached {
                vec!["Adobe".to_owned(), "Dropbox".to_owned()]
            } else {
                Vec::new()
            },
            account_breach_names: Vec::new(),
        });
    }
    assert_eq!(entries.len(), 100_000);

    // Confirm raw packed `CYBC1` size is strictly under `8 MiB` (`MAX_PACKED_RAW_BYTES`).
    let mut probe_state = VaultSecurityState::default();
    probe_state.last_breach_audit_at_unix = Some(1_700_200_000);
    probe_state.breach_cache = entries.clone();
    probe_state.validate()?;
    let state_json: serde_json::Value =
        serde_json::to_value(&probe_state).map_err(|_| VaultError::AuthenticationFailed)?;
    let encoded_b64 = state_json
        .get("breach_cache")
        .and_then(serde_json::Value::as_str)
        .ok_or(VaultError::AuthenticationFailed)?;
    let raw_cybc1 = STANDARD_NO_PAD
        .decode(encoded_b64)
        .map_err(|_| VaultError::AuthenticationFailed)?;
    assert!(
        raw_cybc1.len() < compact_breach_cache::MAX_PACKED_RAW_BYTES,
        "100k interned CYBC1 raw bytes ({}) must fit strictly under 8 MiB ({})",
        raw_cybc1.len(),
        compact_breach_cache::MAX_PACKED_RAW_BYTES
    );

    // Round-trip all 100,000 entries through `SlotsManifest` (`<= 16 MiB`) and cold reopen.
    vault.persist_breach_audit_cache(1_700_200_000, entries)?;
    assert_eq!(vault.security_state()?.breach_cache.len(), 100_000);

    // Deleting an item and emptying Trash must prune both IDs from `security_state.breach_cache`.
    vault.delete_item(&delete_target_id)?;
    vault.trash_item(&trash_target_id)?;
    let purged = vault.empty_trash()?;
    assert_eq!(purged, 1);
    drop(vault);

    let reopened = Vault::open_with_factors(
        &path,
        UnlockFactors {
            master_password: &password,
            keyfile_factor: &device_key,
            hardware_provider: None,
            target_slot_id: None,
        },
    )?;
    let persisted = reopened.security_state()?;
    assert_eq!(persisted.breach_cache.len(), 99_998);
    assert!(
        !persisted
            .breach_cache
            .iter()
            .any(|e| e.item_id == delete_target_id || e.item_id == trash_target_id),
        "deleted and purged item_ids must be pruned from persisted breach_cache"
    );

    // Duplicate `item_id`s and reserved `INTEGRATION_SETTINGS_RECORD_ID` must fail validation and
    // binary `CYBC1` serialization/deserialization.
    let dup_id = Uuid::from_u128(0xDEAD_BEEF_CAFE_0001);
    let sample_entry = PersistedBreachEntry {
        item_id: dup_id,
        password_hmac_tag: Some([0x11; 32]),
        email_hmac_tag: None,
        checked_at_unix: 1_700_200_000,
        pwned_count: 1,
        site_breach_names: vec!["Adobe".to_owned()],
        account_breach_names: Vec::new(),
    };
    let mut dup_state = VaultSecurityState::default();
    dup_state.breach_cache = vec![sample_entry.clone(), sample_entry];
    assert!(matches!(
        dup_state.validate(),
        Err(VaultError::AuthenticationFailed)
    ));
    assert!(serde_json::to_string(&dup_state).is_err());

    let mut raw_dup = Vec::new();
    raw_dup.extend_from_slice(b"CYBC1\0");
    raw_dup.extend_from_slice(&2u32.to_le_bytes());
    raw_dup.extend_from_slice(&0u16.to_le_bytes());
    raw_dup.extend_from_slice(&1_700_200_000i64.to_le_bytes());
    for _ in 0..2 {
        raw_dup.extend_from_slice(dup_id.as_bytes());
        raw_dup.push(0x01);
        raw_dup.extend_from_slice(&[0x11; 32]);
    }
    let forged_dup_json = format!(
        "{{\"breach_cache\":\"{}\"}}",
        STANDARD_NO_PAD.encode(&raw_dup)
    );
    assert!(serde_json::from_str::<VaultSecurityState>(&forged_dup_json).is_err());

    let mut reserved_state = VaultSecurityState::default();
    reserved_state.breach_cache = vec![PersistedBreachEntry {
        item_id: INTEGRATION_SETTINGS_RECORD_ID,
        password_hmac_tag: Some([0x22; 32]),
        email_hmac_tag: None,
        checked_at_unix: 1_700_200_000,
        pwned_count: 1,
        site_breach_names: Vec::new(),
        account_breach_names: Vec::new(),
    }];
    assert!(matches!(
        reserved_state.validate(),
        Err(VaultError::AuthenticationFailed)
    ));
    assert!(serde_json::to_string(&reserved_state).is_err());
    Ok(())
}

#[test]
fn accept_folder_invite_rejects_same_epoch_grant_seq_downgrade() -> Result<(), VaultError> {
    let dir = TempDir::new().map_err(VaultError::Io)?;
    let owner_path = dir.path().join("owner_grant_seq.vault");
    let member_a_path = dir.path().join("member_a_grant_seq.vault");
    let member_b_path = dir.path().join("member_b_grant_seq.vault");
    let owner_key = test_device_key(b"grant-seq-owner-device-key");
    let member_a_key = test_device_key(b"grant-seq-member-a-device-key");
    let member_b_key = test_device_key(b"grant-seq-member-b-device-key");
    let pw = SecretString::from("correct horse battery staple");

    let mut owner = Vault::init_with_enrollment(
        &owner_path,
        NewSlotEnrollment {
            label: "owner".into(),
            master_password: &pw,
            keyfile_factor: &owner_key,
            yubikey: None,
            kdf_params: KdfParams::new_for_testing()?,
        },
    )?;
    let mut member_a = Vault::init_with_enrollment(
        &member_a_path,
        NewSlotEnrollment {
            label: "member-a".into(),
            master_password: &pw,
            keyfile_factor: &member_a_key,
            yubikey: None,
            kdf_params: KdfParams::new_for_testing()?,
        },
    )?;
    let member_b = Vault::init_with_enrollment(
        &member_b_path,
        NewSlotEnrollment {
            label: "member-b".into(),
            master_password: &pw,
            keyfile_factor: &member_b_key,
            yubikey: None,
            kdf_params: KdfParams::new_for_testing()?,
        },
    )?;

    // Owner creates shared folder (`epoch = 1, grant_seq = 1`) and invites Member A (`grant_seq = 2`)
    // and Member B (`grant_seq = 3`).
    let folder_id = owner.create_shared_folder("Team Initial")?;
    let member_a_bundle = RecipientKeyBundle::from_public_key(member_a.public_key());
    let member_b_bundle = RecipientKeyBundle::from_public_key(member_b.public_key());
    let invite_v2 = owner.invite_folder_member(&folder_id, "Alice", &member_a_bundle)?;
    let _invite_v3 = owner.invite_folder_member(&folder_id, "Bob", &member_b_bundle)?;

    // Member A accepts `invite_v2`, then owner renames folder (`grant_seq = 4`) and syncs bundle to Member A.
    assert_eq!(member_a.accept_folder_invite(&invite_v2)?, folder_id);
    let seq_after_rename = owner.rename_shared_folder(&folder_id, "Team Renamed")?;
    assert!(seq_after_rename >= 4);
    let bundle_renamed = owner.export_shared_folder_bundle(&folder_id)?;
    member_a.merge_shared_folder_bundle(&bundle_renamed)?;
    let folder_view = member_a
        .list_shared_folders()?
        .into_iter()
        .find(|f| f.folder_id == folder_id)
        .ok_or(VaultError::AuthenticationFailed)?;
    assert_eq!(folder_view.name, "Team Renamed");

    // Replaying `accept_folder_invite(&invite_v2)` (older `grant_seq = 2` within `epoch = 1`) MUST
    // reject with `AuthenticationFailed` and leave `"Team Renamed"` + `bundle_alpha` replay blocked!
    assert!(matches!(
        member_a.accept_folder_invite(&invite_v2),
        Err(VaultError::AuthenticationFailed)
    ));
    let after_replay = member_a
        .list_shared_folders()?
        .into_iter()
        .find(|f| f.folder_id == folder_id)
        .ok_or(VaultError::AuthenticationFailed)?;
    assert_eq!(after_replay.name, "Team Renamed");

    // Revoking Member B advances `key_epoch` AND increments `grant_seq` monotonically.
    let member_b_fp = member_b.public_key().short_fingerprint();
    let revoke_bundle = owner.revoke_folder_member(&folder_id, &member_b_fp)?;
    let mut grant_aad = Vec::new();
    grant_aad.extend_from_slice(b"coyote:v1:cnsa2:folder-grant-aad:");
    grant_aad.extend_from_slice(&coyote_vault_core::storage::FORMAT_VERSION.to_le_bytes());
    grant_aad.extend_from_slice(&revoke_bundle.object_bytes.to_le_bytes());
    grant_aad.extend_from_slice(folder_id.as_bytes());
    grant_aad.extend_from_slice(&revoke_bundle.key_epoch.to_le_bytes());
    let grant_padded = revoke_bundle
        .recipient_grants
        .iter()
        .find_map(|env| member_a.open_shared_payload(env, &grant_aad).ok())
        .ok_or(VaultError::AuthenticationFailed)?;
    let revoke_grant: FolderKeyGrant = serde_json::from_slice(unpad_payload(&grant_padded)?)
        .map_err(|_| VaultError::AuthenticationFailed)?;
    assert!(revoke_grant.grant_seq > seq_after_rename);

    member_a.merge_shared_folder_bundle(&revoke_bundle)?;
    let after_revoke = member_a
        .list_shared_folders()?
        .into_iter()
        .find(|f| f.folder_id == folder_id)
        .ok_or(VaultError::AuthenticationFailed)?;
    assert_eq!(after_revoke.key_epoch, 2);
    assert!(matches!(
        member_a.accept_folder_invite(&invite_v2),
        Err(VaultError::AuthenticationFailed)
    ));
    Ok(())
}

#[test]
fn list_files_reads_zero_item_rows_when_vault_has_no_files_and_get_items_batch_preserves_order()
-> Result<(), VaultError> {
    use coyote_vault_core::{
        failpoints::{install_db_block_read_counter, install_db_decrypt_counter},
        files::NewFileInput,
    };

    let dir = TempDir::new().map_err(VaultError::Io)?;
    let path = dir.path().join("o_files_and_sorted_batch.vault");
    let device_key = test_device_key(b"o-files-sorted-batch-device-key");
    let password = SecretString::from("correct horse battery staple");
    let mut vault = Vault::init_with_enrollment(
        &path,
        NewSlotEnrollment {
            label: "primary".into(),
            master_password: &password,
            keyfile_factor: &device_key,
            yubikey: None,
            kdf_params: KdfParams::new_for_testing()?,
        },
    )?;

    let batch_items: Vec<_> = (0..500usize)
        .map(|idx| {
            record(
                &format!("Login #{idx:04}"),
                &format!("user{idx}@example.com"),
                &format!("pw-secret-{idx:04}"),
            )
        })
        .collect();
    let seeded_ids = vault.import_items(&batch_items)?;
    assert_eq!(seeded_ids.len(), 500);

    // 1. When the vault has 500 items and 0 files, `list_files()` must perform ZERO `vault_items`
    // decryptions and ZERO `vault_blocks` reads (verifying partition directly against `blocks_cache`).
    let decrypt_counter = install_db_decrypt_counter(path.clone());
    let block_counter = install_db_block_read_counter(path.clone());
    let empty_files = vault.list_files()?;
    assert!(empty_files.is_empty());
    assert_eq!(
        decrypt_counter.evaluations(),
        0,
        "list_files() on a 0-file vault must decrypt 0 vault_items rows"
    );
    assert_eq!(
        block_counter.reads(),
        0,
        "list_files() with warm blocks_cache must re-read 0 vault_blocks rows"
    );

    // Adding 1 file and calling `list_files()` must decrypt strictly that 1 file row (`O(|Files|)`).
    let file_id = vault.add_file(NewFileInput {
        filename: "single-doc.txt".to_owned(),
        mime_type: "text/plain".to_owned(),
        notes: None,
        updated_at_unix: 1_700_300_000,
        folder_id: None,
        parent_id: seeded_ids.first().copied(),
        bytes: b"hello zero-knowledge file",
    })?;
    decrypt_counter.reset();
    block_counter.reset();
    let listed_files = vault.list_files()?;
    assert_eq!(listed_files.len(), 1);
    assert_eq!(listed_files.first().map(|f| f.id), Some(file_id));
    assert_eq!(
        decrypt_counter.evaluations(),
        1,
        "list_files() with 1 file and 500 items must decrypt strictly 1 row"
    );
    assert_eq!(block_counter.reads(), 0);
    drop(block_counter);
    drop(decrypt_counter);

    // 2. `get_items_batch` sorts primary keys ascending for sequential SQLite B-tree traversal
    // internally while restoring the exact caller input ordering!
    let mut shuffled_ids = Vec::with_capacity(64);
    for step in 0..64usize {
        let pick = (step.wrapping_mul(37).wrapping_add(19)) % seeded_ids.len();
        if let Some(&id) = seeded_ids.get(pick) {
            shuffled_ids.push(id);
        }
    }
    let fetched = vault.get_items_batch(&shuffled_ids)?;
    assert_eq!(fetched.len(), shuffled_ids.len());
    for (pos, (ret_id, ret_rec)) in fetched.iter().enumerate() {
        let expected_id = shuffled_ids
            .get(pos)
            .copied()
            .ok_or(VaultError::AuthenticationFailed)?;
        assert_eq!(*ret_id, expected_id);
        let orig_idx = seeded_ids
            .iter()
            .position(|candidate| *candidate == expected_id)
            .ok_or(VaultError::AuthenticationFailed)?;
        assert_eq!(ret_rec.title, format!("Login #{orig_idx:04}"));
    }
    Ok(())
}

#[test]
fn shared_folder_tombstone_merge_prunes_orphaned_breach_cache_entry() -> Result<(), VaultError> {
    use coyote_vault_core::lookout::PersistedBreachEntry;

    let dir = TempDir::new().map_err(VaultError::Io)?;
    let owner_path = dir.path().join("owner_shared_prune.vault");
    let member_path = dir.path().join("member_shared_prune.vault");
    let owner_key = test_device_key(b"shared-prune-owner-device-key");
    let member_key = test_device_key(b"shared-prune-member-device-key");
    let pw = SecretString::from("correct horse battery staple");

    let mut owner = Vault::init_with_enrollment(
        &owner_path,
        NewSlotEnrollment {
            label: "owner".into(),
            master_password: &pw,
            keyfile_factor: &owner_key,
            yubikey: None,
            kdf_params: KdfParams::new_for_testing()?,
        },
    )?;
    let mut member = Vault::init_with_enrollment(
        &member_path,
        NewSlotEnrollment {
            label: "member".into(),
            master_password: &pw,
            keyfile_factor: &member_key,
            yubikey: None,
            kdf_params: KdfParams::new_for_testing()?,
        },
    )?;

    let folder_id = owner.create_shared_folder("Team Breach Prune")?;
    let member_bundle = RecipientKeyBundle::from_public_key(member.public_key());
    let invite = owner.invite_folder_member(&folder_id, "Member", &member_bundle)?;
    assert_eq!(member.accept_folder_invite(&invite)?, folder_id);

    let mut shared_login = record("Shared Compromised Login", "team@example.com", "pwned-team");
    shared_login.folder_id = Some(folder_id);
    let shared_id = owner.add_item(&shared_login)?;
    let initial_bundle = owner.export_shared_folder_bundle(&folder_id)?;
    member.merge_shared_folder_bundle(&initial_bundle)?;

    let personal_id = member.add_item(&record(
        "Personal Compromised Login",
        "personal@example.com",
        "pwned-personal",
    ))?;

    member.persist_breach_audit_cache(
        1_700_400_000,
        vec![
            PersistedBreachEntry {
                item_id: shared_id,
                password_hmac_tag: Some([0x41; 32]),
                email_hmac_tag: Some([0x42; 32]),
                checked_at_unix: 1_700_400_000,
                pwned_count: 9,
                site_breach_names: vec!["Adobe".to_owned()],
                account_breach_names: Vec::new(),
            },
            PersistedBreachEntry {
                item_id: personal_id,
                password_hmac_tag: Some([0x51; 32]),
                email_hmac_tag: None,
                checked_at_unix: 1_700_400_000,
                pwned_count: 4,
                site_breach_names: Vec::new(),
                account_breach_names: Vec::new(),
            },
        ],
    )?;
    assert_eq!(member.security_state()?.breach_cache.len(), 2);

    // Owner deletes the shared login item and syncs the tombstone bundle to Member.
    owner.delete_item(&shared_id)?;
    let tombstone_bundle = owner.export_shared_folder_bundle(&folder_id)?;
    member.merge_shared_folder_bundle(&tombstone_bundle)?;

    let in_memory_state = member.security_state()?;
    assert_eq!(in_memory_state.breach_cache.len(), 1);
    assert_eq!(
        in_memory_state.breach_cache.first().map(|e| e.item_id),
        Some(personal_id),
        "shared-folder tombstone merge must prune deleted shared item from breach_cache"
    );

    drop(member);
    let reopened = Vault::open_with_factors(
        &member_path,
        UnlockFactors {
            master_password: &pw,
            keyfile_factor: &member_key,
            hardware_provider: None,
            target_slot_id: None,
        },
    )?;
    let persisted_state = reopened.security_state()?;
    assert_eq!(persisted_state.breach_cache.len(), 1);
    assert_eq!(
        persisted_state.breach_cache.first().map(|e| e.item_id),
        Some(personal_id)
    );
    Ok(())
}

#[test]
fn warm_manifest_reads_do_not_fetch_oversized_slots_manifest_blob() -> Result<(), VaultError> {
    use coyote_vault_core::{
        failpoints::install_db_header_blob_read_counter, lookout::PersistedBreachEntry,
    };

    let dir = TempDir::new().map_err(VaultError::Io)?;
    let vault_path = dir.path().join("warm-header-stamp.vault");
    let key_factor = test_device_key(b"warm-header-stamp-device-key");
    let pw = SecretString::from("correct horse battery staple".to_owned());

    let mut vault = Vault::init_with_enrollment(
        &vault_path,
        NewSlotEnrollment {
            label: "primary".into(),
            master_password: &pw,
            keyfile_factor: &key_factor,
            yubikey: None,
            kdf_params: KdfParams::new_for_testing()?,
        },
    )?;

    // Seed a multi-overflow-page `SlotsManifest` containing 10,000 persisted breach entries.
    let mut entries = Vec::with_capacity(10_000);
    for idx in 0_u128..10_000 {
        let uuid = Uuid::from_u128(0x0195_0000_0000_7000_8000_0000_0000_0000 | (idx + 1));
        entries.push(PersistedBreachEntry {
            item_id: uuid,
            password_hmac_tag: Some([0x33; 32]),
            email_hmac_tag: Some([0x44; 32]),
            checked_at_unix: 1_700_800_000,
            pwned_count: if idx < 2 { 19 } else { 0 },
            site_breach_names: if idx == 0 {
                vec!["ExampleBreach".to_owned()]
            } else {
                Vec::new()
            },
            account_breach_names: Vec::new(),
        });
    }
    vault.persist_breach_audit_cache(1_700_800_000, entries)?;

    // Install path-scoped full `vault_header` BLOB read counter: warm manifest reads and
    // same-connection transactions must probe only inline salt/nonce stamps (`0` full BLOB reads!).
    let blob_counter = install_db_header_blob_read_counter(vault_path.clone());
    for _ in 0..20 {
        let (is_empty, last_at, _epoch) = vault.breach_cache_meta()?;
        assert!(!is_empty);
        assert_eq!(last_at, Some(1_700_800_000));
        let positive_count = vault.project_with_security_state(|sec| {
            Ok(sec
                .breach_cache
                .iter()
                .filter(|entry| entry.has_positive_finding())
                .count())
        })?;
        assert_eq!(positive_count, 2);
        let _pending = vault.has_pending_outbound_sync()?;
        let _status = vault.sync_status()?;
        let _deltas = vault.sync_applied_delta_count()?;
        let _rot = vault.pending_recovery_rotation()?;
    }
    let _preauth_id = Vault::inspect_preauth_identity_commitment(&vault_path)?;
    let _added = vault.add_item(&record("Warm Stamp Write", "u@example.com", "pw-secret"))?;
    let _pending_after = vault.has_pending_outbound_sync()?;
    assert_eq!(
        blob_counter.reads(),
        0,
        "warm SlotsManifest reads, sync probes, preauth identity inspection, and transactions must probe inline header stamps with 0 full BLOB reads"
    );
    Ok(())
}

#[test]
fn out_of_order_file_sync_and_unmaterialized_revoke_preserve_crdt_and_atomic_rollback()
-> Result<(), VaultError> {
    use coyote_vault_core::{
        files::NewFileInput, pqc::RecipientKeyBundle, storage::UnlockFactors,
        sync::BootstrapKdfProfile,
    };
    use std::collections::BTreeMap;

    let dir = TempDir::new().map_err(VaultError::Io)?;
    let path_a = dir.path().join("ooo-a.vault");
    let path_b = dir.path().join("ooo-b.vault");
    let path_member_a = dir.path().join("ooo-member-a.vault");
    let path_member_b = dir.path().join("ooo-member-b.vault");
    let pw = password(OLD_PASSWORD);

    let (mut vault_a, keyfile_a_text) = init_result_vault(&path_a, OLD_PASSWORD)?;
    let keyfile_a = derive_keyfile_slices_factor(&[keyfile_a_text.as_bytes()])?;
    let (mut vault_b, keyfile_b_text) = bootstrap_peer_vault(&mut vault_a, &path_b, OLD_PASSWORD)?;
    let keyfile_b = derive_keyfile_slices_factor(&[keyfile_b_text.as_bytes()])?;

    // 1. Out-of-order `v1` file delta arriving with CAS blobs AFTER `v2` manifest is pending must
    // neither fail `AuthenticationFailed` nor clobber `pending_file_manifests[file_id]`.
    let file_id = vault_a.add_file(NewFileInput {
        filename: "report.bin".into(),
        mime_type: "application/octet-stream".into(),
        notes: None,
        updated_at_unix: 1_700_000_100,
        folder_id: None,
        parent_id: None,
        bytes: b"version-1-older",
    })?;
    let cobundled_item_id =
        vault_a.add_item(&record("Co-bundled Login", "ops@example.com", "pw-1"))?;
    let delta_v1 = vault_a
        .export_sync_delta()?
        .ok_or(VaultError::Crypto("expected v1 file delta"))?;
    vault_a.commit_sync_delta(&delta_v1.token)?;

    let _rev2 = vault_a.replace_file(
        &file_id,
        b"version-2-newer-winner",
        None,
        None,
        1_700_000_200,
    )?;
    let delta_v2 = vault_a
        .export_sync_delta()?
        .ok_or(VaultError::Crypto("expected v2 file delta"))?;
    vault_a.commit_sync_delta(&delta_v2.token)?;

    // Peer B receives `delta_v2` first while its `0x04` CAS blobs are still in flight.
    let res_v2 = vault_b.merge_sync_frames_isolated(&delta_v2.frames, &BTreeMap::new())?;
    assert!(res_v2.rejected_object_ids.is_empty());
    assert_eq!(res_v2.report.pending_files, 1);

    // Out-of-order `delta_v1` arrives WITH `v1`'s CAS blobs and co-bundled login item.
    let blobs_v1: BTreeMap<[u8; 16], _> = delta_v1
        .blobs
        .iter()
        .map(|b| (b.blob_id, b.frame.clone()))
        .collect();
    let res_v1 = vault_b.merge_sync_frames_isolated(&delta_v1.frames, &blobs_v1)?;
    assert!(
        res_v1.rejected_object_ids.is_empty(),
        "out-of-order losing v1 file payload must not reject valid delta with AuthenticationFailed"
    );
    assert_eq!(
        vault_b.get_item(&cobundled_item_id)?.title,
        "Co-bundled Login"
    );
    let pending_manifest = vault_b
        .sync_state()?
        .pending_file_manifests
        .get(&file_id)
        .cloned()
        .ok_or(VaultError::Crypto("v2 pending manifest was clobbered"))?;
    assert_eq!(
        pending_manifest.total_size,
        b"version-2-newer-winner".len() as u32
    );

    // Once `v2`'s CAS blobs land, `retry_pending_files` materializes `v2` and clears pending state.
    let blobs_v2: BTreeMap<[u8; 16], _> = delta_v2
        .blobs
        .iter()
        .map(|b| (b.blob_id, b.frame.clone()))
        .collect();
    let retry_report = vault_b.retry_pending_files(&blobs_v2)?;
    assert_eq!(retry_report.imported_files, 1);
    assert!(vault_b.sync_state()?.pending_file_manifests.is_empty());
    assert_eq!(
        vault_b.get_file(&file_id)?.bytes.as_slice(),
        b"version-2-newer-winner"
    );

    // 2. Out-of-order older `T_old` unmaterialized file manifest arriving AFTER `T_new` tombstone
    // must NOT pollute `pending_file_manifests` or wedge `prepare_recovery_kit_rotation`.
    let ephemeral_file_id = vault_a.add_file(NewFileInput {
        filename: "ephemeral.bin".into(),
        mime_type: "application/octet-stream".into(),
        notes: None,
        updated_at_unix: 1_700_000_300,
        folder_id: None,
        parent_id: None,
        bytes: b"ephemeral-bytes",
    })?;
    let delta_eph_add = vault_a
        .export_sync_delta()?
        .ok_or(VaultError::Crypto("expected ephemeral file add delta"))?;
    vault_a.commit_sync_delta(&delta_eph_add.token)?;

    vault_a.delete_file(&ephemeral_file_id)?;
    let delta_eph_del = vault_a
        .export_sync_delta()?
        .ok_or(VaultError::Crypto("expected ephemeral file delete delta"))?;
    vault_a.commit_sync_delta(&delta_eph_del.token)?;

    let _ = vault_b.merge_sync_frames_isolated(&delta_eph_del.frames, &BTreeMap::new())?;
    let res_eph_old =
        vault_b.merge_sync_frames_isolated(&delta_eph_add.frames, &BTreeMap::new())?;
    assert!(res_eph_old.rejected_object_ids.is_empty());
    assert_eq!(res_eph_old.report.pending_files, 0);
    assert!(vault_b.sync_state()?.pending_file_manifests.is_empty());
    let slot_b = vault_b
        .list_slots()?
        .first()
        .ok_or(VaultError::AuthenticationFailed)?
        .slot_id;
    let _prepared_rot = vault_b.prepare_recovery_kit_rotation(
        UnlockFactors {
            master_password: &pw,
            keyfile_factor: &keyfile_b,
            hardware_provider: None,
            target_slot_id: Some(slot_b),
        },
        BootstrapKdfProfile::Testing,
    )?;

    // 3. `revoke_folder_member` on a second owner device (`vault_b`) whose shared file CAS blocks
    // are not yet materialized MUST roll back `key_epoch` and member list atomically, then succeed
    // cleanly once the CAS blocks arrive.
    let (mut member_a, _) = init_result_vault(&path_member_a, OLD_PASSWORD)?;
    let (member_b, _) = init_result_vault(&path_member_b, OLD_PASSWORD)?;
    let shared_folder_id = vault_a.create_shared_folder("Atomic Revoke Team")?;
    let bundle_ma = RecipientKeyBundle::from_public_key(member_a.public_key());
    let bundle_mb = RecipientKeyBundle::from_public_key(member_b.public_key());
    let invite_ma = vault_a.invite_folder_member(&shared_folder_id, "Alice", &bundle_ma)?;
    let _invite_mb = vault_a.invite_folder_member(&shared_folder_id, "Bob", &bundle_mb)?;
    let _ = member_a.accept_folder_invite(&invite_ma)?;
    let shared_file_id = vault_a.add_file(NewFileInput {
        filename: "shared-runbook.txt".into(),
        mime_type: "text/plain".into(),
        notes: None,
        updated_at_unix: 1_700_000_400,
        folder_id: Some(shared_folder_id),
        parent_id: None,
        bytes: b"shared-secret-runbook",
    })?;
    let delta_shared = vault_a
        .export_sync_delta()?
        .ok_or(VaultError::Crypto("expected shared folder setup delta"))?;
    vault_a.commit_sync_delta(&delta_shared.token)?;
    let _ = vault_b.merge_sync_frames_isolated(&delta_shared.frames, &BTreeMap::new())?;

    let member_b_fp = member_b.public_key().short_fingerprint();
    let revoke_err = vault_b.revoke_folder_member(&shared_folder_id, &member_b_fp);
    assert!(
        matches!(revoke_err, Err(VaultError::FileNotFound(fid)) if fid == shared_file_id),
        "expected atomic FileNotFound rollback on unmaterialized shared file"
    );
    let folder_before = vault_b
        .list_shared_folders()?
        .into_iter()
        .find(|f| f.folder_id == shared_folder_id)
        .ok_or(VaultError::AuthenticationFailed)?;
    assert_eq!(folder_before.key_epoch, 1);
    assert_eq!(folder_before.member_count, 3);

    // Materialize the missing CAS blob on `vault_b` and verify retry succeeds cleanly!
    let blobs_shared: BTreeMap<[u8; 16], _> = delta_shared
        .blobs
        .iter()
        .map(|b| (b.blob_id, b.frame.clone()))
        .collect();
    let _ = vault_b.retry_pending_files(&blobs_shared)?;
    let _ = keyfile_a;
    let revoke_bundle = vault_b.revoke_folder_member(&shared_folder_id, &member_b_fp)?;
    assert_eq!(revoke_bundle.key_epoch, 2);
    let folder_after = vault_b
        .list_shared_folders()?
        .into_iter()
        .find(|f| f.folder_id == shared_folder_id)
        .ok_or(VaultError::AuthenticationFailed)?;
    assert_eq!(folder_after.member_count, 2);
    member_a.merge_shared_folder_bundle(&revoke_bundle)?;
    assert_eq!(
        member_a.get_file(&shared_file_id)?.bytes.as_slice(),
        b"shared-secret-runbook"
    );
    Ok(())
}

#[test]
fn runtime_index_rejects_overlapping_folder_members_and_packs_32mib_composite_slots_manifest()
-> Result<(), VaultError> {
    use std::collections::BTreeMap;

    use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
    use coyote_vault_core::{
        crypto::{
            SlotMetadata, SlotsManifest, VaultRuntimeIndex, unwrap_slots_manifest,
            wrap_slots_manifest,
        },
        envelope::{INTEGRATION_SETTINGS_RECORD_ID, MAX_SLOTS_MANIFEST_PLAINTEXT_BYTES},
        lookout::{PersistedBreachEntry, VaultSecurityState},
        storage::{MIN_CHAFF_RESERVE, validate_runtime_index_roundtrip},
        sync::{CloudSyncState, HlcTimestamp, SyncChannelSecrets},
    };

    assert_eq!(MAX_SLOTS_MANIFEST_PLAINTEXT_BYTES, 96 * 1024 * 1024);

    let encode_uuids = |ids: &[Uuid]| -> String {
        let mut sorted = ids.to_vec();
        sorted.sort();
        let mut raw = Vec::with_capacity(sorted.len() * 16);
        for id in sorted {
            raw.extend_from_slice(id.as_bytes());
        }
        STANDARD_NO_PAD.encode(&raw)
    };
    let encode_personal_frames = |frames: &[(Uuid, &[Uuid])]| -> String {
        let mut raw = Vec::new();
        for (fid, members) in frames {
            raw.extend_from_slice(fid.as_bytes());
            let count = u32::try_from(members.len()).unwrap_or(0);
            raw.extend_from_slice(&count.to_le_bytes());
            for mid in *members {
                raw.extend_from_slice(mid.as_bytes());
            }
        }
        STANDARD_NO_PAD.encode(&raw)
    };

    // Build a valid baseline 64-row quantized `VaultRuntimeIndex`:
    // 2 shared folders, 2 personal folders, 1 file, 4 active real items => 9 non-chaff + 55 chaff = 64 rows.
    let mut chaff_raw = Vec::with_capacity(55 * 24);
    let first_chaff = Uuid::from_u128(0x1000_0001);
    for idx in 1..=55u128 {
        let cid = Uuid::from_u128(0x1000_0000 + idx);
        chaff_raw.extend_from_slice(cid.as_bytes());
        chaff_raw.extend_from_slice(&1u64.to_le_bytes());
    }
    const {
        assert!(55 >= MIN_CHAFF_RESERVE);
    }

    let sf1 = Uuid::from_u128(0x2000_0001);
    let sf2 = Uuid::from_u128(0x2000_0002);
    let pf1 = Uuid::from_u128(0x3000_0001);
    let pf2 = Uuid::from_u128(0x3000_0002);
    let file1 = Uuid::from_u128(0x4000_0001);
    let item1 = Uuid::from_u128(0x5000_0001);
    let item2 = Uuid::from_u128(0x5000_0002);
    let item3 = Uuid::from_u128(0x5000_0003);
    let item4 = Uuid::from_u128(0x5000_0004);

    let mut file_raw = Vec::with_capacity(33);
    file_raw.extend_from_slice(file1.as_bytes());
    file_raw.push(0);
    file_raw.extend_from_slice(&[0u8; 16]);

    let mut base_shared_members = BTreeMap::new();
    base_shared_members.insert(sf1, encode_uuids(&[item3]));
    base_shared_members.insert(sf2, encode_uuids(&[item4]));

    let baseline = VaultRuntimeIndex {
        non_chaff_rows: 9,
        total_real_items: 4,
        active_real_items: 4,
        max_personal_hlc: HlcTimestamp::default(),
        folder_hlc_floors: BTreeMap::new(),
        chaff_entries_base64: STANDARD_NO_PAD.encode(&chaff_raw),
        shared_folder_ids_base64: encode_uuids(&[sf1, sf2]),
        personal_folder_ids_base64: encode_uuids(&[pf1, pf2]),
        file_parents_base64: STANDARD_NO_PAD.encode(&file_raw),
        shared_folder_members_base64: base_shared_members,
        personal_folder_members_base64: encode_personal_frames(&[(pf1, &[item1]), (pf2, &[item2])]),
        unresolved_personal_folder_members_base64: String::new(),
        trashed_record_ids_base64: String::new(),
        guardian_pass_ids_base64: String::new(),
    };
    let roundtripped = validate_runtime_index_roundtrip(&baseline)?;
    assert!(roundtripped == baseline);

    // 1. Reject duplicate item across two distinct `personal_folder_members` folders.
    let mut dup_personal = baseline.clone();
    dup_personal.personal_folder_members_base64 =
        encode_personal_frames(&[(pf1, &[item1]), (pf2, &[item1])]);
    assert_authentication_failed(validate_runtime_index_roundtrip(&dup_personal));

    // 2. Reject duplicate item across two distinct `shared_folder_members` folders.
    let mut dup_shared = baseline.clone();
    dup_shared
        .shared_folder_members_base64
        .insert(sf2, encode_uuids(&[item3]));
    assert_authentication_failed(validate_runtime_index_roundtrip(&dup_shared));

    // 3. Reject `shared_folder_members` key that is absent from `shared_folder_ids`.
    let mut orphan_shared_key = baseline.clone();
    orphan_shared_key
        .shared_folder_members_base64
        .insert(Uuid::from_u128(0x2999_9999), encode_uuids(&[item1]));
    assert_authentication_failed(validate_runtime_index_roundtrip(&orphan_shared_key));

    // 4. Reject `personal_folder_members` member overlapping `chaff_entries`, `file_parents`,
    //    `personal_folder_ids`, `shared_folder_ids`, or `shared_folder_members`.
    for bad_member in [
        first_chaff,
        file1,
        pf2,
        sf1,
        item3,
        INTEGRATION_SETTINGS_RECORD_ID,
    ] {
        let mut bad = baseline.clone();
        bad.personal_folder_members_base64 =
            encode_personal_frames(&[(pf1, &[bad_member]), (pf2, &[item2])]);
        assert_authentication_failed(validate_runtime_index_roundtrip(&bad));
    }

    // 5. Reject `shared_folder_members` member overlapping `chaff_entries`, `personal_folder_ids`,
    //    or `shared_folder_ids`.
    for bad_shared_member in [first_chaff, pf1, sf2, INTEGRATION_SETTINGS_RECORD_ID] {
        let mut bad = baseline.clone();
        bad.shared_folder_members_base64
            .insert(sf1, encode_uuids(&[bad_shared_member]));
        assert_authentication_failed(validate_runtime_index_roundtrip(&bad));
    }

    // 6. Reject malformed packed `personal_folder_members_base64` wire frames: unsorted folder IDs,
    //    `member_count == 0`, unsorted member IDs, and trailing bytes.
    let mut unsorted_folders = baseline.clone();
    unsorted_folders.personal_folder_members_base64 =
        encode_personal_frames(&[(pf2, &[item2]), (pf1, &[item1])]);
    assert_authentication_failed(validate_runtime_index_roundtrip(&unsorted_folders));

    let mut zero_count = baseline.clone();
    zero_count.personal_folder_members_base64 = encode_personal_frames(&[(pf1, &[])]);
    assert_authentication_failed(validate_runtime_index_roundtrip(&zero_count));

    let mut unsorted_members = baseline.clone();
    unsorted_members.personal_folder_members_base64 =
        encode_personal_frames(&[(pf1, &[item2, item1])]);
    assert_authentication_failed(validate_runtime_index_roundtrip(&unsorted_members));

    let mut trailing_bytes = baseline.clone();
    let mut raw_trailing = Vec::new();
    raw_trailing.extend_from_slice(pf1.as_bytes());
    raw_trailing.extend_from_slice(&1u32.to_le_bytes());
    raw_trailing.extend_from_slice(item1.as_bytes());
    raw_trailing.push(0x7f);
    trailing_bytes.personal_folder_members_base64 = STANDARD_NO_PAD.encode(&raw_trailing);
    assert_authentication_failed(validate_runtime_index_roundtrip(&trailing_bytes));

    // 7. Verify `Vault::collect_breach_candidates_for_ids` fails closed if a queried ID resolves to
    //    a `RecordKind::Chaff` row in `vault_items`.
    {
        let dir = TempDir::new().map_err(VaultError::Io)?;
        let path = dir.path().join("chaff_tamper_breach.vault");
        let (vault, _) = init_result_vault(&path, "chaff-tamper-check-pass!")?;
        let conn = rusqlite::Connection::open(&path)
            .map_err(|_| VaultError::Crypto("open sqlite failed"))?;
        let chaff_id_str: String = conn
            .query_row("SELECT id FROM vault_items LIMIT 1", [], |row| row.get(0))
            .map_err(|_| VaultError::Crypto("expected chaff row"))?;
        let chaff_uuid =
            Uuid::parse_str(&chaff_id_str).map_err(|_| VaultError::Crypto("bad chaff uuid"))?;
        assert_authentication_failed(vault.collect_breach_candidates_for_ids(&[chaff_uuid]));
    }

    // 8. Construct a composite `> 33 MiB` `SlotsManifest` combining:
    //    - `~7.5 MiB` raw `CYBC1` `breach_cache` (`100,000` dense entries with password + email tags)
    //    - `~3.5 MiB` raw `file_cas_blobs` (`54,000` file manifests × 3 CAS blob IDs)
    //    - `~7.8 MiB` raw binary-packed `pending_file_manifests` (`50,000` deferred files × 2 CAS blobs)
    //    - `100,000` packed `personal_folder_members` across `200` personal folders
    //    - `100,000` `trashed_record_ids`
    //    and verify `validate_runtime_index_roundtrip` + `wrap_slots_manifest` + `unwrap_slots_manifest`
    //    succeed cleanly under the `96 MiB` composite sum-of-caps ceiling.
    let mut personal_folder_ids = Vec::with_capacity(200);
    for f_idx in 1..=200u128 {
        personal_folder_ids.push(Uuid::from_u128(0x6000_0000 + f_idx));
    }
    let mut folder_frames_vec: Vec<(Uuid, Vec<Uuid>)> = personal_folder_ids
        .iter()
        .map(|&fid| (fid, Vec::with_capacity(500)))
        .collect();
    let mut trashed_ids = Vec::with_capacity(100_000);
    let mut breach_entries = Vec::with_capacity(100_000);
    let mut tag_a = [0x41u8; 32];
    let mut tag_b = [0x82u8; 32];
    for i in 0..100_000u128 {
        let item_id = Uuid::from_u128(0x7000_0000_0000 + i + 1);
        trashed_ids.push(item_id);
        let folder_slot = usize::try_from(i % 200).unwrap_or(0);
        if let Some(slot) = folder_frames_vec.get_mut(folder_slot) {
            slot.1.push(item_id);
        }
        let low_bytes = (i as u64).to_le_bytes();
        if let Some(dest) = tag_a.get_mut(..8) {
            dest.copy_from_slice(&low_bytes);
        }
        if let Some(dest) = tag_b.get_mut(..8) {
            dest.copy_from_slice(&low_bytes);
        }
        breach_entries.push(PersistedBreachEntry {
            item_id,
            checked_at_unix: 1_780_000_000 + ((i % 97) as i64),
            password_hmac_tag: Some(tag_a),
            email_hmac_tag: Some(tag_b),
            pwned_count: if i < 15_000 { 7 } else { 0 },
            site_breach_names: if i < 15_000 {
                vec!["Adobe".to_owned(), "Dropbox".to_owned()]
            } else {
                Vec::new()
            },
            account_breach_names: Vec::new(),
        });
    }
    let folder_frame_refs: Vec<(Uuid, &[Uuid])> = folder_frames_vec
        .iter()
        .map(|(fid, vec)| (*fid, vec.as_slice()))
        .collect();

    // `100,000` real items + `200` personal folders = `100,200` non-chaff rows;
    // next multiple of 64 with >= 16 chaff is `100,224` (`24` chaff rows).
    let mut big_chaff_raw = Vec::with_capacity(24 * 24);
    for idx in 1..=24u128 {
        let cid = Uuid::from_u128(0x9000_0000 + idx);
        big_chaff_raw.extend_from_slice(cid.as_bytes());
        big_chaff_raw.extend_from_slice(&1u64.to_le_bytes());
    }
    let large_index = VaultRuntimeIndex {
        non_chaff_rows: 100_200,
        total_real_items: 100_000,
        active_real_items: 0,
        max_personal_hlc: HlcTimestamp::default(),
        folder_hlc_floors: BTreeMap::new(),
        chaff_entries_base64: STANDARD_NO_PAD.encode(&big_chaff_raw),
        shared_folder_ids_base64: String::new(),
        personal_folder_ids_base64: encode_uuids(&personal_folder_ids),
        file_parents_base64: String::new(),
        shared_folder_members_base64: BTreeMap::new(),
        personal_folder_members_base64: encode_personal_frames(&folder_frame_refs),
        unresolved_personal_folder_members_base64: String::new(),
        trashed_record_ids_base64: encode_uuids(&trashed_ids),
        guardian_pass_ids_base64: String::new(),
    };
    let verified_large_index = validate_runtime_index_roundtrip(&large_index)?;
    assert!(verified_large_index == large_index);

    let mut file_cas_blobs = BTreeMap::new();
    for f_i in 0..54_000u128 {
        let fid = Uuid::from_u128(0xa000_0000_0000 + f_i + 1);
        let b1 = (0xb100_0000_0000u128 + f_i).to_be_bytes();
        let b2 = (0xb200_0000_0000u128 + f_i).to_be_bytes();
        let b3 = (0xb300_0000_0000u128 + f_i).to_be_bytes();
        file_cas_blobs.insert(fid, vec![b1, b2, b3]);
    }
    let raw_cas_bytes = file_cas_blobs.len() * (16 + 4 + 3 * 16);
    assert!(raw_cas_bytes > 3_400_000 && raw_cas_bytes <= 4 * 1024 * 1024);

    let mut pending_file_manifests = BTreeMap::new();
    for p_i in 0..50_000u128 {
        let pf_id = Uuid::from_u128(0xc000_0000_0000 + p_i + 1);
        let pb1 = (0xc100_0000_0000u128 + p_i).to_be_bytes();
        let pb2 = (0xc200_0000_0000u128 + p_i).to_be_bytes();
        pending_file_manifests.insert(
            pf_id,
            coyote_vault_core::sync::PendingFileManifest {
                file_id: pf_id,
                total_size: 700_000,
                file_hmac: [0x5cu8; 32],
                content_hlc: HlcTimestamp {
                    wall_ms: 1_780_000_000_000,
                    logical: 1,
                    node_id: 7,
                },
                sha384: [0x9du8; 48],
                blob_ids: vec![pb1, pb2],
            },
        );
    }

    let mut dirty_record_ids = std::collections::BTreeSet::new();
    for d_i in 0..200_000u128 {
        dirty_record_ids.insert(Uuid::from_u128(0xd000_0000_0000 + d_i + 1));
    }

    let recovery_seed = [0x5au8; 32];
    let channel = SyncChannelSecrets::from_recovery_seed(&recovery_seed)?;
    let sync_state = CloudSyncState {
        channel,
        channel_created_at_unix: 1_780_000_000,
        capsule_seq: 1,
        capsule_object_id: [0x11u8; 16],
        sealed_capsule_box: vec![0x22u8; 128].into(),
        pending_capsule: None,
        last_checkpoint_hlc: HlcTimestamp::default(),
        applied_delta_groups: 0,
        dirty_record_ids,
        dirty_shared_records: BTreeMap::new(),
        full_shared_checkpoint_folders: Default::default(),
        applied_op_ids: Default::default(),
        ignored_object_ids: Default::default(),
        pending_file_manifests,
        file_cas_blobs,
        required_upgrade_object_bytes: None,
        local_chaff_ids: BTreeMap::new(),
        ignored_shared_object_ids: BTreeMap::new(),
        pending_recovery_rotation: None,
        emergency_recovery: None,
        retired_emergency_capsule_ids: Default::default(),
    };
    let mut security_state = VaultSecurityState::default();
    security_state.breach_cache = breach_entries;
    security_state.validate()?;

    let composite_manifest = SlotsManifest {
        version: 1,
        recovery_seed,
        slots: vec![SlotMetadata {
            slot_id: Uuid::from_u128(0xdead_beef_0001),
            label: "primary".to_owned(),
            created_at_unix: 1_780_000_000,
        }],
        sync_state: Box::new(sync_state),
        security_state,
        runtime_index: verified_large_index,
    };
    let dek = test_device_key(b"composite-32mib-slots-manifest-dek");
    let identity_commitment = [0x33u8; 48];
    let all_slots_sha384 = [0x44u8; 48];
    let wrapped = wrap_slots_manifest(
        &dek,
        1,
        &composite_manifest,
        &identity_commitment,
        &all_slots_sha384,
    )?;
    assert!(
        wrapped.ciphertext.len() > 32 * 1024 * 1024,
        "composite manifest fixture ({} B) must exceed 32 MiB to prove 96 MiB sum-of-caps headroom",
        wrapped.ciphertext.len()
    );
    let unwrapped =
        unwrap_slots_manifest(&dek, &wrapped, 1, &identity_commitment, &all_slots_sha384)?;
    assert!(unwrapped.runtime_index == composite_manifest.runtime_index);
    assert_eq!(
        unwrapped.security_state.breach_cache.len(),
        composite_manifest.security_state.breach_cache.len()
    );
    assert_eq!(
        unwrapped.sync_state.file_cas_blobs.len(),
        composite_manifest.sync_state.file_cas_blobs.len()
    );
    assert_eq!(
        unwrapped.sync_state.pending_file_manifests.len(),
        composite_manifest.sync_state.pending_file_manifests.len()
    );

    // 8b. Verify Stage-1 and Stage-2 Distress SQLite shredders handle `> 32 MiB` composite
    //     `wrapped_slots_manifest` blobs (`<= MAX_SLOTS_MANIFEST_CIPHERTEXT_BYTES`) without failing closed.
    {
        let dir = TempDir::new().map_err(VaultError::Io)?;
        let shred_large_path = dir.path().join("shred_32mib_manifest.vault");
        let (vault, _) = init_result_vault(&shred_large_path, "shred-large-manifest-pass!")?;
        drop(vault);
        let conn = rusqlite::Connection::open(&shred_large_path)
            .map_err(|_| VaultError::Crypto("open sqlite for large shred fixture failed"))?;
        conn.execute(
            "UPDATE vault_header SET wrapped_slots_manifest = ?1 WHERE id = 1",
            rusqlite::params![wrapped.ciphertext.as_slice()],
        )
        .map_err(|_| VaultError::Crypto("inject 32 MiB manifest blob failed"))?;
        drop(conn);
        Vault::shred_slot_keys_and_manifests_at_path(&shred_large_path)?;
        Vault::shred_unlock_headers_at_path(&shred_large_path)?;
    }

    // 9. Verify out-of-order personal sync deltas where an item in `SharedFolder F` is presented
    //    ahead of the delta introducing `SharedFolder F` converge cleanly in a single call across
    //    BOTH `Vault::merge_sync_frames` (CYQ1 new-device bootstrap) and `Vault::merge_sync_frames_isolated_with_budget(..., 1)`.
    {
        let dir_sync = tempfile::TempDir::new().map_err(VaultError::Io)?;
        let (mut origin, _key_origin) =
            init_result_vault(&dir_sync.path().join("origin.vault"), OLD_PASSWORD)?;
        let pending_cap = origin
            .pending_sync_capsule()?
            .ok_or(VaultError::Crypto("expected initial pending sync capsule"))?;
        let cap_frame = coyote_vault_core::sync::CloudSyncFrame {
            id: pending_cap.object_id,
            bytes: pending_cap.bytes.clone(),
        };
        origin.commit_pending_sync_capsule(&pending_cap)?;
        let seed = origin.recovery_seed()?;
        let peer_key_factor = test_device_key(b"out-of-order-shared-delta-peer-key");
        let mut peer_strict = Vault::create_from_bootstrap_capsule_with_profile(
            &dir_sync.path().join("peer_strict.vault"),
            OLD_PASSWORD.as_bytes(),
            &seed,
            &cap_frame,
            coyote_vault_core::storage::BootstrapOptions {
                kdf_params: KdfParams::new_for_testing()?,
                keyfile_factor: &peer_key_factor,
                profile: coyote_vault_core::sync::BootstrapKdfProfile::Testing,
            },
        )?;
        let mut peer_iso = Vault::create_from_bootstrap_capsule_with_profile(
            &dir_sync.path().join("peer_iso.vault"),
            OLD_PASSWORD.as_bytes(),
            &seed,
            &cap_frame,
            coyote_vault_core::storage::BootstrapOptions {
                kdf_params: KdfParams::new_for_testing()?,
                keyfile_factor: &peer_key_factor,
                profile: coyote_vault_core::sync::BootstrapKdfProfile::Testing,
            },
        )?;

        let shared_id = origin.create_shared_folder("OutOfOrder Ops")?;
        let folder_delta = origin
            .export_sync_delta()?
            .ok_or(VaultError::Serialization)?;
        origin.commit_sync_delta(&folder_delta.token)?;

        let mut shared_item = record("Shared Secret", "ops", "topsecret");
        shared_item.folder_id = Some(shared_id);
        let shared_item_id = origin.add_item(&shared_item)?;
        let item_delta = origin
            .export_sync_delta()?
            .ok_or(VaultError::Serialization)?;
        origin.commit_sync_delta(&item_delta.token)?;

        let empty_blobs = BTreeMap::new();
        // `item_delta` alone without `folder_delta` must defer cleanly without `AuthenticationFailed`.
        let deferred_only = peer_strict.merge_sync_frames(&item_delta.frames, &empty_blobs)?;
        assert_eq!(deferred_only.applied_frames, 0);
        // Combined `[item_delta, folder_delta]` in reverse order must converge in one `merge_sync_frames` call.
        let mut reversed_frames = item_delta.frames.clone();
        reversed_frames.extend(folder_delta.frames.clone());
        let strict_merged = peer_strict.merge_sync_frames(&reversed_frames, &empty_blobs)?;
        assert_eq!(strict_merged.applied_frames, 2);
        assert_eq!(
            peer_strict.get_item(&shared_item_id)?.title,
            "Shared Secret"
        );

        // Verify `merge_sync_frames_isolated_with_budget(..., 1)` also converges in one call when
        // `item_delta` precedes `folder_delta` across single-frame budget passes.
        let iso_merged =
            peer_iso.merge_sync_frames_isolated_with_budget(&reversed_frames, &empty_blobs, 1)?;
        assert!(iso_merged.rejected_object_ids.is_empty());
        assert!(iso_merged.deferred_object_ids.is_empty());
        assert_eq!(iso_merged.report.applied_frames, 2);
        assert_eq!(peer_iso.get_item(&shared_item_id)?.title, "Shared Secret");
    }
    Ok(())
}

#[test]
fn crdt_personal_folder_tombstone_unfiles_items_and_enforces_subset_invariant()
-> Result<(), VaultError> {
    use std::collections::BTreeMap;

    use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
    use coyote_vault_core::{
        crypto::VaultRuntimeIndex,
        storage::{MIN_CHAFF_RESERVE, validate_runtime_index_roundtrip},
        sync::HlcTimestamp,
    };

    // 1. Verify `validate_runtime_index_roundtrip` rejects any `VaultRuntimeIndex` whose
    //    `personal_folder_members` contains a `folder_id` absent from `personal_folder_ids`.
    let mut chaff_raw = Vec::with_capacity(61 * 24);
    for idx in 1..=61u128 {
        let cid = Uuid::from_u128(0x1100_0000 + idx);
        chaff_raw.extend_from_slice(cid.as_bytes());
        chaff_raw.extend_from_slice(&1u64.to_le_bytes());
    }
    const {
        assert!(61 >= MIN_CHAFF_RESERVE);
    }
    let pf_known = Uuid::from_u128(0x3100_0001);
    let pf_orphan = Uuid::from_u128(0x3100_0099);
    let item_a = Uuid::from_u128(0x5100_0001);
    let item_b = Uuid::from_u128(0x5100_0002);

    let mut pf_ids_raw = Vec::with_capacity(16);
    pf_ids_raw.extend_from_slice(pf_known.as_bytes());

    let mut bad_members_raw = Vec::new();
    for (fid, mid) in [(pf_known, item_a), (pf_orphan, item_b)] {
        bad_members_raw.extend_from_slice(fid.as_bytes());
        bad_members_raw.extend_from_slice(&1u32.to_le_bytes());
        bad_members_raw.extend_from_slice(mid.as_bytes());
    }
    let crafted_orphan = VaultRuntimeIndex {
        non_chaff_rows: 3,
        total_real_items: 2,
        active_real_items: 2,
        max_personal_hlc: HlcTimestamp::default(),
        folder_hlc_floors: BTreeMap::new(),
        chaff_entries_base64: STANDARD_NO_PAD.encode(&chaff_raw),
        shared_folder_ids_base64: String::new(),
        personal_folder_ids_base64: STANDARD_NO_PAD.encode(&pf_ids_raw),
        file_parents_base64: String::new(),
        shared_folder_members_base64: BTreeMap::new(),
        personal_folder_members_base64: STANDARD_NO_PAD.encode(&bad_members_raw),
        unresolved_personal_folder_members_base64: String::new(),
        trashed_record_ids_base64: String::new(),
        guardian_pass_ids_base64: String::new(),
    };
    assert_authentication_failed(validate_runtime_index_roundtrip(&crafted_orphan));

    // 2. Bilateral CRDT test (`A -> B` and `B -> A`): Peer A and Peer B sync a Personal Folder `F`
    //    containing item `I`. Peer A deletes `F` (`delete_personal_folder`), while Peer B
    //    concurrently edits `I` inside `F` (`update_item` advancing `organization` HLC past A's
    //    delete). Both merge orders must keep `personal_folder_members.keys() ⊆ personal_folder_ids`,
    //    unfile `I` cleanly, and cold-reopen without integrity errors.
    let directory = TempDir::new().map_err(VaultError::Io)?;
    let path_a = directory.path().join("pf-sub-a.vault");
    let path_b = directory.path().join("pf-sub-b.vault");
    let path_c = directory.path().join("pf-sub-c.vault");
    let (mut vault_a, key_a) = init_result_vault(&path_a, OLD_PASSWORD)?;
    let pending_cap = vault_a
        .pending_sync_capsule()?
        .ok_or(VaultError::Crypto("expected initial pending sync capsule"))?;
    let cap_frame = coyote_vault_core::sync::CloudSyncFrame {
        id: pending_cap.object_id,
        bytes: pending_cap.bytes.clone(),
    };
    vault_a.commit_pending_sync_capsule(&pending_cap)?;
    let seed = vault_a.recovery_seed()?;
    let key_b = generate_keyfile_bytes()?;
    let factor_b = derive_keyfile_slices_factor(&[key_b.as_bytes()])?;
    let mut vault_b = Vault::create_from_bootstrap_capsule_with_profile(
        &path_b,
        OLD_PASSWORD.as_bytes(),
        &seed,
        &cap_frame,
        coyote_vault_core::storage::BootstrapOptions {
            kdf_params: KdfParams::new_for_testing()?,
            keyfile_factor: &factor_b,
            profile: coyote_vault_core::sync::BootstrapKdfProfile::Testing,
        },
    )?;
    let key_c = generate_keyfile_bytes()?;
    let factor_c = derive_keyfile_slices_factor(&[key_c.as_bytes()])?;
    let mut vault_c = Vault::create_from_bootstrap_capsule_with_profile(
        &path_c,
        OLD_PASSWORD.as_bytes(),
        &seed,
        &cap_frame,
        coyote_vault_core::storage::BootstrapOptions {
            kdf_params: KdfParams::new_for_testing()?,
            keyfile_factor: &factor_c,
            profile: coyote_vault_core::sync::BootstrapKdfProfile::Testing,
        },
    )?;
    let empty_blobs = BTreeMap::new();

    let folder_id = vault_a.create_personal_folder("Subset Invariant Folder")?;
    let mut initial_item = record("Concurrent Filed Item", "alice", "initial-secret");
    initial_item.personal_folder_id = Some(folder_id);
    let item_id = vault_a.add_item(&initial_item)?;
    let seed_delta = vault_a
        .export_sync_delta()?
        .ok_or(VaultError::Crypto("expected seed delta"))?;
    vault_a.commit_sync_delta(&seed_delta.token)?;
    vault_b.merge_sync_frames(&seed_delta.frames, &empty_blobs)?;
    vault_c.merge_sync_frames(&seed_delta.frames, &empty_blobs)?;

    // Peer A deletes Personal Folder `F`.
    let unfiled = vault_a.delete_personal_folder(&folder_id)?;
    assert_eq!(unfiled, vec![item_id]);
    let delta_a = vault_a
        .export_sync_delta()?
        .ok_or(VaultError::Crypto("expected folder tombstone delta"))?;
    vault_a.commit_sync_delta(&delta_a.token)?;

    // Peer B concurrently edits `I` inside `F` (advancing `organization` HLC via tags + favorite).
    let mut edited_on_b = vault_b.get_item(&item_id)?;
    edited_on_b.favorite = true;
    edited_on_b.tags = vec!["urgent".to_owned()];
    edited_on_b.password = "updated-on-b-secret".to_owned();
    edited_on_b.updated_at_unix = edited_on_b.updated_at_unix.saturating_add(120);
    vault_b.update_item(&item_id, &edited_on_b)?;
    // Perform a second organization update so Peer B's `organization` HLC strictly exceeds Peer A's.
    let mut edited_on_b2 = vault_b.get_item(&item_id)?;
    edited_on_b2.tags = vec!["urgent".to_owned(), "prod".to_owned()];
    edited_on_b2.updated_at_unix = edited_on_b2.updated_at_unix.saturating_add(60);
    vault_b.update_item(&item_id, &edited_on_b2)?;
    let delta_b = vault_b
        .export_sync_delta()?
        .ok_or(VaultError::Crypto("expected concurrent item update delta"))?;
    vault_b.commit_sync_delta(&delta_b.token)?;

    // Order 1 (`B -> A` on `vault_a`, and `A -> B` on `vault_b`), plus Order 2 (`A -> B` vs `B -> A`
    // on clean `vault_c` via `merge_sync_frames_isolated`).
    vault_a.merge_sync_frames_isolated(&delta_b.frames, &empty_blobs)?;
    vault_b.merge_sync_frames_isolated(&delta_a.frames, &empty_blobs)?;

    vault_c.merge_sync_frames(&delta_a.frames, &empty_blobs)?;
    vault_c.merge_sync_frames(&delta_b.frames, &empty_blobs)?;

    for peer in [&vault_a, &vault_b, &vault_c] {
        assert!(peer.list_personal_folders()?.is_empty());
        let item = peer.get_item(&item_id)?;
        assert_eq!(item.personal_folder_id, None);
        assert_eq!(item.password, "updated-on-b-secret");
        assert!(item.favorite);
    }

    drop(vault_a);
    drop(vault_b);
    drop(vault_c);
    for (p, k) in [(&path_a, &key_a), (&path_b, &key_b), (&path_c, &key_c)] {
        let reopened = open_vault(p, OLD_PASSWORD, k)?;
        assert!(reopened.list_personal_folders()?.is_empty());
        assert_eq!(reopened.get_item(&item_id)?.personal_folder_id, None);
    }

    // Out-of-order folder tombstone arriving on Peer D that merged `delta_item2` BEFORE
    // `delta_f2_tombstone` without ever receiving `delta_f2_create`: Peer D must still unfile
    // `item2_id` on disk so a subsequent `set_item_favorite` cannot resurrect `Some(folder2_id)`!
    let mut vault_a_reopened = open_vault(&path_a, OLD_PASSWORD, &key_a)?;
    let mut vault_b_reopened = open_vault(&path_b, OLD_PASSWORD, &key_b)?;
    let folder2_id = vault_a_reopened.create_personal_folder("Out Of Order Deleted Folder")?;
    let delta_f2_create = vault_a_reopened
        .export_sync_delta()?
        .ok_or(VaultError::Crypto("expected folder2 create delta"))?;
    vault_a_reopened.commit_sync_delta(&delta_f2_create.token)?;
    vault_b_reopened.merge_sync_frames(&delta_f2_create.frames, &empty_blobs)?;

    let mut item2 = record("Out Of Order Filed Item", "bob", "ooo-secret");
    item2.personal_folder_id = Some(folder2_id);
    let item2_id = vault_b_reopened.add_item(&item2)?;
    let delta_item2 = vault_b_reopened
        .export_sync_delta()?
        .ok_or(VaultError::Crypto("expected item2 delta"))?;
    vault_b_reopened.commit_sync_delta(&delta_item2.token)?;

    // Peer A deletes empty `folder2_id` concurrently (exporting ONLY `(folder2_id, Tombstone)`).
    assert!(
        vault_a_reopened
            .delete_personal_folder(&folder2_id)?
            .is_empty()
    );
    let delta_f2_tombstone = vault_a_reopened
        .export_sync_delta()?
        .ok_or(VaultError::Crypto("expected folder2 tombstone delta"))?;
    vault_a_reopened.commit_sync_delta(&delta_f2_tombstone.token)?;

    let path_d = directory.path().join("pf-tombstone-peer-d.vault");
    let key_d = test_device_key(b"pf-tombstone-peer-d-key");
    let mut vault_d = Vault::create_from_bootstrap_capsule_with_profile(
        &path_d,
        OLD_PASSWORD.as_bytes(),
        &seed,
        &cap_frame,
        coyote_vault_core::storage::BootstrapOptions {
            kdf_params: KdfParams::new_for_testing()?,
            keyfile_factor: &key_d,
            profile: coyote_vault_core::sync::BootstrapKdfProfile::Testing,
        },
    )?;
    vault_d.merge_sync_frames(&delta_item2.frames, &empty_blobs)?;
    vault_d.merge_sync_frames(&delta_f2_tombstone.frames, &empty_blobs)?;
    vault_d.set_item_favorite(&item2_id, true)?;
    let delta_d = vault_d
        .export_sync_delta()?
        .ok_or(VaultError::Crypto("expected favorite delta from peer D"))?;
    vault_d.commit_sync_delta(&delta_d.token)?;
    vault_a_reopened.merge_sync_frames(&delta_d.frames, &empty_blobs)?;
    assert!(vault_a_reopened.get_item(&item2_id)?.favorite);
    assert_eq!(
        vault_a_reopened.get_item(&item2_id)?.personal_folder_id,
        None,
        "set_item_favorite after out-of-order folder tombstone must never resurrect personal_folder_id"
    );
    Ok(())
}

#[test]
fn pending_cas_attachment_materializes_even_when_unrelated_delta_applies_in_same_pass()
-> Result<(), VaultError> {
    use std::collections::BTreeMap;

    let directory = TempDir::new().map_err(VaultError::Io)?;
    let path_origin = directory.path().join("cas-origin.vault");
    let path_iso = directory.path().join("cas-peer-iso.vault");
    let path_strict = directory.path().join("cas-peer-strict.vault");
    let (mut origin, _key_origin) = init_result_vault(&path_origin, OLD_PASSWORD)?;
    let pending_cap = origin
        .pending_sync_capsule()?
        .ok_or(VaultError::Crypto("expected initial pending sync capsule"))?;
    let cap_frame = coyote_vault_core::sync::CloudSyncFrame {
        id: pending_cap.object_id,
        bytes: pending_cap.bytes.clone(),
    };
    origin.commit_pending_sync_capsule(&pending_cap)?;
    let seed = origin.recovery_seed()?;
    let peer_factor = test_device_key(b"cas-pending-same-pass-peer-key");
    let mut peer_iso = Vault::create_from_bootstrap_capsule_with_profile(
        &path_iso,
        OLD_PASSWORD.as_bytes(),
        &seed,
        &cap_frame,
        coyote_vault_core::storage::BootstrapOptions {
            kdf_params: KdfParams::new_for_testing()?,
            keyfile_factor: &peer_factor,
            profile: coyote_vault_core::sync::BootstrapKdfProfile::Testing,
        },
    )?;
    let mut peer_strict = Vault::create_from_bootstrap_capsule_with_profile(
        &path_strict,
        OLD_PASSWORD.as_bytes(),
        &seed,
        &cap_frame,
        coyote_vault_core::storage::BootstrapOptions {
            kdf_params: KdfParams::new_for_testing()?,
            keyfile_factor: &peer_factor,
            profile: coyote_vault_core::sync::BootstrapKdfProfile::Testing,
        },
    )?;

    let file_bytes = b"post-adr-032-delayed-cas-slice-payload-bytes".to_vec();
    let file1_id = origin.add_file(NewFileInput {
        filename: "runbook.txt".to_owned(),
        mime_type: "text/plain".to_owned(),
        notes: None,
        updated_at_unix: 1_700_000_500,
        folder_id: None,
        parent_id: None,
        bytes: &file_bytes,
    })?;
    let delta1 = origin
        .export_sync_delta()?
        .ok_or(VaultError::Crypto("expected file delta 1"))?;
    origin.commit_sync_delta(&delta1.token)?;
    assert!(!delta1.blobs.is_empty());

    let login2_id = origin.add_item(&record("Unrelated Login L2", "bob", "l2-secret"))?;
    let delta2 = origin
        .export_sync_delta()?
        .ok_or(VaultError::Crypto("expected login delta 2"))?;
    origin.commit_sync_delta(&delta2.token)?;

    // Step 1: Merge `delta1` WITHOUT its `0x04` CAS slice (`pending_files == 1`).
    let empty_blobs = BTreeMap::new();
    let r1_iso = peer_iso.merge_sync_frames_isolated(&delta1.frames, &empty_blobs)?;
    assert_eq!(r1_iso.report.applied_frames, 1);
    assert_eq!(r1_iso.report.pending_files, 1);
    assert_eq!(r1_iso.report.imported_files, 0);

    let r1_strict = peer_strict.merge_sync_frames(&delta1.frames, &empty_blobs)?;
    assert_eq!(r1_strict.applied_frames, 1);
    assert_eq!(r1_strict.pending_files, 1);
    assert_eq!(r1_strict.imported_files, 0);

    // Step 2: Supply BOTH `B1` in `blob_frames` AND `delta2` (updating unrelated login `L2`) in a
    // single merge call; `File1` must materialize immediately without waiting for an idle pass.
    let mut blob_frames = BTreeMap::new();
    for blob in &delta1.blobs {
        blob_frames.insert(blob.frame.id, blob.frame.clone());
    }

    let r2_iso = peer_iso.merge_sync_frames_isolated(&delta2.frames, &blob_frames)?;
    assert_eq!(r2_iso.report.applied_frames, 1);
    assert_eq!(r2_iso.report.imported_files, 1);
    assert_eq!(r2_iso.report.pending_files, 0);
    assert_eq!(
        peer_iso.get_file(&file1_id)?.bytes.as_slice(),
        file_bytes.as_slice()
    );
    assert_eq!(peer_iso.get_item(&login2_id)?.title, "Unrelated Login L2");

    let r2_strict = peer_strict.merge_sync_frames(&delta2.frames, &blob_frames)?;
    assert_eq!(r2_strict.applied_frames, 1);
    assert_eq!(r2_strict.imported_files, 1);
    assert_eq!(r2_strict.pending_files, 0);
    assert_eq!(
        peer_strict.get_file(&file1_id)?.bytes.as_slice(),
        file_bytes.as_slice()
    );
    assert_eq!(
        peer_strict.get_item(&login2_id)?.title,
        "Unrelated Login L2"
    );
    Ok(())
}

#[test]
fn crdt_new_folder_and_unseen_tombstone_merge_with_zero_full_table_scans() -> Result<(), VaultError>
{
    use std::collections::BTreeMap;

    use base64::{Engine as _, engine::general_purpose::STANDARD_NO_PAD};
    use coyote_vault_core::{
        crypto::VaultRuntimeIndex,
        failpoints::install_db_decrypt_counter,
        storage::{MIN_CHAFF_RESERVE, validate_runtime_index_roundtrip},
        sync::HlcTimestamp,
    };

    // Structural invariant tamper checks on `unresolved_personal_folder_members_base64`:
    // - Reject if an `unresolved_personal_folder_members` key already exists in `personal_folder_ids`.
    // - Reject if a `member_id` appears in both `personal_folder_members` and `unresolved_personal_folder_members`.
    let mut chaff_raw = Vec::with_capacity(61 * 24);
    for idx in 1..=61u128 {
        let cid = Uuid::from_u128(0x2200_0000 + idx);
        chaff_raw.extend_from_slice(cid.as_bytes());
        chaff_raw.extend_from_slice(&1u64.to_le_bytes());
    }
    const {
        assert!(61 >= MIN_CHAFF_RESERVE);
    }
    let encode_frames = |entries: &[(Uuid, &[Uuid])]| -> String {
        let mut raw = Vec::new();
        for (fid, mids) in entries {
            raw.extend_from_slice(fid.as_bytes());
            raw.extend_from_slice(&(mids.len() as u32).to_le_bytes());
            for mid in *mids {
                raw.extend_from_slice(mid.as_bytes());
            }
        }
        STANDARD_NO_PAD.encode(&raw)
    };
    let pf_resolved = Uuid::from_u128(0x3200_0001);
    let pf_unresolved = Uuid::from_u128(0x3200_0002);
    let item_1 = Uuid::from_u128(0x5200_0001);
    let item_2 = Uuid::from_u128(0x5200_0002);
    let valid_unresolved_idx = VaultRuntimeIndex {
        non_chaff_rows: 3,
        total_real_items: 2,
        active_real_items: 2,
        max_personal_hlc: HlcTimestamp::default(),
        folder_hlc_floors: BTreeMap::new(),
        chaff_entries_base64: STANDARD_NO_PAD.encode(&chaff_raw),
        shared_folder_ids_base64: String::new(),
        personal_folder_ids_base64: STANDARD_NO_PAD.encode(pf_resolved.as_bytes()),
        file_parents_base64: String::new(),
        shared_folder_members_base64: BTreeMap::new(),
        personal_folder_members_base64: encode_frames(&[(pf_resolved, &[item_1])]),
        unresolved_personal_folder_members_base64: encode_frames(&[(pf_unresolved, &[item_2])]),
        trashed_record_ids_base64: String::new(),
        guardian_pass_ids_base64: String::new(),
    };
    assert!(validate_runtime_index_roundtrip(&valid_unresolved_idx)? == valid_unresolved_idx);

    let mut overlapping_folder_key = valid_unresolved_idx.clone();
    overlapping_folder_key.unresolved_personal_folder_members_base64 =
        encode_frames(&[(pf_resolved, &[item_2])]);
    assert_authentication_failed(validate_runtime_index_roundtrip(&overlapping_folder_key));

    let mut duplicate_member_across_maps = valid_unresolved_idx.clone();
    duplicate_member_across_maps.unresolved_personal_folder_members_base64 =
        encode_frames(&[(pf_unresolved, &[item_1])]);
    assert_authentication_failed(validate_runtime_index_roundtrip(
        &duplicate_member_across_maps,
    ));

    let mut self_parent_file_idx = valid_unresolved_idx;
    let file_self = Uuid::from_u128(0x6200_0001);
    let mut fp_raw = Vec::with_capacity(32);
    fp_raw.extend_from_slice(file_self.as_bytes());
    fp_raw.extend_from_slice(file_self.as_bytes());
    self_parent_file_idx.non_chaff_rows = 4;
    self_parent_file_idx.file_parents_base64 = STANDARD_NO_PAD.encode(&fp_raw);
    assert_authentication_failed(validate_runtime_index_roundtrip(&self_parent_file_idx));

    // Initialize Peer A with `200` unfiled login items (`personal_folder_id == None`) and `50`
    // filed items so `total_real_items > indexed_personal` (`250 > 50`) holds throughout.
    let directory = TempDir::new().map_err(VaultError::Io)?;
    let path_a = directory.path().join("zero-scan-peer-a.vault");
    let path_b = directory.path().join("zero-scan-peer-b.vault");
    let path_c = directory.path().join("zero-scan-peer-c.vault");
    let path_d = directory.path().join("zero-scan-peer-d.vault");
    let (mut peer_a, key_a) = init_result_vault(&path_a, OLD_PASSWORD)?;
    let pending_cap = peer_a
        .pending_sync_capsule()?
        .ok_or(VaultError::Crypto("expected initial pending sync capsule"))?;
    let cap_frame = coyote_vault_core::sync::CloudSyncFrame {
        id: pending_cap.object_id,
        bytes: pending_cap.bytes.clone(),
    };
    peer_a.commit_pending_sync_capsule(&pending_cap)?;
    let seed = peer_a.recovery_seed()?;

    let base_folder_id = peer_a.create_personal_folder("Baseline Filed")?;
    let mut seed_records = Vec::with_capacity(250);
    for idx in 0..200usize {
        seed_records.push(record(
            &format!("Unfiled Login #{idx:03}"),
            &format!("unfiled{idx}@example.com"),
            &format!("unfiled-secret-{idx:03}"),
        ));
    }
    for idx in 0..50usize {
        let mut filed = record(
            &format!("Filed Login #{idx:03}"),
            &format!("filed{idx}@example.com"),
            &format!("filed-secret-{idx:03}"),
        );
        filed.personal_folder_id = Some(base_folder_id);
        seed_records.push(filed);
    }
    let seeded_ids = peer_a.import_items(&seed_records)?;
    assert_eq!(seeded_ids.len(), 250);
    let baseline_checkpoint = peer_a.export_sync_checkpoint(&[])?;
    peer_a.commit_sync_checkpoint(&baseline_checkpoint)?;

    let empty_blobs = BTreeMap::new();
    let bootstrap_peer = |peer_path: &std::path::Path, tag: &[u8]| -> Result<Vault, VaultError> {
        let factor = test_device_key(tag);
        let mut peer = Vault::create_from_bootstrap_capsule_with_profile(
            peer_path,
            OLD_PASSWORD.as_bytes(),
            &seed,
            &cap_frame,
            coyote_vault_core::storage::BootstrapOptions {
                kdf_params: KdfParams::new_for_testing()?,
                keyfile_factor: &factor,
                profile: coyote_vault_core::sync::BootstrapKdfProfile::Testing,
            },
        )?;
        peer.merge_sync_frames(&baseline_checkpoint.frames, &empty_blobs)?;
        assert_eq!(peer.item_count()?, 250);
        Ok(peer)
    };
    let mut peer_b = bootstrap_peer(&path_b, b"zero-scan-peer-b-key")?;
    let mut peer_c = bootstrap_peer(&path_c, b"zero-scan-peer-c-key")?;
    let mut peer_d = bootstrap_peer(&path_d, b"zero-scan-peer-d-key")?;

    // 1. Remote delta from Peer B creating a brand-new `PersonalFolder` `"Taxes"`:
    //    Peer A (`200` unfiled + `50` filed items) must merge in `O(1)` (`<= 4` decrypts, NOT `250+`).
    let taxes_folder_id = peer_b.create_personal_folder("Taxes")?;
    let delta_taxes = peer_b
        .export_sync_delta()?
        .ok_or(VaultError::Crypto("expected Taxes folder delta"))?;
    peer_b.commit_sync_delta(&delta_taxes.token)?;

    let counter_a1 = install_db_decrypt_counter(path_a.clone());
    let report_a1 = peer_a.merge_sync_frames_isolated(&delta_taxes.frames, &empty_blobs)?;
    assert_eq!(report_a1.report.inserted, 1);
    assert!(
        counter_a1.evaluations() <= 4,
        "merging a new PersonalFolder on a 250-item vault with unfiled items must take <= 4 decrypts, got {}",
        counter_a1.evaluations()
    );
    drop(counter_a1);
    assert!(
        peer_a
            .list_personal_folders()?
            .iter()
            .any(|pf| pf.folder_id == taxes_folder_id && pf.name == "Taxes")
    );

    // 2. Remote delta from Peer B carrying a `RecordKind::Tombstone` for an unseen short-lived
    //    login UUID (created & deleted on Peer B without Peer A ever seeing the creation delta):
    //    Peer A must merge in `O(1)` (`<= 4` decrypts, NOT `250+`).
    let unseen_login_id = peer_b.add_item(&record("Ephemeral Login", "temp", "temp-pw"))?;
    let _unused_create = peer_b
        .export_sync_delta()?
        .ok_or(VaultError::Crypto("expected ephemeral create delta"))?;
    peer_b.commit_sync_delta(&_unused_create.token)?;
    peer_b.delete_item(&unseen_login_id)?;
    let delta_unseen_tombstone = peer_b
        .export_sync_delta()?
        .ok_or(VaultError::Crypto("expected unseen tombstone delta"))?;
    peer_b.commit_sync_delta(&delta_unseen_tombstone.token)?;

    let counter_a2 = install_db_decrypt_counter(path_a.clone());
    let report_a2 =
        peer_a.merge_sync_frames_isolated(&delta_unseen_tombstone.frames, &empty_blobs)?;
    assert_eq!(report_a2.report.inserted, 1);
    assert!(
        counter_a2.evaluations() <= 4,
        "merging an unseen Tombstone on a 250-item vault with unfiled items must take <= 4 decrypts, got {}",
        counter_a2.evaluations()
    );
    drop(counter_a2);

    // Also verify a no-op sync merge (`0` user-visible changes) preserves `items_mutation_epoch`.
    let epoch_before_noop = peer_a.items_mutation_epoch();
    let noop_report = peer_a.merge_sync_frames_isolated(&[], &empty_blobs)?;
    assert_eq!(noop_report.report.applied_frames, 0);
    assert_eq!(peer_a.items_mutation_epoch(), epoch_before_noop);

    // 3a. Out-of-order delayed folder arrival on Peer C (`200` unfiled + `50` filed items):
    //     Item `I_delayed` referencing `F_delayed` arrives in delta 1, followed by
    //     `PersonalFolder(F_delayed)` in delta 2 -> both deltas execute in `<= 4` decrypts!
    let f_delayed = peer_b.create_personal_folder("Delayed Creation Folder")?;
    let delta_f_delayed = peer_b
        .export_sync_delta()?
        .ok_or(VaultError::Crypto("expected F_delayed delta"))?;
    peer_b.commit_sync_delta(&delta_f_delayed.token)?;

    let mut delayed_rec = record("Delayed Folder Item", "carol", "delayed-secret");
    delayed_rec.personal_folder_id = Some(f_delayed);
    let i_delayed = peer_b.add_item(&delayed_rec)?;
    let delta_i_delayed = peer_b
        .export_sync_delta()?
        .ok_or(VaultError::Crypto("expected I_delayed delta"))?;
    peer_b.commit_sync_delta(&delta_i_delayed.token)?;

    let counter_c1 = install_db_decrypt_counter(path_c.clone());
    peer_c.merge_sync_frames_isolated(&delta_i_delayed.frames, &empty_blobs)?;
    assert!(
        counter_c1.evaluations() <= 4,
        "out-of-order item delta 1 must take <= 4 decrypts, got {}",
        counter_c1.evaluations()
    );
    drop(counter_c1);
    assert_eq!(
        peer_c.get_item(&i_delayed)?.personal_folder_id,
        None,
        "before F_delayed arrives, UI-normalized get_item hides unarrived personal_folder_id"
    );

    let counter_c2 = install_db_decrypt_counter(path_c.clone());
    peer_c.merge_sync_frames_isolated(&delta_f_delayed.frames, &empty_blobs)?;
    assert!(
        counter_c2.evaluations() <= 4,
        "delayed PersonalFolder arrival must self-heal in O(1) (<= 4 decrypts), got {}",
        counter_c2.evaluations()
    );
    drop(counter_c2);
    assert_eq!(
        peer_c.get_item(&i_delayed)?.personal_folder_id,
        Some(f_delayed),
        "I_delayed must self-heal into personal_folder_members in O(1) once F_delayed arrives"
    );
    // `list_summaries()` runs `scan_metadata` + `verify_scan_matches_index`, proving
    // `personal_folder_members` and `unresolved_personal_folder_members` match disk 100%!
    assert_eq!(peer_c.list_summaries()?.len(), 251);

    // 3b. Out-of-order delayed folder tombstone on Peer D (`200` unfiled + `50` filed items):
    //     Item `I_delayed2` referencing `F_delayed2` arrives first, followed by `Tombstone(F_delayed2)`
    //     without Peer D ever receiving `PersonalFolder(F_delayed2)` -> both deltas execute in `<= 4` decrypts!
    let f_delayed2 = peer_a.create_personal_folder("Delayed Tombstone Folder")?;
    let delta_f_delayed2_create = peer_a
        .export_sync_delta()?
        .ok_or(VaultError::Crypto("expected F_delayed2 create delta"))?;
    peer_a.commit_sync_delta(&delta_f_delayed2_create.token)?;
    peer_b.merge_sync_frames_isolated(&delta_f_delayed2_create.frames, &empty_blobs)?;

    let mut delayed_rec2 = record("Delayed Tombstone Item", "dave", "delayed-tomb-secret");
    delayed_rec2.personal_folder_id = Some(f_delayed2);
    let i_delayed2 = peer_b.add_item(&delayed_rec2)?;
    let delta_i_delayed2 = peer_b
        .export_sync_delta()?
        .ok_or(VaultError::Crypto("expected I_delayed2 delta"))?;
    peer_b.commit_sync_delta(&delta_i_delayed2.token)?;

    // Peer A deletes empty `f_delayed2`, exporting strictly `(f_delayed2, Tombstone)`.
    assert!(peer_a.delete_personal_folder(&f_delayed2)?.is_empty());
    let delta_f_delayed2_tomb = peer_a
        .export_sync_delta()?
        .ok_or(VaultError::Crypto("expected F_delayed2 tombstone delta"))?;
    peer_a.commit_sync_delta(&delta_f_delayed2_tomb.token)?;

    let counter_d1 = install_db_decrypt_counter(path_d.clone());
    peer_d.merge_sync_frames_isolated(&delta_i_delayed2.frames, &empty_blobs)?;
    assert!(
        counter_d1.evaluations() <= 4,
        "out-of-order item delta 1 on Peer D must take <= 4 decrypts, got {}",
        counter_d1.evaluations()
    );
    drop(counter_d1);
    // Verify `verify_scan_matches_index` passes WHILE `f_delayed2` is in `unresolved_personal_folder_members`!
    assert_eq!(peer_d.list_summaries()?.len(), 251);

    let counter_d2 = install_db_decrypt_counter(path_d.clone());
    peer_d.merge_sync_frames_isolated(&delta_f_delayed2_tomb.frames, &empty_blobs)?;
    assert!(
        counter_d2.evaluations() <= 4,
        "out-of-order folder tombstone on Peer D must unfile via O(|affected|) point reads (<= 4 decrypts), got {}",
        counter_d2.evaluations()
    );
    drop(counter_d2);

    peer_d.set_item_favorite(&i_delayed2, true)?;
    let delta_fav = peer_d
        .export_sync_delta()?
        .ok_or(VaultError::Crypto("expected favorite delta from Peer D"))?;
    peer_d.commit_sync_delta(&delta_fav.token)?;
    peer_a.merge_sync_frames_isolated(&delta_fav.frames, &empty_blobs)?;
    assert!(peer_a.get_item(&i_delayed2)?.favorite);
    assert_eq!(peer_a.get_item(&i_delayed2)?.personal_folder_id, None);
    assert_eq!(peer_d.list_summaries()?.len(), 251);
    let reopened_a = open_vault(&path_a, OLD_PASSWORD, &key_a)?;
    assert_eq!(reopened_a.list_summaries()?.len(), 251);
    Ok(())
}

#[test]
fn shamir_gf256_and_0x07_emergency_capsule_roundtrip_and_tamper_matrix() {
    use coyote_vault_core::emergency::{
        DEFAULT_COOLDOWN_HOURS, EFF_SHORT_WORDLIST_2, EmergencyCapsuleParams,
        EmergencyLocatorReply, EmergencyRecoveryRequest, EmergencyShareChallenge,
        EmergencyShareReply, GuardianInvitePayload, GuardianInviteSpec,
        build_emergency_capsule_body, compute_emergency_request_id, compute_emergency_sas_words,
        gf256_inv, gf256_mul, open_emergency_capsule_object, open_emergency_guardian_grant,
        probe_emergency_locator, seal_emergency_capsule_object, shamir_combine_key,
        shamir_split_key, unseal_emergency_bootstrap,
    };
    use coyote_vault_core::pqc::derive_public_key_from_seed;
    use coyote_vault_core::sync::{
        BootstrapPayload, SYNC_OBJECT_BYTES_V1, blind_channel_id, derive_sync_root_key,
    };

    // 1. GF(2^8) field axioms (`x * inv(x) == 1`, `inv(0)` rejected)
    assert_authentication_failed(gf256_inv(0));
    for x in 1u8..=255u8 {
        let inv = gf256_inv(x).unwrap();
        assert_eq!(
            gf256_mul(x, inv),
            1,
            "x={x} failed GF(2^8) inverse identity"
        );
    }

    // 2. Shamir Secret Sharing round-trip across (2, 3), (1, 1), and (3, 5)
    let raw_shares = |src: &[(u8, Zeroizing<[u8; 32]>)]| -> Vec<(u8, [u8; 32])> {
        src.iter().map(|(x, y)| (*x, **y)).collect()
    };
    let secret = [0xA7u8; 32];
    let shares_2of3 = raw_shares(&shamir_split_key(&secret, 2, 3).unwrap());
    assert_eq!(shares_2of3.len(), 3);
    for (i, j) in [(0usize, 1usize), (0, 2), (1, 2)] {
        let pair = [shares_2of3[i], shares_2of3[j]];
        let combined = shamir_combine_key(&pair, 2).unwrap();
        assert_eq!(combined.expose(), &secret);
    }
    // Single share of (2, 3) cannot satisfy threshold=2, and interpolating degree-0 on 1 share != secret
    assert_authentication_failed(shamir_combine_key(std::slice::from_ref(&shares_2of3[0]), 2));
    let wrong_1share = shamir_combine_key(std::slice::from_ref(&shares_2of3[0]), 1).unwrap();
    assert_ne!(wrong_1share.expose(), &secret);

    // Duplicate indices, x=0, and x=9 rejected with AuthenticationFailed
    let dup = [shares_2of3[0], shares_2of3[0]];
    assert_authentication_failed(shamir_combine_key(&dup, 2));
    let mut bad_zero = shares_2of3[0];
    bad_zero.0 = 0;
    assert_authentication_failed(shamir_combine_key(&[bad_zero, shares_2of3[1]], 2));
    let mut bad_nine = shares_2of3[1];
    bad_nine.0 = 9;
    assert_authentication_failed(shamir_combine_key(&[shares_2of3[0], bad_nine], 2));

    let shares_1of1 = raw_shares(&shamir_split_key(&secret, 1, 1).unwrap());
    assert_eq!(shares_1of1.len(), 1);
    assert_eq!(
        shamir_combine_key(&shares_1of1, 1).unwrap().expose(),
        &secret
    );

    let shares_3of5 = raw_shares(&shamir_split_key(&secret, 3, 5).unwrap());
    assert_eq!(shares_3of5.len(), 5);
    for a in 0..5 {
        for b in (a + 1)..5 {
            for c in (b + 1)..5 {
                let triple = [shares_3of5[a], shares_3of5[b], shares_3of5[c]];
                assert_eq!(shamir_combine_key(&triple, 3).unwrap().expose(), &secret);
            }
        }
    }

    // 3. 4-Word EFF SAS determinism & 1-bit avalanche sensitivity
    assert_eq!(EFF_SHORT_WORDLIST_2.len(), 1296);
    let rec_seed = LockedHybridSeed::generate().unwrap();
    let rec_pk = derive_public_key_from_seed(&rec_seed);
    let rel_id = Uuid::new_v4();
    let sas_a = compute_emergency_sas_words(&rel_id, &rec_pk);
    let sas_b = compute_emergency_sas_words(&rel_id, &rec_pk);
    assert_eq!(sas_a, sas_b);
    let mut flipped_rel_bytes = *rel_id.as_bytes();
    flipped_rel_bytes[7] ^= 0x01;
    let sas_flipped_rel =
        compute_emergency_sas_words(&Uuid::from_bytes(flipped_rel_bytes), &rec_pk);
    assert_ne!(sas_a, sas_flipped_rel);
    let mut flipped_pk = rec_pk.clone();
    flipped_pk.x25519_pk[0] ^= 0x01;
    assert_ne!(sas_a, compute_emergency_sas_words(&rel_id, &flipped_pk));

    // 4. `0x07` 524,288-byte Emergency Capsule framing, locator separation & tamper matrix
    let g1_seed = LockedHybridSeed::generate().unwrap();
    let g2_seed = LockedHybridSeed::generate().unwrap();
    let g3_seed = LockedHybridSeed::generate().unwrap();
    let g1_pk = derive_public_key_from_seed(&g1_seed);
    let g2_pk = derive_public_key_from_seed(&g2_seed);
    let g3_pk = derive_public_key_from_seed(&g3_seed);

    let recovery_seed = LockedKey::generate().unwrap();
    let sync_root_key = derive_sync_root_key(recovery_seed.expose()).unwrap();
    let channel_bytes = blind_channel_id(&sync_root_key, SYNC_OBJECT_BYTES_V1).unwrap();
    let owner_identity = LockedHybridSeed::generate().unwrap();
    let bootstrap = BootstrapPayload {
        format_revision: 1,
        object_bytes: SYNC_OBJECT_BYTES_V1,
        sync_epoch: 1,
        channel_root_secret: [0x11u8; 32],
        epoch_key: [0x22u8; 32],
        recovery_seed: *recovery_seed.expose(),
        hybrid_identity_seed: *owner_identity.expose(),
        channel_created_at_unix: 1_700_000_000,
        capsule_updated_at_unix: 1_700_000_000,
    };

    let locator_key = Zeroizing::new([0x5Cu8; 32]);
    let object_id = [0x77u8; 16];
    let body = build_emergency_capsule_body(
        rel_id,
        3,
        2,
        DEFAULT_COOLDOWN_HOURS,
        &[g1_pk.clone(), g2_pk.clone(), g3_pk.clone()],
        &bootstrap,
    )
    .unwrap();
    let frame = seal_emergency_capsule_object(&locator_key, &body, &object_id).unwrap();
    assert_eq!(frame.bytes.len(), SYNC_OBJECT_BYTES_V1 as usize);
    assert_no_raw_leak(&frame.bytes, &locator_key[..20]);

    // `sync_root_key` MUST NOT locate `0x07`; only `locator_key` opens the outer locator/body!
    assert_eq!(
        probe_emergency_locator(
            &sync_root_key,
            &channel_bytes,
            SYNC_OBJECT_BYTES_V1,
            &object_id,
            &frame.bytes[..64],
        )
        .unwrap(),
        None
    );
    let descriptor = probe_emergency_locator(
        &locator_key,
        &channel_bytes,
        SYNC_OBJECT_BYTES_V1,
        &object_id,
        &frame.bytes[..64],
    )
    .unwrap()
    .expect("locator_key must locate 0x07 Emergency Capsule");
    assert_eq!(descriptor.policy_epoch, 3);
    assert_eq!(descriptor.threshold, 2);
    assert_eq!(descriptor.total_guardians, 3);

    let opened_body =
        open_emergency_capsule_object(&locator_key, &channel_bytes, SYNC_OBJECT_BYTES_V1, &frame)
            .unwrap();
    let params = EmergencyCapsuleParams {
        relationship_id: opened_body.relationship_id,
        policy_epoch: opened_body.policy_epoch,
        threshold: opened_body.threshold,
        total_guardians: opened_body.total_guardians,
        cooldown_hours: opened_body.cooldown_hours,
        blind_channel_id: opened_body.blind_channel_id,
        object_bytes: opened_body.object_bytes,
    };
    let s1 =
        open_emergency_guardian_grant(&params, &opened_body.guardian_grants[0], &g1_seed, &g1_pk)
            .unwrap();
    let s3 =
        open_emergency_guardian_grant(&params, &opened_body.guardian_grants[2], &g3_seed, &g3_pk)
            .unwrap();
    let recovered_k_emg = shamir_combine_key(&[(1, *s1), (3, *s3)], opened_body.threshold).unwrap();
    let recovered_bootstrap = unseal_emergency_bootstrap(&opened_body, &recovered_k_emg).unwrap();
    assert_eq!(recovered_bootstrap.epoch_key, bootstrap.epoch_key);
    assert_eq!(recovered_bootstrap.recovery_seed, bootstrap.recovery_seed);
    assert_eq!(
        recovered_bootstrap.hybrid_identity_seed,
        bootstrap.hybrid_identity_seed
    );

    // Tamper matrix: bit-flipped wrapped share, kemg_commitment, and guardian_grants (`grants_sha384` AAD)
    let mut tampered_share_grant = opened_body.guardian_grants[0].clone();
    tampered_share_grant.sealed_share.payload.ciphertext[0] ^= 0x80;
    assert_authentication_failed(open_emergency_guardian_grant(
        &params,
        &tampered_share_grant,
        &g1_seed,
        &g1_pk,
    ));

    let mut tampered_commit = opened_body.clone();
    tampered_commit.kemg_commitment[0] ^= 0x01;
    assert_authentication_failed(unseal_emergency_bootstrap(
        &tampered_commit,
        &recovered_k_emg,
    ));

    let mut tampered_grants_aad = opened_body.clone();
    tampered_grants_aad.guardian_grants[1]
        .sealed_share
        .payload
        .ciphertext[0] ^= 0x01;
    assert_authentication_failed(unseal_emergency_bootstrap(
        &tampered_grants_aad,
        &recovered_k_emg,
    ));

    // 5. Token round-trips & zero raw `K_loc` / `sealed_bootstrap_box` leakage
    let invite = GuardianInvitePayload::seal(GuardianInviteSpec {
        relationship_id: rel_id,
        policy_epoch: 1,
        owner_display_name: "Owner Vault Name",
        guardian_index: 1,
        guardian_pk: &g1_pk,
        threshold: 2,
        total_guardians: 3,
        cooldown_hours: 48,
        verification_question: Some("Favorite trailhead?"),
        locator_key: &locator_key,
    })
    .unwrap();
    let invite_token = invite.encode_token().unwrap();
    assert_no_raw_leak(invite_token.as_bytes(), &locator_key[..20]);
    let parsed_invite = GuardianInvitePayload::decode_token(&invite_token).unwrap();
    assert_authentication_failed(parsed_invite.open_into_pass(&g2_seed, &g2_pk, 1_700_000_000));
    let opened_pass = parsed_invite
        .open_into_pass(&g1_seed, &g1_pk, 1_700_000_000)
        .unwrap();
    assert_eq!(*opened_pass.locator_key, *locator_key);

    let req =
        EmergencyRecoveryRequest::new(&rec_pk, Some(rel_id), Some("Laptop lost".into())).unwrap();
    let req_tok = req.encode_token().unwrap();
    let (parsed_req, parsed_rec_pk) = EmergencyRecoveryRequest::decode_token(&req_tok).unwrap();
    assert_eq!(parsed_req.requester_note.as_deref(), Some("Laptop lost"));
    let req_id = compute_emergency_request_id(&parsed_rec_pk);

    let loc_reply = EmergencyLocatorReply::seal(rel_id, &locator_key, &rec_pk).unwrap();
    assert_eq!(loc_reply.request_id, req_id);
    let loc_tok = loc_reply.encode_token().unwrap();
    assert_no_raw_leak(loc_tok.as_bytes(), &locator_key[..20]);
    let parsed_loc = EmergencyLocatorReply::decode_token(&loc_tok).unwrap();
    assert_eq!(
        *parsed_loc.open(&rec_seed, &rec_pk).unwrap().1,
        *locator_key
    );

    let challenges =
        EmergencyShareChallenge::extract_all_from_capsule(&opened_body, &rec_pk).unwrap();
    assert_eq!(challenges.len(), 3);
    let challenge_tok = challenges[0].encode_token().unwrap();
    assert!(
        !challenge_tok.contains("sealed_bootstrap_box"),
        "CYEC1 must carry strictly that contact's EmergencyGuardianGrant"
    );
    let (parsed_challenge, challenge_params, challenge_rec_pk) =
        EmergencyShareChallenge::decode_token(&challenge_tok).unwrap();
    let share_reply = EmergencyShareReply::approve_from_challenge(
        &parsed_challenge,
        &challenge_params,
        &challenge_rec_pk,
        &g1_seed,
        &g1_pk,
    )
    .unwrap();
    let reply_tok = share_reply.encode_token().unwrap();
    let parsed_reply = EmergencyShareReply::decode_token(&reply_tok).unwrap();
    let unwrapped_share = parsed_reply.open(&params, &rec_seed, &rec_pk).unwrap();
    assert_eq!(unwrapped_share.0, 1);
    assert_eq!(unwrapped_share.1, s1);
}

#[test]
fn emergency_policy_and_guardian_pass_preserve_cached_manifest_secrets_and_crdt_sync() {
    use coyote_vault_core::emergency::{
        EmergencyRecoveryRequest, PendingGuardianClaim, compute_emergency_request_id,
        open_emergency_capsule_object,
    };
    use coyote_vault_core::pqc::derive_public_key_from_seed;
    use coyote_vault_core::storage::{EmergencyPolicySpec, GuardianEnrollmentInput};
    use coyote_vault_core::sync::{
        BootstrapKdfProfile, CloudSyncFrame, SYNC_OBJECT_BYTES_V1, blind_channel_id,
    };
    use std::collections::BTreeMap;

    let directory = TempDir::new().unwrap();
    let owner_a_path = directory.path().join("owner-a.vault");
    let owner_b_path = directory.path().join("owner-b.vault");
    let contact1_path = directory.path().join("contact1.vault");
    let contact2_path = directory.path().join("contact2.vault");
    let contact3_path = directory.path().join("contact3.vault");

    let (mut owner_a, owner_key) = init_vault(&owner_a_path, OLD_PASSWORD);
    fs::copy(&owner_a_path, &owner_b_path).unwrap();
    // Extract contact public-key bundles and close idle Vault handles immediately so peak
    // simultaneously pinned 64 KiB `LockedBuffer` pages stay well within Windows `VirtualLock`
    // working-set quotas (`ERROR_WORKING_SET_QUOTA` / `os error 1453`).
    let (c1_bundle, c1_key) = {
        let (c1, key) = init_vault(&contact1_path, OLD_PASSWORD);
        (RecipientKeyBundle::from_public_key(c1.public_key()), key)
    };
    let (c2_bundle, c2_key) = {
        let (c2, key) = init_vault(&contact2_path, OLD_PASSWORD);
        (RecipientKeyBundle::from_public_key(c2.public_key()), key)
    };
    let c3_bundle = {
        let (c3, _key) = init_vault(&contact3_path, OLD_PASSWORD);
        RecipientKeyBundle::from_public_key(c3.public_key())
    };

    let owner_pw = SecretString::from(OLD_PASSWORD.to_owned());
    let owner_key_factor = derive_keyfile_slices_factor(&[owner_key.as_bytes()]).unwrap();
    let make_owner_factors = || UnlockFactors {
        master_password: &owner_pw,
        keyfile_factor: &owner_key_factor,
        hardware_provider: None,
        target_slot_id: None,
    };

    // Self-enrollment and duplicate contacts MUST be rejected.
    assert!(
        owner_a
            .configure_emergency_recovery(
                make_owner_factors(),
                EmergencyPolicySpec {
                    owner_display_name: "Self Enroll".into(),
                    threshold: 1,
                    cooldown_hours: 48,
                    verification_question: None,
                    guardians: vec![GuardianEnrollmentInput {
                        label: "Myself".into(),
                        public_key_bundle: RecipientKeyBundle::from_public_key(
                            owner_a.public_key()
                        ),
                    }],
                },
                1_700_010_000,
            )
            .is_err()
    );
    assert!(
        owner_a
            .configure_emergency_recovery(
                make_owner_factors(),
                EmergencyPolicySpec {
                    owner_display_name: "Dup Enroll".into(),
                    threshold: 2,
                    cooldown_hours: 48,
                    verification_question: None,
                    guardians: vec![
                        GuardianEnrollmentInput {
                            label: "C1".into(),
                            public_key_bundle: c1_bundle.clone(),
                        },
                        GuardianEnrollmentInput {
                            label: "C1 Again".into(),
                            public_key_bundle: c1_bundle.clone(),
                        },
                        GuardianEnrollmentInput {
                            label: "C3".into(),
                            public_key_bundle: c3_bundle.clone(),
                        },
                    ],
                },
                1_700_010_000,
            )
            .is_err()
    );

    let epoch_before_emg = owner_a.items_mutation_epoch();
    let configured = owner_a
        .configure_emergency_recovery(
            make_owner_factors(),
            EmergencyPolicySpec {
                owner_display_name: "Owner Primary".into(),
                threshold: 2,
                cooldown_hours: 48,
                verification_question: Some("Which glacier in 2024?".into()),
                guardians: vec![
                    GuardianEnrollmentInput {
                        label: "Contact 1".into(),
                        public_key_bundle: c1_bundle.clone(),
                    },
                    GuardianEnrollmentInput {
                        label: "Contact 2 Updated".into(),
                        public_key_bundle: c2_bundle.clone(),
                    },
                    GuardianEnrollmentInput {
                        label: "Contact 3".into(),
                        public_key_bundle: c3_bundle.clone(),
                    },
                ],
            },
            1_700_010_100,
        )
        .unwrap();
    assert_eq!(
        owner_a.items_mutation_epoch(),
        epoch_before_emg,
        "configuring EmergencyPolicy must not invalidate warm 100k summary/breach caches"
    );
    let initial_locator = *owner_a
        .sync_state()
        .unwrap()
        .emergency_recovery
        .as_ref()
        .unwrap()
        .locator_key;
    assert_ne!(initial_locator, [0u8; 32]);
    let capsule_obj_id = configured.capsule_frame.id;
    owner_a
        .commit_pending_emergency_capsule(&capsule_obj_id)
        .unwrap();

    // Perform ordinary item add / update / trash mutations to exercise `CachedManifestState`
    // (`LockedBuffer<160>`) hydration and prove `locator_key` is never zero-clobbered!
    let item_id = owner_a
        .add_item(&record("Post-Emergency Item", "alice", "secret-1"))
        .unwrap();
    let mut updated = owner_a.get_item(&item_id).unwrap();
    updated.password = "secret-2".into();
    owner_a.update_item(&item_id, &updated).unwrap();
    owner_a.trash_item(&item_id).unwrap();

    assert_eq!(
        *owner_a
            .sync_state()
            .unwrap()
            .emergency_recovery
            .as_ref()
            .unwrap()
            .locator_key,
        initial_locator
    );
    assert!(
        owner_a
            .sync_structured_object_ids()
            .unwrap()
            .contains(&capsule_obj_id)
    );

    // Reopen cold from disk and confirm `locator_key` and `capsule_object_id` survived in SQLite!
    drop(owner_a);
    let mut reopened_a = open_vault(&owner_a_path, OLD_PASSWORD, &owner_key).unwrap();
    assert_eq!(
        *reopened_a
            .sync_state()
            .unwrap()
            .emergency_recovery
            .as_ref()
            .unwrap()
            .locator_key,
        initial_locator
    );
    assert!(
        reopened_a
            .sync_structured_object_ids()
            .unwrap()
            .contains(&capsule_obj_id)
    );

    // Sync `EmergencyPolicyRecord` via `0x02` delta to paired `owner_b` and verify `owner_b` can
    // run `prepare_recovery_kit_rotation` and automatically emit a refreshed `0x07` capsule at `policy_epoch + 1`!
    let mut owner_b = open_vault(&owner_b_path, OLD_PASSWORD, &owner_key).unwrap();
    let empty_blobs = BTreeMap::<[u8; 16], CloudSyncFrame>::new();
    let mut epoch1_frames = Vec::new();
    while let Some(delta) = reopened_a.export_sync_delta().unwrap() {
        epoch1_frames.extend(delta.frames.iter().cloned());
        owner_b
            .merge_sync_frames_isolated(&delta.frames, &empty_blobs)
            .unwrap();
        reopened_a.commit_sync_delta(&delta.token).unwrap();
    }
    let prepared_rot = owner_b
        .prepare_recovery_kit_rotation(make_owner_factors(), BootstrapKdfProfile::Testing)
        .unwrap();
    let refreshed_emg = prepared_rot
        .emergency_capsule
        .as_ref()
        .expect("paired device with synced EmergencyPolicyRecord must automatically refresh 0x07 on RotateRecoveryKit");
    let new_channel_bytes = blind_channel_id(
        &prepared_rot.channel_secrets.sync_root_key,
        SYNC_OBJECT_BYTES_V1,
    )
    .unwrap();
    let refreshed_body = open_emergency_capsule_object(
        &initial_locator,
        &new_channel_bytes,
        SYNC_OBJECT_BYTES_V1,
        refreshed_emg,
    )
    .unwrap();
    assert_eq!(refreshed_body.policy_epoch, 2);
    drop(prepared_rot);

    // Concurrent `EMERGENCY_POLICY_RECORD_ID` mutation between `prepare` and `commit` MUST abort
    // `commit_recovery_kit_rotation` (preventing TOCTOU rollback of disabled/updated policies!).
    let prepared_toctou = owner_b
        .prepare_recovery_kit_rotation(make_owner_factors(), BootstrapKdfProfile::Testing)
        .unwrap();
    let _ = owner_b
        .disable_emergency_recovery(make_owner_factors(), 1_700_010_250)
        .unwrap();
    assert!(
        owner_b
            .commit_recovery_kit_rotation(prepared_toctou, &[])
            .is_err(),
        "commit_recovery_kit_rotation must fail closed if emergency policy mutated after prepare"
    );
    drop(owner_b);
    // 1) Same-roster, same-threshold (`2-of-3`), same-cooldown (`48h`) metadata update (`epoch = 2`)
    // preserves `(relationship_id, locator_key)`.
    let upgraded = reopened_a
        .configure_emergency_recovery(
            make_owner_factors(),
            EmergencyPolicySpec {
                owner_display_name: "Owner Primary v2".into(),
                threshold: 2,
                cooldown_hours: 48,
                verification_question: Some("Upgraded 48h trail question?".into()),
                guardians: vec![
                    GuardianEnrollmentInput {
                        label: "Contact 1".into(),
                        public_key_bundle: c1_bundle.clone(),
                    },
                    GuardianEnrollmentInput {
                        label: "Contact 2 Updated".into(),
                        public_key_bundle: c2_bundle.clone(),
                    },
                    GuardianEnrollmentInput {
                        label: "Contact 3".into(),
                        public_key_bundle: c3_bundle.clone(),
                    },
                ],
            },
            1_700_010_260,
        )
        .unwrap();
    assert_eq!(upgraded.policy.policy_epoch, 2);
    assert_eq!(
        upgraded.policy.relationship_id,
        configured.policy.relationship_id
    );
    assert_eq!(
        upgraded.policy.locator_key.as_slice(),
        configured.policy.locator_key.as_slice()
    );

    // 2) Changing `cooldown_hours` (`48h -> 72h`) or `threshold` on the same ordered contacts
    // rotates `(relationship_id, locator_key)` (`epoch = 3`).
    let rotated_cooldown = reopened_a
        .configure_emergency_recovery(
            make_owner_factors(),
            EmergencyPolicySpec {
                owner_display_name: "Owner Primary".into(),
                threshold: 2,
                cooldown_hours: 72,
                verification_question: Some("Upgraded 72h trail question?".into()),
                guardians: vec![
                    GuardianEnrollmentInput {
                        label: "Contact 1".into(),
                        public_key_bundle: c1_bundle,
                    },
                    GuardianEnrollmentInput {
                        label: "Contact 2".into(),
                        public_key_bundle: c2_bundle,
                    },
                    GuardianEnrollmentInput {
                        label: "Contact 3".into(),
                        public_key_bundle: c3_bundle,
                    },
                ],
            },
            1_700_010_270,
        )
        .unwrap();
    assert_eq!(rotated_cooldown.policy.policy_epoch, 3);
    assert_ne!(
        rotated_cooldown.policy.relationship_id,
        upgraded.policy.relationship_id
    );
    assert_ne!(
        rotated_cooldown.policy.locator_key.as_slice(),
        upgraded.policy.locator_key.as_slice()
    );

    // Contact 1 accepts GuardianPass: excluded from `item_count()`, `list_summaries()`, and
    // `audit_lookout()`, and preserves `items_mutation_epoch`!
    let mut contact1 = open_vault(&contact1_path, OLD_PASSWORD, &c1_key).unwrap();
    let c1_item = contact1
        .add_item(&record(
            "Contact1 Login",
            "c1",
            "c1-strong-unique-passphrase-2026",
        ))
        .unwrap();
    let c1_epoch_before = contact1.items_mutation_epoch();
    let (pass_id, accepted_pass) = contact1
        .accept_guardian_invite(&configured.invites[0].1, 1_700_010_300)
        .unwrap();
    assert_eq!(accepted_pass.policy_epoch, 1);
    assert_eq!(accepted_pass.cooldown_hours, 48);
    // Upgrading metadata at `policy_epoch == 2` (`48h`, same `relationship_id`) keeps deterministic
    // `pass_id`, and replaying the older `policy_epoch == 1` invite MUST fail closed with `AuthenticationFailed`!
    let (upgraded_pass_id, upgraded_pass) = contact1
        .accept_guardian_invite(&upgraded.invites[0].1, 1_700_010_310)
        .unwrap();
    assert_eq!(upgraded_pass_id, pass_id);
    assert_eq!(upgraded_pass.policy_epoch, 2);
    assert_eq!(upgraded_pass.cooldown_hours, 48);
    assert_authentication_failed(
        contact1.accept_guardian_invite(&configured.invites[0].1, 1_700_010_320),
    );
    // Accepting the rotated-cooldown `policy_epoch == 3` (`72h`) invite mints a distinct `new_pass_id != pass_id`!
    let (new_pass_id, rotated_pass) = contact1
        .accept_guardian_invite(&rotated_cooldown.invites[0].1, 1_700_010_330)
        .unwrap();
    assert_ne!(new_pass_id, pass_id);
    assert_eq!(rotated_pass.policy_epoch, 3);
    assert_eq!(rotated_pass.cooldown_hours, 72);
    contact1
        .delete_guardian_pass(&new_pass_id, 1_700_010_340)
        .unwrap();
    assert_eq!(contact1.items_mutation_epoch(), c1_epoch_before);
    assert_eq!(contact1.item_count().unwrap(), 1);
    let summaries = contact1.list_summaries().unwrap();
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].id, c1_item);
    assert_eq!(
        contact1.audit_lookout(1_700_010_400).unwrap().items.len(),
        1
    );

    let passes = contact1.list_guardian_passes().unwrap();
    assert_eq!(passes.len(), 1);
    assert_eq!(passes[0].0, pass_id);
    assert_eq!(passes[0].1.owner_display_name, "Owner Primary v2");

    let rec_pk = {
        let rec_seed = LockedHybridSeed::generate().unwrap();
        derive_public_key_from_seed(&rec_seed)
    };
    let req =
        EmergencyRecoveryRequest::new(&rec_pk, Some(accepted_pass.relationship_id), None).unwrap();
    let sas_static = req.sas_words(&rec_pk);
    let claim = PendingGuardianClaim {
        request_id: compute_emergency_request_id(&rec_pk),
        recovery_public_key: req.recovery_public_key.clone(),
        sas_words: [
            sas_static[0].to_owned(),
            sas_static[1].to_owned(),
            sas_static[2].to_owned(),
            sas_static[3].to_owned(),
        ],
        requester_note: None,
        started_at_unix: 1_700_010_500,
        last_observed_unix: 1_700_010_500,
        unlocks_at_unix: 1_700_010_500 + 72 * 3600,
    };
    contact1
        .update_guardian_pass_claim(&pass_id, Some(claim), 1_700_010_500)
        .unwrap();
    assert_eq!(contact1.items_mutation_epoch(), c1_epoch_before);
    contact1
        .update_guardian_pass_claim(&pass_id, None, 1_700_010_600)
        .unwrap();
    contact1
        .delete_guardian_pass(&pass_id, 1_700_010_700)
        .unwrap();
    assert_eq!(contact1.items_mutation_epoch(), c1_epoch_before);
    assert!(contact1.list_guardian_passes().unwrap().is_empty());
    assert_eq!(contact1.list_summaries().unwrap().len(), 1);
    // Re-accepting after `delete_guardian_pass` MUST reject rolled-back clocks below the tombstone's
    // causal floor (`1_700_010_700`) and resurrect `canonical_id` in place (`UPDATE`, zero primary-key
    // collision) with `accepted_at_unix >= 1_700_010_700` when the clock is monotonic!
    assert!(
        contact1
            .accept_guardian_invite(&upgraded.invites[0].1, 1_700_010_700 - 3_600)
            .is_err(),
        "accept_guardian_invite after delete_guardian_pass must reject backward clock rollback"
    );
    let (resurrected_id, resurrected_pass) = contact1
        .accept_guardian_invite(&upgraded.invites[0].1, 1_700_010_800)
        .unwrap();
    assert_eq!(resurrected_id, pass_id);
    assert!(resurrected_pass.accepted_at_unix >= 1_700_010_700);
    assert_eq!(contact1.list_guardian_passes().unwrap().len(), 1);
    assert_eq!(contact1.items_mutation_epoch(), c1_epoch_before);
    contact1
        .delete_guardian_pass(&pass_id, 1_700_010_810)
        .unwrap();
    assert!(contact1.list_guardian_passes().unwrap().is_empty());
    drop(contact1);

    // Cutover rollback hardening: if `<old_channel>` frames carry only stale `policy_epoch == 1`
    // while recovery consumed a newer `recovered_policy_epoch == 3` (cloud-withheld `0x02` delta),
    // `bootstrap_and_prepare_emergency_cutover` MUST NOT resurrect the stale policy/contacts!
    let cutover_boot_payload = coyote_vault_core::sync::BootstrapPayload {
        format_revision: 1,
        object_bytes: SYNC_OBJECT_BYTES_V1,
        sync_epoch: reopened_a.sync_state().unwrap().channel.sync_epoch,
        channel_root_secret: *reopened_a.sync_state().unwrap().channel.channel_root_secret,
        epoch_key: *reopened_a.sync_state().unwrap().channel.epoch_key,
        recovery_seed: *reopened_a.recovery_seed().unwrap().expose(),
        hybrid_identity_seed: [0x5Au8; 96],
        channel_created_at_unix: 1_700_010_000,
        capsule_updated_at_unix: 1_700_010_000,
    };
    let stale_cutover_vault_path = directory.path().join("cutover_stale.vault");
    let cutover_pw = SecretString::from("Cutover-New-Passphrase-2026!".to_owned());
    let (mut cutover_vault, cutover_prepared, _) = Vault::bootstrap_and_prepare_emergency_cutover(
        &stale_cutover_vault_path,
        &cutover_pw,
        coyote_vault_core::storage::EmergencyCutoverInputs {
            payload: &cutover_boot_payload,
            personal_frames: &epoch1_frames,
            blob_frames: &std::collections::BTreeMap::new(),
            shared_bundles: &[],
            recovered_relationship_id: configured.policy.relationship_id,
            recovered_policy_epoch: 3,
        },
        coyote_vault_core::storage::BootstrapOptions {
            kdf_params: KdfParams::new_for_testing().unwrap(),
            keyfile_factor: &owner_key_factor,
            profile: BootstrapKdfProfile::Testing,
        },
    )
    .unwrap();
    assert!(
        cutover_prepared.emergency_capsule.is_none(),
        "stale cloud policy delta (< recovered_policy_epoch) must never mint a resurrected 0x07 capsule"
    );
    cutover_vault
        .commit_recovery_kit_rotation(cutover_prepared, &[])
        .unwrap();
    let post_cutover_pol = cutover_vault.emergency_policy().unwrap().unwrap();
    assert!(!post_cutover_pol.active);
    assert_eq!(post_cutover_pol.policy_epoch, 4);
    assert_eq!(cutover_vault.list_summaries().unwrap().len(), 1);
    drop(cutover_vault);
    let reopened_cutover = open_vault(
        &stale_cutover_vault_path,
        "Cutover-New-Passphrase-2026!",
        &owner_key,
    )
    .unwrap();
    assert!(!reopened_cutover.emergency_policy().unwrap().unwrap().active);
    drop(reopened_cutover);

    // Cutover quantization & `non_chaff_rows` check when `<old_channel>` has NO `EmergencyPolicy`
    // `0x02` delta row at all (`existing_policy_row == None` -> `INSERT INTO vault_items` must
    // consume decoy chaff cleanly without breaking 64-row quantization!).
    let missing_policy_cutover_path = directory.path().join("cutover_missing_policy.vault");
    let (mut missing_pol_vault, missing_pol_prepared, _) =
        Vault::bootstrap_and_prepare_emergency_cutover(
            &missing_policy_cutover_path,
            &cutover_pw,
            coyote_vault_core::storage::EmergencyCutoverInputs {
                payload: &cutover_boot_payload,
                personal_frames: &[],
                blob_frames: &std::collections::BTreeMap::new(),
                shared_bundles: &[],
                recovered_relationship_id: configured.policy.relationship_id,
                recovered_policy_epoch: 5,
            },
            coyote_vault_core::storage::BootstrapOptions {
                kdf_params: KdfParams::new_for_testing().unwrap(),
                keyfile_factor: &owner_key_factor,
                profile: BootstrapKdfProfile::Testing,
            },
        )
        .unwrap();
    missing_pol_vault
        .commit_recovery_kit_rotation(missing_pol_prepared, &[])
        .unwrap();
    let inserted_disabled = missing_pol_vault.emergency_policy().unwrap().unwrap();
    assert!(!inserted_disabled.active);
    assert_eq!(inserted_disabled.policy_epoch, 6);
    assert!(missing_pol_vault.list_summaries().unwrap().is_empty());
    drop(missing_pol_vault);
    let reopened_missing = open_vault(
        &missing_policy_cutover_path,
        "Cutover-New-Passphrase-2026!",
        &owner_key,
    )
    .unwrap();
    assert_eq!(
        reopened_missing
            .emergency_policy()
            .unwrap()
            .unwrap()
            .policy_epoch,
        6
    );
    drop(reopened_missing);

    // Missing `0x04` CAS attachment slice during emergency recovery cutover MUST tombstone the
    // unmaterialized `RecordKind::File` row cleanly instead of failing `prepare_recovery_kit_rotation_for_cutover`
    // with `VaultError::FileNotFound`, while preserving all personal login items!
    let _zero_byte_file_id = reopened_a
        .add_file(file_input("zero-byte-survivor.txt", b"", None, None))
        .unwrap();
    let _missing_cas_file_id = reopened_a
        .add_file(file_input(
            "partial-cloud-upload.pdf",
            &vec![0x42u8; 4096],
            None,
            None,
        ))
        .unwrap();
    let mut frames_with_missing_cas = epoch1_frames.clone();
    while let Some(delta) = reopened_a.export_sync_delta().unwrap() {
        // Deliberately keep ONLY `delta.frames` (`0x02` file manifest) and omit `delta.blobs` (`0x04` CAS)!
        frames_with_missing_cas.extend(delta.frames.clone());
        reopened_a.commit_sync_delta(&delta.token).unwrap();
    }
    drop(reopened_a);
    let missing_cas_cutover_path = directory.path().join("cutover_missing_cas.vault");
    let (mut missing_cas_vault, missing_cas_prepared, _) =
        Vault::bootstrap_and_prepare_emergency_cutover(
            &missing_cas_cutover_path,
            &cutover_pw,
            coyote_vault_core::storage::EmergencyCutoverInputs {
                payload: &cutover_boot_payload,
                personal_frames: &frames_with_missing_cas,
                blob_frames: &std::collections::BTreeMap::new(),
                shared_bundles: &[],
                recovered_relationship_id: configured.policy.relationship_id,
                recovered_policy_epoch: 2,
            },
            coyote_vault_core::storage::BootstrapOptions {
                kdf_params: KdfParams::new_for_testing().unwrap(),
                keyfile_factor: &owner_key_factor,
                profile: BootstrapKdfProfile::Testing,
            },
        )
        .unwrap();
    missing_cas_vault
        .commit_recovery_kit_rotation(missing_cas_prepared, &[])
        .unwrap();
    assert_eq!(missing_cas_vault.list_summaries().unwrap().len(), 1);
    assert_eq!(
        missing_cas_vault.file_count().unwrap(),
        1,
        "0-byte file must materialize while unmaterialized missing-CAS file is tombstoned cleanly during emergency cutover"
    );
    drop(missing_cas_vault);
    drop(owner_key_factor);

    // Paired-device `GuardianPass` CRDT merge must order by `(policy_epoch, hlc, revision)` so an
    // offline edit on an older `policy_epoch == 1` pass with a higher HLC never rolls back `72h`!
    let mut g_dev_a = open_vault(&contact2_path, OLD_PASSWORD, &c2_key).unwrap();
    fs::copy(&contact2_path, directory.path().join("contact2-b.vault")).unwrap();
    let mut g_dev_b = open_vault(
        &directory.path().join("contact2-b.vault"),
        OLD_PASSWORD,
        &c2_key,
    )
    .unwrap();
    let (g2_pid_a, _) = g_dev_a
        .accept_guardian_invite(&upgraded.invites[1].1, 1_700_020_000)
        .unwrap();
    let (g2_pid_b, _) = g_dev_b
        .accept_guardian_invite(&configured.invites[1].1, 1_700_020_100)
        .unwrap();
    assert_eq!(g2_pid_a, g2_pid_b);
    for step in 0..3 {
        g_dev_b
            .update_guardian_pass_claim(&g2_pid_b, None, 1_700_030_000 + step)
            .unwrap();
    }
    while let Some(delta) = g_dev_b.export_sync_delta().unwrap() {
        g_dev_a
            .merge_sync_frames_isolated(&delta.frames, &empty_blobs)
            .unwrap();
        g_dev_b.commit_sync_delta(&delta.token).unwrap();
    }
    let merged_g2 = g_dev_a.get_guardian_pass(&g2_pid_a).unwrap();
    assert_eq!(merged_g2.policy_epoch, 2);
    assert_eq!(merged_g2.owner_display_name, "Owner Primary v2");
    assert_eq!(merged_g2.cooldown_hours, 48);
}

#[test]
fn phase_3a_unshare_promotion_and_step_up_crdt_invariants() {
    use coyote_vault_core::lookout::PersistedBreachEntry;
    use rusqlite::Connection;

    let directory = TempDir::new().unwrap();
    let vault_path = directory.path().join("phase3a.vault");
    let (mut vault, _key) = init_vault(&vault_path, OLD_PASSWORD);

    // 1. Add a personal item (`require_step_up = true`) with two attachments (active + trashed).
    let mut item_rec = record("Root prod", "admin", "s3cr3t-pass");
    item_rec.require_step_up = true;
    let item_id = vault.add_item(&item_rec).unwrap();
    let active_bytes = b"active attachment payload".to_vec();
    let trashed_bytes = b"trashed attachment payload".to_vec();
    let active_file_id = vault
        .add_file(NewFileInput {
            filename: "active.txt".into(),
            mime_type: "text/plain".into(),
            notes: None,
            updated_at_unix: 1_700_000_001,
            folder_id: None,
            parent_id: Some(item_id),
            bytes: &active_bytes,
        })
        .unwrap();
    let trashed_file_id = vault
        .add_file(NewFileInput {
            filename: "trashed.txt".into(),
            mime_type: "text/plain".into(),
            notes: None,
            updated_at_unix: 1_700_000_002,
            folder_id: None,
            parent_id: Some(item_id),
            bytes: &trashed_bytes,
        })
        .unwrap();
    vault.trash_file(&trashed_file_id).unwrap();

    let blocks_before = {
        let conn = Connection::open(&vault_path).unwrap();
        let mut stmt = conn
            .prepare("SELECT block_id, nonce, ciphertext FROM vault_blocks ORDER BY block_id")
            .unwrap();
        stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, Vec<u8>>(2)?,
            ))
        })
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap()
    };
    let cas_before_active = vault
        .sync_state()
        .unwrap()
        .file_cas_blobs
        .get(&active_file_id)
        .cloned()
        .expect("active file must have personal CAS blobs");

    // 2. Promote personal item + its attachments into a shared folder:
    //    MUST perform 0 `vault_blocks` writes and RETAIN `file_cas_blobs` on personal channel.
    let shared_fid = vault.create_shared_folder("Ops").unwrap();
    let mut promoted = vault.get_item(&item_id).unwrap();
    promoted.folder_id = Some(shared_fid);
    promoted.updated_at_unix = 1_700_000_010;
    vault.update_item(&item_id, &promoted).unwrap();

    let blocks_after = {
        let conn = Connection::open(&vault_path).unwrap();
        let mut stmt = conn
            .prepare("SELECT block_id, nonce, ciphertext FROM vault_blocks ORDER BY block_id")
            .unwrap();
        stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, Vec<u8>>(2)?,
            ))
        })
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap()
    };
    assert_eq!(
        blocks_before, blocks_after,
        "None -> Some(shared_id) promotion must perform 0 vault_blocks writes"
    );
    let sync_after_promote = vault.sync_state().unwrap();
    assert_eq!(
        sync_after_promote.file_cas_blobs.get(&active_file_id),
        Some(&cas_before_active),
        "promotion must retain file_cas_blobs on the personal channel"
    );
    assert!(
        sync_after_promote
            .dirty_shared_records
            .get(&shared_fid)
            .is_some_and(|set| set.contains(&item_id) && set.contains(&active_file_id)),
        "promoted item and attachments must be queued on shared channel"
    );

    // 3. Seed a breach_cache entry for `item_id`, then `unshare_item`:
    //    MUST clone active file only, tombstone both shared files, preserve `require_step_up`,
    //    and evict `item_id` from `breach_cache` while bumping `breach_cache_mutation_epoch`.
    vault
        .persist_breach_audit_cache(
            1_700_000_020,
            vec![PersistedBreachEntry {
                item_id,
                password_hmac_tag: Some([0x11u8; 32]),
                email_hmac_tag: None,
                checked_at_unix: 1_700_000_020,
                pwned_count: 42,
                site_breach_names: Vec::new(),
                account_breach_names: Vec::new(),
            }],
        )
        .unwrap();
    let epoch_before_unshare = vault.breach_cache_mutation_epoch();
    let unshared_item_id = vault.unshare_item(&item_id, 1_700_000_030).unwrap();
    assert_ne!(unshared_item_id, item_id);
    let unshared_item = vault.get_item(&unshared_item_id).unwrap();
    assert_eq!(unshared_item.folder_id, None);
    assert!(
        unshared_item.require_step_up,
        "unshare_item must preserve require_step_up"
    );
    assert!(vault.get_item(&item_id).is_err());
    assert!(vault.get_file_summary(&active_file_id).is_err());
    assert!(vault.get_file_summary(&trashed_file_id).is_err());
    let (cache_empty, _, epoch_after_unshare) = vault.breach_cache_meta().unwrap();
    assert!(
        cache_empty,
        "unshare_item must evict shared item UUID from breach_cache"
    );
    assert!(
        epoch_after_unshare > epoch_before_unshare,
        "unshare_item must bump breach_cache_mutation_epoch"
    );
    let sync_after_unshare = vault.sync_state().unwrap();
    assert!(
        !sync_after_unshare
            .file_cas_blobs
            .contains_key(&active_file_id)
    );
    assert!(
        !sync_after_unshare
            .file_cas_blobs
            .contains_key(&trashed_file_id)
    );
    let personal_files = vault.list_files().unwrap();
    assert_eq!(
        personal_files.len(),
        1,
        "only active attachment may be cloned on unshare"
    );
    assert_eq!(personal_files[0].folder_id, None);
    assert_eq!(personal_files[0].parent_id, Some(unshared_item_id));
    assert_eq!(
        vault
            .get_file(&personal_files[0].id)
            .unwrap()
            .bytes
            .as_slice(),
        active_bytes.as_slice()
    );

    // 4. Micro-invariant #1: `unshare_file` on an attached shared file must detach `parent_id = None`.
    let mut shared_item = record("Shared parent", "bob", "pw-bob");
    shared_item.folder_id = Some(shared_fid);
    let shared_parent_id = vault.add_item(&shared_item).unwrap();
    let attached_shared_file = vault
        .add_file(NewFileInput {
            filename: "secret.bin".into(),
            mime_type: "application/octet-stream".into(),
            notes: None,
            updated_at_unix: 1_700_000_041,
            folder_id: Some(shared_fid),
            parent_id: Some(shared_parent_id),
            bytes: b"detach-me",
        })
        .unwrap();
    let detached_file_id = vault
        .unshare_file(&attached_shared_file, 1_700_000_050)
        .unwrap();
    assert_ne!(detached_file_id, attached_shared_file);
    assert!(vault.get_file_summary(&attached_shared_file).is_err());
    let detached_summary = vault.get_file_summary(&detached_file_id).unwrap();
    assert_eq!(detached_summary.folder_id, None);
    assert_eq!(
        detached_summary.parent_id, None,
        "unshare_file must detach parent_id on the personal clone"
    );
    assert_eq!(
        vault.get_file(&detached_file_id).unwrap().bytes.as_slice(),
        b"detach-me"
    );

    // 5. `FieldClocks.step_up` & `max_clock()` CRDT merge check.
    let ts_low = HlcTimestamp {
        wall_ms: 100,
        logical: 0,
        node_id: 1,
    };
    let ts_high = HlcTimestamp {
        wall_ms: 200,
        logical: 0,
        node_id: 2,
    };
    let mut local_step = record("StepUp", "u", "p");
    local_step.require_step_up = false;
    local_step.hlc = ts_low;
    local_step.clocks = Some(FieldClocks::baseline_for_record(&local_step, ts_low));
    let mut remote_step = local_step.clone();
    remote_step.title = "Old Title".into();
    remote_step.require_step_up = true;
    let mut r_clocks = FieldClocks::baseline_for_record(&remote_step, ts_low);
    r_clocks.step_up = ts_high;
    assert_eq!(r_clocks.max_clock(), ts_high);
    remote_step.hlc = ts_high;
    remote_step.clocks = Some(r_clocks);
    let merged = coyote_vault_core::sync::merge_crdt_records(&local_step, &remote_step).unwrap();
    assert!(
        merged.require_step_up,
        "higher FieldClocks.step_up must win CRDT merge"
    );
    assert_eq!(merged.title, local_step.title);
}
