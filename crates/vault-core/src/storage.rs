// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Private local SQLite cache engine (`vault_header`, `vault_key_slots`, `vault_items`, `vault_blocks`).
//!
//! Enforces Coyote's on-disk zero-metadata and cryptographic isolation invariants:
//! - Every local cache wraps its 256-bit `DEK` exclusively under device-bound slots in
//!   `vault_key_slots` (`Master Password + 512-bit .key`, plus optional YubiKey or biometric
//!   split-secret); zero password-only or `CYQ1` recovery slots exist inside SQLite.
//! - `vault_items` maintains 64-row bucket quantization with at least 16 decoy chaff rows,
//!   512-byte ISO/IEC 7816-4 block padding, and symmetric chaff churn on add/update/delete.
//! - `vault_blocks` maintains 16-block (`64 KiB` each) bucket quantization authenticated by an
//!   identity-bound `BlocksManifest`.
//! - Every mutating transaction enforces `HARDENING_PRAGMAS` (`WAL`, `synchronous = FULL`,
//!   `secure_delete = ON`) and flushes `PRAGMA wal_checkpoint(TRUNCATE)`.

use std::{
    cell::{Cell, RefCell},
    fs::OpenOptions,
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use rusqlite::{
    Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior, params,
};
use secrecy::{ExposeSecret, SecretString};
use sha2::{Digest, Sha384};
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

mod sync_engine;

pub use sync_engine::BootstrapOptions;

use crate::{
    VaultError,
    crypto::{
        CIPHER_SUITE_XCHACHA20_POLY1305, DOMAIN_RECORD_XCHACHA20, DerivedAeadEnvelope,
        FACTOR_KEYFILE, FACTOR_YUBIKEY, KdfParams, SessionSubkeys, SlotBinding, SlotMetadata,
        SlotsManifest, VaultRuntimeIndex, XCHACHA_NONCE_BYTES, XChaChaEnvelope, blake3_keyed_tag,
        bytes_to_array, derive_blake3_locked_subkey, derive_composite_pepper,
        derive_key_commitment, derive_slot_kek, identity_envelope_commitment, unwrap_hybrid_seed,
        unwrap_slot_dek, unwrap_slots_manifest, verify_key_commitment, wrap_hybrid_seed,
        wrap_slot_dek, wrap_slots_manifest, xchacha_open_in_place, xchacha_seal_in_place,
    },
    envelope::{
        CustomFieldKind, INTEGRATION_SETTINGS_RECORD_ID, INTEGRATION_SETTINGS_ROW_KEY,
        IntegrationSettingsRecord, ItemType, MAX_RECORD_CIPHERTEXT_BYTES,
        MAX_SLOTS_MANIFEST_CIPHERTEXT_BYTES, PasswordHistoryEntry, RecordKind, VaultRecord,
        canonical_record_row_id, decrypt_record, decrypt_record_with_scratch, encrypt_record,
        generate_chaff_record, normalize_password_history, unpad_payload,
    },
    files::{
        BLOCK_BUCKET_QUANTUM, BlocksManifest, DecryptedFile, FILE_BLOCK_CIPHERTEXT_BYTES, FileMeta,
        FileMetadataPatch, FileSummary, MAX_ATTACHMENTS_PER_ITEM, MAX_FILE_BYTES, MAX_VAULT_BLOCKS,
        MIN_BLOCK_CHAFF_RESERVE, NewFileInput, decode_file_block_ids, decode_manifest_block_ids,
        encode_block_ids, hash_block_rows, open_file_chunks, seal_chaff_block, seal_file_chunks,
        unwrap_blocks_manifest, validate_filename, validate_mime_type, wrap_blocks_manifest,
    },
    hardware::{HardwareKeyProvider, YubiKeyConfig, derive_hardware_factor},
    keyfile::derive_keyfiles_factor,
    memory::{LockedHybridSeed, LockedKey},
    pqc::{
        HybridPublicKey, RecipientKeyBundle, SealedShareEnvelope, derive_public_key_from_seed,
        open_share_payload,
    },
    recovery_qr::{RecoveryQrBundle, seal_recovery_seed},
    sharing::{
        FolderInviteEnvelope, FolderKeyGrant, MAX_FOLDER_EPOCHS, MAX_FOLDER_MEMBERS,
        SharedEpochAnchor, SharedFolderMeta, SharedFolderSummary, SharedFolderSyncBundle,
        folder_invite_aad, grant_from_meta, grants_sha384, locked_fek, merge_same_epoch_members,
        shared_sync_aad, validate_folder_grant,
    },
    sync::{
        FieldClocks, HlcClock, HlcTimestamp, MAX_SYNC_BUNDLE_CIPHERTEXT_BYTES,
        SUPPORTED_OBJECT_BYTES, SYNC_OBJECT_BYTES_V1, SyncChannelId, SyncDeviceMetadata,
        SyncMergeReport, SyncWirePayload, SyncedFilePayload, derive_shared_folder_sync_channel_id,
        ensure_supported_object_bytes, is_valid_object_bytes_shape, merge_crdt_records,
        pad_sync_bytes, unpad_sync_bytes, validate_and_observe_record_hlcs,
    },
};

pub const FORMAT_VERSION: u32 = 1;
pub const MAX_UNLOCK_SLOTS: usize = 16;
pub const CHAFF_BUCKET_QUANTUM: usize = 64;
pub const MIN_CHAFF_RESERVE: usize = 16;

const HARDENING_PRAGMAS: &str = "
PRAGMA journal_mode = WAL;
PRAGMA synchronous = FULL;
PRAGMA fullfsync = ON;
PRAGMA checkpoint_fullfsync = ON;
PRAGMA secure_delete = ON;
PRAGMA foreign_keys = ON;
PRAGMA temp_store = MEMORY;
";

const SCHEMA: &str = "
CREATE TABLE vault_header (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    version INTEGER NOT NULL CHECK (version = 1),
    cipher_suite INTEGER NOT NULL CHECK (cipher_suite = 1),
    dek_commitment BLOB NOT NULL,
    identity_salt BLOB NOT NULL,
    identity_nonce BLOB NOT NULL,
    wrapped_identity_seed BLOB NOT NULL,
    slots_manifest_salt BLOB NOT NULL,
    slots_manifest_nonce BLOB NOT NULL,
    wrapped_slots_manifest BLOB NOT NULL,
    blocks_manifest_salt BLOB NOT NULL,
    blocks_manifest_nonce BLOB NOT NULL,
    wrapped_blocks_manifest BLOB NOT NULL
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
    nonce BLOB NOT NULL,
    ciphertext BLOB NOT NULL
);

CREATE TABLE vault_blocks (
    block_id TEXT PRIMARY KEY,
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
    pub item_type: ItemType,
    pub subtitle: String,
    pub has_totp: bool,
    pub has_password: bool,
    pub favorite: bool,
    #[zeroize(skip)]
    pub personal_folder_id: Option<Uuid>,
    pub tags: Vec<String>,
    pub url: Option<String>,
    pub updated_at_unix: i64,
    #[zeroize(skip)]
    pub folder_id: Option<Uuid>,
    pub attachment_count: usize,
    pub attachment_bytes: u64,
    pub total_size_bytes: u64,
    pub expires_at_unix: Option<i64>,
    pub custom_field_labels: Vec<String>,
    pub trashed_at_unix: Option<i64>,
    #[zeroize(skip)]
    pub linked_item_ids: Vec<Uuid>,
    pub linked_item_labels: Vec<String>,
}

#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct PersonalFolderSummary {
    #[zeroize(skip)]
    pub folder_id: Uuid,
    pub revision: u64,
    pub name: String,
    pub updated_at_unix: i64,
}

impl std::fmt::Debug for PersonalFolderSummary {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PersonalFolderSummary")
            .field("folder_id", &self.folder_id)
            .field("revision", &self.revision)
            .field("name", &"[REDACTED]")
            .field("updated_at_unix", &self.updated_at_unix)
            .finish()
    }
}

#[derive(Clone, Copy)]
pub struct UnlockFactors<'a> {
    pub master_password: &'a SecretString,
    pub keyfile_factor: &'a LockedKey,
    pub hardware_provider: Option<&'a dyn HardwareKeyProvider>,
    pub target_slot_id: Option<Uuid>,
}

pub struct NewSlotEnrollment<'a> {
    pub label: String,
    pub master_password: &'a SecretString,
    pub keyfile_factor: &'a LockedKey,
    pub yubikey: Option<(&'a YubiKeyConfig, &'a dyn HardwareKeyProvider)>,
    pub kdf_params: KdfParams,
}

pub struct OwnedSlotEnrollment<'a> {
    pub label: String,
    pub master_password: SecretString,
    pub keyfile_factor: LockedKey,
    pub yubikey: Option<(YubiKeyConfig, &'a dyn HardwareKeyProvider)>,
    pub kdf_params: KdfParams,
}

#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct KeySlotSummary {
    #[zeroize(skip)]
    pub slot_id: Uuid,
    pub label: String,
    pub requires_keyfile: bool,
    #[zeroize(skip)]
    pub yubikey_config: Option<YubiKeyConfig>,
    pub created_at_unix: i64,
}

impl std::fmt::Debug for KeySlotSummary {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("KeySlotSummary")
            .field("slot_id", &self.slot_id)
            .field("label", &"[REDACTED]")
            .field("requires_keyfile", &self.requires_keyfile)
            .field("yubikey_config", &self.yubikey_config)
            .field("created_at_unix", &self.created_at_unix)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PreAuthSlotInfo {
    pub slot_id: Uuid,
    pub requires_keyfile: bool,
    pub requires_yubikey: bool,
    pub is_fido2: bool,
}

struct Header {
    cipher_suite: u8,
    dek_commitment: [u8; 32],
    wrapped_identity: DerivedAeadEnvelope,
    slots_manifest: DerivedAeadEnvelope,
    blocks_manifest: DerivedAeadEnvelope,
}

impl Header {
    fn identity_commitment(&self) -> [u8; 48] {
        identity_envelope_commitment(
            FORMAT_VERSION,
            self.cipher_suite,
            &self.dek_commitment,
            &self.wrapped_identity,
        )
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

pub type EntryWithAttachments = (VaultRecord, Vec<(String, Zeroizing<Vec<u8>>)>);
pub type PreparedImportEntry = (Uuid, VaultRecord, Vec<(String, Zeroizing<Vec<u8>>)>);
pub type ImportedBatchIds = (Vec<Uuid>, Vec<Uuid>, Vec<Uuid>);

pub struct CredentialRotation {
    pub slot_id: Uuid,
}

/// Staged two-phase `CYQ1` Recovery Kit rotation prepared purely in memory without modifying SQLite.
pub struct PreparedRecoveryKitRotation {
    pub recovery_qr: RecoveryQrBundle,
    pub old_channel_id_hex: String,
    pub new_channel_id_hex: String,
    pub capsule: crate::sync::CloudSyncFrame,
    pub checkpoint: crate::sync::SyncCheckpointExport,
    pub channel_secrets: crate::sync::SyncChannelSecrets,
    recovery_seed: LockedKey,
    staged_sync_state: crate::sync::CloudSyncState,
}

#[derive(Clone, Copy)]
pub(super) struct VaultKeyRing<'a> {
    pub(super) dek: &'a LockedKey,
    pub(super) subkeys: &'a SessionSubkeys,
}

impl<'a> VaultKeyRing<'a> {
    pub(super) fn new(dek: &'a LockedKey, subkeys: &'a SessionSubkeys) -> Self {
        Self { dek, subkeys }
    }

    pub(super) fn record(self) -> &'a LockedKey {
        &self.subkeys.record_key
    }

    pub(super) fn attachment(self) -> &'a LockedKey {
        &self.subkeys.attachment_key
    }
}

/// `O(1)` unlocked vault posture read directly from `DEK`-encrypted [`SlotsManifest`] without
/// scanning `vault_items`.
#[derive(Clone)]
pub struct VaultStatusPosture {
    pub total_real_items: usize,
    pub active_real_items: usize,
    pub total_files: usize,
    pub sync_capsule_rekey_pending: bool,
    pub pending_recovery_rotation: bool,
    pub required_upgrade_bytes: Option<u32>,
    pub security_state: crate::lookout::VaultSecurityState,
}

const MAX_INDEX_CHAFF_BYTES: usize = 8 * 1024 * 1024;
const MAX_INDEX_SHARED_FOLDERS: usize = 4_096;
const MAX_INDEX_PERSONAL_FOLDERS: usize = 16_384;
const MAX_INDEX_FILES: usize = 65_536;
const MAX_INDEX_SHARED_MEMBERS: usize = 262_144;

#[derive(Clone, Default)]
pub(super) struct InMemoryRuntimeIndex {
    pub(super) non_chaff_rows: u32,
    pub(super) total_real_items: u32,
    pub(super) active_real_items: u32,
    pub(super) max_personal_hlc: HlcTimestamp,
    pub(super) folder_hlc_floors: std::collections::BTreeMap<Uuid, HlcTimestamp>,
    pub(super) chaff_entries: Vec<(Uuid, u64)>,
    pub(super) shared_folder_ids: std::collections::BTreeSet<Uuid>,
    pub(super) personal_folder_ids: std::collections::BTreeSet<Uuid>,
    pub(super) file_parents: std::collections::BTreeMap<Uuid, Option<Uuid>>,
    pub(super) shared_folder_members:
        std::collections::BTreeMap<Uuid, std::collections::BTreeSet<Uuid>>,
}

impl Zeroize for InMemoryRuntimeIndex {
    fn zeroize(&mut self) {
        self.non_chaff_rows.zeroize();
        self.total_real_items.zeroize();
        self.active_real_items.zeroize();
        self.max_personal_hlc.zeroize();
        for (_, mut floor) in std::mem::take(&mut self.folder_hlc_floors) {
            floor.zeroize();
        }
        for (_, rev) in &mut self.chaff_entries {
            rev.zeroize();
        }
        self.chaff_entries.clear();
        self.shared_folder_ids.clear();
        self.personal_folder_ids.clear();
        self.file_parents.clear();
        self.shared_folder_members.clear();
    }
}

impl ZeroizeOnDrop for InMemoryRuntimeIndex {}

impl Drop for InMemoryRuntimeIndex {
    fn drop(&mut self) {
        self.zeroize();
    }
}

fn encode_uuid_set_base64(ids: &std::collections::BTreeSet<Uuid>) -> String {
    let mut raw = Zeroizing::new(Vec::with_capacity(ids.len().saturating_mul(16)));
    for id in ids {
        raw.extend_from_slice(id.as_bytes());
    }
    STANDARD_NO_PAD.encode(raw.as_slice())
}

fn decode_uuid_set_base64(
    encoded: &str,
    max_entries: usize,
) -> Result<std::collections::BTreeSet<Uuid>, VaultError> {
    if encoded.is_empty() {
        return Ok(std::collections::BTreeSet::new());
    }
    let max_bytes = max_entries
        .checked_mul(16)
        .ok_or(VaultError::AuthenticationFailed)?;
    let decoded = crate::pqc::decode_base64_bounded(encoded, max_bytes)
        .map_err(|_| VaultError::AuthenticationFailed)?;
    let (chunks, remainder) = decoded.as_chunks::<16>();
    if !remainder.is_empty() || chunks.len() > max_entries {
        return Err(VaultError::AuthenticationFailed);
    }
    let mut out = std::collections::BTreeSet::new();
    for chunk in chunks {
        let id = Uuid::from_bytes(*chunk);
        if id == INTEGRATION_SETTINGS_RECORD_ID || !out.insert(id) {
            return Err(VaultError::AuthenticationFailed);
        }
    }
    Ok(out)
}

impl InMemoryRuntimeIndex {
    fn total_rows(&self) -> Result<u32, VaultError> {
        let chaff_len = u32::try_from(self.chaff_entries.len())
            .map_err(|_| VaultError::AuthenticationFailed)?;
        self.non_chaff_rows
            .checked_add(chaff_len)
            .ok_or(VaultError::AuthenticationFailed)
    }

    fn from_persisted(persisted: &VaultRuntimeIndex) -> Result<Self, VaultError> {
        let chaff_raw = crate::pqc::decode_base64_bounded(
            &persisted.chaff_entries_base64,
            MAX_INDEX_CHAFF_BYTES,
        )
        .map_err(|_| VaultError::AuthenticationFailed)?;
        let (chaff_chunks, chaff_rem) = chaff_raw.as_chunks::<24>();
        if !chaff_rem.is_empty() || chaff_chunks.len() < MIN_CHAFF_RESERVE {
            return Err(VaultError::AuthenticationFailed);
        }
        let mut chaff_entries = Vec::with_capacity(chaff_chunks.len());
        let mut seen_chaff = std::collections::BTreeSet::new();
        for entry in chaff_chunks {
            let (id_bytes, rev_bytes) = entry
                .split_at_checked(16)
                .ok_or(VaultError::AuthenticationFailed)?;
            let id = Uuid::from_bytes(bytes_to_array(id_bytes)?);
            let revision = u64::from_le_bytes(bytes_to_array(rev_bytes)?);
            if revision == 0 || id == INTEGRATION_SETTINGS_RECORD_ID || !seen_chaff.insert(id) {
                return Err(VaultError::AuthenticationFailed);
            }
            chaff_entries.push((id, revision));
        }
        let shared_folder_ids = decode_uuid_set_base64(
            &persisted.shared_folder_ids_base64,
            MAX_INDEX_SHARED_FOLDERS,
        )?;
        let personal_folder_ids = decode_uuid_set_base64(
            &persisted.personal_folder_ids_base64,
            MAX_INDEX_PERSONAL_FOLDERS,
        )?;
        if persisted.folder_hlc_floors.len() > MAX_INDEX_SHARED_FOLDERS {
            return Err(VaultError::AuthenticationFailed);
        }
        let mut file_parents = std::collections::BTreeMap::new();
        if !persisted.file_parents_base64.is_empty() {
            let max_file_bytes = MAX_INDEX_FILES
                .checked_mul(33)
                .ok_or(VaultError::AuthenticationFailed)?;
            let files_raw =
                crate::pqc::decode_base64_bounded(&persisted.file_parents_base64, max_file_bytes)
                    .map_err(|_| VaultError::AuthenticationFailed)?;
            let (file_chunks, file_rem) = files_raw.as_chunks::<33>();
            if !file_rem.is_empty() || file_chunks.len() > MAX_INDEX_FILES {
                return Err(VaultError::AuthenticationFailed);
            }
            for chunk in file_chunks {
                let (fid_bytes, tail) = chunk
                    .split_at_checked(16)
                    .ok_or(VaultError::AuthenticationFailed)?;
                let (flag_bytes, pid_bytes) = tail
                    .split_at_checked(1)
                    .ok_or(VaultError::AuthenticationFailed)?;
                let file_id = Uuid::from_bytes(bytes_to_array(fid_bytes)?);
                if file_id == INTEGRATION_SETTINGS_RECORD_ID {
                    return Err(VaultError::AuthenticationFailed);
                }
                let flag = flag_bytes.first().copied().unwrap_or(2);
                let parent_raw = bytes_to_array::<16>(pid_bytes)?;
                let parent_id = match flag {
                    0 => {
                        if parent_raw != [0u8; 16] {
                            return Err(VaultError::AuthenticationFailed);
                        }
                        None
                    }
                    1 => {
                        let pid = Uuid::from_bytes(parent_raw);
                        if pid == INTEGRATION_SETTINGS_RECORD_ID || pid == file_id {
                            return Err(VaultError::AuthenticationFailed);
                        }
                        Some(pid)
                    }
                    _ => return Err(VaultError::AuthenticationFailed),
                };
                if file_parents.insert(file_id, parent_id).is_some() {
                    return Err(VaultError::AuthenticationFailed);
                }
            }
        }
        if persisted.shared_folder_members_base64.len() > MAX_INDEX_SHARED_FOLDERS {
            return Err(VaultError::AuthenticationFailed);
        }
        let mut shared_folder_members = std::collections::BTreeMap::new();
        let mut total_members = 0usize;
        for (folder_id, encoded) in &persisted.shared_folder_members_base64 {
            let members = decode_uuid_set_base64(encoded, MAX_INDEX_SHARED_MEMBERS)?;
            if members.is_empty() {
                continue;
            }
            total_members = total_members
                .checked_add(members.len())
                .ok_or(VaultError::AuthenticationFailed)?;
            if total_members > MAX_INDEX_SHARED_MEMBERS {
                return Err(VaultError::AuthenticationFailed);
            }
            shared_folder_members.insert(*folder_id, members);
        }
        let index = Self {
            non_chaff_rows: persisted.non_chaff_rows,
            total_real_items: persisted.total_real_items,
            active_real_items: persisted.active_real_items,
            max_personal_hlc: persisted.max_personal_hlc,
            folder_hlc_floors: persisted.folder_hlc_floors.clone(),
            chaff_entries,
            shared_folder_ids,
            personal_folder_ids,
            file_parents,
            shared_folder_members,
        };
        let total = index.total_rows()? as usize;
        let min_structural = index
            .shared_folder_ids
            .len()
            .saturating_add(index.personal_folder_ids.len())
            .saturating_add(index.file_parents.len())
            .saturating_add(index.total_real_items as usize);
        if total == 0
            || !total.is_multiple_of(CHAFF_BUCKET_QUANTUM)
            || index.active_real_items > index.total_real_items
            || (index.non_chaff_rows as usize) < min_structural
            || index
                .shared_folder_ids
                .iter()
                .any(|id| seen_chaff.contains(id))
            || index
                .personal_folder_ids
                .iter()
                .any(|id| seen_chaff.contains(id))
            || index.file_parents.keys().any(|id| seen_chaff.contains(id))
        {
            return Err(VaultError::AuthenticationFailed);
        }
        Ok(index)
    }

    fn to_persisted(&self) -> Result<VaultRuntimeIndex, VaultError> {
        let total = self.total_rows()? as usize;
        if total == 0
            || !total.is_multiple_of(CHAFF_BUCKET_QUANTUM)
            || self.chaff_entries.len() < MIN_CHAFF_RESERVE
            || self.active_real_items > self.total_real_items
            || self.total_real_items > self.non_chaff_rows
        {
            return Err(VaultError::AuthenticationFailed);
        }
        let mut chaff_raw = Zeroizing::new(Vec::with_capacity(
            self.chaff_entries.len().saturating_mul(24),
        ));
        for (id, revision) in &self.chaff_entries {
            chaff_raw.extend_from_slice(id.as_bytes());
            chaff_raw.extend_from_slice(&revision.to_le_bytes());
        }
        let mut files_raw = Zeroizing::new(Vec::with_capacity(
            self.file_parents.len().saturating_mul(33),
        ));
        for (file_id, parent_id) in &self.file_parents {
            files_raw.extend_from_slice(file_id.as_bytes());
            match parent_id {
                Some(pid) => {
                    files_raw.push(1);
                    files_raw.extend_from_slice(pid.as_bytes());
                }
                None => {
                    files_raw.push(0);
                    files_raw.extend_from_slice(&[0u8; 16]);
                }
            }
        }
        let mut shared_folder_members_base64 = std::collections::BTreeMap::new();
        for (folder_id, members) in &self.shared_folder_members {
            if !members.is_empty() {
                shared_folder_members_base64.insert(*folder_id, encode_uuid_set_base64(members));
            }
        }
        Ok(VaultRuntimeIndex {
            non_chaff_rows: self.non_chaff_rows,
            total_real_items: self.total_real_items,
            active_real_items: self.active_real_items,
            max_personal_hlc: self.max_personal_hlc,
            folder_hlc_floors: self.folder_hlc_floors.clone(),
            chaff_entries_base64: STANDARD_NO_PAD.encode(chaff_raw.as_slice()),
            shared_folder_ids_base64: encode_uuid_set_base64(&self.shared_folder_ids),
            personal_folder_ids_base64: encode_uuid_set_base64(&self.personal_folder_ids),
            file_parents_base64: STANDARD_NO_PAD.encode(files_raw.as_slice()),
            shared_folder_members_base64,
        })
    }

    fn apply_record_transition(
        &mut self,
        id: Uuid,
        previous: Option<&VaultRecord>,
        current: Option<&VaultRecord>,
    ) -> Result<(), VaultError> {
        if let Some(prev) = previous {
            if prev.kind == RecordKind::Chaff {
                return Err(VaultError::AuthenticationFailed);
            }
            self.non_chaff_rows = self
                .non_chaff_rows
                .checked_sub(1)
                .ok_or(VaultError::AuthenticationFailed)?;
            match prev.kind {
                RecordKind::Real => {
                    self.total_real_items = self
                        .total_real_items
                        .checked_sub(1)
                        .ok_or(VaultError::AuthenticationFailed)?;
                    if prev.trashed_at_unix.is_none() {
                        self.active_real_items = self
                            .active_real_items
                            .checked_sub(1)
                            .ok_or(VaultError::AuthenticationFailed)?;
                    }
                }
                RecordKind::SharedFolder => {
                    self.shared_folder_ids.remove(&id);
                }
                RecordKind::PersonalFolder => {
                    self.personal_folder_ids.remove(&id);
                }
                RecordKind::File => {
                    self.file_parents.remove(&id);
                }
                RecordKind::Tombstone | RecordKind::IntegrationSettings => {}
                RecordKind::Chaff => return Err(VaultError::AuthenticationFailed),
            }
            if prev.kind != RecordKind::SharedFolder
                && let Some(fid) = prev.folder_id
                && let Some(members) = self.shared_folder_members.get_mut(&fid)
            {
                members.remove(&id);
                if members.is_empty() {
                    self.shared_folder_members.remove(&fid);
                }
            }
        }
        if let Some(curr) = current {
            if curr.kind == RecordKind::Chaff {
                return Err(VaultError::AuthenticationFailed);
            }
            self.non_chaff_rows = self
                .non_chaff_rows
                .checked_add(1)
                .ok_or(VaultError::Crypto("item count overflow"))?;
            let max_hlc = curr.max_hlc();
            if let Some(fid) = curr.folder_id {
                let floor = self.folder_hlc_floors.entry(fid).or_default();
                if max_hlc > *floor {
                    *floor = max_hlc;
                }
            } else if max_hlc > self.max_personal_hlc {
                self.max_personal_hlc = max_hlc;
            }
            match curr.kind {
                RecordKind::Real => {
                    self.total_real_items = self
                        .total_real_items
                        .checked_add(1)
                        .ok_or(VaultError::Crypto("item count overflow"))?;
                    if curr.trashed_at_unix.is_none() {
                        self.active_real_items = self
                            .active_real_items
                            .checked_add(1)
                            .ok_or(VaultError::Crypto("item count overflow"))?;
                    }
                }
                RecordKind::SharedFolder => {
                    self.shared_folder_ids.insert(id);
                }
                RecordKind::PersonalFolder => {
                    self.personal_folder_ids.insert(id);
                }
                RecordKind::File => {
                    let parent_id = curr.file.as_ref().and_then(|meta| meta.parent_id);
                    self.file_parents.insert(id, parent_id);
                }
                RecordKind::Tombstone | RecordKind::IntegrationSettings => {}
                RecordKind::Chaff => return Err(VaultError::AuthenticationFailed),
            }
            if curr.kind != RecordKind::SharedFolder
                && let Some(fid) = curr.folder_id
            {
                self.shared_folder_members
                    .entry(fid)
                    .or_default()
                    .insert(id);
            }
        }
        Ok(())
    }
}

pub struct Vault {
    db_path: PathBuf,
    conn: Connection,
    dek: LockedKey,
    subkeys: SessionSubkeys,
    hybrid_seed: LockedHybridSeed,
    public_key: HybridPublicKey,
    unlocked_via_slot_id: Uuid,
    unlocked_slot_requires_keyfile: bool,
    runtime_index: RefCell<InMemoryRuntimeIndex>,
    index_data_version: Cell<Option<i64>>,
    items_verified_version: Cell<Option<i64>>,
    blocks_verified_version: Cell<Option<i64>>,
    clock: RefCell<HlcClock>,
    folder_clocks: RefCell<std::collections::BTreeMap<Uuid, HlcClock>>,
    last_maintenance_warning: RefCell<Option<String>>,
    defer_wal_checkpoint: Cell<bool>,
    wal_checkpoint_pending: Cell<bool>,
    items_mutation_epoch: Cell<u64>,
}

impl Drop for Vault {
    fn drop(&mut self) {
        self.flush_deferred_wal_checkpoint();
    }
}

impl Vault {
    /// Returns the filesystem path of this open SQLite cache `.vault` file.
    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    /// Returns the monotonic in-process counter incremented on every `vault_items` mutation.
    pub fn items_mutation_epoch(&self) -> u64 {
        self.items_mutation_epoch.get()
    }

    /// Returns SQLite's `PRAGMA data_version` counter for external change detection.
    pub fn current_sqlite_data_version(&self) -> Result<i64, VaultError> {
        sqlite_data_version(&self.conn)
    }

    /// Enables or disables deferred post-commit `PRAGMA wal_checkpoint(TRUNCATE)` for interactive
    /// long-lived daemon sessions. Every mutation still commits durably via `BEGIN IMMEDIATE` with
    /// `PRAGMA synchronous = FULL` and `PRAGMA fullfsync = ON`; deferred WAL truncation runs on
    /// background idle ticks, explicit flushes, and unconditionally on [`Drop`].
    pub fn set_defer_wal_checkpoint(&self, defer: bool) {
        self.defer_wal_checkpoint.set(defer);
        if !defer {
            self.flush_deferred_wal_checkpoint();
        }
    }

    /// Flushes any pending deferred `PRAGMA wal_checkpoint(TRUNCATE)` operation.
    pub fn flush_deferred_wal_checkpoint(&self) {
        if !self.wal_checkpoint_pending.get() {
            return;
        }
        self.wal_checkpoint_pending.set(false);
        if let Err(error) = checkpoint(&self.conn, &self.db_path) {
            self.wal_checkpoint_pending.set(true);
            *self.last_maintenance_warning.borrow_mut() = Some(format!(
                "vault mutation committed, but SQLite WAL checkpoint deferred: {error}"
            ));
        }
    }

    /// Takes any non-fatal post-commit WAL checkpoint maintenance warning recorded since the last check.
    pub fn take_maintenance_warning(&self) -> Option<String> {
        self.last_maintenance_warning.borrow_mut().take()
    }

    pub(super) fn checkpoint_post_commit(&self) {
        if self.defer_wal_checkpoint.get()
            && !crate::failpoints::is_armed(
                &self.db_path,
                crate::failpoints::CoreFailpoint::WalCheckpoint,
            )
        {
            self.wal_checkpoint_pending.set(true);
            return;
        }
        self.wal_checkpoint_pending.set(false);
        if let Err(error) = checkpoint(&self.conn, &self.db_path) {
            self.wal_checkpoint_pending.set(true);
            *self.last_maintenance_warning.borrow_mut() = Some(format!(
                "vault mutation committed, but SQLite WAL checkpoint deferred: {error}"
            ));
        }
    }

    pub(super) fn key_ring(&self) -> VaultKeyRing<'_> {
        VaultKeyRing {
            dek: &self.dek,
            subkeys: &self.subkeys,
        }
    }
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

    pub fn open_with_factors(path: &Path, factors: UnlockFactors<'_>) -> Result<Self, VaultError> {
        Self::open_authenticated(path, factors)
    }

    /// Reads `vault_header` read-only and computes its 48-byte `SHA-384` identity commitment
    /// prior to slot authentication (used to locate per-vault Distress PIN verifiers).
    pub fn inspect_preauth_identity_commitment(path: &Path) -> Result<[u8; 48], VaultError> {
        let conn = open_readonly_query_connection(path)?;
        Ok(read_header(&conn)?.identity_commitment())
    }

    /// Stage 1 Distress PIN cache shredder: overwrites all `vault_key_slots` `dek_salt`,
    /// `dek_nonce`, and `wrapped_dek` columns plus `vault_header` `slots_manifest_*` and
    /// `blocks_manifest_*` envelopes in-place with equal-length CSPRNG bytes under
    /// `BEGIN IMMEDIATE`, `PRAGMA secure_delete = ON`, and `PRAGMA wal_checkpoint(TRUNCATE)`.
    ///
    /// Immediately makes `DEK` unrecoverable from disk while preserving `identity_commitment` so
    /// subsequent Distress PIN retries can still locate `<locator_id>.bin` if an external daemon
    /// or surviving credential store has not yet been verified destroyed.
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
        let mut slots = random_header_bytes(
            usize::try_from(header_lengths.0).map_err(|_| VaultError::AuthenticationFailed)?,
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

    /// Overwrites all wrapped key material, salts, and nonces in `vault_header` (including
    /// `dek_commitment` and `wrapped_identity_seed`) and `vault_key_slots` in-place with
    /// equal-length CSPRNG bytes under `BEGIN IMMEDIATE` and `PRAGMA secure_delete = ON`,
    /// followed by `PRAGMA wal_checkpoint(TRUNCATE)`.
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
        let mut slots = random_header_bytes(
            usize::try_from(header_lengths.1).map_err(|_| VaultError::AuthenticationFailed)?,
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

    pub fn inspect_preauth_slots(path: &Path) -> Result<Vec<PreAuthSlotInfo>, VaultError> {
        let conn = open_readonly_query_connection(path)?;
        let _header = read_header(&conn)?;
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

    pub fn slot_requires_yubikey(path: &Path, slot_id: &Uuid) -> Result<Option<bool>, VaultError> {
        let conn = open_readonly_query_connection(path)?;
        let _header = read_header(&conn)?;
        let slots = read_slots(&conn)?;
        Ok(slots
            .iter()
            .find(|slot| &slot.slot_id == slot_id)
            .map(|slot| slot.factor_mask & FACTOR_YUBIKEY != 0))
    }

    fn open_authenticated(path: &Path, factors: UnlockFactors<'_>) -> Result<Self, VaultError> {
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
        verify_blocks_manifest(&conn, &dek, &header)?;
        let data_version = sqlite_data_version(&conn)?;
        let mut clock = HlcClock::new()?;
        clock.observe_local(&runtime_index.max_personal_hlc);
        let mut folder_clocks = std::collections::BTreeMap::new();
        for (fid, floor) in &runtime_index.folder_hlc_floors {
            let mut fc = clock.fork_with_same_node_id();
            fc.observe_local(floor);
            folder_clocks.insert(*fid, fc);
        }
        Ok(Self {
            db_path: path.to_path_buf(),
            conn,
            dek,
            subkeys,
            hybrid_seed,
            public_key,
            unlocked_via_slot_id: slot_id,
            unlocked_slot_requires_keyfile,
            runtime_index: RefCell::new(runtime_index),
            index_data_version: Cell::new(Some(data_version)),
            items_verified_version: Cell::new(None),
            blocks_verified_version: Cell::new(Some(data_version)),
            clock: RefCell::new(clock),
            folder_clocks: RefCell::new(folder_clocks),
            last_maintenance_warning: RefCell::new(None),
            defer_wal_checkpoint: Cell::new(false),
            wal_checkpoint_pending: Cell::new(false),
            items_mutation_epoch: Cell::new(0),
        })
    }

    pub fn recovery_seed(&self) -> Result<LockedKey, VaultError> {
        let header = read_header(&self.conn)?;
        let slots = read_slots(&self.conn)?;
        let manifest = verify_slots_manifest(&self.dek, &header, &slots)?;
        let mut seed = Zeroizing::new(manifest.recovery_seed);
        LockedKey::from_mut_array(&mut seed)
    }

    pub fn export_recovery_qr(
        &self,
        current_slot_verification: UnlockFactors<'_>,
    ) -> Result<RecoveryQrBundle, VaultError> {
        let recovery_seed = self.recovery_seed()?;
        self.reverify_current_slot(current_slot_verification)?;
        seal_recovery_seed(&recovery_seed)
    }

    /// Prepares a two-phase `CYQ1` Recovery Kit rotation purely in memory without modifying SQLite.
    ///
    /// Callers write and fsync the returned `capsule`, `checkpoint`, and quantized decoy chaff
    /// into `<data_dir>/<new_channel_id_hex>/` while leaving `<old_channel_id_hex>/` untouched,
    /// then call [`Self::commit_recovery_kit_rotation`].
    pub fn prepare_recovery_kit_rotation(
        &mut self,
        current_slot_verification: UnlockFactors<'_>,
        profile: crate::sync::BootstrapKdfProfile,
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
        let pending = state
            .pending_capsule
            .as_ref()
            .ok_or(VaultError::AuthenticationFailed)?;
        let capsule = crate::sync::CloudSyncFrame {
            id: pending.object_id,
            bytes: pending.bytes.clone(),
        };
        let (records, files, blobs, record_hlcs) = self.collect_export_records_for_channel(
            &state.channel,
            None,
            true,
            Some(&std::collections::BTreeSet::new()),
        )?;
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
        let frames = crate::sync::seal_checkpoint(&state.channel, &payload)?;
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
            channel_secrets,
            recovery_seed,
            staged_sync_state: state,
        })
    }

    /// Atomically commits a published [`PreparedRecoveryKitRotation`] into `SlotsManifest` once the
    /// new blind-pool channel is complete and fsynced on disk.
    pub fn commit_recovery_kit_rotation(
        &mut self,
        mut prepared: PreparedRecoveryKitRotation,
        published_new_chaff_ids: &[[u8; 16]],
    ) -> Result<RecoveryQrBundle, VaultError> {
        prepared.staged_sync_state.pending_capsule = None;
        if !published_new_chaff_ids.is_empty() {
            let entry = prepared
                .staged_sync_state
                .local_chaff_ids
                .entry(prepared.new_channel_id_hex.clone())
                .or_default();
            for id in published_new_chaff_ids {
                if !prepared.staged_sync_state.applied_op_ids.contains(id) {
                    prepared.staged_sync_state.ignored_object_ids.insert(*id);
                }
                if entry.len() < 512 {
                    entry.insert(*id);
                }
            }
        }
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let header = read_header(&transaction)?;
        let slots = read_slots(&transaction)?;
        let mut manifest = verify_slots_manifest(&self.dek, &header, &slots)?;
        if manifest.sync_state.channel.blind_channel_id_hex()? != prepared.old_channel_id_hex {
            return Err(VaultError::Crypto(
                "sync channel changed concurrently during recovery kit rotation",
            ));
        }
        manifest.recovery_seed = *prepared.recovery_seed.expose();
        *manifest.sync_state = prepared.staged_sync_state;
        refresh_slots_manifest(
            &transaction,
            &self.dek,
            &header.identity_commitment(),
            &manifest,
        )?;
        commit_tx(transaction, &self.db_path)?;
        self.checkpoint_post_commit();
        self.flush_deferred_wal_checkpoint();
        Ok(prepared.recovery_qr)
    }

    /// Returns any committed recovery-kit rotation awaiting acknowledgment and old-channel purge,
    /// allowing recovery of the new `CYQ1` kit after an interrupted IPC response or crash.
    pub fn pending_recovery_rotation(
        &self,
    ) -> Result<Option<(crate::sync::PendingRecoveryRotation, RecoveryQrBundle)>, VaultError> {
        let header = read_header(&self.conn)?;
        let slots = read_slots(&self.conn)?;
        let manifest = verify_slots_manifest(&self.dek, &header, &slots)?;
        let Some(pending) = manifest.sync_state.pending_recovery_rotation.clone() else {
            return Ok(None);
        };
        let mut seed = Zeroizing::new(manifest.recovery_seed);
        let locked_seed = LockedKey::from_mut_array(&mut seed)?;
        let qr = seal_recovery_seed(&locked_seed)?;
        Ok(Some((pending, qr)))
    }

    /// Marks a committed recovery-kit rotation as acknowledged by the client so background sync
    /// can retry purging `<previous_channel_id>/` if immediate directory removal failed, without
    /// clearing `pending_recovery_rotation` until `purge_channel` actually succeeds.
    pub fn acknowledge_pending_recovery_rotation(
        &mut self,
    ) -> Result<Option<crate::sync::PendingRecoveryRotation>, VaultError> {
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let header = read_header(&transaction)?;
        let slots = read_slots(&transaction)?;
        let mut manifest = verify_slots_manifest(&self.dek, &header, &slots)?;
        let Some(mut pending) = manifest.sync_state.pending_recovery_rotation.clone() else {
            return Ok(None);
        };
        if !pending.acknowledged {
            pending.acknowledged = true;
            manifest.sync_state.pending_recovery_rotation = Some(pending.clone());
            refresh_slots_manifest(
                &transaction,
                &self.dek,
                &header.identity_commitment(),
                &manifest,
            )?;
            commit_tx(transaction, &self.db_path)?;
            self.checkpoint_post_commit();
        }
        Ok(Some(pending))
    }

    /// Finalizes a two-phase recovery-kit rotation after the user acknowledges the new `CYQ1` kit
    /// and the superseded channel directory has been purged.
    pub fn clear_pending_recovery_rotation(
        &mut self,
        purged_old_channel_hex: Option<&str>,
    ) -> Result<(), VaultError> {
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let header = read_header(&transaction)?;
        let slots = read_slots(&transaction)?;
        let mut manifest = verify_slots_manifest(&self.dek, &header, &slots)?;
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
            if manifest
                .sync_state
                .local_chaff_ids
                .remove(&pending.previous_channel_id)
                .is_some()
            {
                // cleaned up old channel chaff records
            }
            changed = true;
        }
        if !changed {
            return Ok(());
        }
        refresh_slots_manifest(
            &transaction,
            &self.dek,
            &header.identity_commitment(),
            &manifest,
        )?;
        commit_tx(transaction, &self.db_path)?;
        self.checkpoint_post_commit();
        Ok(())
    }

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

    pub fn update_item(&mut self, id: &Uuid, record: &VaultRecord) -> Result<u64, VaultError> {
        if record.kind != RecordKind::Real {
            return Err(VaultError::Serialization);
        }
        record.validate_real_payload()?;
        self.validate_folder_id(record.folder_id)?;
        self.validate_personal_folder_id(record.personal_folder_id)?;
        self.ensure_blocks_verified_if_needed()?;
        let tick = self.next_hlc_tick_scoped(record.folder_id)?;
        self.invalidate_verified_versions();
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let keys = VaultKeyRing::new(&self.dek, &self.subkeys);
        let (header, slots, mut manifest, mut next_index) =
            load_transaction_state(&transaction, &self.dek)?;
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
        let mut updated = record.clone();
        updated.password_history = normalize_password_history(history);
        updated.history_cleared_hlc = history_cleared_hlc;
        updated.revision = next_revision;
        updated.hlc = tick.max(existing.max_hlc());
        updated.updated_at_unix = updated.updated_at_unix.max(existing.updated_at_unix);
        updated.clocks = clocks.into_normalized_option_for_record(&updated, updated.hlc);
        let mut attachments = if existing.folder_id != updated.folder_id {
            let attachment_ids = next_index
                .file_parents
                .iter()
                .filter(|(_, parent)| **parent == Some(*id))
                .map(|(attachment_id, _)| *attachment_id)
                .collect::<Vec<_>>();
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
        let mut dirty_ids = Vec::with_capacity(1 + attachments.len());
        dirty_ids.push(*id);
        for (attachment_id, old_attachment, attachment) in attachments {
            write_record_row(&transaction, keys, &attachment_id, &attachment, true)?;
            next_index.apply_record_transition(
                attachment_id,
                Some(&old_attachment),
                Some(&attachment),
            )?;
            dirty_ids.push(attachment_id);
        }
        let rotated = existing.password != updated.password
            || existing.totp != updated.totp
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
        commit_transaction_manifest(
            &transaction,
            &self.dek,
            (&header, &slots),
            &mut manifest,
            &next_index,
            (&dirty_ids, rotated_slice),
        )?;
        commit_tx(transaction, &self.db_path)?;
        self.finish_local_mutation(next_index)?;
        if rotated {
            self.flush_deferred_wal_checkpoint();
        }
        Ok(next_revision)
    }

    pub fn clear_password_history(&mut self, id: &Uuid) -> Result<u64, VaultError> {
        let mut updated = self.get_item(id)?;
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

    /// Projects a single item's non-secret [`ItemSummary`] in `O(1)` via a primary-key SQLite point
    /// read plus `runtime_index` folder/attachment metadata without decrypting the rest of the vault.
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
                .file_parents
                .iter()
                .filter_map(|(file_id, parent_id)| (*parent_id == Some(*id)).then_some(*file_id))
                .collect();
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

    pub fn generate_totp(&self, id: &Uuid) -> Result<crate::totp::TotpSnapshot, VaultError> {
        let record = self.get_item(id)?;
        let config = crate::totp::TotpConfig::parse(record.totp.as_deref().ok_or(
            VaultError::Crypto("item has no TOTP authenticator configured"),
        )?)?;
        config.generate_now()
    }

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

    pub fn list_summaries(&self) -> Result<Vec<ItemSummary>, VaultError> {
        let current = sqlite_data_version(&self.conn)?;
        if self.index_data_version.get() != Some(current) {
            let header = read_header(&self.conn)?;
            let slots = read_slots(&self.conn)?;
            let manifest = verify_slots_manifest(&self.dek, &header, &slots)?;
            let loaded = InMemoryRuntimeIndex::from_persisted(&manifest.runtime_index)?;
            self.observe_index_hlc_floors(&loaded);
            *self.runtime_index.borrow_mut() = loaded;
            self.index_data_version.set(Some(current));
        }
        let need_blocks = self.blocks_verified_version.get() != Some(current);
        let scanned = scan_metadata(&self.conn, self.key_ring(), None, None, need_blocks)?;
        verify_scan_matches_index(&scanned, &self.runtime_index.borrow())?;
        self.items_verified_version.set(Some(current));
        if need_blocks {
            self.blocks_verified_version.set(Some(current));
        }
        Ok(scanned.real)
    }

    /// Returns the total count of `RecordKind::Real` items (active + trashed) in `O(1)`.
    pub fn item_count(&self) -> Result<usize, VaultError> {
        self.ensure_pool_verified()?;
        Ok(self.runtime_index.borrow().total_real_items as usize)
    }

    /// Returns the total count of `RecordKind::File` items (active + trashed) in `O(1)`.
    pub fn file_count(&self) -> Result<usize, VaultError> {
        self.ensure_pool_verified()?;
        Ok(self.runtime_index.borrow().file_parents.len())
    }

    /// Returns `true` in `O(1)` when at least one shared folder exists in this vault.
    pub fn has_shared_folders(&self) -> Result<bool, VaultError> {
        self.ensure_pool_verified()?;
        Ok(!self.runtime_index.borrow().shared_folder_ids.is_empty())
    }

    /// Projects `DaemonRequest::Status` item counts, sync posture, and security state in `O(1)`
    /// from `DEK`-encrypted [`SlotsManifest`] without decrypting `vault_items`.
    pub fn status_posture(&self) -> Result<VaultStatusPosture, VaultError> {
        self.ensure_pool_verified()?;
        let header = read_header(&self.conn)?;
        let slots = read_slots(&self.conn)?;
        let manifest = verify_slots_manifest(&self.dek, &header, &slots)?;
        let index = InMemoryRuntimeIndex::from_persisted(&manifest.runtime_index)?;
        let mut upgrade = manifest.sync_state.required_upgrade_object_bytes;
        for folder_id in &index.shared_folder_ids {
            if let Err(VaultError::UpdateRequired {
                required_object_bytes,
            }) = self.shared_folder_object_bytes(folder_id)
            {
                upgrade = Some(upgrade.map_or(required_object_bytes, |prev| {
                    prev.max(required_object_bytes)
                }));
            }
        }
        Ok(VaultStatusPosture {
            total_real_items: index.total_real_items as usize,
            active_real_items: index.active_real_items as usize,
            total_files: index.file_parents.len(),
            sync_capsule_rekey_pending: manifest.sync_state.pending_capsule.is_some(),
            pending_recovery_rotation: manifest.sync_state.pending_recovery_rotation.is_some(),
            required_upgrade_bytes: upgrade,
            security_state: manifest.security_state.clone(),
        })
    }

    pub fn audit_lookout(
        &self,
        now_unix: i64,
    ) -> Result<crate::lookout::LookoutReport, VaultError> {
        use crate::lookout::{LookoutIssue, LookoutItem, LookoutReport};

        self.ensure_pool_verified()?;
        let (expected_non_chaff, expected_chaff) = {
            let index = self.runtime_index.borrow();
            (index.non_chaff_rows as usize, index.chaff_entries.len())
        };
        let mut reused = std::collections::BTreeMap::<[u8; 32], Vec<Uuid>>::new();
        let mut metadata = std::collections::BTreeMap::<Uuid, (Zeroizing<String>, ItemType)>::new();
        let mut report = LookoutReport::default();
        let mut seen_ids = std::collections::BTreeSet::new();
        let mut chaff_count = 0usize;
        let mut non_chaff_count = 0usize;
        let mut statement = self
            .conn
            .prepare("SELECT id, nonce, ciphertext FROM vault_items ORDER BY id")?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, Vec<u8>>(2)?,
            ))
        })?;
        for row in rows {
            let (raw_id, nonce, ciphertext) = row?;
            let item_id = parse_record_row_id(&raw_id)?;
            if !seen_ids.insert(item_id) {
                return Err(VaultError::AuthenticationFailed);
            }
            let mut record = decrypt_record(
                &self.subkeys.record_key,
                &item_id,
                &XChaChaEnvelope {
                    nonce: bytes_to_array(&nonce)?,
                    ciphertext,
                },
            )?;
            if record.kind == RecordKind::Chaff {
                chaff_count += 1;
                record.zeroize();
                continue;
            }
            if let Err(error) = validate_wire_record(&item_id, &record) {
                record.zeroize();
                return Err(error);
            }
            non_chaff_count += 1;
            if record.kind != RecordKind::Real || record.trashed_at_unix.is_some() {
                record.zeroize();
                continue;
            }
            metadata.insert(
                item_id,
                (Zeroizing::new(record.title.clone()), record.item_type),
            );
            if matches!(record.item_type, ItemType::Login | ItemType::ApiCredential)
                && !record.password.is_empty()
            {
                let tag = blake3_keyed_tag(
                    &self.subkeys.watchtower_hmac_key,
                    &[b"reuse\0", record.password.as_bytes()],
                );
                reused.entry(tag).or_default().push(item_id);
            }
            let character_count = record.password.chars().count();
            if (record.item_type == ItemType::Login && record.password.is_empty())
                || (matches!(record.item_type, ItemType::Login | ItemType::ApiCredential)
                    && !record.password.is_empty()
                    && (character_count < 12 || password_entropy_bits(&record.password) < 50.0))
            {
                record_lookout_issue(&mut report, item_id, &record, LookoutIssue::WeakPassword);
            }
            if record.item_type == ItemType::Login && record.url.is_some() && record.totp.is_none()
            {
                record_lookout_issue(
                    &mut report,
                    item_id,
                    &record,
                    LookoutIssue::MissingTwoFactor,
                );
            }
            match &record.details {
                Some(crate::envelope::ItemDetails::PaymentCard(card)) => {
                    if let (Some(month), Some(year)) = (card.expiry_month, card.expiry_year) {
                        let (current_year, current_month) = unix_year_month(now_unix)?;
                        let card_month = i64::from(year)
                            .saturating_mul(12)
                            .saturating_add(i64::from(month).saturating_sub(1));
                        let current_month = i64::from(current_year)
                            .saturating_mul(12)
                            .saturating_add(i64::from(current_month).saturating_sub(1));
                        if card_month < current_month {
                            record_lookout_issue(
                                &mut report,
                                item_id,
                                &record,
                                LookoutIssue::Expired,
                            );
                        } else if card_month <= current_month.saturating_add(2) {
                            record_lookout_issue(
                                &mut report,
                                item_id,
                                &record,
                                LookoutIssue::ExpiringSoon,
                            );
                        }
                    }
                }
                Some(crate::envelope::ItemDetails::ApiCredential(api)) => {
                    if let Some(expires) = api.expires_at_unix {
                        if expires <= now_unix {
                            record_lookout_issue(
                                &mut report,
                                item_id,
                                &record,
                                LookoutIssue::Expired,
                            );
                        } else if expires <= now_unix.saturating_add(30 * 86_400) {
                            record_lookout_issue(
                                &mut report,
                                item_id,
                                &record,
                                LookoutIssue::ExpiringSoon,
                            );
                        }
                    }
                }
                _ => {}
            }
            record.zeroize();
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
                    if let Some(item) = report.items.iter_mut().find(|item| item.item_id == item_id)
                    {
                        item.issues.push(LookoutIssue::ReusedPassword);
                    } else {
                        let (title, item_type) = metadata
                            .get(&item_id)
                            .map(|(t, kind)| (t.as_str().to_owned(), *kind))
                            .unwrap_or_default();
                        report.items.push(LookoutItem {
                            item_id,
                            title,
                            item_type,
                            issues: vec![LookoutIssue::ReusedPassword],
                        });
                    }
                }
            }
            tag.zeroize();
        }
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
    pub fn run_full_lookout_scan(
        &mut self,
        now_unix: i64,
    ) -> Result<crate::lookout::LookoutReport, VaultError> {
        let report = self.audit_lookout(now_unix)?;
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        update_security_state(&transaction, &self.dek, |state| {
            state.last_lookout_at_unix = Some(now_unix);
            state.last_lookout_health_score = Some(report.health_score);
            state.last_lookout_issue_count = Some(report.items.len());
            state.lookout_nudge_snoozed_until_unix = None;
        })?;
        commit_tx(transaction, &self.db_path)?;
        self.checkpoint_post_commit();
        Ok(report)
    }

    /// Reads the `DEK`-encrypted [`crate::lookout::VaultSecurityState`] from `SlotsManifest`.
    pub fn security_state(&self) -> Result<crate::lookout::VaultSecurityState, VaultError> {
        let header = read_header(&self.conn)?;
        let slots = read_slots(&self.conn)?;
        let manifest = verify_slots_manifest(&self.dek, &header, &slots)?;
        Ok(manifest.security_state.clone())
    }

    /// Snoozes the 6-month Lookout checkup nudge for `30` days (`LOOKOUT_SNOOZE_INTERVAL_SECS`).
    pub fn snooze_lookout_nudge(&mut self, now_unix: i64) -> Result<i64, VaultError> {
        let until = now_unix.saturating_add(crate::lookout::LOOKOUT_SNOOZE_INTERVAL_SECS);
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        update_security_state(&transaction, &self.dek, |state| {
            state.lookout_nudge_snoozed_until_unix = Some(until);
        })?;
        commit_tx(transaction, &self.db_path)?;
        self.checkpoint_post_commit();
        Ok(until)
    }

    /// Stamps `last_master_password_auth_unix` inside `DEK`-encrypted `SlotsManifest` after human
    /// `Master Password + 512-bit .key` verification succeeds, returning the next `due_at_unix`.
    pub fn record_master_password_verified(&mut self, now_unix: i64) -> Result<i64, VaultError> {
        let mut due_at = now_unix;
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        update_security_state(&transaction, &self.dek, |state| {
            state.last_master_password_auth_unix = Some(now_unix);
            due_at = state.master_password_due_at_unix();
        })?;
        commit_tx(transaction, &self.db_path)?;
        self.checkpoint_post_commit();
        Ok(due_at)
    }

    /// Updates the periodic Master Password cadence (`7` days or `30` days) inside `SlotsManifest`,
    /// returning the updated `due_at_unix`.
    pub fn set_master_password_cadence(&mut self, cadence_secs: u64) -> Result<i64, VaultError> {
        let validated = crate::lookout::validate_master_password_cadence_secs(cadence_secs)?;
        let mut due_at = 0i64;
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        update_security_state(&transaction, &self.dek, |state| {
            state.master_password_cadence_secs = validated;
            due_at = state.master_password_due_at_unix();
        })?;
        commit_tx(transaction, &self.db_path)?;
        self.checkpoint_post_commit();
        Ok(due_at)
    }

    /// Decrypts the singleton [`IntegrationSettingsRecord`] transiently without retaining raw API
    /// keys in `Vault` memory. Returns [`IntegrationSettingsRecord::default()`] when unconfigured.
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
            hlc,
            clocks: None,
            shared_folder: None,
            file: None,
            integration_settings: Some(settings),
        };
        if is_update {
            self.update_covered(&INTEGRATION_SETTINGS_RECORD_ID, &record)?;
        } else {
            self.insert_covered(INTEGRATION_SETTINGS_RECORD_ID, &record)?;
        }
        Ok(revision)
    }

    /// Computes a non-reversible `coyote.v2.watchtower-hmac` 256-bit keyed `BLAKE3` tag over
    /// `(item_id, domain_byte, value)` for caching Lookout breach scan results without persisting
    /// plaintext or raw SHA-1 hashes.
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
    pub fn collect_breach_audit_candidates(
        &self,
    ) -> Result<Vec<crate::lookout::BreachAuditCandidate>, VaultError> {
        use sha1::Sha1;

        self.ensure_pool_verified()?;
        let (expected_non_chaff, expected_chaff) = {
            let index = self.runtime_index.borrow();
            (index.non_chaff_rows as usize, index.chaff_entries.len())
        };
        let mut candidates = Vec::new();
        let mut seen_ids = std::collections::BTreeSet::new();
        let mut chaff_count = 0usize;
        let mut non_chaff_count = 0usize;
        let mut statement = self
            .conn
            .prepare("SELECT id, nonce, ciphertext FROM vault_items ORDER BY id")?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, Vec<u8>>(2)?,
            ))
        })?;
        for row in rows {
            let (raw_id, nonce, ciphertext) = row?;
            let item_id = parse_record_row_id(&raw_id)?;
            if !seen_ids.insert(item_id) {
                return Err(VaultError::AuthenticationFailed);
            }
            let mut record = decrypt_record(
                &self.subkeys.record_key,
                &item_id,
                &XChaChaEnvelope {
                    nonce: bytes_to_array(&nonce)?,
                    ciphertext,
                },
            )?;
            if record.kind == RecordKind::Chaff {
                chaff_count += 1;
                record.zeroize();
                continue;
            }
            if let Err(error) = validate_wire_record(&item_id, &record) {
                record.zeroize();
                return Err(error);
            }
            non_chaff_count += 1;
            if record.kind != RecordKind::Real || record.trashed_at_unix.is_some() {
                record.zeroize();
                continue;
            }
            let password_updated_at_unix = record
                .clocks
                .as_ref()
                .and_then(|clocks| {
                    (clocks.password.wall_ms > 0)
                        .then(|| i64::try_from(clocks.password.wall_ms / 1000).ok())
                        .flatten()
                })
                .unwrap_or(record.updated_at_unix);
            let (password_sha1, password_hmac_tag) =
                if matches!(record.item_type, ItemType::Login | ItemType::ApiCredential)
                    && !record.password.is_empty()
                {
                    let mut sha1_out = Zeroizing::new([0u8; 20]);
                    sha1_out.copy_from_slice(Sha1::digest(record.password.as_bytes()).as_slice());
                    let tag = self.breach_value_hmac_tag(&item_id, b'P', &record.password)?;
                    (Some(sha1_out), Some(tag))
                } else {
                    (None, None)
                };
            let raw_email = if !record.username.is_empty()
                && looks_like_email_addr(&record.username)
            {
                Some(Zeroizing::new(record.username.trim().to_ascii_lowercase()))
            } else if let Some(crate::envelope::ItemDetails::Identity(identity)) = &record.details
                && let Some(addr) = identity.email.as_deref()
                && looks_like_email_addr(addr)
            {
                Some(Zeroizing::new(addr.trim().to_ascii_lowercase()))
            } else {
                None
            };
            let email_hmac_tag = match &raw_email {
                Some(addr) => Some(self.breach_value_hmac_tag(&item_id, b'E', addr.as_str())?),
                None => None,
            };
            candidates.push(crate::lookout::BreachAuditCandidate {
                item_id,
                title: record.title.clone(),
                item_type: record.item_type,
                password_updated_at_unix,
                url: record.url.clone(),
                email: raw_email,
                password_sha1,
                password_hmac_tag,
                email_hmac_tag,
            });
            record.zeroize();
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

    /// Atomically persists updated non-secret breach audit cache entries in `SlotsManifest`.
    pub fn persist_breach_audit_cache(
        &mut self,
        checked_at_unix: i64,
        mut entries: Vec<crate::lookout::PersistedBreachEntry>,
    ) -> Result<(), VaultError> {
        if entries.len() > crate::lookout::MAX_CACHED_BREACH_ENTRIES {
            entries.truncate(crate::lookout::MAX_CACHED_BREACH_ENTRIES);
        }
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        update_security_state(&transaction, &self.dek, |state| {
            state.last_breach_audit_at_unix = Some(checked_at_unix);
            state.breach_cache = entries;
        })?;
        commit_tx(transaction, &self.db_path)?;
        self.checkpoint_post_commit();
        Ok(())
    }

    /// Records the completion timestamp of an authorized full-vault export inside `SlotsManifest`.
    pub fn record_vault_export(&mut self, now_unix: i64) -> Result<(), VaultError> {
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        update_security_state(&transaction, &self.dek, |state| {
            state.last_export_at_unix = Some(now_unix);
        })?;
        commit_tx(transaction, &self.db_path)?;
        self.checkpoint_post_commit();
        Ok(())
    }

    /// Persists an anti-harvesting incident (`DEK`-encrypted inside `SlotsManifest`, bounded to the
    /// most recent [`crate::lookout::MAX_RECORDED_HARVEST_INCIDENTS`] incidents) and checkpoints WAL.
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
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        update_security_state(&transaction, &self.dek, |state| {
            state.harvest_incidents.push(incident);
            if state.harvest_incidents.len() > crate::lookout::MAX_RECORDED_HARVEST_INCIDENTS {
                let excess =
                    state.harvest_incidents.len() - crate::lookout::MAX_RECORDED_HARVEST_INCIDENTS;
                state.harvest_incidents.drain(..excess);
            }
        })?;
        commit_tx(transaction, &self.db_path)?;
        self.checkpoint_post_commit();
        Ok(())
    }

    /// Marks an anti-harvesting incident acknowledged so it no longer surfaces on the homepage.
    pub fn acknowledge_harvest_incident(
        &mut self,
        incident_id: &Uuid,
        now_unix: i64,
    ) -> Result<(), VaultError> {
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut matched = false;
        update_security_state(&transaction, &self.dek, |state| {
            for incident in &mut state.harvest_incidents {
                if &incident.incident_id == incident_id {
                    incident.acknowledged_at_unix = Some(now_unix);
                    matched = true;
                }
            }
        })?;
        if !matched {
            return Err(VaultError::Crypto("security incident not found"));
        }
        commit_tx(transaction, &self.db_path)?;
        self.checkpoint_post_commit();
        Ok(())
    }

    pub fn trash_item(&mut self, id: &Uuid) -> Result<u64, VaultError> {
        self.change_trash_state(id, RecordKind::Real, true, true)
    }

    pub fn restore_item(&mut self, id: &Uuid) -> Result<u64, VaultError> {
        self.change_trash_state(id, RecordKind::Real, true, false)
    }

    pub fn trash_file(&mut self, file_id: &Uuid) -> Result<u64, VaultError> {
        self.change_trash_state(file_id, RecordKind::File, false, true)
    }

    pub fn restore_file(&mut self, file_id: &Uuid) -> Result<u64, VaultError> {
        self.change_trash_state(file_id, RecordKind::File, false, false)
    }

    fn change_trash_state(
        &mut self,
        id: &Uuid,
        expected_kind: RecordKind,
        cascade: bool,
        trashed: bool,
    ) -> Result<u64, VaultError> {
        self.ensure_blocks_verified_if_needed()?;
        self.invalidate_verified_versions();
        let keys = VaultKeyRing::new(&self.dek, &self.subkeys);
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (header, slots, mut manifest, mut next_index) =
            load_transaction_state(&transaction, &self.dek)?;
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
        if cascade {
            let attachment_ids = next_index
                .file_parents
                .iter()
                .filter(|(_, parent)| **parent == Some(*id))
                .map(|(file_id, _)| *file_id)
                .collect::<Vec<_>>();
            for attachment_id in attachment_ids {
                let attachment = read_record_row(&transaction, keys.record(), &attachment_id)?;
                if attachment.kind != RecordKind::File {
                    return Err(VaultError::AuthenticationFailed);
                }
                if attachment.trashed_at_unix.is_some() != trashed {
                    affected.push((attachment_id, attachment));
                }
            }
        }
        if affected.is_empty() {
            let rev = existing.revision;
            drop(transaction);
            let dv = sqlite_data_version(&self.conn)?;
            *self.clock.borrow_mut() = personal_clock;
            *self.folder_clocks.borrow_mut() = folder_clocks;
            *self.runtime_index.borrow_mut() = next_index;
            self.index_data_version.set(Some(dv));
            self.items_verified_version.set(Some(dv));
            self.blocks_verified_version.set(Some(dv));
            return Ok(rev);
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
            dirty_ids.push(record_id);
        }
        churn_existing_chaff(
            &transaction,
            keys,
            &mut next_index.chaff_entries,
            existing_chaff_count,
            1,
        )?;
        commit_transaction_manifest(
            &transaction,
            &self.dek,
            (&header, &slots),
            &mut manifest,
            &next_index,
            (&dirty_ids, &[]),
        )?;
        commit_tx(transaction, &self.db_path)?;
        *self.clock.borrow_mut() = personal_clock;
        *self.folder_clocks.borrow_mut() = folder_clocks;
        self.finish_local_mutation(next_index)?;
        Ok(target_revision)
    }

    pub fn empty_trash(&mut self) -> Result<usize, VaultError> {
        self.ensure_blocks_verified_if_needed()?;
        self.invalidate_verified_versions();
        let keys = VaultKeyRing::new(&self.dek, &self.subkeys);
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (header, slots, mut manifest, mut next_index) =
            load_transaction_state(&transaction, &self.dek)?;
        let mut personal_clock = self.clock.borrow().clone();
        let mut folder_clocks = self.folder_clocks.borrow().clone();
        observe_clocks_from_index(&mut personal_clock, &mut folder_clocks, &next_index);
        let scanned = scan_items_filtered_inner(&transaction, keys, false)?;
        let records = scanned
            .records
            .into_iter()
            .filter(|(_, record)| {
                matches!(record.kind, RecordKind::Real | RecordKind::File)
                    && record.trashed_at_unix.is_some()
            })
            .collect::<Vec<_>>();
        if records.is_empty() {
            drop(transaction);
            let dv = sqlite_data_version(&self.conn)?;
            *self.clock.borrow_mut() = personal_clock;
            *self.folder_clocks.borrow_mut() = folder_clocks;
            *self.runtime_index.borrow_mut() = next_index;
            self.index_data_version.set(Some(dv));
            self.items_verified_version.set(Some(dv));
            self.blocks_verified_version.set(Some(dv));
            return Ok(0);
        }
        let purged = records.len();
        let now = current_unix_time()?;
        let block_snapshot = records
            .iter()
            .any(|(_, record)| record.kind == RecordKind::File)
            .then(|| current_block_chaff(&transaction, &self.dek))
            .transpose()?;
        remove_random_chaff(&transaction, &mut next_index.chaff_entries, 2)?;
        let existing_chaff_count = next_index.chaff_entries.len();
        insert_fresh_chaff(&transaction, keys, &mut next_index.chaff_entries, 2)?;
        let mut dirty_ids = Vec::with_capacity(records.len());
        for (id, record) in records {
            let tick = next_hlc_tick_from_clocks(
                &mut personal_clock,
                &mut folder_clocks,
                record.folder_id,
            )?;
            if record.kind == RecordKind::File {
                manifest.sync_state.file_cas_blobs.remove(&id);
            }
            if let Some(storage) = record
                .file
                .as_ref()
                .and_then(|meta| meta.local_storage.as_ref())
            {
                for block_id in decode_file_block_ids(&storage.block_ids_base64)? {
                    delete_block_row(&transaction, &block_id)?;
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
            dirty_ids.push(id);
        }
        churn_existing_chaff(
            &transaction,
            keys,
            &mut next_index.chaff_entries,
            existing_chaff_count,
            1,
        )?;
        if let Some((block_header, pool_chaff, previous_block_total)) = block_snapshot {
            adjust_block_pool(
                &transaction,
                keys,
                &block_header,
                pool_chaff,
                previous_block_total,
                true,
            )?;
        }
        commit_transaction_manifest(
            &transaction,
            &self.dek,
            (&header, &slots),
            &mut manifest,
            &next_index,
            (&dirty_ids, &dirty_ids),
        )?;
        commit_tx(transaction, &self.db_path)?;
        *self.clock.borrow_mut() = personal_clock;
        *self.folder_clocks.borrow_mut() = folder_clocks;
        self.finish_local_mutation(next_index)?;
        self.flush_deferred_wal_checkpoint();
        Ok(purged)
    }

    pub fn delete_item(&mut self, id: &Uuid) -> Result<(), VaultError> {
        self.ensure_blocks_verified_if_needed()?;
        self.invalidate_verified_versions();
        let keys = VaultKeyRing::new(&self.dek, &self.subkeys);
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (header, slots, mut manifest, mut next_index) =
            load_transaction_state(&transaction, &self.dek)?;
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
            .file_parents
            .iter()
            .filter(|(_, parent)| **parent == Some(*id))
            .map(|(attachment_id, _)| *attachment_id)
            .collect::<Vec<_>>();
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
        let block_snapshot = if has_attachments {
            Some(current_block_chaff(&transaction, &self.dek)?)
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
            manifest.sync_state.file_cas_blobs.remove(&attachment_id);
            dirty_ids.push(attachment_id);
            for block_id in previous_ids {
                delete_block_row(&transaction, &block_id)?;
            }
        }
        if has_attachments {
            let (block_header, pool_chaff, previous_block_total) =
                block_snapshot.ok_or(VaultError::AuthenticationFailed)?;
            adjust_block_pool(
                &transaction,
                keys,
                &block_header,
                pool_chaff,
                previous_block_total,
                true,
            )?;
        }
        commit_transaction_manifest(
            &transaction,
            &self.dek,
            (&header, &slots),
            &mut manifest,
            &next_index,
            (&dirty_ids, &dirty_ids),
        )?;
        commit_tx(transaction, &self.db_path)?;
        *self.clock.borrow_mut() = personal_clock;
        *self.folder_clocks.borrow_mut() = folder_clocks;
        self.finish_local_mutation(next_index)?;
        self.flush_deferred_wal_checkpoint();
        Ok(())
    }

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
        self.invalidate_verified_versions();
        let keys = VaultKeyRing::new(&self.dek, &self.subkeys);
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (header, slots, mut manifest, mut next_index) =
            load_transaction_state(&transaction, &self.dek)?;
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
            ids.push(id);
        }
        adjust_chaff_count(
            &transaction,
            keys,
            &mut next_index.chaff_entries,
            target_chaff,
        )?;
        commit_transaction_manifest(
            &transaction,
            &self.dek,
            (&header, &slots),
            &mut manifest,
            &next_index,
            (&ids, &[]),
        )?;
        commit_tx(transaction, &self.db_path)?;
        self.finish_local_mutation(next_index)?;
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
        commit_tx(transaction, &self.db_path)?;
        self.checkpoint_post_commit();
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
        commit_tx(transaction, &self.db_path)?;
        self.checkpoint_post_commit();
        self.flush_deferred_wal_checkpoint();
        Ok(())
    }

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
        if slot_id == self.unlocked_via_slot_id {
            self.unlocked_slot_requires_keyfile = new_requires_keyfile;
        }
        self.checkpoint_post_commit();
        self.flush_deferred_wal_checkpoint();
        Ok(CredentialRotation { slot_id })
    }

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

    fn observe_index_hlc_floors(&self, index: &InMemoryRuntimeIndex) {
        observe_clocks_from_index(
            &mut self.clock.borrow_mut(),
            &mut self.folder_clocks.borrow_mut(),
            index,
        );
    }

    fn invalidate_verified_versions(&self) {
        self.items_mutation_epoch
            .set(self.items_mutation_epoch.get().saturating_add(1));
        self.items_verified_version.set(None);
        self.blocks_verified_version.set(None);
        self.index_data_version.set(None);
    }

    fn ensure_blocks_verified_if_needed(&self) -> Result<(), VaultError> {
        let current = sqlite_data_version(&self.conn)?;
        if self.blocks_verified_version.get() != Some(current) {
            let header = read_header(&self.conn)?;
            verify_blocks_manifest(&self.conn, &self.dek, &header)?;
            self.blocks_verified_version.set(Some(current));
        }
        Ok(())
    }

    pub(super) fn ensure_pool_verified(&self) -> Result<(), VaultError> {
        let current = sqlite_data_version(&self.conn)?;
        if self.index_data_version.get() != Some(current) {
            let header = read_header(&self.conn)?;
            let slots = read_slots(&self.conn)?;
            let manifest = verify_slots_manifest(&self.dek, &header, &slots)?;
            let loaded = InMemoryRuntimeIndex::from_persisted(&manifest.runtime_index)?;
            self.observe_index_hlc_floors(&loaded);
            *self.runtime_index.borrow_mut() = loaded;
            self.index_data_version.set(Some(current));
        }
        if self.items_verified_version.get() != Some(current) {
            verify_item_pool_counts(&self.conn, &self.runtime_index.borrow())?;
            self.items_verified_version.set(Some(current));
        }
        if self.blocks_verified_version.get() != Some(current) {
            let header = read_header(&self.conn)?;
            verify_blocks_manifest(&self.conn, &self.dek, &header)?;
            self.blocks_verified_version.set(Some(current));
        }
        Ok(())
    }

    fn finish_local_mutation(&self, next_index: InMemoryRuntimeIndex) -> Result<(), VaultError> {
        self.observe_index_hlc_floors(&next_index);
        *self.runtime_index.borrow_mut() = next_index;
        self.checkpoint_post_commit();
        if let Ok(dv) = sqlite_data_version(&self.conn) {
            self.index_data_version.set(Some(dv));
            self.items_verified_version.set(Some(dv));
            self.blocks_verified_version.set(Some(dv));
        }
        Ok(())
    }

    pub fn verify_current_slot(&self, factors: UnlockFactors<'_>) -> Result<Uuid, VaultError> {
        self.reverify_current_slot(factors)
    }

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

    fn reverify_current_slot(&self, factors: UnlockFactors<'_>) -> Result<Uuid, VaultError> {
        self.verify_slot(factors)
    }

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

    fn insert_covered(&mut self, id: Uuid, record: &VaultRecord) -> Result<(), VaultError> {
        self.ensure_blocks_verified_if_needed()?;
        self.invalidate_verified_versions();
        let keys = VaultKeyRing {
            dek: &self.dek,
            subkeys: &self.subkeys,
        };
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (header, slots, mut manifest, mut next_index) =
            load_transaction_state(&transaction, &self.dek)?;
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
        insert_fresh_chaff(&transaction, keys, &mut next_index.chaff_entries, 1)?;
        churn_existing_chaff(
            &transaction,
            keys,
            &mut next_index.chaff_entries,
            existing_chaff_count,
            2,
        )?;
        commit_transaction_manifest(
            &transaction,
            &self.dek,
            (&header, &slots),
            &mut manifest,
            &next_index,
            (&[id], &[]),
        )?;
        commit_tx(transaction, &self.db_path)?;
        self.finish_local_mutation(next_index)
    }

    fn update_covered(&mut self, id: &Uuid, record: &VaultRecord) -> Result<(), VaultError> {
        self.ensure_blocks_verified_if_needed()?;
        self.invalidate_verified_versions();
        let keys = VaultKeyRing {
            dek: &self.dek,
            subkeys: &self.subkeys,
        };
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (header, slots, mut manifest, mut next_index) =
            load_transaction_state(&transaction, &self.dek)?;
        let existing = read_record_row(&transaction, keys.record(), id)?;
        if existing.kind == RecordKind::Chaff {
            return Err(VaultError::AuthenticationFailed);
        }
        remove_random_chaff(&transaction, &mut next_index.chaff_entries, 2)?;
        let existing_chaff_count = next_index.chaff_entries.len();
        insert_fresh_chaff(&transaction, keys, &mut next_index.chaff_entries, 2)?;
        write_record_row(&transaction, keys, id, record, true)?;
        next_index.apply_record_transition(*id, Some(&existing), Some(record))?;
        churn_existing_chaff(
            &transaction,
            keys,
            &mut next_index.chaff_entries,
            existing_chaff_count,
            1,
        )?;
        commit_transaction_manifest(
            &transaction,
            &self.dek,
            (&header, &slots),
            &mut manifest,
            &next_index,
            (&[*id], &[]),
        )?;
        commit_tx(transaction, &self.db_path)?;
        self.finish_local_mutation(next_index)
    }

    fn wire_payload_from_records(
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

    fn merge_records_atomic(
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
        self.invalidate_verified_versions();
        let keys = VaultKeyRing {
            dek: &self.dek,
            subkeys: &self.subkeys,
        };
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (header, slots, mut manifest, mut next_index) =
            load_transaction_state(&transaction, &self.dek)?;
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
        let may_mutate_blocks = incoming.records.iter().any(|(id, record)| {
            record.kind == RecordKind::File
                || (record.kind == RecordKind::Tombstone
                    && next_index.file_parents.contains_key(id))
        });
        let block_snapshot = if may_mutate_blocks {
            Some(current_block_chaff(&transaction, &self.dek)?)
        } else {
            None
        };
        let current_total = next_index.total_rows()? as usize;
        let mut incoming_ids = std::collections::BTreeSet::new();
        let mut incoming_filed_items = Vec::new();
        let mut potential_folder_tombstones = std::collections::BTreeMap::new();
        for (id, remote) in &incoming.records {
            incoming_ids.insert(*id);
            let step = merge_record_row_indexed(
                &transaction,
                keys,
                (&mut next_index, &mut manifest.sync_state),
                (id, remote),
                &decoded_files,
                folder_scope,
            )?;
            blocks_mutated |= step.blocks_mutated;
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
                potential_folder_tombstones.insert(
                    *id,
                    (
                        step.final_record.max_hlc(),
                        step.final_record.updated_at_unix,
                    ),
                );
            }
            match step.outcome {
                MergeOutcome::Inserted => report.inserted += 1,
                MergeOutcome::Merged => report.merged += 1,
                MergeOutcome::Unchanged => report.unchanged += 1,
            }
        }
        let mut post_merge_dirty_ids = Vec::new();
        if folder_scope.is_none() {
            let reconciled_file_ids = reconcile_post_merge_attachments_targeted(
                &transaction,
                keys,
                &mut next_index,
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
        if blocks_mutated {
            let (block_header, pool_chaff, previous_block_total) =
                block_snapshot.ok_or(VaultError::AuthenticationFailed)?;
            adjust_block_pool(
                &transaction,
                keys,
                &block_header,
                pool_chaff,
                previous_block_total,
                true,
            )?;
        }
        commit_transaction_manifest(
            &transaction,
            &self.dek,
            (&header, &slots),
            &mut manifest,
            &next_index,
            (&post_merge_dirty_ids, &[]),
        )?;
        commit_tx(transaction, &self.db_path)?;
        *self.clock.borrow_mut() = candidate_personal_clock;
        *self.folder_clocks.borrow_mut() = candidate_folder_clocks;
        self.finish_local_mutation(next_index)?;
        Ok(report)
    }

    pub fn compact_tombstones(&mut self, max_age_ms: u64) -> Result<usize, VaultError> {
        let now = current_wall_ms()?;
        let mut compacted = 0usize;
        self.ensure_blocks_verified_if_needed()?;
        self.invalidate_verified_versions();
        let keys = VaultKeyRing {
            dek: &self.dek,
            subkeys: &self.subkeys,
        };
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (header, slots, mut manifest, mut next_index) =
            load_transaction_state(&transaction, &self.dek)?;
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
                manifest.sync_state.dirty_record_ids.remove(id);
                manifest.sync_state.file_cas_blobs.remove(id);
                compacted += 1;
            }
        }
        if compacted > 0 {
            insert_fresh_chaff(&transaction, keys, &mut next_index.chaff_entries, compacted)?;
            commit_transaction_manifest(
                &transaction,
                &self.dek,
                (&header, &slots),
                &mut manifest,
                &next_index,
                (&[], &[]),
            )?;
        }
        commit_tx(transaction, &self.db_path)?;
        *self.clock.borrow_mut() = personal_clock;
        *self.folder_clocks.borrow_mut() = folder_clocks;
        self.finish_local_mutation(next_index)?;
        if compacted > 0 {
            self.flush_deferred_wal_checkpoint();
        }
        Ok(compacted)
    }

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
            hlc: tick,
            clocks: None,
            shared_folder: None,
            file: Some(meta),
            integration_settings: None,
        };
        self.ensure_blocks_verified_if_needed()?;
        self.invalidate_verified_versions();
        let keys = VaultKeyRing {
            dek: &self.dek,
            subkeys: &self.subkeys,
        };
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (header, slots, mut manifest, mut next_index) =
            load_transaction_state(&transaction, &self.dek)?;
        let (block_header, pool_chaff, previous_block_total) =
            current_block_chaff(&transaction, &self.dek)?;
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
        for (block_id, envelope) in sealed.block_ids.iter().zip(&sealed.envelopes) {
            insert_block_row(&transaction, block_id, envelope)?;
        }
        insert_fresh_chaff(&transaction, keys, &mut next_index.chaff_entries, 1)?;
        churn_existing_chaff(
            &transaction,
            keys,
            &mut next_index.chaff_entries,
            existing_chaff,
            2,
        )?;
        adjust_block_pool(
            &transaction,
            keys,
            &block_header,
            pool_chaff,
            previous_block_total,
            true,
        )?;
        commit_transaction_manifest(
            &transaction,
            &self.dek,
            (&header, &slots),
            &mut manifest,
            &next_index,
            (&[file_id], &[]),
        )?;
        commit_tx(transaction, &self.db_path)?;
        self.finish_local_mutation(next_index)?;
        Ok(file_id)
    }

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
            return Ok(Vec::new());
        }
        let mut live_file_blocks = std::collections::BTreeSet::new();
        let mut out = Vec::with_capacity(file_ids.len());
        for id in file_ids {
            let record = read_record_optional(&self.conn, &self.subkeys.record_key, &id)?
                .ok_or(VaultError::AuthenticationFailed)?;
            if record.kind != RecordKind::File {
                return Err(VaultError::AuthenticationFailed);
            }
            validate_wire_record(&id, &record)?;
            collect_and_verify_live_file_blocks(&record, &mut live_file_blocks)?;
            let summary = file_summary(id, &record).ok_or(VaultError::AuthenticationFailed)?;
            out.push(summary);
        }
        verify_block_pool_partition(&self.conn, &self.dek, &live_file_blocks)?;
        Ok(out)
    }

    /// Reads a single file's non-content [`FileSummary`] in `O(1)` without scanning `vault_items`.
    pub fn get_file_summary(&self, file_id: &Uuid) -> Result<FileSummary, VaultError> {
        self.ensure_pool_verified()?;
        let record = self.file_record(file_id)?;
        file_summary(*file_id, &record).ok_or(VaultError::FileNotFound(*file_id))
    }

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
        let existing = self.file_record(file_id)?;
        let mut record = existing.clone();
        let sealed = seal_file_chunks(&self.subkeys.attachment_key, file_id, bytes)?;
        let tick = self.next_hlc_tick_scoped(record.folder_id)?;
        let mut clocks = FieldClocks::for_record(&record);
        if let Some(filename) = filename {
            validate_filename(&filename)?;
            if record.title != filename {
                clocks.title = tick;
            }
            record.title = filename;
        }
        if let Some(mime_type) = mime_type {
            validate_mime_type(&mime_type)?;
            if record.username != mime_type {
                clocks.username = tick;
            }
            record.username = mime_type;
        }
        let previous_ids = record
            .file
            .as_ref()
            .and_then(|meta| meta.local_storage.as_ref())
            .map(|storage| decode_file_block_ids(&storage.block_ids_base64))
            .transpose()?
            .unwrap_or_default();
        record.file = Some(FileMeta {
            parent_id: record.file.as_ref().and_then(|meta| meta.parent_id),
            parent_hlc: record
                .file
                .as_ref()
                .map(|meta| meta.parent_hlc)
                .unwrap_or_default(),
            byte_len: u32::try_from(bytes.len()).map_err(|_| VaultError::Serialization)?,
            sha384: sealed.sha384,
            content_hlc: tick,
            local_storage: Some(crate::files::LocalFileStorage {
                block_ids_base64: encode_block_ids(&sealed.block_ids),
            }),
        });
        record.updated_at_unix = record.updated_at_unix.max(updated_at_unix);
        record.revision = record
            .revision
            .checked_add(1)
            .ok_or(VaultError::Crypto("file revision overflow"))?;
        record.hlc = record.max_hlc().max(tick);
        record.clocks = clocks.into_normalized_option_for_record(&record, record.hlc);
        self.ensure_blocks_verified_if_needed()?;
        self.invalidate_verified_versions();
        let keys = VaultKeyRing {
            dek: &self.dek,
            subkeys: &self.subkeys,
        };
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (header, slots, mut manifest, mut next_index) =
            load_transaction_state(&transaction, &self.dek)?;
        let (block_header, pool_chaff, previous_block_total) =
            current_block_chaff(&transaction, &self.dek)?;
        let cas_blobs = sync_engine::cas_blob_ids_for_bytes(&manifest.sync_state.channel, bytes)?;
        manifest
            .sync_state
            .file_cas_blobs
            .insert(*file_id, cas_blobs);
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
            insert_block_row(&transaction, block_id, envelope)?;
        }
        write_record_row(&transaction, keys, file_id, &record, true)?;
        next_index.apply_record_transition(*file_id, Some(&existing), Some(&record))?;
        for block_id in previous_ids {
            delete_block_row(&transaction, &block_id)?;
        }
        adjust_block_pool(
            &transaction,
            keys,
            &block_header,
            pool_chaff,
            previous_block_total,
            true,
        )?;
        commit_transaction_manifest(
            &transaction,
            &self.dek,
            (&header, &slots),
            &mut manifest,
            &next_index,
            (&[*file_id], &[*file_id]),
        )?;
        commit_tx(transaction, &self.db_path)?;
        self.finish_local_mutation(next_index)?;
        self.flush_deferred_wal_checkpoint();
        Ok(record.revision)
    }

    pub fn delete_file(&mut self, file_id: &Uuid) -> Result<(), VaultError> {
        self.ensure_blocks_verified_if_needed()?;
        let existing = self.file_record(file_id)?;
        let tick = self.next_hlc_tick_scoped(existing.folder_id)?;
        let mut tombstone = existing.scrubbed_tombstone(tick);
        tombstone.revision = existing
            .revision
            .checked_add(1)
            .ok_or(VaultError::Crypto("file revision overflow"))?;
        tombstone.updated_at_unix = current_unix_time()?.max(existing.updated_at_unix);
        let old_ids = existing
            .file
            .as_ref()
            .and_then(|meta| meta.local_storage.as_ref())
            .map(|storage| decode_file_block_ids(&storage.block_ids_base64))
            .transpose()?
            .unwrap_or_default();
        self.invalidate_verified_versions();
        let keys = VaultKeyRing {
            dek: &self.dek,
            subkeys: &self.subkeys,
        };
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (header, slots, mut manifest, mut next_index) =
            load_transaction_state(&transaction, &self.dek)?;
        manifest.sync_state.file_cas_blobs.remove(file_id);
        remove_random_chaff(&transaction, &mut next_index.chaff_entries, 2)?;
        let existing_chaff = next_index.chaff_entries.len();
        insert_fresh_chaff(&transaction, keys, &mut next_index.chaff_entries, 2)?;
        write_record_row(&transaction, keys, file_id, &tombstone, true)?;
        next_index.apply_record_transition(*file_id, Some(&existing), Some(&tombstone))?;
        churn_existing_chaff(
            &transaction,
            keys,
            &mut next_index.chaff_entries,
            existing_chaff,
            1,
        )?;
        let block_manifest = verify_blocks_manifest(&transaction, &self.dek, &header)?;
        let mut chaff_ids = decode_manifest_block_ids(&block_manifest.chaff_ids_base64)?;
        let old_count = old_ids.len();
        for block_id in old_ids {
            delete_block_row(&transaction, &block_id)?;
        }
        insert_fresh_chaff_blocks(
            &transaction,
            &self.subkeys.attachment_key,
            &mut chaff_ids,
            old_count,
        )?;
        if !chaff_ids.is_empty() {
            let index = pick_random_index(chaff_ids.len())?;
            let block_id = chaff_ids
                .get(index)
                .copied()
                .ok_or(VaultError::AuthenticationFailed)?;
            let envelope = seal_chaff_block(&self.subkeys.attachment_key, &block_id)?;
            update_block_row(&transaction, &block_id, &envelope)?;
        }
        refresh_blocks_manifest(&transaction, &self.dek, &header, &chaff_ids)?;
        commit_transaction_manifest(
            &transaction,
            &self.dek,
            (&header, &slots),
            &mut manifest,
            &next_index,
            (&[*file_id], &[*file_id]),
        )?;
        commit_tx(transaction, &self.db_path)?;
        self.finish_local_mutation(next_index)?;
        self.flush_deferred_wal_checkpoint();
        Ok(())
    }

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

    pub fn import_prepared_entries(
        &mut self,
        entries: &[PreparedImportEntry],
    ) -> Result<(Vec<Uuid>, Vec<Uuid>), VaultError> {
        let (_, item_ids, file_ids) = self.import_prepared_entries_with_folders(&[], entries)?;
        Ok((item_ids, file_ids))
    }

    pub fn import_prepared_entries_with_folders(
        &mut self,
        folders: &[(Uuid, String)],
        entries: &[PreparedImportEntry],
    ) -> Result<ImportedBatchIds, VaultError> {
        self.ensure_pool_verified()?;
        let existing_folders = self.list_personal_folders()?;
        let mut unique_ids = std::collections::BTreeSet::new();
        let mut planned_folder_ids = std::collections::BTreeSet::new();
        let mut seen_folder_names = existing_folders
            .iter()
            .map(|folder| folder.name.to_ascii_lowercase())
            .collect::<std::collections::BTreeSet<_>>();
        {
            let mut exists_stmt = self
                .conn
                .prepare_cached("SELECT EXISTS(SELECT 1 FROM vault_items WHERE id = ?1)")?;
            for (folder_id, name) in folders {
                validate_personal_folder_name(name)?;
                let row_key = canonical_record_row_id(folder_id);
                let collision = exists_stmt
                    .query_row(params![row_key.as_ref()], |row| row.get::<_, bool>(0))?;
                if !unique_ids.insert(*folder_id)
                    || *folder_id == INTEGRATION_SETTINGS_RECORD_ID
                    || collision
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
                    || *item_id == INTEGRATION_SETTINGS_RECORD_ID
                    || collision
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
                hlc: tick,
                clocks: None,
                shared_folder: None,
                file: None,
                integration_settings: None,
            };
            validate_wire_record(folder_id, &folder_record)
                .map_err(|_| VaultError::Crypto("invalid imported folder record"))?;
            prepared_folders.push((*folder_id, folder_record));
        }
        let mut prepared_entries = Vec::with_capacity(entries.len());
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
            prepared_entries.push((item_id, item));
            for (filename, bytes) in attachments {
                validate_filename(filename)?;
                let file_id = generate_uuid()?;
                if !unique_ids.insert(file_id) || file_id == INTEGRATION_SETTINGS_RECORD_ID {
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
                };
                validate_wire_record(&file_id, &file)
                    .map_err(|_| VaultError::Crypto("invalid imported attachment record"))?;
                prepared_files.push((file_id, file, block_ids, envelopes, bytes.as_slice()));
            }
        }
        self.invalidate_verified_versions();
        let keys = VaultKeyRing {
            dek: &self.dek,
            subkeys: &self.subkeys,
        };
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (header, slots, mut manifest, mut next_index) =
            load_transaction_state(&transaction, &self.dek)?;
        let block_snapshot = if incoming_files > 0 {
            Some(current_block_chaff(&transaction, &self.dek)?)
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
            write_record_row(&transaction, keys, &id, &record, false)?;
            next_index.apply_record_transition(id, None, Some(&record))?;
            folder_ids.push(id);
            dirty_ids.push(id);
        }
        for (id, record) in prepared_entries {
            write_record_row(&transaction, keys, &id, &record, false)?;
            next_index.apply_record_transition(id, None, Some(&record))?;
            item_ids.push(id);
            dirty_ids.push(id);
        }
        for (id, record, block_ids, envelopes, raw_bytes) in prepared_files {
            write_record_row(&transaction, keys, &id, &record, false)?;
            next_index.apply_record_transition(id, None, Some(&record))?;
            let cas_blobs =
                sync_engine::cas_blob_ids_for_bytes(&manifest.sync_state.channel, raw_bytes)?;
            manifest.sync_state.file_cas_blobs.insert(id, cas_blobs);
            for (block_id, envelope) in block_ids.iter().zip(&envelopes) {
                insert_block_row(&transaction, block_id, envelope)?;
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
        if incoming_files > 0 {
            let (block_header, pool_chaff, previous_block_total) =
                block_snapshot.ok_or(VaultError::AuthenticationFailed)?;
            adjust_block_pool(
                &transaction,
                keys,
                &block_header,
                pool_chaff,
                previous_block_total,
                true,
            )?;
        }
        commit_transaction_manifest(
            &transaction,
            &self.dek,
            (&header, &slots),
            &mut manifest,
            &next_index,
            (&dirty_ids, &[]),
        )?;
        commit_tx(transaction, &self.db_path)?;
        *self.clock.borrow_mut() = staged_clock;
        *self.folder_clocks.borrow_mut() = staged_folder_clocks;
        self.finish_local_mutation(next_index)?;
        Ok((folder_ids, item_ids, file_ids))
    }

    fn file_record(&self, file_id: &Uuid) -> Result<VaultRecord, VaultError> {
        let record = read_record_optional(&self.conn, &self.subkeys.record_key, file_id)?
            .ok_or(VaultError::FileNotFound(*file_id))?;
        if record.kind != RecordKind::File {
            return Err(VaultError::FileNotFound(*file_id));
        }
        Ok(record)
    }

    fn validate_folder_id(&self, folder_id: Option<Uuid>) -> Result<(), VaultError> {
        if let Some(folder_id) = folder_id {
            self.folder_record(&folder_id)?;
        }
        Ok(())
    }

    fn attachment_count_for(
        &self,
        parent_id: &Uuid,
        excluding_file_id: Option<Uuid>,
    ) -> Result<usize, VaultError> {
        self.ensure_pool_verified()?;
        Ok(self
            .runtime_index
            .borrow()
            .file_parents
            .iter()
            .filter(|(id, parent)| **parent == Some(*parent_id) && Some(**id) != excluding_file_id)
            .count())
    }

    fn validate_attachment(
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

    fn personal_folder_record(&self, folder_id: &Uuid) -> Result<VaultRecord, VaultError> {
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

    fn validate_personal_folder_id(&self, folder_id: Option<Uuid>) -> Result<(), VaultError> {
        if let Some(folder_id) = folder_id {
            self.personal_folder_record(&folder_id)?;
        }
        Ok(())
    }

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
            hlc: self.next_hlc_tick_scoped(None)?,
            clocks: None,
            shared_folder: None,
            file: None,
            integration_settings: None,
        };
        self.insert_covered(folder_id, &record)?;
        Ok(folder_id)
    }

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

    pub fn delete_personal_folder(&mut self, folder_id: &Uuid) -> Result<Vec<Uuid>, VaultError> {
        self.ensure_blocks_verified_if_needed()?;
        let tick = self.next_hlc_tick_scoped(None)?;
        self.invalidate_verified_versions();
        let keys = VaultKeyRing {
            dek: &self.dek,
            subkeys: &self.subkeys,
        };
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (header, slots, mut manifest, mut next_index) =
            load_transaction_state(&transaction, &self.dek)?;
        if !next_index.personal_folder_ids.contains(folder_id) {
            return Err(VaultError::FolderNotFound(*folder_id));
        }
        let scanned = scan_items_filtered_inner(&transaction, keys, true)?;
        let now = current_unix_time()?;
        let mut found = false;
        let mut dirty_ids = Vec::new();
        let mut unfiled_item_ids = Vec::new();
        let mut personal_clock = self.clock.borrow().clone();
        let mut folder_clocks = self.folder_clocks.borrow().clone();
        observe_clocks_from_index(&mut personal_clock, &mut folder_clocks, &next_index);
        for (record_id, record) in scanned.records {
            if &record_id == folder_id {
                if record.kind != RecordKind::PersonalFolder {
                    return Err(VaultError::AuthenticationFailed);
                }
                found = true;
                let mut tombstone = record.scrubbed_tombstone(tick);
                tombstone.revision = record
                    .revision
                    .checked_add(1)
                    .ok_or(VaultError::Crypto("item revision overflow"))?;
                tombstone.updated_at_unix = now.max(record.updated_at_unix);
                write_record_row(&transaction, keys, &record_id, &tombstone, true)?;
                next_index.apply_record_transition(record_id, Some(&record), Some(&tombstone))?;
                dirty_ids.push(record_id);
            } else if record.kind == RecordKind::Real
                && record.personal_folder_id == Some(*folder_id)
            {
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
                dirty_ids.push(record_id);
                unfiled_item_ids.push(record_id);
            }
        }
        if !found {
            return Err(VaultError::AuthenticationFailed);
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
        commit_transaction_manifest(
            &transaction,
            &self.dek,
            (&header, &slots),
            &mut manifest,
            &next_index,
            (&dirty_ids, &[]),
        )?;
        commit_tx(transaction, &self.db_path)?;
        *self.clock.borrow_mut() = personal_clock;
        *self.folder_clocks.borrow_mut() = folder_clocks;
        self.finish_local_mutation(next_index)?;
        Ok(unfiled_item_ids)
    }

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
            hlc: self.next_hlc_tick_scoped(Some(folder_id))?,
            clocks: None,
            shared_folder: Some(meta),
            file: None,
            integration_settings: None,
        };
        self.insert_covered(folder_id, &record)?;
        Ok(folder_id)
    }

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
            if grant.key_epoch <= existing_meta.key_epoch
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
            hlc: self.next_hlc_tick_scoped(Some(folder_id))?,
            clocks: None,
            shared_folder: Some(meta),
            file: None,
            integration_settings: None,
        };
        if existing_record.is_some() {
            self.update_covered(&folder_id, &record)?;
        } else {
            self.insert_covered(folder_id, &record)?;
        }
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
        if let Some(required_object_bytes) = meta.required_upgrade_object_bytes {
            return Err(VaultError::UpdateRequired {
                required_object_bytes,
            });
        }
        meta.epoch_anchor.validate()?;
        if meta.owner_fingerprint == member_fingerprint {
            return Err(VaultError::Crypto("cannot revoke the folder owner"));
        }
        let before = meta.members.len();
        meta.members
            .retain(|member| member.fingerprint != member_fingerprint);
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
        updated.hlc = self.next_hlc_tick_scoped(Some(*folder_id))?;
        self.update_covered(&record_id, &updated)?;
        self.export_shared_folder_bundle(folder_id)
    }

    pub fn export_shared_folder_bundle(
        &self,
        folder_id: &Uuid,
    ) -> Result<SharedFolderSyncBundle, VaultError> {
        self.export_shared_folder_records_inner(folder_id, None, true)
    }

    /// Exports a grantless `0x05` shared-folder delta bundle containing only `record_ids` in
    /// `O(|record_ids|)` primary-key point reads without scanning personal vault items.
    pub fn export_shared_folder_delta(
        &self,
        folder_id: &Uuid,
        record_ids: &std::collections::BTreeSet<Uuid>,
    ) -> Result<SharedFolderSyncBundle, VaultError> {
        self.export_shared_folder_records_inner(folder_id, Some(record_ids), false)
    }

    fn export_shared_folder_records_inner(
        &self,
        folder_id: &Uuid,
        selected_ids: Option<&std::collections::BTreeSet<Uuid>>,
        include_owner_grants: bool,
    ) -> Result<SharedFolderSyncBundle, VaultError> {
        self.ensure_pool_verified()?;
        let (_, folder) = self.folder_record(folder_id)?;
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
        let target_ids = if let Some(selected) = selected_ids {
            let mut expanded = selected.clone();
            for (file_id, parent_id) in &self.runtime_index.borrow().file_parents {
                if parent_id.is_some_and(|pid| selected.contains(&pid)) {
                    expanded.insert(*file_id);
                }
            }
            expanded.into_iter().collect::<Vec<_>>()
        } else {
            self.runtime_index
                .borrow()
                .shared_folder_members
                .get(folder_id)
                .map(|set| set.iter().copied().collect::<Vec<_>>())
                .unwrap_or_default()
        };
        let mut folder_records = Vec::with_capacity(target_ids.len());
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
        Ok(SharedFolderSyncBundle {
            version: FORMAT_VERSION,
            object_bytes,
            folder_id: *folder_id,
            key_epoch: meta.key_epoch,
            fek_commitment,
            recipient_grants,
            encrypted_items,
        })
    }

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
        let mut meta = if let Some(grant) = accepted_grant.as_ref() {
            let members = if bundle.key_epoch == local_meta.key_epoch {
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
                merge_same_epoch_members(
                    &grant.owner_fingerprint,
                    &grant.members,
                    &local_meta.members,
                )?
            } else {
                grant.members.clone()
            };
            SharedFolderMeta {
                key_epoch: grant.key_epoch,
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
                meta != *local_meta || local_folder_record.title != grant.name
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
        self.invalidate_verified_versions();
        let keys = VaultKeyRing {
            dek: &self.dek,
            subkeys: &self.subkeys,
        };
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (header, slots, mut manifest, mut next_index) =
            load_transaction_state(&transaction, &self.dek)?;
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
        let block_snapshot = if may_mutate_blocks {
            Some(current_block_chaff(&transaction, &self.dek)?)
        } else {
            None
        };
        let current_total = next_index.total_rows()? as usize;
        for (id, remote) in &wire.records {
            let step = merge_record_row_indexed(
                &transaction,
                keys,
                (&mut next_index, &mut manifest.sync_state),
                (id, remote),
                &decoded_files,
                Some(bundle.folder_id),
            )?;
            blocks_mutated |= step.blocks_mutated;
            match step.outcome {
                MergeOutcome::Inserted => report.inserted += 1,
                MergeOutcome::Merged => report.merged += 1,
                MergeOutcome::Unchanged => report.unchanged += 1,
            }
        }
        if let Some(hlc) = folder_hlc {
            let mut folder_record = local_folder_record.clone();
            if let Some(grant) = accepted_grant {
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
        if blocks_mutated {
            let (block_header, pool_chaff, previous_block_total) =
                block_snapshot.ok_or(VaultError::AuthenticationFailed)?;
            adjust_block_pool(
                &transaction,
                keys,
                &block_header,
                pool_chaff,
                previous_block_total,
                true,
            )?;
        }
        commit_transaction_manifest(
            &transaction,
            &self.dek,
            (&header, &slots),
            &mut manifest,
            &next_index,
            (&[], &[]),
        )?;
        commit_tx(transaction, &self.db_path)?;
        *self.clock.borrow_mut() = candidate_personal_clock;
        *self.folder_clocks.borrow_mut() = candidate_folder_clocks;
        self.finish_local_mutation(next_index)?;
        if let Some(required_object_bytes) = required_upgrade {
            return Err(VaultError::UpdateRequired {
                required_object_bytes,
            });
        }
        Ok(report)
    }

    pub fn shared_folder_record(&self, folder_id: &Uuid) -> Result<VaultRecord, VaultError> {
        self.folder_record(folder_id).map(|(_, record)| record)
    }

    fn folder_record(&self, folder_id: &Uuid) -> Result<(Uuid, VaultRecord), VaultError> {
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

    fn require_folder_owner(&self, meta: &SharedFolderMeta) -> Result<(), VaultError> {
        if meta.owner_fingerprint != self.public_key.short_fingerprint() {
            return Err(VaultError::Crypto("folder owner credentials required"));
        }
        Ok(())
    }
}

fn record_has_primary_secret(record: &VaultRecord) -> bool {
    if !record.password.is_empty() {
        return true;
    }
    match &record.details {
        Some(crate::envelope::ItemDetails::PaymentCard(card)) => !card.card_number.is_empty(),
        Some(crate::envelope::ItemDetails::Identity(identity)) => {
            identity.id_number.as_ref().is_some_and(|id| !id.is_empty())
        }
        Some(crate::envelope::ItemDetails::SshKey(ssh)) => !ssh.private_key.is_empty(),
        Some(crate::envelope::ItemDetails::ApiCredential(_)) | None => {
            record.notes.as_ref().is_some_and(|notes| !notes.is_empty())
        }
    }
}

fn file_summary(id: Uuid, record: &VaultRecord) -> Option<FileSummary> {
    if record.kind != RecordKind::File {
        return None;
    }
    let meta = record.file.as_ref()?;
    Some(FileSummary {
        id,
        revision: record.revision,
        filename: record.title.clone(),
        mime_type: record.username.clone(),
        byte_len: meta.byte_len,
        notes: record.notes.clone(),
        updated_at_unix: record.updated_at_unix,
        trashed_at_unix: record.trashed_at_unix,
        folder_id: record.folder_id,
        parent_id: meta.parent_id,
    })
}

struct MetadataScan {
    real: Vec<ItemSummary>,
    files: Vec<FileSummary>,
    folders: Vec<SharedFolderSummary>,
    personal_folders: Vec<PersonalFolderSummary>,
    tombstones: Vec<(Uuid, i64, u64)>,
    index: Vec<(Uuid, RecordKind, Option<Uuid>, Option<Uuid>)>,
    chaff: Vec<(Uuid, u64)>,
}

fn days_from_civil_utc(year: i64, month: u8, day: u8) -> i64 {
    let adjusted_year = if month <= 2 {
        year.saturating_sub(1)
    } else {
        year
    };
    let era = if adjusted_year >= 0 {
        adjusted_year / 400
    } else {
        adjusted_year.saturating_sub(399) / 400
    };
    let year_of_era = adjusted_year.saturating_sub(era.saturating_mul(400));
    let adjusted_month = if month > 2 {
        i64::from(month).saturating_sub(3)
    } else {
        i64::from(month).saturating_add(9)
    };
    let day_of_year = adjusted_month
        .saturating_mul(153)
        .saturating_add(2)
        .div_euclid(5)
        .saturating_add(i64::from(day))
        .saturating_sub(1);
    let day_of_era = year_of_era
        .saturating_mul(365)
        .saturating_add(year_of_era.div_euclid(4))
        .saturating_sub(year_of_era.div_euclid(100))
        .saturating_add(day_of_year);
    era.saturating_mul(146_097)
        .saturating_add(day_of_era)
        .saturating_sub(719_468)
}

fn record_expires_at_unix(record: &VaultRecord) -> Option<i64> {
    match record.details.as_ref() {
        Some(crate::envelope::ItemDetails::ApiCredential(api)) => api.expires_at_unix,
        Some(crate::envelope::ItemDetails::PaymentCard(card)) => {
            let month = card.expiry_month?;
            let year = card.expiry_year?;
            if !(1..=12).contains(&month) || !(2000..=2200).contains(&year) {
                return None;
            }
            let (next_year, next_month) = if month == 12 {
                (i64::from(year).saturating_add(1), 1)
            } else {
                (i64::from(year), month.saturating_add(1))
            };
            Some(
                days_from_civil_utc(next_year, next_month, 1)
                    .saturating_mul(86_400)
                    .saturating_sub(1),
            )
        }
        _ => None,
    }
}

fn opt_str_bytes(value: Option<&String>) -> u64 {
    value.map_or(0, |text| text.len() as u64)
}

fn record_logical_size_bytes(record: &VaultRecord) -> u64 {
    let mut total = (record.title.len() as u64)
        .saturating_add(record.username.len() as u64)
        .saturating_add(record.password.len() as u64)
        .saturating_add(opt_str_bytes(record.totp.as_ref()))
        .saturating_add(opt_str_bytes(record.url.as_ref()))
        .saturating_add(opt_str_bytes(record.notes.as_ref()));
    for tag in &record.tags {
        total = total.saturating_add(tag.len() as u64);
    }
    for field in &record.custom_fields {
        total = total
            .saturating_add(field.label.len() as u64)
            .saturating_add(field.value.len() as u64);
    }
    for entry in &record.password_history {
        total = total.saturating_add(entry.password.len() as u64);
    }
    match record.details.as_ref() {
        Some(crate::envelope::ItemDetails::PaymentCard(card)) => {
            total = total
                .saturating_add(card.cardholder_name.len() as u64)
                .saturating_add(opt_str_bytes(card.brand.as_ref()))
                .saturating_add(card.card_number.len() as u64)
                .saturating_add(opt_str_bytes(card.cvv.as_ref()))
                .saturating_add(opt_str_bytes(card.pin.as_ref()))
                .saturating_add(opt_str_bytes(card.billing_zip.as_ref()));
        }
        Some(crate::envelope::ItemDetails::Identity(identity)) => {
            for value in [
                Some(&identity.full_name),
                identity.email.as_ref(),
                identity.phone.as_ref(),
                identity.company.as_ref(),
                identity.address_line1.as_ref(),
                identity.address_line2.as_ref(),
                identity.city.as_ref(),
                identity.state_or_region.as_ref(),
                identity.postal_code.as_ref(),
                identity.country.as_ref(),
                identity.id_number.as_ref(),
            ] {
                total = total.saturating_add(opt_str_bytes(value));
            }
        }
        Some(crate::envelope::ItemDetails::SshKey(ssh)) => {
            total = total
                .saturating_add(ssh.public_key.len() as u64)
                .saturating_add(ssh.private_key.len() as u64)
                .saturating_add(opt_str_bytes(ssh.fingerprint.as_ref()))
                .saturating_add(opt_str_bytes(ssh.key_type.as_ref()));
        }
        Some(crate::envelope::ItemDetails::ApiCredential(api)) => {
            total = total
                .saturating_add(api.access_key_id.len() as u64)
                .saturating_add(opt_str_bytes(api.scope.as_ref()));
        }
        None => {}
    }
    total
}

fn observe_clocks_from_index(
    personal_clock: &mut HlcClock,
    folder_clocks: &mut std::collections::BTreeMap<Uuid, HlcClock>,
    index: &InMemoryRuntimeIndex,
) {
    personal_clock.observe_local(&index.max_personal_hlc);
    for (fid, floor) in &index.folder_hlc_floors {
        let base = personal_clock.fork_with_same_node_id();
        folder_clocks
            .entry(*fid)
            .or_insert(base)
            .observe_local(floor);
    }
}

fn verify_item_pool_counts(
    conn: &Connection,
    index: &InMemoryRuntimeIndex,
) -> Result<(), VaultError> {
    if index.chaff_entries.len() < MIN_CHAFF_RESERVE {
        return Err(VaultError::AuthenticationFailed);
    }
    let expected = index.total_rows()? as usize;
    if expected == 0 || !expected.is_multiple_of(CHAFF_BUCKET_QUANTUM) {
        return Err(VaultError::AuthenticationFailed);
    }
    let raw_count = conn
        .query_row("SELECT COUNT(*) FROM vault_items", [], |row| {
            row.get::<_, i64>(0)
        })
        .map_err(VaultError::from)?;
    let actual = usize::try_from(raw_count).map_err(|_| VaultError::AuthenticationFailed)?;
    if actual != expected {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(())
}

fn verify_scan_matches_index(
    scanned: &MetadataScan,
    index: &InMemoryRuntimeIndex,
) -> Result<(), VaultError> {
    let active_real = scanned
        .real
        .iter()
        .filter(|summary| summary.trashed_at_unix.is_none())
        .count();
    if scanned.index.len() != index.non_chaff_rows as usize
        || scanned.chaff.len() != index.chaff_entries.len()
        || scanned.real.len() != index.total_real_items as usize
        || active_real != index.active_real_items as usize
        || scanned.files.len() != index.file_parents.len()
        || scanned.folders.len() != index.shared_folder_ids.len()
        || scanned.personal_folders.len() != index.personal_folder_ids.len()
    {
        return Err(VaultError::AuthenticationFailed);
    }
    let expected_chaff: std::collections::HashMap<Uuid, u64> =
        index.chaff_entries.iter().copied().collect();
    if expected_chaff.len() != index.chaff_entries.len()
        || !scanned
            .chaff
            .iter()
            .all(|(id, rev)| expected_chaff.get(id) == Some(rev))
        || !scanned
            .personal_folders
            .iter()
            .all(|pf| index.personal_folder_ids.contains(&pf.folder_id))
        || !scanned
            .folders
            .iter()
            .all(|sf| index.shared_folder_ids.contains(&sf.folder_id))
        || !scanned
            .files
            .iter()
            .all(|file| index.file_parents.get(&file.id) == Some(&file.parent_id))
    {
        return Err(VaultError::AuthenticationFailed);
    }
    let mut scanned_shared_members =
        std::collections::BTreeMap::<Uuid, std::collections::BTreeSet<Uuid>>::new();
    for &(id, kind, folder_id, _) in &scanned.index {
        if kind != RecordKind::SharedFolder
            && let Some(fid) = folder_id
        {
            scanned_shared_members.entry(fid).or_default().insert(id);
        }
    }
    if scanned_shared_members != index.shared_folder_members {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(())
}

fn load_transaction_state(
    transaction: &Transaction<'_>,
    dek: &LockedKey,
) -> Result<(Header, Vec<KeySlot>, SlotsManifest, InMemoryRuntimeIndex), VaultError> {
    let header = read_header(transaction)?;
    let slots = read_slots(transaction)?;
    let manifest = verify_slots_manifest(dek, &header, &slots)?;
    let index = InMemoryRuntimeIndex::from_persisted(&manifest.runtime_index)?;
    verify_item_pool_counts(transaction, &index)?;
    Ok((header, slots, manifest, index))
}

fn commit_transaction_manifest(
    transaction: &Transaction<'_>,
    dek: &LockedKey,
    header_slots: (&Header, &[KeySlot]),
    manifest: &mut SlotsManifest,
    index: &InMemoryRuntimeIndex,
    dirty_and_rotated: (&[Uuid], &[Uuid]),
) -> Result<(), VaultError> {
    let (header, slots) = header_slots;
    let (dirty_ids, rotated_targets) = dirty_and_rotated;
    manifest.runtime_index = index.to_persisted()?;
    for id in dirty_ids {
        manifest.sync_state.dirty_record_ids.insert(*id);
    }
    if manifest.sync_state.dirty_record_ids.len() > sync_engine::MAX_DIRTY_RECORD_IDS {
        return Err(VaultError::Crypto(
            "too many unsynced changes pending; sync your Vault Data Folder first",
        ));
    }
    if !rotated_targets.is_empty() {
        for incident in &mut manifest.security_state.harvest_incidents {
            for item in &mut incident.exposed_items {
                if !item.rotated_since_incident && rotated_targets.contains(&item.id) {
                    item.rotated_since_incident = true;
                }
            }
        }
    }
    sync_engine::validate_sync_state(&manifest.sync_state)?;
    manifest.security_state.validate()?;
    let hash = slots_sha384(slots);
    let wrapped = wrap_slots_manifest(
        dek,
        FORMAT_VERSION,
        manifest,
        &header.identity_commitment(),
        &hash,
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
    Ok(())
}

fn next_hlc_tick_from_clocks(
    personal_clock: &mut HlcClock,
    folder_clocks: &mut std::collections::BTreeMap<Uuid, HlcClock>,
    folder_id: Option<Uuid>,
) -> Result<HlcTimestamp, VaultError> {
    let now = current_wall_ms()?;
    if let Some(fid) = folder_id {
        let personal_floor = personal_clock.last();
        let base = personal_clock.fork_with_same_node_id();
        let folder_clock = folder_clocks.entry(fid).or_insert(base);
        folder_clock.observe_local(&personal_floor);
        folder_clock.tick(now)
    } else {
        personal_clock.tick(now)
    }
}

type ScopedClockRefs<'a> = (
    &'a mut HlcClock,
    &'a mut std::collections::BTreeMap<Uuid, HlcClock>,
);

fn parse_canonical_uuid(raw: &str) -> Result<Uuid, VaultError> {
    let parsed = Uuid::parse_str(raw).map_err(|_| VaultError::AuthenticationFailed)?;
    let mut uuid_buf = [0u8; uuid::fmt::Hyphenated::LENGTH];
    if parsed.hyphenated().encode_lower(&mut uuid_buf) != raw {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(parsed)
}

fn parse_record_row_id(raw: &str) -> Result<Uuid, VaultError> {
    if raw == INTEGRATION_SETTINGS_ROW_KEY {
        return Ok(INTEGRATION_SETTINGS_RECORD_ID);
    }
    let parsed = parse_canonical_uuid(raw)?;
    if parsed == INTEGRATION_SETTINGS_RECORD_ID {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(parsed)
}

fn collect_and_verify_live_file_blocks(
    record: &VaultRecord,
    live_file_blocks: &mut std::collections::BTreeSet<Uuid>,
) -> Result<(), VaultError> {
    let meta = record
        .file
        .as_ref()
        .ok_or(VaultError::AuthenticationFailed)?;
    let Some(storage) = meta.local_storage.as_ref() else {
        return Ok(());
    };
    let block_ids = decode_file_block_ids(&storage.block_ids_base64)?;
    let expected = (meta.byte_len as usize)
        .max(1)
        .div_ceil(crate::files::FILE_BLOCK_SIZE);
    if block_ids.len() != expected {
        return Err(VaultError::AuthenticationFailed);
    }
    for block_id in block_ids {
        if !live_file_blocks.insert(block_id) {
            return Err(VaultError::AuthenticationFailed);
        }
    }
    Ok(())
}

fn verify_block_pool_partition(
    conn: &Connection,
    dek: &LockedKey,
    live_file_blocks: &std::collections::BTreeSet<Uuid>,
) -> Result<(), VaultError> {
    let header = read_header(conn)?;
    let (hash, row_ids, total) = stream_blocks_digest_and_ids(conn)?;
    let manifest = unwrap_blocks_manifest(
        dek,
        &header.blocks_manifest,
        &header.identity_commitment(),
        &hash,
    )?;
    let chaff_ids = decode_manifest_block_ids(&manifest.chaff_ids_base64)?;
    let unique_chaff: std::collections::BTreeSet<Uuid> = chaff_ids.iter().copied().collect();
    if manifest.version != FORMAT_VERSION
        || manifest.total_blocks as usize != total
        || chaff_ids.len() < MIN_BLOCK_CHAFF_RESERVE
        || unique_chaff.len() != chaff_ids.len()
        || live_file_blocks.len().saturating_add(unique_chaff.len()) != total
        || unique_chaff.iter().any(|id| live_file_blocks.contains(id))
        || !unique_chaff.iter().all(|id| row_ids.contains(id))
        || !live_file_blocks.iter().all(|id| row_ids.contains(id))
    {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(())
}

fn build_item_summary(
    id: Uuid,
    record: &VaultRecord,
    effective_personal_folder_id: Option<Uuid>,
    attachment_count: usize,
    attachment_bytes: u64,
) -> ItemSummary {
    let record_bytes = record_logical_size_bytes(record);
    let mut linked_item_ids = Vec::new();
    let mut linked_item_labels = Vec::new();
    for field in &record.custom_fields {
        if field.kind == CustomFieldKind::ItemLink
            && let Ok(target_id) = Uuid::parse_str(&field.value)
        {
            linked_item_ids.push(target_id);
            let label = field.label.trim();
            linked_item_labels.push(if label.is_empty() {
                "Linked item".to_owned()
            } else {
                label.to_owned()
            });
        }
    }
    ItemSummary {
        id,
        revision: record.revision,
        title: record.title.clone(),
        username: record.username.clone(),
        item_type: record.item_type,
        subtitle: record.subtitle(),
        has_totp: record.totp.is_some(),
        has_password: record_has_primary_secret(record),
        favorite: record.favorite,
        personal_folder_id: effective_personal_folder_id,
        tags: record.tags.clone(),
        url: record.url.clone(),
        updated_at_unix: record.updated_at_unix,
        trashed_at_unix: record.trashed_at_unix,
        linked_item_ids,
        linked_item_labels,
        folder_id: record.folder_id,
        attachment_count,
        attachment_bytes,
        total_size_bytes: record_bytes.saturating_add(attachment_bytes),
        expires_at_unix: record_expires_at_unix(record),
        custom_field_labels: record
            .custom_fields
            .iter()
            .filter(|field| field.kind != CustomFieldKind::ItemLink)
            .map(|field| field.label.clone())
            .collect(),
    }
}

const PARALLEL_SCAN_BATCH_ROWS: usize = 4096;
const PARALLEL_SCAN_MIN_ROWS: usize = 256;
const PARALLEL_SCAN_MAX_WORKERS: usize = 8;

type RawScanRow = (Uuid, [u8; XCHACHA_NONCE_BYTES], Vec<u8>);

struct ProjectedScanRow {
    id: Uuid,
    kind: RecordKind,
    folder_id: Option<Uuid>,
    max_hlc: HlcTimestamp,
    chaff_revision: u64,
    parent_id: Option<Uuid>,
    file_blocks: Vec<Uuid>,
    file_bytes: u64,
    file_trashed: bool,
    tombstone: Option<(i64, u64)>,
    real_summary: Option<ItemSummary>,
    file_summary: Option<FileSummary>,
    personal_folder: Option<PersonalFolderSummary>,
    shared_folder: Option<SharedFolderSummary>,
}

impl Drop for ProjectedScanRow {
    fn drop(&mut self) {
        self.max_hlc.zeroize();
        self.chaff_revision.zeroize();
        self.file_bytes.zeroize();
        self.file_trashed.zeroize();
        if let Some((mut updated_at, mut wall_ms)) = self.tombstone.take() {
            updated_at.zeroize();
            wall_ms.zeroize();
        }
        if let Some(mut summary) = self.real_summary.take() {
            summary.zeroize();
        }
        if let Some(mut summary) = self.file_summary.take() {
            summary.zeroize();
        }
        if let Some(mut folder) = self.personal_folder.take() {
            folder.zeroize();
        }
        if let Some(mut folder) = self.shared_folder.take() {
            folder.name.zeroize();
            folder.key_epoch.zeroize();
            folder.member_count.zeroize();
            folder.is_owner.zeroize();
        }
    }
}

fn collect_live_file_blocks_vec(record: &VaultRecord) -> Result<Vec<Uuid>, VaultError> {
    let meta = record
        .file
        .as_ref()
        .ok_or(VaultError::AuthenticationFailed)?;
    let Some(storage) = meta.local_storage.as_ref() else {
        return Ok(Vec::new());
    };
    let block_ids = decode_file_block_ids(&storage.block_ids_base64)?;
    let expected = (meta.byte_len as usize)
        .max(1)
        .div_ceil(crate::files::FILE_BLOCK_SIZE);
    if block_ids.len() != expected {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(block_ids)
}

fn project_scan_row(
    record_key: &LockedKey,
    owner_fingerprint: Option<&str>,
    row: &RawScanRow,
    scratch: &mut Zeroizing<Vec<u8>>,
) -> Result<ProjectedScanRow, VaultError> {
    let (id, nonce, ciphertext) = row;
    let mut record =
        decrypt_record_with_scratch(record_key, id, nonce, ciphertext.as_slice(), scratch)?;
    let kind = record.kind;
    let folder_id = record.folder_id;
    let max_hlc = record.max_hlc();
    if kind == RecordKind::Chaff {
        let chaff_revision = record.revision;
        record.zeroize();
        return Ok(ProjectedScanRow {
            id: *id,
            kind,
            folder_id,
            max_hlc,
            chaff_revision,
            parent_id: None,
            file_blocks: Vec::new(),
            file_bytes: 0,
            file_trashed: false,
            tombstone: None,
            real_summary: None,
            file_summary: None,
            personal_folder: None,
            shared_folder: None,
        });
    }
    if let Err(error) = validate_wire_record(id, &record) {
        record.zeroize();
        return Err(error);
    }
    let file_blocks = if kind == RecordKind::File {
        match collect_live_file_blocks_vec(&record) {
            Ok(blocks) => blocks,
            Err(error) => {
                record.zeroize();
                return Err(error);
            }
        }
    } else {
        Vec::new()
    };
    let parent_id = record.file.as_ref().and_then(|meta| meta.parent_id);
    let file_bytes = record
        .file
        .as_ref()
        .map_or(0, |meta| u64::from(meta.byte_len));
    let file_trashed = record.trashed_at_unix.is_some();
    let tombstone =
        (kind == RecordKind::Tombstone).then_some((record.updated_at_unix, record.hlc.wall_ms));
    let real_summary = (kind == RecordKind::Real)
        .then(|| build_item_summary(*id, &record, record.personal_folder_id, 0, 0));
    let projected_file = file_summary(*id, &record);
    let personal_folder = (kind == RecordKind::PersonalFolder).then(|| PersonalFolderSummary {
        folder_id: *id,
        revision: record.revision,
        name: record.title.clone(),
        updated_at_unix: record.updated_at_unix,
    });
    let shared_folder = if kind == RecordKind::SharedFolder
        && let Some(meta) = &record.shared_folder
    {
        Some(SharedFolderSummary {
            folder_id: record.folder_id.unwrap_or(*id),
            name: record.title.clone(),
            key_epoch: meta.key_epoch,
            member_count: meta.members.len(),
            is_owner: owner_fingerprint
                .is_some_and(|fingerprint| meta.owner_fingerprint == fingerprint),
        })
    } else {
        None
    };
    record.zeroize();
    Ok(ProjectedScanRow {
        id: *id,
        kind,
        folder_id,
        max_hlc,
        chaff_revision: 0,
        parent_id,
        file_blocks,
        file_bytes,
        file_trashed,
        tombstone,
        real_summary,
        file_summary: projected_file,
        personal_folder,
        shared_folder,
    })
}

fn project_scan_batch(
    record_key: &LockedKey,
    owner_fingerprint: Option<&str>,
    batch: &[RawScanRow],
    scratch: &mut Zeroizing<Vec<u8>>,
) -> Result<Vec<ProjectedScanRow>, VaultError> {
    let workers = if batch.len() >= PARALLEL_SCAN_MIN_ROWS {
        std::thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(1)
            .clamp(1, PARALLEL_SCAN_MAX_WORKERS)
    } else {
        1
    };
    if workers <= 1 {
        let mut projected = Vec::with_capacity(batch.len());
        for row in batch {
            projected.push(project_scan_row(
                record_key,
                owner_fingerprint,
                row,
                scratch,
            )?);
        }
        return Ok(projected);
    }
    let chunk_len = batch.len().div_ceil(workers).max(1);
    std::thread::scope(|scope| -> Result<Vec<ProjectedScanRow>, VaultError> {
        let mut handles = Vec::with_capacity(workers);
        for slice in batch.chunks(chunk_len) {
            handles.push(
                scope.spawn(move || -> Result<Vec<ProjectedScanRow>, VaultError> {
                    let mut worker_scratch = Zeroizing::new(Vec::with_capacity(2048));
                    let mut out = Vec::with_capacity(slice.len());
                    for row in slice {
                        out.push(project_scan_row(
                            record_key,
                            owner_fingerprint,
                            row,
                            &mut worker_scratch,
                        )?);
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
}

fn fold_projected_scan_rows(
    projected: Vec<ProjectedScanRow>,
    output: &mut MetadataScan,
    clocks: &mut Option<ScopedClockRefs<'_>>,
    live_file_blocks: &mut std::collections::BTreeSet<Uuid>,
    personal_folder_ids: &mut std::collections::HashSet<Uuid>,
    attachment_totals: &mut std::collections::HashMap<Uuid, (usize, u64, u64)>,
) -> Result<(), VaultError> {
    for mut row in projected {
        if let Some((personal_clock, folder_clocks)) = clocks.as_mut() {
            if let Some(fid) = row.folder_id {
                let base = personal_clock.fork_with_same_node_id();
                folder_clocks
                    .entry(fid)
                    .or_insert(base)
                    .observe_local(&row.max_hlc);
            } else {
                personal_clock.observe_local(&row.max_hlc);
            }
        }
        if row.kind == RecordKind::Chaff {
            output.chaff.push((row.id, row.chaff_revision));
            continue;
        }
        let file_blocks = std::mem::take(&mut row.file_blocks);
        for block_id in file_blocks {
            if !live_file_blocks.insert(block_id) {
                return Err(VaultError::AuthenticationFailed);
            }
        }
        output
            .index
            .push((row.id, row.kind, row.folder_id, row.parent_id));
        if row.kind == RecordKind::File
            && let Some(pid) = row.parent_id
        {
            let totals = attachment_totals.entry(pid).or_insert((0, 0, 0));
            if !row.file_trashed {
                totals.0 = totals.0.saturating_add(1);
                totals.1 = totals.1.saturating_add(row.file_bytes);
            } else {
                totals.2 = totals.2.saturating_add(row.file_bytes);
            }
        }
        if let Some((updated_at_unix, wall_ms)) = row.tombstone.take() {
            output.tombstones.push((row.id, updated_at_unix, wall_ms));
        }
        if let Some(summary) = row.real_summary.take() {
            output.real.push(summary);
        }
        if let Some(summary) = row.file_summary.take() {
            output.files.push(summary);
        }
        if let Some(pf) = row.personal_folder.take() {
            personal_folder_ids.insert(row.id);
            output.personal_folders.push(pf);
        }
        if let Some(sf) = row.shared_folder.take() {
            output.folders.push(sf);
        }
    }
    Ok(())
}

fn scan_metadata(
    conn: &Connection,
    keys: VaultKeyRing<'_>,
    mut clocks: Option<ScopedClockRefs<'_>>,
    owner_fingerprint: Option<&str>,
    verify_blocks: bool,
) -> Result<MetadataScan, VaultError> {
    let mut statement =
        conn.prepare("SELECT id, nonce, ciphertext FROM vault_items ORDER BY id")?;
    let mut rows = statement.query([])?;
    let mut output = MetadataScan {
        real: Vec::new(),
        files: Vec::new(),
        folders: Vec::new(),
        personal_folders: Vec::new(),
        tombstones: Vec::new(),
        index: Vec::new(),
        chaff: Vec::new(),
    };
    let mut ids = std::collections::HashSet::with_capacity(CHAFF_BUCKET_QUANTUM);
    let mut live_file_blocks = std::collections::BTreeSet::new();
    let mut personal_folder_ids = std::collections::HashSet::new();
    let mut attachment_totals = std::collections::HashMap::<Uuid, (usize, u64, u64)>::new();
    let mut scratch = Zeroizing::new(Vec::with_capacity(2048));
    let mut batch: Vec<RawScanRow> = Vec::with_capacity(PARALLEL_SCAN_BATCH_ROWS);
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
        let id = parse_record_row_id(raw_id)?;
        if !ids.insert(id) {
            return Err(VaultError::AuthenticationFailed);
        }
        let nonce = bytes_to_array::<XCHACHA_NONCE_BYTES>(nonce_slice)?;
        batch.push((id, nonce, ciphertext_slice.to_vec()));
        if batch.len() >= PARALLEL_SCAN_BATCH_ROWS {
            let projected =
                project_scan_batch(keys.record(), owner_fingerprint, &batch, &mut scratch)?;
            batch.clear();
            fold_projected_scan_rows(
                projected,
                &mut output,
                &mut clocks,
                &mut live_file_blocks,
                &mut personal_folder_ids,
                &mut attachment_totals,
            )?;
        }
    }
    if !batch.is_empty() {
        let projected = project_scan_batch(keys.record(), owner_fingerprint, &batch, &mut scratch)?;
        batch.clear();
        fold_projected_scan_rows(
            projected,
            &mut output,
            &mut clocks,
            &mut live_file_blocks,
            &mut personal_folder_ids,
            &mut attachment_totals,
        )?;
    }
    for summary in &mut output.real {
        summary.personal_folder_id = summary
            .personal_folder_id
            .filter(|folder_id| personal_folder_ids.contains(folder_id));
        if let Some(&(active_count, active_bytes, trashed_bytes)) =
            attachment_totals.get(&summary.id)
        {
            if summary.trashed_at_unix.is_none() {
                summary.attachment_count = active_count;
                summary.attachment_bytes = active_bytes;
                summary.total_size_bytes = summary.total_size_bytes.saturating_add(active_bytes);
            } else {
                let all_bytes = active_bytes.saturating_add(trashed_bytes);
                summary.attachment_count = 0;
                summary.attachment_bytes = all_bytes;
                summary.total_size_bytes = summary.total_size_bytes.saturating_add(all_bytes);
            }
        }
    }
    if output.index.len() + output.chaff.len() == 0
        || !(output.index.len() + output.chaff.len()).is_multiple_of(CHAFF_BUCKET_QUANTUM)
        || output.chaff.len() < MIN_CHAFF_RESERVE
    {
        return Err(VaultError::AuthenticationFailed);
    }
    if verify_blocks {
        verify_block_pool_partition(conn, keys.dek, &live_file_blocks)?;
    }
    Ok(output)
}

struct ExportRecords(Vec<(Uuid, VaultRecord)>);

impl Zeroize for ExportRecords {
    fn zeroize(&mut self) {
        for (_, record) in &mut self.0 {
            record.zeroize();
        }
    }
}

struct ScannedItems {
    records: Vec<(Uuid, VaultRecord)>,
}

fn scan_items_filtered_inner(
    conn: &Connection,
    keys: VaultKeyRing<'_>,
    verify_blocks: bool,
) -> Result<ScannedItems, VaultError> {
    let mut statement =
        conn.prepare("SELECT id, nonce, ciphertext FROM vault_items ORDER BY id")?;
    let rows = statement.query_map([], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, Vec<u8>>(1)?,
            row.get::<_, Vec<u8>>(2)?,
        ))
    })?;
    let mut chaff_count = 0usize;
    let mut non_chaff_count = 0usize;
    let mut records = Vec::new();
    let mut ids = std::collections::BTreeSet::new();
    let mut live_file_blocks = std::collections::BTreeSet::new();
    for row in rows {
        let (raw_id, nonce, ciphertext) = row?;
        let id = parse_record_row_id(&raw_id)?;
        if !ids.insert(id) {
            return Err(VaultError::AuthenticationFailed);
        }
        let envelope = XChaChaEnvelope {
            nonce: bytes_to_array(&nonce)?,
            ciphertext,
        };
        let record = decrypt_record(keys.record(), &id, &envelope)?;
        if record.kind == RecordKind::Chaff {
            chaff_count += 1;
            continue;
        }
        validate_wire_record(&id, &record)?;
        non_chaff_count += 1;
        if record.kind == RecordKind::File {
            collect_and_verify_live_file_blocks(&record, &mut live_file_blocks)?;
        }
        records.push((id, record));
    }
    let total = non_chaff_count.saturating_add(chaff_count);
    if total == 0 || !total.is_multiple_of(CHAFF_BUCKET_QUANTUM) || chaff_count < MIN_CHAFF_RESERVE
    {
        return Err(VaultError::AuthenticationFailed);
    }
    if verify_blocks {
        verify_block_pool_partition(conn, keys.dek, &live_file_blocks)?;
    }
    Ok(ScannedItems { records })
}

fn read_record_optional(
    conn: &Connection,
    record_key: &LockedKey,
    id: &Uuid,
) -> Result<Option<VaultRecord>, VaultError> {
    let row_key = canonical_record_row_id(id);
    let row = conn
        .query_row(
            "SELECT nonce, ciphertext FROM vault_items WHERE id = ?1",
            params![row_key.as_ref()],
            |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?)),
        )
        .optional()?;
    let Some((nonce, ciphertext)) = row else {
        return Ok(None);
    };
    let envelope = XChaChaEnvelope {
        nonce: bytes_to_array(&nonce)?,
        ciphertext,
    };
    Ok(Some(decrypt_record(record_key, id, &envelope)?))
}

fn read_record_row(
    conn: &Connection,
    record_key: &LockedKey,
    id: &Uuid,
) -> Result<VaultRecord, VaultError> {
    read_record_optional(conn, record_key, id)?.ok_or(VaultError::ItemNotFound(*id))
}

fn insert_or_update_remote_record_row(
    conn: &Connection,
    keys: VaultKeyRing<'_>,
    id: &Uuid,
    record: &VaultRecord,
    update: bool,
) -> Result<(), VaultError> {
    if record.kind != RecordKind::Chaff {
        validate_wire_record(id, record)?;
    }
    write_record_row(conn, keys, id, record, update)
}

fn write_record_row(
    conn: &Connection,
    keys: VaultKeyRing<'_>,
    id: &Uuid,
    record: &VaultRecord,
    update: bool,
) -> Result<(), VaultError> {
    if record.kind != RecordKind::Chaff {
        validate_wire_record(id, record)
            .map_err(|_| VaultError::Crypto("invalid vault record payload"))?;
    }
    let envelope = encrypt_record(keys.record(), id, record)?;
    let row_key = canonical_record_row_id(id);
    let changed = if update {
        let mut stmt = conn
            .prepare_cached("UPDATE vault_items SET nonce = ?2, ciphertext = ?3 WHERE id = ?1")?;
        stmt.execute(params![
            row_key.as_ref(),
            envelope.nonce.as_slice(),
            envelope.ciphertext
        ])?
    } else {
        let mut stmt = conn.prepare_cached(
            "INSERT INTO vault_items (id, nonce, ciphertext) VALUES (?1, ?2, ?3)",
        )?;
        stmt.execute(params![
            row_key.as_ref(),
            envelope.nonce.as_slice(),
            envelope.ciphertext
        ])?
    };
    if changed != 1 {
        return Err(VaultError::ItemNotFound(*id));
    }
    Ok(())
}

fn delete_row(conn: &Connection, id: &Uuid) -> Result<(), VaultError> {
    let row_key = canonical_record_row_id(id);
    let deleted = conn.execute(
        "DELETE FROM vault_items WHERE id = ?1",
        params![row_key.as_ref()],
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
        delete_row(conn, &id).map_err(|error| match error {
            VaultError::ItemNotFound(_) => VaultError::AuthenticationFailed,
            other => other,
        })?;
    }
    Ok(())
}

fn insert_fresh_chaff(
    conn: &Connection,
    keys: VaultKeyRing<'_>,
    entries: &mut Vec<(Uuid, u64)>,
    count: usize,
) -> Result<(), VaultError> {
    for _ in 0..count {
        let id = generate_uuid()?;
        let record = generate_chaff_record()?;
        write_record_row(conn, keys, &id, &record, false)?;
        entries.push((id, 1));
    }
    Ok(())
}

fn churn_existing_chaff(
    conn: &Connection,
    keys: VaultKeyRing<'_>,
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
        write_record_row(conn, keys, &id, &record, true).map_err(|error| match error {
            VaultError::ItemNotFound(_) => VaultError::AuthenticationFailed,
            other => other,
        })?;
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
    keys: VaultKeyRing<'_>,
    entries: &mut Vec<(Uuid, u64)>,
    target: usize,
) -> Result<(), VaultError> {
    if entries.len() > target {
        let count = entries.len() - target;
        remove_random_chaff(conn, entries, count)?;
    }
    let existing = entries.len();
    if entries.len() < target {
        insert_fresh_chaff(conn, keys, entries, target - entries.len())?;
    }
    churn_existing_chaff(conn, keys, entries, existing, 2)?;
    Ok(())
}

fn slot_keyfile_matches(slot: &KeySlot, _factors: &UnlockFactors<'_>) -> bool {
    slot.factor_mask & FACTOR_KEYFILE != 0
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

fn attempt_slot_unlock(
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

fn prepare_slot(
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
    manifest.security_state.validate()?;
    sync_engine::validate_sync_state(&manifest.sync_state)?;
    let _ = InMemoryRuntimeIndex::from_persisted(&manifest.runtime_index)?;
    Ok(manifest)
}

fn update_security_state(
    conn: &Connection,
    dek: &LockedKey,
    mutate: impl FnOnce(&mut crate::lookout::VaultSecurityState),
) -> Result<(), VaultError> {
    let header = read_header(conn)?;
    let slots = read_slots(conn)?;
    let mut manifest = verify_slots_manifest(dek, &header, &slots)?;
    mutate(&mut manifest.security_state);
    manifest.security_state.validate()?;
    refresh_slots_manifest(conn, dek, &header.identity_commitment(), &manifest)
}

fn refresh_slots_manifest(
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

fn reject_symlink_path(path: &Path) -> Result<(), VaultError> {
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

fn cleanup_vault_files(path: &Path) {
    let _ = std::fs::remove_file(path);
    let mut wal = path.as_os_str().to_os_string();
    wal.push("-wal");
    let _ = std::fs::remove_file(std::path::PathBuf::from(wal));
    let mut shm = path.as_os_str().to_os_string();
    shm.push("-shm");
    let _ = std::fs::remove_file(std::path::PathBuf::from(shm));
}

fn sqlite_data_version(conn: &Connection) -> Result<i64, VaultError> {
    conn.query_row("PRAGMA data_version", [], |row| row.get::<_, i64>(0))
        .map_err(VaultError::from)
}

fn shred_key_slot_deks(transaction: &Transaction<'_>) -> Result<(), VaultError> {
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

fn random_header_bytes(length: usize) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    if length == 0 || length > MAX_RECORD_CIPHERTEXT_BYTES {
        return Err(VaultError::AuthenticationFailed);
    }
    let mut bytes = Zeroizing::new(vec![0u8; length]);
    getrandom::fill(bytes.as_mut_slice()).map_err(|_| VaultError::Rng)?;
    Ok(bytes)
}

fn create_vault_file(path: &Path) -> Result<(), VaultError> {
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

fn initialize_with_enrollment(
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

fn initialize_with_identity(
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
        shared_folder_members: std::collections::BTreeMap::new(),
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
    for _ in 0..BLOCK_BUCKET_QUANTUM {
        let block_id = generate_uuid()?;
        block_envelopes.push(seal_chaff_block(&subkeys.attachment_key, &block_id)?);
        block_ids.push(block_id);
    }
    let block_rows = block_rows_from_envelopes(&block_ids, &block_envelopes)?;
    let blocks_hash = hash_block_rows(&block_rows)?;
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
    Ok(Vault {
        db_path: path.to_path_buf(),
        conn,
        dek,
        subkeys,
        hybrid_seed,
        public_key,
        unlocked_via_slot_id: slot_id,
        unlocked_slot_requires_keyfile,
        runtime_index: RefCell::new(runtime_index),
        index_data_version: Cell::new(Some(data_version)),
        items_verified_version: Cell::new(Some(data_version)),
        blocks_verified_version: Cell::new(Some(data_version)),
        clock: RefCell::new(HlcClock::new()?),
        folder_clocks: RefCell::new(std::collections::BTreeMap::new()),
        last_maintenance_warning: RefCell::new(None),
        defer_wal_checkpoint: Cell::new(false),
        wal_checkpoint_pending: Cell::new(false),
        items_mutation_epoch: Cell::new(0),
    })
}

fn open_connection(path: &Path, allow_create: bool) -> Result<Connection, VaultError> {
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
    conn.busy_timeout(Duration::from_secs(5))?;
    conn.execute_batch(HARDENING_PRAGMAS)?;
    Ok(conn)
}

fn open_readonly_query_connection(path: &Path) -> Result<Connection, VaultError> {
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
    conn.busy_timeout(Duration::from_secs(5))?;
    conn.execute_batch("PRAGMA query_only = ON; PRAGMA temp_store = MEMORY;")?;
    Ok(conn)
}

pub(super) fn commit_tx(transaction: Transaction<'_>, db_path: &Path) -> Result<(), VaultError> {
    crate::failpoints::check(
        db_path,
        crate::failpoints::CoreFailpoint::BeforeSqliteCommit,
    )?;
    transaction.commit()?;
    crate::failpoints::check(db_path, crate::failpoints::CoreFailpoint::AfterSqliteCommit)?;
    Ok(())
}

fn checkpoint(conn: &Connection, db_path: &Path) -> Result<(), VaultError> {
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

fn password_entropy_bits(password: &str) -> f64 {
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

fn unix_year_month(now_unix: i64) -> Result<(i32, u32), VaultError> {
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

fn record_lookout_issue(
    report: &mut crate::lookout::LookoutReport,
    item_id: Uuid,
    record: &VaultRecord,
    issue: crate::lookout::LookoutIssue,
) {
    use crate::lookout::{LookoutIssue, LookoutItem};
    match issue {
        LookoutIssue::ReusedPassword => {
            report.reused_passwords = report.reused_passwords.saturating_add(1);
        }
        LookoutIssue::WeakPassword => {
            report.weak_passwords = report.weak_passwords.saturating_add(1);
        }
        LookoutIssue::MissingTwoFactor => {
            report.missing_two_factor = report.missing_two_factor.saturating_add(1);
        }
        LookoutIssue::Expired | LookoutIssue::ExpiringSoon => {
            report.expiring_or_expired = report.expiring_or_expired.saturating_add(1);
        }
    }
    if let Some(item) = report.items.iter_mut().find(|item| item.item_id == item_id) {
        item.issues.push(issue);
    } else {
        report.items.push(LookoutItem {
            item_id,
            title: record.title.clone(),
            item_type: record.item_type,
            issues: vec![issue],
        });
    }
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
    loop {
        let mut random_bytes = [0u8; 16];
        getrandom::fill(&mut random_bytes).map_err(|_| VaultError::Rng)?;
        let candidate = uuid::Builder::from_random_bytes(random_bytes).into_uuid();
        if candidate != INTEGRATION_SETTINGS_RECORD_ID {
            return Ok(candidate);
        }
    }
}

fn looks_like_email_addr(raw: &str) -> bool {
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

fn insert_header(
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
            slots_manifest_salt, slots_manifest_nonce, wrapped_slots_manifest,
            blocks_manifest_salt, blocks_manifest_nonce, wrapped_blocks_manifest
         ) VALUES (1, 1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        params![
            i64::from(cipher_suite),
            dek_commitment.as_slice(),
            wrapped_identity.salt.as_slice(),
            wrapped_identity.nonce.as_slice(),
            wrapped_identity.ciphertext.as_slice(),
            slots_manifest.salt.as_slice(),
            slots_manifest.nonce.as_slice(),
            slots_manifest.ciphertext,
            blocks_manifest.salt.as_slice(),
            blocks_manifest.nonce.as_slice(),
            blocks_manifest.ciphertext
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

fn valid_manifest_ciphertext(ciphertext: &[u8]) -> bool {
    ciphertext.len().checked_sub(16).is_some_and(|len| {
        len >= 512 && len.is_multiple_of(512) && ciphertext.len() <= MAX_RECORD_CIPHERTEXT_BYTES
    })
}

fn valid_slots_manifest_ciphertext(ciphertext: &[u8]) -> bool {
    ciphertext.len().checked_sub(16).is_some_and(|len| {
        len >= 512
            && len.is_multiple_of(512)
            && ciphertext.len() <= MAX_SLOTS_MANIFEST_CIPHERTEXT_BYTES
    })
}

fn read_header(conn: &Connection) -> Result<Header, VaultError> {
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

fn block_rows_from_envelopes(
    ids: &[Uuid],
    envelopes: &[XChaChaEnvelope],
) -> Result<Vec<crate::files::BlockRow>, VaultError> {
    if ids.len() != envelopes.len() {
        return Err(VaultError::AuthenticationFailed);
    }
    let mut rows: Vec<crate::files::BlockRow> = ids
        .iter()
        .zip(envelopes)
        .map(|(id, envelope)| {
            (
                id.to_string(),
                envelope.nonce.to_vec(),
                envelope.ciphertext.clone(),
            )
        })
        .collect();
    rows.sort_by(|left, right| left.0.cmp(&right.0));
    Ok(rows)
}

fn insert_block_row(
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

fn update_block_row(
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

fn delete_block_row(conn: &Connection, id: &Uuid) -> Result<(), VaultError> {
    let deleted = conn.execute(
        "DELETE FROM vault_blocks WHERE block_id = ?1",
        params![id.to_string()],
    )?;
    if deleted != 1 {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(())
}

fn stream_blocks_digest_and_ids(
    conn: &Connection,
) -> Result<([u8; 48], std::collections::BTreeSet<Uuid>, usize), VaultError> {
    let mut statement =
        conn.prepare("SELECT block_id, nonce, ciphertext FROM vault_blocks ORDER BY block_id ASC")?;
    let rows = statement.query_map([], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, Vec<u8>>(1)?,
            row.get::<_, Vec<u8>>(2)?,
        ))
    })?;
    let mut hasher = Sha384::new();
    let mut ids = std::collections::BTreeSet::new();
    let mut count = 0usize;
    for row in rows {
        let (raw_id, nonce, ciphertext) = row?;
        if nonce.len() != XCHACHA_NONCE_BYTES || ciphertext.len() != FILE_BLOCK_CIPHERTEXT_BYTES {
            return Err(VaultError::AuthenticationFailed);
        }
        let id = parse_canonical_uuid(&raw_id)?;
        if !ids.insert(id) {
            return Err(VaultError::AuthenticationFailed);
        }
        for field in [raw_id.as_bytes(), &nonce, &ciphertext] {
            hash_field(&mut hasher, field);
        }
        count = count
            .checked_add(1)
            .ok_or(VaultError::Crypto("block count overflow"))?;
    }
    if !(BLOCK_BUCKET_QUANTUM..=MAX_VAULT_BLOCKS).contains(&count)
        || !count.is_multiple_of(BLOCK_BUCKET_QUANTUM)
    {
        return Err(VaultError::AuthenticationFailed);
    }
    let mut output = [0u8; 48];
    output.copy_from_slice(&hasher.finalize());
    Ok((output, ids, count))
}

fn verify_blocks_manifest(
    conn: &Connection,
    dek: &LockedKey,
    header: &Header,
) -> Result<BlocksManifest, VaultError> {
    let (hash, row_ids, total) = stream_blocks_digest_and_ids(conn)?;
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
        || !chaff_ids.iter().all(|id| row_ids.contains(id))
    {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(manifest)
}

fn refresh_blocks_manifest(
    conn: &Connection,
    dek: &LockedKey,
    header: &Header,
    chaff_ids: &[Uuid],
) -> Result<(), VaultError> {
    let (hash, _, total) = stream_blocks_digest_and_ids(conn)?;
    let manifest = wrap_blocks_manifest(
        dek,
        &BlocksManifest {
            version: FORMAT_VERSION,
            total_blocks: u32::try_from(total)
                .map_err(|_| VaultError::Crypto("block count overflow"))?,
            chaff_ids_base64: encode_block_ids(chaff_ids),
        },
        &header.identity_commitment(),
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
    Ok(())
}

fn insert_fresh_chaff_blocks(
    conn: &Connection,
    attachment_key: &LockedKey,
    chaff_ids: &mut Vec<Uuid>,
    count: usize,
) -> Result<(), VaultError> {
    for _ in 0..count {
        let id = generate_uuid()?;
        let envelope = seal_chaff_block(attachment_key, &id)?;
        insert_block_row(conn, &id, &envelope)?;
        chaff_ids.push(id);
    }
    Ok(())
}

fn current_block_chaff(
    conn: &Connection,
    dek: &LockedKey,
) -> Result<(Header, Vec<Uuid>, usize), VaultError> {
    let header = read_header(conn)?;
    let manifest = verify_blocks_manifest(conn, dek, &header)?;
    let ids = decode_manifest_block_ids(&manifest.chaff_ids_base64)?;
    Ok((header, ids, manifest.total_blocks as usize))
}

fn adjust_block_pool(
    conn: &Connection,
    keys: VaultKeyRing<'_>,
    header: &Header,
    mut chaff_ids: Vec<Uuid>,
    previous_block_total: usize,
    blocks_mutated: bool,
) -> Result<(), VaultError> {
    if !blocks_mutated {
        return Ok(());
    }
    let total = conn
        .query_row("SELECT COUNT(*) FROM vault_blocks", [], |row| {
            row.get::<_, i64>(0)
        })
        .map_err(VaultError::from)?;
    let total = usize::try_from(total).map_err(|_| VaultError::AuthenticationFailed)?;
    let real = total
        .checked_sub(chaff_ids.len())
        .ok_or(VaultError::AuthenticationFailed)?;
    let target = real
        .checked_add(MIN_BLOCK_CHAFF_RESERVE)
        .ok_or(VaultError::Crypto("block count overflow"))?
        .div_ceil(BLOCK_BUCKET_QUANTUM)
        .checked_mul(BLOCK_BUCKET_QUANTUM)
        .ok_or(VaultError::Crypto("block count overflow"))?
        .max(previous_block_total);
    if target > MAX_VAULT_BLOCKS {
        return Err(VaultError::Crypto("vault file storage capacity reached"));
    }
    let target_chaff = target
        .checked_sub(real)
        .ok_or(VaultError::Crypto("block count overflow"))?;
    if chaff_ids.len() > target_chaff {
        for _ in 0..chaff_ids.len() - target_chaff {
            let index = pick_random_index(chaff_ids.len())?;
            let id = chaff_ids.swap_remove(index);
            delete_block_row(conn, &id)?;
        }
    }
    if chaff_ids.len() < target_chaff {
        let count = target_chaff - chaff_ids.len();
        insert_fresh_chaff_blocks(conn, keys.attachment(), &mut chaff_ids, count)?;
    }
    if !chaff_ids.is_empty() {
        let index = pick_random_index(chaff_ids.len())?;
        let block_id = chaff_ids
            .get(index)
            .copied()
            .ok_or(VaultError::AuthenticationFailed)?;
        let envelope = seal_chaff_block(keys.attachment(), &block_id)?;
        update_block_row(conn, &block_id, &envelope)?;
    }
    refresh_blocks_manifest(conn, keys.dek, header, &chaff_ids)
}

fn local_file_blocks(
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

fn folder_grant_aad(folder_id: Uuid, key_epoch: u64, object_bytes: u32) -> Vec<u8> {
    let mut aad = Vec::new();
    aad.extend_from_slice(b"coyote:v1:cnsa2:folder-grant-aad:");
    aad.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    aad.extend_from_slice(&object_bytes.to_le_bytes());
    aad.extend_from_slice(folder_id.as_bytes());
    aad.extend_from_slice(&key_epoch.to_le_bytes());
    aad
}

fn validate_wire_record(id: &Uuid, record: &VaultRecord) -> Result<(), VaultError> {
    if record.revision == 0
        || record.kind == RecordKind::Chaff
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
        RecordKind::Chaff => return Err(VaultError::AuthenticationFailed),
    }
    Ok(())
}

fn decode_wire_files(
    wire: &SyncWirePayload,
    allow_pending_files: bool,
) -> Result<std::collections::BTreeMap<Uuid, Zeroizing<Vec<u8>>>, VaultError> {
    let mut ids = std::collections::BTreeSet::new();
    for (id, record) in &wire.records {
        if !ids.insert(*id) {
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
        let Some((_, record)) = wire.records.iter().find(|(id, _)| id == &file.file_id) else {
            return Err(VaultError::AuthenticationFailed);
        };
        let meta = record
            .file
            .as_ref()
            .ok_or(VaultError::AuthenticationFailed)?;
        if record.kind != RecordKind::File
            || meta.sha384 != file.sha384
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

fn materialize_synced_file(
    conn: &Connection,
    attachment_key: &LockedKey,
    file_id: &Uuid,
    meta: &FileMeta,
    bytes: &[u8],
) -> Result<crate::files::LocalFileStorage, VaultError> {
    if meta.byte_len as usize != bytes.len() {
        return Err(VaultError::AuthenticationFailed);
    }
    let sealed = seal_file_chunks(attachment_key, file_id, bytes)?;
    if !bool::from(sealed.sha384.as_slice().ct_eq(&meta.sha384)) {
        return Err(VaultError::AuthenticationFailed);
    }
    for (block_id, envelope) in sealed.block_ids.iter().zip(&sealed.envelopes) {
        insert_block_row(conn, block_id, envelope)?;
    }
    Ok(crate::files::LocalFileStorage {
        block_ids_base64: encode_block_ids(&sealed.block_ids),
    })
}

enum MergeOutcome {
    Inserted,
    Merged,
    Unchanged,
}

struct MergeStepOutput {
    outcome: MergeOutcome,
    blocks_mutated: bool,
    previous_kind: Option<RecordKind>,
    final_record: VaultRecord,
}

fn merge_record_row_indexed(
    conn: &Connection,
    keys: VaultKeyRing<'_>,
    state: (&mut InMemoryRuntimeIndex, &mut crate::sync::CloudSyncState),
    target: (&Uuid, &VaultRecord),
    decoded_files: &std::collections::BTreeMap<Uuid, Zeroizing<Vec<u8>>>,
    folder_scope: Option<Uuid>,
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
                meta.local_storage = Some(materialize_synced_file(
                    conn,
                    keys.attachment(),
                    id,
                    meta,
                    bytes,
                )?);
                let cas_blobs = sync_engine::cas_blob_ids_for_bytes(&sync_state.channel, bytes)?;
                sync_state.file_cas_blobs.insert(*id, cas_blobs);
                blocks_mutated = true;
            }
        }
        write_record_row(conn, keys, id, &inserted, false)?;
        index.apply_record_transition(*id, None, Some(&inserted))?;
        return Ok(MergeStepOutput {
            outcome: MergeOutcome::Inserted,
            blocks_mutated,
            previous_kind: None,
            final_record: inserted,
        });
    };
    let previous_kind = Some(local.kind);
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
            && local_meta.sha384 == merged_meta.sha384
        {
            merged_meta.local_storage = local_meta.local_storage.clone();
        }
        if merged_meta.local_storage.is_none()
            && let Some(bytes) = decoded_files.get(id)
        {
            merged_meta.local_storage = Some(materialize_synced_file(
                conn,
                keys.attachment(),
                id,
                merged_meta,
                bytes,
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
        for block_id in decode_file_block_ids(&storage.block_ids_base64)? {
            delete_block_row(conn, &block_id)?;
        }
        blocks_mutated = true;
    }
    if merged.kind == RecordKind::Tombstone && local.kind == RecordKind::File {
        sync_state.file_cas_blobs.remove(id);
        if let Some(storage) = local
            .file
            .as_ref()
            .and_then(|meta| meta.local_storage.as_ref())
        {
            for block_id in decode_file_block_ids(&storage.block_ids_base64)? {
                delete_block_row(conn, &block_id)?;
            }
            blocks_mutated = true;
        }
    }
    if merged == local {
        return Ok(MergeStepOutput {
            outcome: MergeOutcome::Unchanged,
            blocks_mutated,
            previous_kind,
            final_record: merged,
        });
    }
    insert_or_update_remote_record_row(conn, keys, id, &merged, true)?;
    index.apply_record_transition(*id, Some(&local), Some(&merged))?;
    Ok(MergeStepOutput {
        outcome: MergeOutcome::Merged,
        blocks_mutated,
        previous_kind,
        final_record: merged,
    })
}

fn ensure_unique_recipient_grants(grants: &[SealedShareEnvelope]) -> Result<(), VaultError> {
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

fn validate_incoming_parent_relations_targeted(
    conn: &Connection,
    record_key: &LockedKey,
    incoming_records: &[(Uuid, VaultRecord)],
    folder_scope: Option<Uuid>,
) -> Result<(), VaultError> {
    let incoming_by_id = incoming_records
        .iter()
        .map(|(id, record)| (*id, record))
        .collect::<std::collections::BTreeMap<_, _>>();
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
    for (record_id, record) in incoming_records {
        if record.kind == RecordKind::Real {
            if record.folder_id.is_some() && record.personal_folder_id.is_some() {
                return Err(VaultError::AuthenticationFailed);
            }
            if let Some(personal_folder_id) = record.personal_folder_id {
                if folder_scope.is_some() || personal_folder_id == *record_id {
                    return Err(VaultError::AuthenticationFailed);
                }
                if let Some(incoming_parent) = incoming_by_id.get(&personal_folder_id)
                    && !matches!(
                        incoming_parent.kind,
                        RecordKind::PersonalFolder | RecordKind::Tombstone
                    )
                {
                    return Err(VaultError::AuthenticationFailed);
                }
                if let Some((existing_kind, _)) = lookup_existing(personal_folder_id)?
                    && !matches!(
                        existing_kind,
                        RecordKind::PersonalFolder | RecordKind::Tombstone
                    )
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
        if parent_id == *file_id {
            return Err(VaultError::AuthenticationFailed);
        }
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
    Ok(())
}

fn deterministic_hlc_step(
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

fn unfile_item_against_tombstone(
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

fn reconcile_post_merge_personal_folders_targeted(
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
    let mut statement =
        conn.prepare("SELECT id, nonce, ciphertext FROM vault_items ORDER BY id")?;
    let rows = statement.query_map([], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, Vec<u8>>(1)?,
            row.get::<_, Vec<u8>>(2)?,
        ))
    })?;
    let mut existing_to_unfile = Vec::new();
    for row in rows {
        let (raw_id, nonce, ciphertext) = row?;
        let id = parse_record_row_id(&raw_id)?;
        if unfiled_ids.contains(&id) {
            continue;
        }
        let record = decrypt_record(
            keys.record(),
            &id,
            &XChaChaEnvelope {
                nonce: bytes_to_array(&nonce)?,
                ciphertext,
            },
        )?;
        if record.kind == RecordKind::Real
            && let Some(folder_id) = record.personal_folder_id
            && let Some(&(tomb_clock, tomb_ts)) = potential_folder_tombstones.get(&folder_id)
        {
            existing_to_unfile.push((id, record, tomb_clock, tomb_ts));
        }
    }
    drop(statement);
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
    Ok(unfiled_ids.into_iter().collect())
}

fn reconcile_post_merge_attachments_targeted(
    conn: &Connection,
    keys: VaultKeyRing<'_>,
    index: &mut InMemoryRuntimeIndex,
    incoming_ids: &std::collections::BTreeSet<Uuid>,
    personal_clock: &mut HlcClock,
    folder_clocks: &mut std::collections::BTreeMap<Uuid, HlcClock>,
) -> Result<Vec<Uuid>, VaultError> {
    if index.file_parents.is_empty() {
        return Ok(Vec::new());
    }
    let candidate_files = index
        .file_parents
        .iter()
        .filter_map(|(file_id, parent_id)| {
            let parent = (*parent_id)?;
            if incoming_ids.contains(file_id) || incoming_ids.contains(&parent) {
                Some((*file_id, parent))
            } else {
                None
            }
        })
        .collect::<Vec<_>>();
    if candidate_files.is_empty() {
        return Ok(Vec::new());
    }
    let now = current_wall_ms()?;
    let mut mutated_file_ids = Vec::new();
    let mut parent_cache = std::collections::BTreeMap::<Uuid, Option<Option<Uuid>>>::new();
    for (file_id, parent_id) in candidate_files {
        let parent_folder = if let Some(cached) = parent_cache.get(&parent_id) {
            *cached
        } else {
            let resolved = read_record_optional(conn, keys.record(), &parent_id)?
                .and_then(|rec| (rec.kind == RecordKind::Real).then_some(rec.folder_id));
            parent_cache.insert(parent_id, resolved);
            resolved
        };
        let Some(parent_folder) = parent_folder else {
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
        if let Some(fid) = parent_folder {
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
        } else {
            let fid = file_record
                .folder_id
                .ok_or(VaultError::AuthenticationFailed)?;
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
        }
        file_record.revision = file_record
            .revision
            .checked_add(1)
            .ok_or(VaultError::Crypto("file revision overflow"))?;
        file_record.clocks =
            clocks.into_normalized_option_for_record(&file_record, file_record.hlc);
        insert_or_update_remote_record_row(conn, keys, &file_id, &file_record, true)?;
        index.apply_record_transition(file_id, Some(&before), Some(&file_record))?;
        mutated_file_ids.push(file_id);
    }
    Ok(mutated_file_ids)
}

fn validate_folder_record_scope_single(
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packed_identity_unlock_roundtrip() -> Result<(), VaultError> {
        let directory = tempfile::TempDir::new().map_err(VaultError::Io)?;
        let path = directory.path().join("test.vault");
        let key = LockedKey::generate()?;
        let master_password = SecretString::from("test password");
        let vault = Vault::init_with_enrollment(
            &path,
            NewSlotEnrollment {
                label: "primary".into(),
                master_password: &master_password,
                keyfile_factor: &key,
                yubikey: None,
                kdf_params: KdfParams::new_for_testing()?,
            },
        )?;
        drop(vault);
        let _reopened = Vault::open_with_factors(
            &path,
            UnlockFactors {
                master_password: &master_password,
                keyfile_factor: &key,
                hardware_provider: None,
                target_slot_id: None,
            },
        )?;
        Ok(())
    }

    #[test]
    fn get_item_summary_matches_list_summaries_across_folders_attachments_and_trash()
    -> Result<(), VaultError> {
        let directory = tempfile::TempDir::new().map_err(VaultError::Io)?;
        let path = directory.path().join("summary.vault");
        let key = LockedKey::generate()?;
        let master_password = SecretString::from("summary parity test");
        let mut vault = Vault::init_with_enrollment(
            &path,
            NewSlotEnrollment {
                label: "primary".into(),
                master_password: &master_password,
                keyfile_factor: &key,
                yubikey: None,
                kdf_params: KdfParams::new_for_testing()?,
            },
        )?;
        let folder_id = vault.create_personal_folder("Engineering")?;
        let mut rec = VaultRecord {
            kind: RecordKind::Real,
            revision: 1,
            title: "GitHub Enterprise".into(),
            username: "ops@example.com".into(),
            password: "correct-horse-battery-staple".into(),
            item_type: ItemType::Login,
            totp: None,
            details: None,
            custom_fields: vec![crate::envelope::CustomField {
                label: "Environment".into(),
                kind: CustomFieldKind::Text,
                value: "production".into(),
            }],
            password_history: Vec::new(),
            history_cleared_hlc: HlcTimestamp::default(),
            url: Some("https://github.com/org".into()),
            notes: Some("Primary org login".into()),
            updated_at_unix: 1_700_000_000,
            folder_id: None,
            favorite: true,
            personal_folder_id: Some(folder_id),
            tags: vec!["ops".into(), "sso".into()],
            trashed_at_unix: None,
            hlc: HlcTimestamp::default(),
            clocks: None,
            shared_folder: None,
            file: None,
            integration_settings: None,
        };
        let item_a = vault.add_item(&rec)?;
        rec.title = "Archived Token".into();
        rec.personal_folder_id = None;
        let item_b = vault.add_item(&rec)?;

        let file_one = vault.add_file(NewFileInput {
            filename: "recovery.txt".into(),
            mime_type: "text/plain".into(),
            bytes: b"one-two-three",
            notes: None,
            folder_id: None,
            parent_id: Some(item_a),
            updated_at_unix: 1_700_000_010,
        })?;
        let file_two = vault.add_file(NewFileInput {
            filename: "trashed.txt".into(),
            mime_type: "text/plain".into(),
            bytes: b"four-five",
            notes: None,
            folder_id: None,
            parent_id: Some(item_a),
            updated_at_unix: 1_700_000_020,
        })?;
        let _ = vault.trash_file(&file_two)?;
        let _ = vault.add_file(NewFileInput {
            filename: "b-doc.txt".into(),
            mime_type: "text/plain".into(),
            bytes: b"attached-to-b",
            notes: None,
            folder_id: None,
            parent_id: Some(item_b),
            updated_at_unix: 1_700_000_030,
        })?;
        let _ = vault.trash_item(&item_b)?;

        let listed = vault.list_summaries()?;
        for expected in &listed {
            let single = vault.get_item_summary(&expected.id)?;
            assert_eq!(&single, expected);
        }
        assert!(matches!(
            vault.get_item_summary(&file_one),
            Err(VaultError::ItemNotFound(found)) if found == file_one
        ));
        Ok(())
    }

    #[test]
    fn parallel_scan_metadata_and_deferred_wal_checkpoint_roundtrip() -> Result<(), VaultError> {
        let directory = tempfile::TempDir::new().map_err(VaultError::Io)?;
        let path = directory.path().join("parallel_wal.vault");
        let key = LockedKey::generate()?;
        let master_password = SecretString::from("parallel-scan-test-password");
        let mut vault = Vault::init_with_enrollment(
            &path,
            NewSlotEnrollment {
                label: "primary".into(),
                master_password: &master_password,
                keyfile_factor: &key,
                yubikey: None,
                kdf_params: KdfParams::new_for_testing()?,
            },
        )?;
        vault.set_defer_wal_checkpoint(true);

        let folder_id = vault.create_personal_folder("Scale")?;
        let mut batch = Vec::with_capacity(320);
        for index in 0..320usize {
            batch.push(VaultRecord {
                kind: RecordKind::Real,
                revision: 1,
                title: format!("Credential #{index:04}"),
                username: format!("user{index}@example.com"),
                password: format!("secret-value-{index:04}-padding"),
                item_type: ItemType::Login,
                totp: None,
                details: None,
                custom_fields: Vec::new(),
                password_history: Vec::new(),
                history_cleared_hlc: HlcTimestamp::default(),
                url: Some(format!("https://svc{}.example.com", index % 25)),
                notes: None,
                updated_at_unix: 1_700_000_000 + i64::try_from(index).unwrap_or(0),
                folder_id: None,
                favorite: index.is_multiple_of(10),
                personal_folder_id: index.is_multiple_of(3).then_some(folder_id),
                tags: vec!["scale".into()],
                trashed_at_unix: None,
                hlc: HlcTimestamp::default(),
                clocks: None,
                shared_folder: None,
                file: None,
                integration_settings: None,
            });
        }
        let ids = vault.import_items(&batch)?;
        assert_eq!(ids.len(), 320);

        let summaries = vault.list_summaries()?;
        assert_eq!(summaries.len(), 320);
        assert_eq!(summaries.iter().filter(|item| item.favorite).count(), 32);
        assert_eq!(
            summaries
                .iter()
                .filter(|item| item.personal_folder_id == Some(folder_id))
                .count(),
            107
        );

        vault.flush_deferred_wal_checkpoint();
        let mut wal_os = path.as_os_str().to_os_string();
        wal_os.push("-wal");
        let wal_path = PathBuf::from(wal_os);
        let wal_len_after_flush = std::fs::metadata(&wal_path).map_or(0, |meta| meta.len());
        assert_eq!(wal_len_after_flush, 0);

        // Perform one more deferred write and verify Drop truncates WAL automatically.
        if let Some(first_id) = ids.first() {
            let _ = vault.trash_item(first_id)?;
        }
        drop(vault);
        let wal_len_after_drop = std::fs::metadata(&wal_path).map_or(0, |meta| meta.len());
        assert_eq!(wal_len_after_drop, 0);
        Ok(())
    }
}
