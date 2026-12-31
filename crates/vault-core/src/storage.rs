// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Private local SQLite cache engine (`vault_header`, `vault_key_slots`, `vault_items`, `vault_blocks`).
//!
//! This module implements Coyote's headless local SQLite cache (`<state_dir>/vaults/<id>.vault`),
//! pairing `O(1)` indexed session metadata with uniform padded ciphertext pools, full-fsync WAL
//! durability, and zero-metadata on-disk hygiene.
//!
//! # 1. Four-Table Zero-Metadata SQLite Schema
//!
//! Every `.vault` file contains four fixed tables with zero plaintext item titles, URLs,
//! timestamps, folder names, slot labels, public keys, password-only slots, or `CYQ1` recovery
//! slots:
//! - `vault_header`: Singleton row (`id = 1`, `version = 1`, `cipher_suite = 1` for
//!   `XChaCha20-Poly1305`) holding the 32-byte `BLAKE3` `dek_commitment` and three single-use
//!   `HKDF-SHA384` + `AES-256-GCM` envelopes derived from `DEK`: `wrapped_identity_seed`
//!   (`X25519` + `ML-KEM-1024` hybrid identity seed), `wrapped_slots_manifest` (`SlotsManifest`),
//!   and `wrapped_blocks_manifest` (`BlocksManifest`). Its 48-byte `SHA-384`
//!   `identity_commitment` cryptographically binds all unlock slots and manifests to the vault
//!   identity.
//! - `vault_key_slots`: Up to [`MAX_UNLOCK_SLOTS`] (`16`) device-bound unlock slots (`slot_id`,
//!   `factor_mask` in `1..=3`, canonical 28-byte `kdf_params`, optional 32-byte
//!   `yubikey_challenge` + canonical `yubikey_config`, and `wrapped_dek`). Every slot requires
//!   `FACTOR_KEYFILE` (`Master Password + 512-bit .key` Device Key), with optional additive
//!   YubiKey challenge-response (`FACTOR_YUBIKEY`) or daemon-enrolled biometric split-secrets.
//! - `vault_items`: Uniform `(id, nonce, ciphertext)` rows encrypted with `XChaCha20-Poly1305`
//!   under the `coyote.record.v2\0` session subkey, fresh 24-byte `XNonce`, row-ID-bound AAD, and
//!   512-byte ISO/IEC 7816-4 block padding across real items, file metadata records, personal
//!   folders, shared-folder anchors, scrubbed tombstones, singleton integration settings, and
//!   indistinguishable decoy chaff.
//! - `vault_blocks`: Uniform `(block_id, nonce, ciphertext)` `64 KiB` (`65,552`-byte ciphertext)
//!   attachment chunks and decoy blocks encrypted under the `coyote.file.v2\0` session subkey.
//!
//! # 2. 64-Row Item Chaff & 16-Block File-Pool Quantization
//!
//! - **Item pool (`vault_items`)**: Total row count is quantized to multiples of
//!   [`CHAFF_BUCKET_QUANTUM`] (`64`) with at least [`MIN_CHAFF_RESERVE`] (`16`) encrypted
//!   `RecordKind::Chaff` decoys. Bucket totals never shrink below the current high-water mark on
//!   point deletions, concealing exact item counts. Every point mutation (`insert_covered`,
//!   `update_covered`, `update_item`, `delete_item`, trash transitions) removes random chaff
//!   rows, inserts fresh chaff UUIDs, and re-encrypts existing chaff rows in-place inside the
//!   same `BEGIN IMMEDIATE` transaction so diffing SQLite pages does not isolate which logical
//!   record changed.
//! - **Block pool (`vault_blocks`)**: Total block count is quantized to multiples of `16`
//!   (`BLOCK_BUCKET_QUANTUM`) with at least `4` (`MIN_BLOCK_CHAFF_RESERVE`) `64 KiB` decoy
//!   blocks, authenticated as a complete sorted table by `SHA-384` row hashing inside
//!   `BlocksManifest`.
//!
//! # 3. `DEK`-Encrypted `SlotsManifest` & `O(1)` `VaultRuntimeIndex`
//!
//! - `SlotsManifest` is encrypted under `DEK` and bound via AAD to `identity_commitment` and the
//!   canonical `SHA-384` digest of all `vault_key_slots` rows, preventing slot-table insertion,
//!   deletion, or factor-mask tampering.
//! - Inside `SlotsManifest`, `VaultRuntimeIndex` (hydrated in RAM as `InMemoryRuntimeIndex` and
//!   zeroized on drop) maintains exact structural counts, HLC monotonicity floors, chaff
//!   `(Uuid, revision)` inventory, folder ID sets, `file_parents` mappings, and per-shared-folder
//!   member sets.
//! - Cached `PRAGMA data_version` watermarks allow [`Vault::status_posture`],
//!   [`Vault::item_count`], [`Vault::file_count`], [`Vault::has_shared_folders`], and
//!   [`Vault::get_item_summary`] to run in `O(1)` without scanning `vault_items`, while
//!   automatically re-verifying manifests whenever an external connection mutates the database.
//!
//! # 4. Streamed Multi-Core `scan_metadata`
//!
//! - Full vault scans ([`Vault::list_summaries`] and [`Vault::compact_tombstones`]) stream
//!   `vault_items` through a SQLite cursor in `4,096`-row batches.
//! - Batches of `256` or more rows fan out across up to `8` scoped worker threads using
//!   reusable `Zeroizing<Vec<u8>>` scratch buffers, projecting summaries and zeroizing decrypted
//!   `VaultRecord` plaintexts immediately before folding HLC floors, attachment byte totals, and
//!   cross-checking every structural invariant against `InMemoryRuntimeIndex` and
//!   `BlocksManifest`.
//!
//! # 5. WAL Durability & Selective vs. Deferred Checkpointing
//!
//! - Writable connections enforce `HARDENING_PRAGMAS` (`journal_mode = WAL`,
//!   `synchronous = FULL`, `fullfsync = ON`, `checkpoint_fullfsync = ON`, `secure_delete = ON`,
//!   `foreign_keys = ON`, `temp_store = MEMORY`) and commit via `BEGIN IMMEDIATE`.
//! - By default, every commit immediately runs `PRAGMA wal_checkpoint(TRUNCATE)`. Long-lived
//!   daemon sessions may enable [`Vault::set_defer_wal_checkpoint`] to coalesce routine non-secret
//!   WAL truncations onto idle ticks, while security-critical mutations—secret field rotations,
//!   password-history clearing, permanent deletions, [`Vault::empty_trash`], tombstone
//!   compaction, slot revocations, credential rotations, recovery-kit commits, Distress cache
//!   shredding, and [`Drop`]—unconditionally flush `PRAGMA wal_checkpoint(TRUNCATE)`.
//!
//! # 6. Two-Phase `CYQ1` Recovery-Kit Rotation
//!
//! - [`Vault::prepare_recovery_kit_rotation`] re-verifies the active human unlock slot and stages
//!   a new 256-bit `recovery_seed`, 37-byte `CYQ1` bundle, new blind-channel Setup Capsule, and
//!   initial checkpoint purely in memory without modifying SQLite.
//! - Once the caller writes and fsyncs `<data_dir>/<new_channel_id_hex>/` alongside quantized
//!   decoy chaff while leaving `<old_channel_id_hex>/` intact,
//!   [`Vault::commit_recovery_kit_rotation`] atomically commits the new seed and channel into
//!   `SlotsManifest` with a durable `PendingRecoveryRotation` record until the user acknowledges
//!   the new kit and the superseded directory is purged via
//!   [`Vault::acknowledge_pending_recovery_rotation`] and
//!   [`Vault::clear_pending_recovery_rotation`].
//!
//! # 7. Two-Stage Distress Cache Shredding
//!
//! - Prior to slot unlock, [`Vault::inspect_preauth_identity_commitment`] reads `vault_header`
//!   over a `query_only = ON` connection so `coyoted` can locate and test any external peppered
//!   Argon2id Distress PIN verifier.
//! - On a Distress match, Stage 1 ([`Vault::shred_slot_keys_and_manifests_at_path`]) overwrites
//!   all `vault_key_slots` `dek_salt`/`dek_nonce`/`wrapped_dek` columns plus `vault_header`
//!   `slots_manifest_*` and `blocks_manifest_*` columns in-place with CSPRNG bytes and truncates
//!   WAL—immediately bricking `DEK` recovery while preserving `identity_commitment` so retries can
//!   still locate `<locator_id>.bin` if local credential deletion was interrupted.
//! - Once local keychain, biometric, and `.key` files are verified destroyed, Stage 2
//!   ([`Vault::shred_unlock_headers_at_path`]) overwrites `dek_commitment` and
//!   `wrapped_identity_seed` as well and truncates WAL.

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

pub use sync_engine::{BootstrapOptions, EmergencyCutoverInputs, PreparedSyncDelta};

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
    emergency::{
        DEFAULT_COOLDOWN_HOURS, DEFAULT_EMERGENCY_THRESHOLD, EmergencyCapsuleParams,
        EmergencyPolicyRecord, EmergencyShareChallenge, EnrolledGuardianMeta,
        GuardianInvitePayload, GuardianInviteSpec, GuardianPassMeta,
        MAX_EMERGENCY_DISPLAY_NAME_CHARS, MAX_EMERGENCY_GUARDIANS, MAX_EMERGENCY_QUESTION_CHARS,
        PendingGuardianClaim, build_emergency_capsule_body, is_allowed_cooldown_hours,
        seal_emergency_capsule_object,
    },
    envelope::{
        CustomFieldKind, EMERGENCY_POLICY_RECORD_ID, EMERGENCY_POLICY_ROW_KEY,
        INTEGRATION_SETTINGS_RECORD_ID, INTEGRATION_SETTINGS_ROW_KEY, IntegrationSettingsRecord,
        ItemType, MAX_RECORD_CIPHERTEXT_BYTES, MAX_SLOTS_MANIFEST_CIPHERTEXT_BYTES,
        PasswordHistoryEntry, RecordKind, VaultRecord, canonical_record_row_id, decrypt_record,
        decrypt_record_with_scratch, encrypt_record, generate_chaff_record,
        is_reserved_system_record_id, normalize_password_history, unpad_payload,
    },
    files::{
        BLOCK_BUCKET_QUANTUM, BlocksManifest, DecryptedFile, FILE_BLOCK_CIPHERTEXT_BYTES, FileMeta,
        FileMetadataPatch, FileSummary, MAX_ATTACHMENTS_PER_ITEM, MAX_FILE_BYTES, MAX_VAULT_BLOCKS,
        MIN_BLOCK_CHAFF_RESERVE, NewFileInput, compute_block_row_tag,
        compute_blocks_table_commitment, decode_file_block_ids, decode_manifest_block_ids,
        encode_block_ids, open_file_chunks, seal_chaff_block, seal_file_chunks,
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

/// On-disk SQLite cache schema and cryptographic envelope format version (`1`).
pub const FORMAT_VERSION: u32 = 1;
/// Maximum number of device-bound unlock slots permitted in `vault_key_slots` (`16`).
pub const MAX_UNLOCK_SLOTS: usize = 16;
/// Row-count bucket quantum enforced across `vault_items` (`64` total rows per bucket).
pub const CHAFF_BUCKET_QUANTUM: usize = 64;
/// Minimum number of encrypted `RecordKind::Chaff` decoy rows maintained in `vault_items` (`16`).
pub const MIN_CHAFF_RESERVE: usize = 16;
/// Maximum consecutive deferred WAL commits permitted before automatic `wal_checkpoint(TRUNCATE)` (`512`).
pub const DEFERRED_WAL_MAX_COMMITS: usize = 512;
/// Byte ceiling (`32 MiB`) on `.vault-wal` size before deferred mode forces automatic WAL truncation.
const DEFERRED_WAL_MAX_BYTES: u64 = 32 * 1024 * 1024;

/// SQLite connection hardening and durability pragmas applied to every writable cache handle.
const HARDENING_PRAGMAS: &str = "
PRAGMA journal_mode = WAL;
PRAGMA synchronous = FULL;
PRAGMA fullfsync = ON;
PRAGMA checkpoint_fullfsync = ON;
PRAGMA secure_delete = ON;
PRAGMA foreign_keys = ON;
PRAGMA temp_store = MEMORY;
";

/// Zero-metadata four-table DDL initialized inside a newly created `.vault` SQLite cache.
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
    blocks_manifest_salt BLOB NOT NULL,
    blocks_manifest_nonce BLOB NOT NULL,
    wrapped_slots_manifest BLOB NOT NULL,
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

/// Non-secret summary projection of a `RecordKind::Real` vault item for list panes, search, and
/// `O(1)` status views, zeroized automatically when dropped.
#[derive(Debug, Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct ItemSummary {
    /// Stable UUID primary key of the vault item.
    #[zeroize(skip)]
    pub id: Uuid,
    /// Monotonic local/CRDT revision counter of the underlying record.
    pub revision: u64,
    /// User-facing item title.
    pub title: String,
    /// Primary username or account identifier (empty when not applicable).
    pub username: String,
    /// Logical category of the item (`Login`, `PaymentCard`, `Identity`, `SecureNote`, `SshKey`, or `ApiCredential`).
    pub item_type: ItemType,
    /// Category-appropriate secondary display subtitle derived from `VaultRecord::subtitle`.
    pub subtitle: String,
    /// Whether the item currently holds a configured TOTP secret URI/seed.
    pub has_totp: bool,
    /// Whether the item holds a non-empty primary secret (password, card number, ID number, private key, or note body).
    pub has_password: bool,
    /// Whether the item is pinned as a favorite.
    pub favorite: bool,
    /// Effective personal folder assignment, cleared to `None` if the referenced folder no longer exists.
    #[zeroize(skip)]
    pub personal_folder_id: Option<Uuid>,
    /// User-assigned organizational tags.
    pub tags: Vec<String>,
    /// Primary associated service URL, if set.
    pub url: Option<String>,
    /// Additional service URLs stored in `CustomFieldKind::Url` fields for multi-domain autofill matching.
    pub additional_urls: Vec<String>,
    /// Last modification timestamp in Unix epoch seconds.
    pub updated_at_unix: i64,
    /// Shared folder membership UUID (`None` for personal vault items).
    #[zeroize(skip)]
    pub folder_id: Option<Uuid>,
    /// Count of active (non-trashed) file attachments linked to this item (`0` while the item itself is trashed).
    pub attachment_count: usize,
    /// Aggregate logical byte size of linked file attachments.
    pub attachment_bytes: u64,
    /// Combined logical payload size of the item record plus its counted attachment bytes.
    pub total_size_bytes: u64,
    /// Optional Unix expiration timestamp derived from API credential or payment card expiry metadata.
    pub expires_at_unix: Option<i64>,
    /// Display labels of non-link custom fields defined on this item.
    pub custom_field_labels: Vec<String>,
    /// Unix timestamp when the item was moved to Trash (`None` for active items).
    pub trashed_at_unix: Option<i64>,
    /// Target item UUIDs referenced by `CustomFieldKind::ItemLink` custom fields.
    #[zeroize(skip)]
    pub linked_item_ids: Vec<Uuid>,
    /// Display labels corresponding 1:1 with `linked_item_ids`.
    pub linked_item_labels: Vec<String>,
}

/// Summary metadata for a user-created personal organizational folder (`RecordKind::PersonalFolder`).
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct PersonalFolderSummary {
    /// Stable UUID of the personal folder record.
    #[zeroize(skip)]
    pub folder_id: Uuid,
    /// Monotonic record revision counter.
    pub revision: u64,
    /// Decrypted personal folder display name (redacted in `Debug` output).
    pub name: String,
    /// Last modification timestamp in Unix epoch seconds.
    pub updated_at_unix: i64,
}

impl std::fmt::Debug for PersonalFolderSummary {
    /// Formats `PersonalFolderSummary` for diagnostics while redacting the plaintext folder `name`.
    ///
    /// # Arguments
    /// * `self` - Personal folder summary being formatted.
    /// * `formatter` - Destination `std::fmt::Formatter` sink.
    ///
    /// # Returns
    /// `std::fmt::Result` indicating whether formatting into `formatter` succeeded.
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

/// Borrowed multi-factor authentication credentials presented to unlock or re-verify a key slot.
#[derive(Clone, Copy)]
pub struct UnlockFactors<'a> {
    /// Master Password secret supplied for Argon2id slot key derivation (or biometric split-secret password half).
    pub master_password: &'a SecretString,
    /// Mandatory non-zero 512-bit Device Key factor (`.key` or biometric split-secret key half) in locked memory.
    pub keyfile_factor: &'a LockedKey,
    /// Optional YubiKey challenge-response provider required when unlocking `FACTOR_YUBIKEY` slots.
    pub hardware_provider: Option<&'a dyn HardwareKeyProvider>,
    /// Optional explicit slot UUID to target; when `None`, all factor-compatible slots are tried.
    pub target_slot_id: Option<Uuid>,
}

/// Borrowed enrollment parameters for creating or rotating a device-bound unlock slot in `vault_key_slots`.
pub struct NewSlotEnrollment<'a> {
    /// Validated human-readable or `biometric:<id>` slot label stored encrypted inside `SlotsManifest`.
    pub label: String,
    /// Master Password secret bound into the Argon2id slot KEK.
    pub master_password: &'a SecretString,
    /// Mandatory non-zero 512-bit Device Key factor mixed into the RFC 9106 Argon2id secret pepper.
    pub keyfile_factor: &'a LockedKey,
    /// Optional YubiKey hardware configuration and challenge-response provider for 3-factor slots.
    pub yubikey: Option<(&'a YubiKeyConfig, &'a dyn HardwareKeyProvider)>,
    /// Validated Argon2id cost and salt parameters for this slot.
    pub kdf_params: KdfParams,
}

/// Owned enrollment bundle returned by deferred slot-builder closures in [`Vault::add_slot_with`].
pub struct OwnedSlotEnrollment<'a> {
    /// Validated slot label to persist inside `DEK`-encrypted `SlotsManifest`.
    pub label: String,
    /// Owned Master Password verified in constant time against the active human unlock credentials.
    pub master_password: SecretString,
    /// Owned 512-bit Device Key factor verified in constant time against the active Device Key.
    pub keyfile_factor: LockedKey,
    /// Optional owned YubiKey configuration paired with a borrowed hardware challenge-response provider.
    pub yubikey: Option<(YubiKeyConfig, &'a dyn HardwareKeyProvider)>,
    /// Validated Argon2id cost and salt parameters for the new slot.
    pub kdf_params: KdfParams,
}

/// Authenticated summary of an enrolled unlock slot combining `vault_key_slots` factor metadata
/// with `DEK`-encrypted `SlotsManifest` label and creation timestamp.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct KeySlotSummary {
    /// Unique UUID of the unlock slot.
    #[zeroize(skip)]
    pub slot_id: Uuid,
    /// Decrypted slot label from `SlotsManifest` (redacted in `Debug` output).
    pub label: String,
    /// Always `true` for valid v1 Coyote slots (`FACTOR_KEYFILE` is mandatory).
    pub requires_keyfile: bool,
    /// Optional YubiKey hardware factor configuration bound to this slot.
    #[zeroize(skip)]
    pub yubikey_config: Option<YubiKeyConfig>,
    /// Slot enrollment timestamp in Unix epoch seconds.
    pub created_at_unix: i64,
}

impl std::fmt::Debug for KeySlotSummary {
    /// Formats `KeySlotSummary` for diagnostics while redacting the decrypted slot `label`.
    ///
    /// # Arguments
    /// * `self` - Enrolled key slot summary being formatted.
    /// * `formatter` - Destination `std::fmt::Formatter` sink.
    ///
    /// # Returns
    /// `std::fmt::Result` indicating whether formatting into `formatter` succeeded.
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

/// Unauthenticated pre-unlock factor requirements inspected read-only from `vault_key_slots` so
/// clients know whether to prompt for YubiKey presence or FIDO2 touch before running Argon2id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PreAuthSlotInfo {
    /// Slot UUID from `vault_key_slots.slot_id`.
    pub slot_id: Uuid,
    /// Whether `FACTOR_KEYFILE` is set in `factor_mask` (mandatory on all valid slots).
    pub requires_keyfile: bool,
    /// Whether `FACTOR_YUBIKEY` is set in `factor_mask`.
    pub requires_yubikey: bool,
    /// Whether the slot's YubiKey configuration uses `Fido2HmacSecret` rather than `OtpHmacSha1`.
    pub is_fido2: bool,
}

/// Parsed in-memory representation of the singleton `vault_header` row (`id = 1`).
struct Header {
    cipher_suite: u8,
    dek_commitment: [u8; 32],
    wrapped_identity: DerivedAeadEnvelope,
    slots_manifest: DerivedAeadEnvelope,
    blocks_manifest: DerivedAeadEnvelope,
}

impl Header {
    /// Computes the 48-byte `SHA-384` identity commitment over `(FORMAT_VERSION, cipher_suite,
    /// dek_commitment, wrapped_identity)` used as AAD across unlock slots, manifests, and Distress
    /// PIN verifier locators.
    ///
    /// # Arguments
    /// * `self` - Parsed `vault_header` row containing `dek_commitment` and `wrapped_identity`.
    ///
    /// # Returns
    /// Deterministic 48-byte `[u8; 48]` `SHA-384` identity commitment digest.
    fn identity_commitment(&self) -> [u8; 48] {
        identity_envelope_commitment(
            FORMAT_VERSION,
            self.cipher_suite,
            &self.dek_commitment,
            &self.wrapped_identity,
        )
    }
}

/// Parsed in-memory representation of a single `vault_key_slots` row and its canonical byte blobs.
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

/// Import tuple pairing a real `VaultRecord` with its `(filename, raw_bytes)` file attachments.
pub type EntryWithAttachments = (VaultRecord, Vec<(String, Zeroizing<Vec<u8>>)>);
/// Pre-assigned `(item_id, record, attachments)` tuple for deterministic batch imports.
pub type PreparedImportEntry = (Uuid, VaultRecord, Vec<(String, Zeroizing<Vec<u8>>)>);
/// Batch import result tuple containing `(personal_folder_ids, item_ids, attachment_file_ids)`.
pub type ImportedBatchIds = (Vec<Uuid>, Vec<Uuid>, Vec<Uuid>);

/// Receipt returned after rotating the Master Password and KDF parameters across human unlock slots.
pub struct CredentialRotation {
    /// UUID of the primary human unlock slot verified to authorize the credential rotation.
    pub slot_id: Uuid,
}

/// Staged two-phase `CYQ1` Recovery Kit rotation prepared purely in memory without modifying SQLite.
pub struct PreparedRecoveryKitRotation {
    /// Newly generated 37-byte `CYQ1` recovery payload and ISO/IEC 18004 QR SVG/matrix bundle.
    pub recovery_qr: RecoveryQrBundle,
    /// Hex-encoded blind channel directory name superseded once rotation completes.
    pub old_channel_id_hex: String,
    /// Hex-encoded blind channel directory name where the staged capsule and checkpoint must be published.
    pub new_channel_id_hex: String,
    /// Outer `512 KiB` blind-sync frame containing the two-layer Setup Capsule for the new channel.
    pub capsule: crate::sync::CloudSyncFrame,
    /// Full initial blind-sync checkpoint and CAS attachment slices encrypted under the new channel keys.
    pub checkpoint: crate::sync::SyncCheckpointExport,
    /// Optional refreshed `0x07` Emergency Capsule (`policy_epoch + 1`) sealed under a fresh $K_{\text{emg}}'$
    /// and the existing $K_{\text{loc}}$ when an active [`EmergencyPolicyRecord`] is configured.
    pub emergency_capsule: Option<crate::sync::CloudSyncFrame>,
    /// Derived symmetric keys and epoch metadata for the new blind-sync channel.
    pub channel_secrets: crate::sync::SyncChannelSecrets,
    recovery_seed: LockedKey,
    staged_sync_state: crate::sync::CloudSyncState,
    staged_emergency_policy_record: Option<VaultRecord>,
    expected_emergency_policy_stamp: Option<(u64, HlcTimestamp, u64)>,
}

/// Input entry describing one trusted contact to enroll in an [`EmergencyPolicySpec`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuardianEnrollmentInput {
    /// Human-readable contact label (`1..=64` chars, e.g. `"Alex"`).
    pub label: String,
    /// Exported post-quantum [`RecipientKeyBundle`] (`.coyote-contact`) of the trusted contact.
    pub public_key_bundle: RecipientKeyBundle,
}

/// Desired policy configuration supplied to [`Vault::configure_emergency_recovery`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EmergencyPolicySpec {
    /// Human-readable owner vault label displayed on contacts' passes (`1..=64` chars).
    pub owner_display_name: String,
    /// Quorum threshold (`1..=guardians.len() <= 8`, default `2` for `2-of-3`).
    pub threshold: u8,
    /// Waiting-period tier in hours (`0 | 24 | 48 | 72`, default `48`).
    pub cooldown_hours: u16,
    /// Optional personal verification prompt (`<= 160` chars) displayed during the live SAS call.
    pub verification_question: Option<String>,
    /// Ordered contact list (`1..=8`, distinct fingerprints and distinct from owner's public key).
    pub guardians: Vec<GuardianEnrollmentInput>,
}

/// Committed result of [`Vault::configure_emergency_recovery`] ready for `<data_dir>` publication
/// and `.coyote-guardian` (`CYGI1-...`) invite delivery.
pub struct ConfiguredEmergencyRecovery {
    /// Newly persisted [`EmergencyPolicyRecord`].
    pub policy: EmergencyPolicyRecord,
    /// Per-contact `(EnrolledGuardianMeta, CYGI1_token)` pairs (`1..=total_guardians`).
    pub invites: Vec<(EnrolledGuardianMeta, String)>,
    /// Uniform `524,288`-byte `0x07` [`crate::sync::CloudSyncFrame`] to write into `<data_dir>/<channel>/`.
    pub capsule_frame: crate::sync::CloudSyncFrame,
    /// Optional previous `0x07` `object_id` superseded once `capsule_frame` is committed.
    pub previous_capsule_object_id: Option<[u8; 16]>,
}

/// Borrowed bundle pairing the vault `DEK` with unlock-time `BLAKE3` domain `SessionSubkeys`.
#[derive(Clone, Copy)]
pub(super) struct VaultKeyRing<'a> {
    pub(super) dek: &'a LockedKey,
    pub(super) subkeys: &'a SessionSubkeys,
}

impl<'a> VaultKeyRing<'a> {
    /// Constructs a borrowed `VaultKeyRing` view over the active `DEK` and `SessionSubkeys`.
    ///
    /// # Arguments
    /// * `dek` - Page-locked 256-bit vault Data Encryption Key.
    /// * `subkeys` - Page-locked `BLAKE3` domain subkeys derived from `dek`.
    ///
    /// # Returns
    /// Borrowed `VaultKeyRing` handle for record, attachment, and manifest operations.
    pub(super) fn new(dek: &'a LockedKey, subkeys: &'a SessionSubkeys) -> Self {
        Self { dek, subkeys }
    }

    /// Returns the `coyote.record.v2\0` `XChaCha20-Poly1305` subkey used for `vault_items` rows.
    ///
    /// # Arguments
    /// * `self` - Borrowed key ring containing the active session subkeys.
    ///
    /// # Returns
    /// Reference to the page-locked `LockedKey` for `vault_items` record encryption and decryption.
    pub(super) fn record(self) -> &'a LockedKey {
        &self.subkeys.record_key
    }

    /// Returns the `coyote.file.v2\0` `XChaCha20-Poly1305` subkey used for `vault_blocks` chunks.
    ///
    /// # Arguments
    /// * `self` - Borrowed key ring containing the active session subkeys.
    ///
    /// # Returns
    /// Reference to the page-locked `LockedKey` for `vault_blocks` chunk and chaff encryption.
    pub(super) fn attachment(self) -> &'a LockedKey {
        &self.subkeys.attachment_key
    }
}

/// `O(1)` unlocked vault posture read directly from `DEK`-encrypted [`SlotsManifest`] without
/// scanning `vault_items`.
#[derive(Clone)]
pub struct VaultStatusPosture {
    /// Total `RecordKind::Real` items in the vault (active plus trashed).
    pub total_real_items: usize,
    /// Active (non-trashed) `RecordKind::Real` items in the vault.
    pub active_real_items: usize,
    /// Total `RecordKind::File` records in the vault (active plus trashed).
    pub total_files: usize,
    /// Whether a rotated blind-sync Setup Capsule is staged awaiting publication to `<data_dir>`.
    pub sync_capsule_rekey_pending: bool,
    /// Whether a committed `CYQ1` recovery-kit rotation is awaiting acknowledgment or old-channel purge.
    pub pending_recovery_rotation: bool,
    /// Minimum `object_bytes` upgrade required if a peer advertised a newer supported sync frame size.
    pub required_upgrade_bytes: Option<u32>,
    /// Decrypted Lookout, cadence, export, breach-cache, and Velocity Guard posture from `SlotsManifest`.
    pub security_state: crate::lookout::VaultSecurityState,
}

/// Upper bound (`8 MiB`) on decoded chaff `(Uuid, revision)` index bytes inside `VaultRuntimeIndex`.
pub const MAX_INDEX_CHAFF_BYTES: usize = 8 * 1024 * 1024;
/// Maximum number of shared folders tracked in `InMemoryRuntimeIndex`.
pub const MAX_INDEX_SHARED_FOLDERS: usize = 4_096;
/// Maximum number of personal folders tracked in `InMemoryRuntimeIndex`.
pub const MAX_INDEX_PERSONAL_FOLDERS: usize = 16_384;
/// Maximum number of file records tracked in `InMemoryRuntimeIndex`.
pub const MAX_INDEX_FILES: usize = 65_536;
/// Maximum aggregate number of shared-folder member record references tracked across all shared folders.
pub const MAX_INDEX_SHARED_MEMBERS: usize = crate::sync::MAX_CHECKPOINT_RECORDS + MAX_INDEX_FILES;
/// Maximum number of trashed item and file UUIDs tracked in `InMemoryRuntimeIndex`.
pub const MAX_INDEX_TRASHED_RECORDS: usize = crate::sync::MAX_CHECKPOINT_RECORDS + MAX_INDEX_FILES;
/// Maximum number of `RecordKind::GuardianPass` rows tracked in `InMemoryRuntimeIndex` (`64`).
pub const MAX_INDEX_GUARDIAN_PASSES: usize = 64;
/// Maximum raw decoded byte budget for packed `personal_folder_members_base64` frames
/// (`16,384` `20`-byte folder headers plus `262,144` `16`-byte member UUIDs).
const MAX_PERSONAL_FOLDER_MEMBERS_RAW_BYTES: usize =
    (MAX_INDEX_PERSONAL_FOLDERS * 20) + (crate::sync::MAX_CHECKPOINT_RECORDS * 16);

/// Hydrated in-memory structural index mirrored inside `DEK`-encrypted `SlotsManifest.runtime_index`
/// for `O(1)` counts, point lookups, chaff selection, trash purging, and HLC floor enforcement.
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
    pub(super) files_by_parent: std::collections::BTreeMap<Uuid, std::collections::BTreeSet<Uuid>>,
    pub(super) shared_folder_members:
        std::collections::BTreeMap<Uuid, std::collections::BTreeSet<Uuid>>,
    pub(super) personal_folder_members:
        std::collections::BTreeMap<Uuid, std::collections::BTreeSet<Uuid>>,
    pub(super) unresolved_personal_folder_members:
        std::collections::BTreeMap<Uuid, std::collections::BTreeSet<Uuid>>,
    pub(super) trashed_record_ids: std::collections::BTreeSet<Uuid>,
    pub(super) guardian_pass_ids: std::collections::BTreeSet<Uuid>,
}

impl Zeroize for InMemoryRuntimeIndex {
    /// Scrubs all structural counters, HLC timestamps, chaff revisions, and folder/file/trash maps in RAM.
    ///
    /// # Arguments
    /// * `self` - Mutable runtime index whose counters, clocks, and collections will be cleared.
    ///
    /// # Returns
    /// `()` after zeroizing scalar counters/HLCs and clearing all in-memory index collections.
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
        self.files_by_parent.clear();
        self.shared_folder_members.clear();
        self.personal_folder_members.clear();
        self.unresolved_personal_folder_members.clear();
        self.trashed_record_ids.clear();
        self.guardian_pass_ids.clear();
    }
}

impl ZeroizeOnDrop for InMemoryRuntimeIndex {}

impl Drop for InMemoryRuntimeIndex {
    /// Automatically scrubs the in-memory runtime index via [`Zeroize::zeroize`] when dropped.
    ///
    /// # Arguments
    /// * `self` - Runtime index instance leaving scope.
    ///
    /// # Returns
    /// `()` after zeroizing all tracked vault structural metadata in memory.
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Packs a sorted `BTreeSet<Uuid>` into unpadded standard Base64 of raw 16-byte big-endian UUIDs
/// using a transient `Zeroizing<Vec<u8>>` staging buffer.
///
/// # Arguments
/// * `ids` - Sorted set of UUIDs to serialize for `VaultRuntimeIndex` persistence.
///
/// # Returns
/// Unpadded standard Base64 string encoding `ids.len() * 16` raw UUID bytes.
fn encode_uuid_set_base64(ids: &std::collections::BTreeSet<Uuid>) -> String {
    let mut raw = Zeroizing::new(Vec::with_capacity(ids.len().saturating_mul(16)));
    for id in ids {
        raw.extend_from_slice(id.as_bytes());
    }
    STANDARD_NO_PAD.encode(raw.as_slice())
}

/// Decodes and validates an unpadded Base64-encoded set of unique 16-byte UUIDs from
/// `VaultRuntimeIndex`, rejecting duplicates, trailing bytes, or the reserved singleton
/// `INTEGRATION_SETTINGS_RECORD_ID`.
///
/// # Arguments
/// * `encoded` - Unpadded Base64 string produced by `encode_uuid_set_base64`.
/// * `max_entries` - Maximum number of 16-byte UUID entries allowed before pre-allocation rejection.
///
/// # Returns
/// Validated `BTreeSet<Uuid>`, or `Err(VaultError::AuthenticationFailed)` if malformed or out of bounds.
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
        if is_reserved_system_record_id(&id) || !out.insert(id) {
            return Err(VaultError::AuthenticationFailed);
        }
    }
    Ok(out)
}

/// Packs `personal_folder_members` into a single unpadded standard Base64 string encoding
/// contiguous binary frames `[folder_id: 16B][member_count: u32_le][member_id: 16B * member_count]...`
/// sorted strictly ascending by `folder_id` and `member_id`.
///
/// # Arguments
/// * `folder_members` - Map of personal folder UUIDs to their sorted member item UUID sets.
///
/// # Returns
/// Unpadded standard Base64 string (or empty `String` when no non-empty folder sets exist), or
/// `Err(VaultError::Crypto)` if any member count exceeds `u32::MAX`.
fn encode_personal_folder_members_base64(
    folder_members: &std::collections::BTreeMap<Uuid, std::collections::BTreeSet<Uuid>>,
) -> Result<String, VaultError> {
    let raw_cap = folder_members
        .values()
        .filter(|members| !members.is_empty())
        .fold(0usize, |acc, members| {
            acc.saturating_add(20usize.saturating_add(members.len().saturating_mul(16)))
        });
    if raw_cap == 0 {
        return Ok(String::new());
    }
    let mut raw = Zeroizing::new(Vec::with_capacity(raw_cap));
    for (folder_id, members) in folder_members {
        if members.is_empty() {
            continue;
        }
        let count = u32::try_from(members.len())
            .map_err(|_| VaultError::Crypto("vault structural index capacity limit reached"))?;
        raw.extend_from_slice(folder_id.as_bytes());
        raw.extend_from_slice(&count.to_le_bytes());
        for member_id in members {
            raw.extend_from_slice(member_id.as_bytes());
        }
    }
    Ok(STANDARD_NO_PAD.encode(raw.as_slice()))
}

/// Decodes and validates a packed binary `personal_folder_members_base64` frame stream, rejecting
/// unsorted or duplicate `folder_id`s, `member_count == 0`, unsorted or duplicate `member_id`s,
/// reserved singleton IDs, self-membership, capacity overflows, or trailing bytes.
///
/// # Arguments
/// * `encoded` - Unpadded Base64 string produced by `encode_personal_folder_members_base64`.
///
/// # Returns
/// Validated `BTreeMap<Uuid, BTreeSet<Uuid>>`, or `Err(VaultError::AuthenticationFailed)` if malformed.
fn decode_personal_folder_members_base64(
    encoded: &str,
) -> Result<std::collections::BTreeMap<Uuid, std::collections::BTreeSet<Uuid>>, VaultError> {
    if encoded.is_empty() {
        return Ok(std::collections::BTreeMap::new());
    }
    let decoded = crate::pqc::decode_base64_bounded(encoded, MAX_PERSONAL_FOLDER_MEMBERS_RAW_BYTES)
        .map_err(|_| VaultError::AuthenticationFailed)?;
    if decoded.is_empty() {
        return Err(VaultError::AuthenticationFailed);
    }
    let mut rest = decoded.as_slice();
    let mut out = std::collections::BTreeMap::new();
    let mut prev_folder: Option<Uuid> = None;
    let mut total_members = 0usize;
    while !rest.is_empty() {
        let (header, after_header) = rest
            .split_at_checked(20)
            .ok_or(VaultError::AuthenticationFailed)?;
        let (fid_bytes, count_bytes) = header
            .split_at_checked(16)
            .ok_or(VaultError::AuthenticationFailed)?;
        let folder_id = Uuid::from_bytes(bytes_to_array(fid_bytes)?);
        if is_reserved_system_record_id(&folder_id)
            || prev_folder.is_some_and(|prev| folder_id <= prev)
            || out.len() >= MAX_INDEX_PERSONAL_FOLDERS
        {
            return Err(VaultError::AuthenticationFailed);
        }
        let member_count = u32::from_le_bytes(bytes_to_array(count_bytes)?) as usize;
        if member_count == 0 || member_count > crate::sync::MAX_CHECKPOINT_RECORDS {
            return Err(VaultError::AuthenticationFailed);
        }
        total_members = total_members
            .checked_add(member_count)
            .ok_or(VaultError::AuthenticationFailed)?;
        if total_members > crate::sync::MAX_CHECKPOINT_RECORDS {
            return Err(VaultError::AuthenticationFailed);
        }
        let member_byte_len = member_count
            .checked_mul(16)
            .ok_or(VaultError::AuthenticationFailed)?;
        let (member_bytes, tail) = after_header
            .split_at_checked(member_byte_len)
            .ok_or(VaultError::AuthenticationFailed)?;
        let (chunks, rem) = member_bytes.as_chunks::<16>();
        if !rem.is_empty() {
            return Err(VaultError::AuthenticationFailed);
        }
        let mut members = std::collections::BTreeSet::new();
        let mut prev_member: Option<Uuid> = None;
        for chunk in chunks {
            let member_id = Uuid::from_bytes(*chunk);
            if is_reserved_system_record_id(&member_id)
                || member_id == folder_id
                || prev_member.is_some_and(|prev| member_id <= prev)
            {
                return Err(VaultError::AuthenticationFailed);
            }
            prev_member = Some(member_id);
            members.insert(member_id);
        }
        prev_folder = Some(folder_id);
        out.insert(folder_id, members);
        rest = tail;
    }
    Ok(out)
}

impl InMemoryRuntimeIndex {
    /// Computes the total expected `vault_items` row count (`non_chaff_rows + chaff_entries.len()`)
    /// with checked `u32` arithmetic.
    ///
    /// # Arguments
    /// * `self` - In-memory runtime index holding non-chaff and chaff counts.
    ///
    /// # Returns
    /// Total `u32` row count in `vault_items`, or `Err(VaultError::AuthenticationFailed)` on overflow.
    fn total_rows(&self) -> Result<u32, VaultError> {
        let chaff_len = u32::try_from(self.chaff_entries.len())
            .map_err(|_| VaultError::AuthenticationFailed)?;
        self.non_chaff_rows
            .checked_add(chaff_len)
            .ok_or(VaultError::AuthenticationFailed)
    }

    /// Hydrates and validates an `InMemoryRuntimeIndex` from its `DEK`-decrypted
    /// `VaultRuntimeIndex` representation inside `SlotsManifest`, enforcing 64-row quantization,
    /// `MIN_CHAFF_RESERVE`, uniqueness, and disjointness between chaff and structural IDs.
    ///
    /// # Arguments
    /// * `persisted` - Deserialized `VaultRuntimeIndex` stored inside `SlotsManifest`.
    ///
    /// # Returns
    /// Validated `InMemoryRuntimeIndex`, or `Err(VaultError::AuthenticationFailed)` on any structural tampering.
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
            if revision == 0 || is_reserved_system_record_id(&id) || !seen_chaff.insert(id) {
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
        let mut files_by_parent =
            std::collections::BTreeMap::<Uuid, std::collections::BTreeSet<Uuid>>::new();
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
                if is_reserved_system_record_id(&file_id) {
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
                        if is_reserved_system_record_id(&pid) || pid == file_id {
                            return Err(VaultError::AuthenticationFailed);
                        }
                        Some(pid)
                    }
                    _ => return Err(VaultError::AuthenticationFailed),
                };
                if file_parents.insert(file_id, parent_id).is_some() {
                    return Err(VaultError::AuthenticationFailed);
                }
                if let Some(pid) = parent_id {
                    files_by_parent.entry(pid).or_default().insert(file_id);
                }
            }
        }
        if persisted.shared_folder_members_base64.len() > MAX_INDEX_SHARED_FOLDERS {
            return Err(VaultError::AuthenticationFailed);
        }
        let mut shared_folder_members = std::collections::BTreeMap::new();
        let mut total_members = 0usize;
        for (folder_id, encoded) in &persisted.shared_folder_members_base64 {
            if !shared_folder_ids.contains(folder_id) {
                return Err(VaultError::AuthenticationFailed);
            }
            let members = decode_uuid_set_base64(encoded, MAX_INDEX_SHARED_MEMBERS)?;
            if members.is_empty() {
                return Err(VaultError::AuthenticationFailed);
            }
            total_members = total_members
                .checked_add(members.len())
                .ok_or(VaultError::AuthenticationFailed)?;
            if total_members > MAX_INDEX_SHARED_MEMBERS {
                return Err(VaultError::AuthenticationFailed);
            }
            shared_folder_members.insert(*folder_id, members);
        }
        let personal_folder_members =
            decode_personal_folder_members_base64(&persisted.personal_folder_members_base64)?;
        let unresolved_personal_folder_members = decode_personal_folder_members_base64(
            &persisted.unresolved_personal_folder_members_base64,
        )?;
        let trashed_record_ids = decode_uuid_set_base64(
            &persisted.trashed_record_ids_base64,
            MAX_INDEX_TRASHED_RECORDS,
        )?;
        let guardian_pass_ids = decode_uuid_set_base64(
            &persisted.guardian_pass_ids_base64,
            MAX_INDEX_GUARDIAN_PASSES,
        )?;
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
            files_by_parent,
            shared_folder_members,
            personal_folder_members,
            unresolved_personal_folder_members,
            trashed_record_ids,
            guardian_pass_ids,
        };
        index.validate_structural_invariants(false)?;
        Ok(index)
    }

    /// Enforces symmetric read/write capacity ceilings, 64-row quantization, `MIN_CHAFF_RESERVE`,
    /// strict greenfield trash parity (`trashed_non_files == trashed_real`), reserved-singleton
    /// exclusions, and full UUID disjointness across chaff, folders, files, and trash sets.
    ///
    /// # Arguments
    /// * `self` - Candidate runtime index being hydrated (`is_write == false`) or serialized (`is_write == true`).
    /// * `is_write` - When `true`, returns `VaultError::Crypto` on capacity-limit overflow so a
    ///   mutating transaction rolls back cleanly before committing an unreadable manifest.
    ///
    /// # Returns
    /// `Ok(())` when every structural and capacity invariant holds, or `Err(VaultError)` otherwise.
    fn validate_structural_invariants(&self, is_write: bool) -> Result<(), VaultError> {
        let capacity_err = || {
            if is_write {
                VaultError::Crypto("vault structural index capacity limit reached")
            } else {
                VaultError::AuthenticationFailed
            }
        };
        if self
            .chaff_entries
            .len()
            .checked_mul(24)
            .is_none_or(|bytes| bytes > MAX_INDEX_CHAFF_BYTES)
            || self.shared_folder_ids.len() > MAX_INDEX_SHARED_FOLDERS
            || self.folder_hlc_floors.len() > MAX_INDEX_SHARED_FOLDERS
            || self.personal_folder_ids.len() > MAX_INDEX_PERSONAL_FOLDERS
            || self.file_parents.len() > MAX_INDEX_FILES
            || self.shared_folder_members.len() > MAX_INDEX_SHARED_FOLDERS
            || self.personal_folder_members.len() > MAX_INDEX_PERSONAL_FOLDERS
            || self.unresolved_personal_folder_members.len() > MAX_INDEX_PERSONAL_FOLDERS
            || self.trashed_record_ids.len() > MAX_INDEX_TRASHED_RECORDS
            || self.guardian_pass_ids.len() > MAX_INDEX_GUARDIAN_PASSES
        {
            return Err(capacity_err());
        }
        if self.chaff_entries.len() < MIN_CHAFF_RESERVE {
            return Err(VaultError::AuthenticationFailed);
        }
        let mut seen_chaff = std::collections::BTreeSet::new();
        for (id, revision) in &self.chaff_entries {
            if *revision == 0 || is_reserved_system_record_id(id) || !seen_chaff.insert(*id) {
                return Err(VaultError::AuthenticationFailed);
            }
        }
        let mut total_members = 0usize;
        let mut seen_shared_members = std::collections::BTreeSet::new();
        for (folder_id, members) in &self.shared_folder_members {
            if is_reserved_system_record_id(folder_id)
                || !self.shared_folder_ids.contains(folder_id)
            {
                return Err(VaultError::AuthenticationFailed);
            }
            if members.is_empty() {
                continue;
            }
            total_members = total_members
                .checked_add(members.len())
                .ok_or_else(capacity_err)?;
            if total_members > MAX_INDEX_SHARED_MEMBERS {
                return Err(capacity_err());
            }
            for member_id in members {
                if is_reserved_system_record_id(member_id)
                    || member_id == folder_id
                    || seen_chaff.contains(member_id)
                    || self.shared_folder_ids.contains(member_id)
                    || self.personal_folder_ids.contains(member_id)
                    || self.guardian_pass_ids.contains(member_id)
                    || !seen_shared_members.insert(*member_id)
                {
                    return Err(VaultError::AuthenticationFailed);
                }
            }
        }
        let mut total_personal_members = 0usize;
        let mut seen_personal_members = std::collections::BTreeSet::new();
        for (folder_id, members) in &self.personal_folder_members {
            if is_reserved_system_record_id(folder_id)
                || !self.personal_folder_ids.contains(folder_id)
                || self
                    .unresolved_personal_folder_members
                    .contains_key(folder_id)
                || seen_chaff.contains(folder_id)
                || self.shared_folder_ids.contains(folder_id)
                || self.file_parents.contains_key(folder_id)
                || self.files_by_parent.contains_key(folder_id)
                || seen_shared_members.contains(folder_id)
                || self.trashed_record_ids.contains(folder_id)
                || self.guardian_pass_ids.contains(folder_id)
            {
                return Err(VaultError::AuthenticationFailed);
            }
            if members.is_empty() {
                continue;
            }
            total_personal_members = total_personal_members
                .checked_add(members.len())
                .ok_or_else(capacity_err)?;
            if total_personal_members > crate::sync::MAX_CHECKPOINT_RECORDS {
                return Err(capacity_err());
            }
            if total_personal_members > self.total_real_items as usize {
                return Err(VaultError::AuthenticationFailed);
            }
            for member_id in members {
                if is_reserved_system_record_id(member_id)
                    || member_id == folder_id
                    || seen_chaff.contains(member_id)
                    || self.shared_folder_ids.contains(member_id)
                    || self.personal_folder_ids.contains(member_id)
                    || self.personal_folder_members.contains_key(member_id)
                    || self
                        .unresolved_personal_folder_members
                        .contains_key(member_id)
                    || self.file_parents.contains_key(member_id)
                    || seen_shared_members.contains(member_id)
                    || self.guardian_pass_ids.contains(member_id)
                    || !seen_personal_members.insert(*member_id)
                {
                    return Err(VaultError::AuthenticationFailed);
                }
            }
        }
        for (folder_id, members) in &self.unresolved_personal_folder_members {
            if is_reserved_system_record_id(folder_id)
                || self.personal_folder_ids.contains(folder_id)
                || self.personal_folder_members.contains_key(folder_id)
                || seen_chaff.contains(folder_id)
                || self.shared_folder_ids.contains(folder_id)
                || self.file_parents.contains_key(folder_id)
                || self.files_by_parent.contains_key(folder_id)
                || seen_shared_members.contains(folder_id)
                || self.trashed_record_ids.contains(folder_id)
                || self.guardian_pass_ids.contains(folder_id)
            {
                return Err(VaultError::AuthenticationFailed);
            }
            if members.is_empty() {
                continue;
            }
            total_personal_members = total_personal_members
                .checked_add(members.len())
                .ok_or_else(capacity_err)?;
            if total_personal_members > crate::sync::MAX_CHECKPOINT_RECORDS {
                return Err(capacity_err());
            }
            if total_personal_members > self.total_real_items as usize {
                return Err(VaultError::AuthenticationFailed);
            }
            for member_id in members {
                if is_reserved_system_record_id(member_id)
                    || member_id == folder_id
                    || seen_chaff.contains(member_id)
                    || self.shared_folder_ids.contains(member_id)
                    || self.personal_folder_ids.contains(member_id)
                    || self.personal_folder_members.contains_key(member_id)
                    || self
                        .unresolved_personal_folder_members
                        .contains_key(member_id)
                    || self.file_parents.contains_key(member_id)
                    || seen_shared_members.contains(member_id)
                    || self.guardian_pass_ids.contains(member_id)
                    || !seen_personal_members.insert(*member_id)
                {
                    return Err(VaultError::AuthenticationFailed);
                }
            }
        }
        if self
            .shared_folder_ids
            .iter()
            .any(is_reserved_system_record_id)
            || self
                .personal_folder_ids
                .iter()
                .any(is_reserved_system_record_id)
            || self
                .trashed_record_ids
                .iter()
                .any(is_reserved_system_record_id)
            || self
                .guardian_pass_ids
                .iter()
                .any(is_reserved_system_record_id)
        {
            return Err(VaultError::AuthenticationFailed);
        }
        for (file_id, parent_id) in &self.file_parents {
            if is_reserved_system_record_id(file_id) {
                return Err(VaultError::AuthenticationFailed);
            }
            if let Some(pid) = parent_id
                && (is_reserved_system_record_id(pid)
                    || pid == file_id
                    || seen_chaff.contains(pid)
                    || self.shared_folder_ids.contains(pid)
                    || self.personal_folder_ids.contains(pid)
                    || self.personal_folder_members.contains_key(pid)
                    || self.unresolved_personal_folder_members.contains_key(pid)
                    || self.file_parents.contains_key(pid)
                    || self.guardian_pass_ids.contains(pid))
            {
                return Err(VaultError::AuthenticationFailed);
            }
        }
        let total = self.total_rows()? as usize;
        let min_structural = self
            .shared_folder_ids
            .len()
            .saturating_add(self.personal_folder_ids.len())
            .saturating_add(self.file_parents.len())
            .saturating_add(self.guardian_pass_ids.len())
            .saturating_add(self.total_real_items as usize);
        let trashed_real = self.total_real_items.saturating_sub(self.active_real_items) as usize;
        let trashed_non_files = self
            .trashed_record_ids
            .iter()
            .filter(|id| !self.file_parents.contains_key(id))
            .count();
        let trashed_valid = trashed_non_files == trashed_real
            && !self.trashed_record_ids.iter().any(|id| {
                self.shared_folder_ids.contains(id)
                    || self.personal_folder_ids.contains(id)
                    || self.guardian_pass_ids.contains(id)
            });
        if total == 0
            || !total.is_multiple_of(CHAFF_BUCKET_QUANTUM)
            || self.active_real_items > self.total_real_items
            || (self.non_chaff_rows as usize) < min_structural
            || !trashed_valid
            || self.shared_folder_ids.iter().any(|id| {
                seen_chaff.contains(id)
                    || self.personal_folder_ids.contains(id)
                    || self.file_parents.contains_key(id)
                    || self.guardian_pass_ids.contains(id)
            })
            || self.personal_folder_ids.iter().any(|id| {
                seen_chaff.contains(id)
                    || self.file_parents.contains_key(id)
                    || self.guardian_pass_ids.contains(id)
            })
            || self
                .file_parents
                .keys()
                .any(|id| seen_chaff.contains(id) || self.guardian_pass_ids.contains(id))
            || self
                .trashed_record_ids
                .iter()
                .any(|id| seen_chaff.contains(id))
            || self
                .guardian_pass_ids
                .iter()
                .any(|id| seen_chaff.contains(id) || self.files_by_parent.contains_key(id))
        {
            return Err(VaultError::AuthenticationFailed);
        }
        Ok(())
    }

    /// Serializes this `InMemoryRuntimeIndex` back into a `VaultRuntimeIndex` ready to be sealed
    /// inside `SlotsManifest`, running [`Self::validate_structural_invariants`] so every read-side
    /// capacity bound and structural rule is enforced symmetrically before commit.
    ///
    /// # Arguments
    /// * `self` - Validated in-memory runtime index to serialize.
    ///
    /// # Returns
    /// `VaultRuntimeIndex` with Base64-packed chaff, folder, file-parent, member, and trash tables,
    /// or `Err(VaultError)` if any capacity ceiling or structural invariant is violated.
    fn to_persisted(&self) -> Result<VaultRuntimeIndex, VaultError> {
        self.validate_structural_invariants(true)?;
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
        let personal_folder_members_base64 =
            encode_personal_folder_members_base64(&self.personal_folder_members)?;
        let unresolved_personal_folder_members_base64 =
            encode_personal_folder_members_base64(&self.unresolved_personal_folder_members)?;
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
            personal_folder_members_base64,
            unresolved_personal_folder_members_base64,
            trashed_record_ids_base64: encode_uuid_set_base64(&self.trashed_record_ids),
            guardian_pass_ids_base64: encode_uuid_set_base64(&self.guardian_pass_ids),
        })
    }

    /// Incrementally updates structural counters, HLC floors, folder/file lookup sets, and
    /// `shared_folder_members` for a single non-chaff record insert, update, or tombstone deletion.
    ///
    /// # Arguments
    /// * `self` - Mutable runtime index being updated inside a write transaction.
    /// * `id` - Primary-key UUID of the mutated `vault_items` row.
    /// * `previous` - Prior decrypted non-chaff `VaultRecord` when updating or deleting (`None` on insert).
    /// * `current` - New non-chaff `VaultRecord` when inserting or updating (`None` on physical row removal).
    ///
    /// # Returns
    /// `Ok(())` on valid state transition, or `Err(VaultError::AuthenticationFailed)` /
    /// `Err(VaultError::Crypto)` if a `RecordKind::Chaff` record is passed or a counter overflows.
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
                    } else {
                        self.trashed_record_ids.remove(&id);
                    }
                    if let Some(pfid) = prev.personal_folder_id {
                        if let Some(members) = self.personal_folder_members.get_mut(&pfid) {
                            members.remove(&id);
                            if members.is_empty() {
                                self.personal_folder_members.remove(&pfid);
                            }
                        }
                        if let Some(waiting) =
                            self.unresolved_personal_folder_members.get_mut(&pfid)
                        {
                            waiting.remove(&id);
                            if waiting.is_empty() {
                                self.unresolved_personal_folder_members.remove(&pfid);
                            }
                        }
                    }
                }
                RecordKind::SharedFolder => {
                    self.shared_folder_ids.remove(&id);
                }
                RecordKind::PersonalFolder => {
                    self.personal_folder_ids.remove(&id);
                }
                RecordKind::File => {
                    if let Some(Some(prev_pid)) = self.file_parents.remove(&id)
                        && let Some(files) = self.files_by_parent.get_mut(&prev_pid)
                    {
                        files.remove(&id);
                        if files.is_empty() {
                            self.files_by_parent.remove(&prev_pid);
                        }
                    }
                    if prev.trashed_at_unix.is_some() {
                        self.trashed_record_ids.remove(&id);
                    }
                }
                RecordKind::GuardianPass => {
                    self.guardian_pass_ids.remove(&id);
                }
                RecordKind::Tombstone
                | RecordKind::IntegrationSettings
                | RecordKind::EmergencyPolicy => {}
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
                    } else {
                        self.trashed_record_ids.insert(id);
                    }
                    if let Some(pfid) = curr.personal_folder_id {
                        if self.personal_folder_ids.contains(&pfid) {
                            self.personal_folder_members
                                .entry(pfid)
                                .or_default()
                                .insert(id);
                        } else {
                            self.unresolved_personal_folder_members
                                .entry(pfid)
                                .or_default()
                                .insert(id);
                        }
                    }
                }
                RecordKind::SharedFolder => {
                    self.shared_folder_ids.insert(id);
                }
                RecordKind::PersonalFolder => {
                    self.personal_folder_ids.insert(id);
                    if let Some(waiting) = self.unresolved_personal_folder_members.remove(&id)
                        && !waiting.is_empty()
                    {
                        self.personal_folder_members
                            .entry(id)
                            .or_default()
                            .extend(waiting);
                    }
                }
                RecordKind::File => {
                    let parent_id = curr.file.as_ref().and_then(|meta| meta.parent_id);
                    self.file_parents.insert(id, parent_id);
                    if let Some(pid) = parent_id {
                        self.files_by_parent.entry(pid).or_default().insert(id);
                    }
                    if curr.trashed_at_unix.is_some() {
                        self.trashed_record_ids.insert(id);
                    }
                }
                RecordKind::GuardianPass => {
                    self.guardian_pass_ids.insert(id);
                }
                RecordKind::Tombstone
                | RecordKind::IntegrationSettings
                | RecordKind::EmergencyPolicy => {}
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

/// Validates a persisted [`VaultRuntimeIndex`] through both hydration (`from_persisted`) and
/// pre-commit serialization (`to_persisted`) so callers and adversarial tests can verify symmetric
/// read/write capacity ceilings and strict greenfield trash parity.
///
/// # Arguments
/// * `persisted` - Candidate [`VaultRuntimeIndex`] payload to validate and round-trip.
///
/// # Returns
/// Canonicalized [`VaultRuntimeIndex`] when all read and write structural invariants hold, or
/// [`VaultError`] on any capacity or integrity violation.
pub fn validate_runtime_index_roundtrip(
    persisted: &VaultRuntimeIndex,
) -> Result<VaultRuntimeIndex, VaultError> {
    let hydrated = InMemoryRuntimeIndex::from_persisted(persisted)?;
    hydrated.to_persisted()
}

/// Nonce- and `data_version`-bound cached [`SlotsManifest`] state avoiding redundant AEAD
/// decryption, JSON deserialization, and `SELECT COUNT(*) FROM vault_items` scans across
/// consecutive same-connection mutations while pinning `recovery_seed`, `SyncChannelSecrets`,
/// and any `emergency_recovery.locator_key` inside a page-isolated
/// [`crate::memory::LockedBuffer<160>`] (with all five 32-byte keys zeroed inside
/// `scrubbed_manifest` so root seeds and sync/locator keys never sit in swappable heap memory).
#[derive(Clone)]
struct CachedManifestState {
    data_version: i64,
    identity_commitment: [u8; 48],
    manifest_salt: [u8; 32],
    manifest_nonce: [u8; 12],
    slots_hash: [u8; 48],
    sync_epoch: u64,
    object_bytes: u32,
    pinned_secrets: std::sync::Arc<crate::memory::LockedBuffer<160>>,
    scrubbed_manifest: SlotsManifest,
}

impl CachedManifestState {
    /// Transfers `(recovery_seed, sync_root_key, channel_root_secret, epoch_key, emergency_locator_key)`
    /// from `manifest` into a 64 KiB page-locked [`crate::memory::LockedBuffer<160>`] and zeroes all
    /// five 32-byte secret arrays inside `manifest` before caching it.
    ///
    /// # Arguments
    /// * `data_version` - Verified SQLite `PRAGMA data_version`.
    /// * `identity_commitment` - Verified 48-byte `vault_header` identity commitment.
    /// * `manifest_salt` - Verified 32-byte `slots_manifest_salt`.
    /// * `manifest_nonce` - Verified 12-byte `slots_manifest_nonce`.
    /// * `slots_hash` - Verified 48-byte `slots_sha384` digest.
    /// * `manifest` - Authenticated `SlotsManifest` whose root secrets are moved into locked RAM.
    ///
    /// # Returns
    /// Page-pinned [`CachedManifestState`], or [`VaultError::MemoryLock`] if `region::lock` fails.
    fn new(
        data_version: i64,
        identity_commitment: [u8; 48],
        manifest_salt: [u8; 32],
        manifest_nonce: [u8; 12],
        slots_hash: [u8; 48],
        mut manifest: SlotsManifest,
    ) -> Result<Self, VaultError> {
        let mut raw = Zeroizing::new([0u8; 160]);
        if let Some(slice) = raw.get_mut(0..32) {
            slice.copy_from_slice(&manifest.recovery_seed);
        }
        if let Some(slice) = raw.get_mut(32..64) {
            slice.copy_from_slice(manifest.sync_state.channel.sync_root_key.as_slice());
        }
        if let Some(slice) = raw.get_mut(64..96) {
            slice.copy_from_slice(manifest.sync_state.channel.channel_root_secret.as_slice());
        }
        if let Some(slice) = raw.get_mut(96..128) {
            slice.copy_from_slice(manifest.sync_state.channel.epoch_key.as_slice());
        }
        if let (Some(slice), Some(emg)) = (
            raw.get_mut(128..160),
            manifest.sync_state.emergency_recovery.as_ref(),
        ) {
            slice.copy_from_slice(emg.locator_key.as_slice());
        }
        let sync_epoch = manifest.sync_state.channel.sync_epoch;
        let object_bytes = manifest.sync_state.channel.object_bytes;
        manifest.recovery_seed.zeroize();
        manifest.sync_state.channel.sync_root_key.zeroize();
        manifest.sync_state.channel.channel_root_secret.zeroize();
        manifest.sync_state.channel.epoch_key.zeroize();
        if let Some(emg) = manifest.sync_state.emergency_recovery.as_mut() {
            emg.locator_key.zeroize();
        }
        let pinned = std::sync::Arc::new(crate::memory::LockedBuffer::<160>::from_mut_array(
            &mut raw,
        )?);
        Ok(Self {
            data_version,
            identity_commitment,
            manifest_salt,
            manifest_nonce,
            slots_hash,
            sync_epoch,
            object_bytes,
            pinned_secrets: pinned,
            scrubbed_manifest: manifest,
        })
    }

    /// Reconstructs zeroize-on-drop stack copies of `(recovery_seed, SyncChannelSecrets)` from
    /// `self.pinned_secrets` without mutating `self.scrubbed_manifest`.
    ///
    /// # Arguments
    /// * `&self` - Cached manifest state holding the pinned 160-byte root-secret page.
    ///
    /// # Returns
    /// Tuple `(Zeroizing<[u8; 32]>, SyncChannelSecrets)` scrubbed automatically on drop.
    fn root_secrets(&self) -> (Zeroizing<[u8; 32]>, crate::sync::SyncChannelSecrets) {
        let raw = self.pinned_secrets.expose();
        let mut seed = Zeroizing::new([0u8; 32]);
        let mut sync_root_key = Zeroizing::new([0u8; 32]);
        let mut channel_root_secret = Zeroizing::new([0u8; 32]);
        let mut epoch_key = Zeroizing::new([0u8; 32]);
        if let Some(slice) = raw.get(0..32) {
            seed.copy_from_slice(slice);
        }
        if let Some(slice) = raw.get(32..64) {
            sync_root_key.copy_from_slice(slice);
        }
        if let Some(slice) = raw.get(64..96) {
            channel_root_secret.copy_from_slice(slice);
        }
        if let Some(slice) = raw.get(96..128) {
            epoch_key.copy_from_slice(slice);
        }
        (
            seed,
            crate::sync::SyncChannelSecrets {
                sync_epoch: self.sync_epoch,
                object_bytes: self.object_bytes,
                sync_root_key,
                channel_root_secret,
                epoch_key,
            },
        )
    }

    /// Reconstructs a zeroize-on-drop stack copy of `emergency_recovery.locator_key` (`bytes 128..160`)
    /// when `scrubbed_manifest.sync_state.emergency_recovery` is present.
    ///
    /// # Arguments
    /// * `&self` - Cached manifest state holding the pinned 160-byte root-secret page.
    ///
    /// # Returns
    /// `Some(Zeroizing<[u8; 32]>)` when `emergency_recovery.is_some()`, else `None`.
    fn emergency_locator_key(&self) -> Option<Zeroizing<[u8; 32]>> {
        self.scrubbed_manifest
            .sync_state
            .emergency_recovery
            .as_ref()?;
        let mut locator_key = Zeroizing::new([0u8; 32]);
        if let Some(slice) = self.pinned_secrets.expose().get(128..160) {
            locator_key.copy_from_slice(slice);
        }
        Some(locator_key)
    }

    /// Consumes this [`CachedManifestState`] into a full transaction-local [`SlotsManifest`]
    /// (`ZeroizeOnDrop`) with `recovery_seed`, `SyncChannelSecrets`, and any
    /// `emergency_recovery.locator_key` restored.
    ///
    /// # Arguments
    /// * `self` - Owned [`CachedManifestState`] taken at the start of a write transaction.
    ///
    /// # Returns
    /// Hydrated [`SlotsManifest`] ready for transaction mutation and re-sealing.
    fn into_hydrated_manifest(mut self) -> SlotsManifest {
        let (seed, channel) = self.root_secrets();
        let emergency_loc = self.emergency_locator_key();
        let mut manifest = std::mem::replace(
            &mut self.scrubbed_manifest,
            SlotsManifest {
                version: 0,
                recovery_seed: [0u8; 32],
                slots: Vec::new(),
                sync_state: Box::new(crate::sync::CloudSyncState {
                    channel: crate::sync::SyncChannelSecrets {
                        sync_epoch: 0,
                        object_bytes: 0,
                        sync_root_key: Zeroizing::new([0u8; 32]),
                        channel_root_secret: Zeroizing::new([0u8; 32]),
                        epoch_key: Zeroizing::new([0u8; 32]),
                    },
                    channel_created_at_unix: 0,
                    capsule_seq: 0,
                    capsule_object_id: [0u8; 16],
                    sealed_capsule_box: Zeroizing::new(Vec::new()),
                    pending_capsule: None,
                    last_checkpoint_hlc: HlcTimestamp::default(),
                    dirty_record_ids: std::collections::BTreeSet::new(),
                    applied_op_ids: std::collections::BTreeSet::new(),
                    ignored_object_ids: std::collections::BTreeSet::new(),
                    applied_delta_groups: 0,
                    pending_file_manifests: std::collections::BTreeMap::new(),
                    file_cas_blobs: std::collections::BTreeMap::new(),
                    required_upgrade_object_bytes: None,
                    local_chaff_ids: std::collections::BTreeMap::new(),
                    ignored_shared_object_ids: std::collections::BTreeMap::new(),
                    dirty_shared_records: std::collections::BTreeMap::new(),
                    full_shared_checkpoint_folders: std::collections::BTreeSet::new(),
                    pending_recovery_rotation: None,
                    emergency_recovery: None,
                    retired_emergency_capsule_ids: std::collections::BTreeSet::new(),
                }),
                security_state: crate::lookout::VaultSecurityState::default(),
                runtime_index: VaultRuntimeIndex {
                    non_chaff_rows: 0,
                    total_real_items: 0,
                    active_real_items: 0,
                    max_personal_hlc: HlcTimestamp::default(),
                    folder_hlc_floors: std::collections::BTreeMap::new(),
                    chaff_entries_base64: String::new(),
                    shared_folder_ids_base64: String::new(),
                    personal_folder_ids_base64: String::new(),
                    file_parents_base64: String::new(),
                    shared_folder_members_base64: std::collections::BTreeMap::new(),
                    personal_folder_members_base64: String::new(),
                    unresolved_personal_folder_members_base64: String::new(),
                    trashed_record_ids_base64: String::new(),
                    guardian_pass_ids_base64: String::new(),
                },
            },
        );
        manifest.recovery_seed = *seed;
        manifest.sync_state.channel = channel;
        if let (Some(emg), Some(loc_key)) = (
            manifest.sync_state.emergency_recovery.as_mut(),
            emergency_loc,
        ) {
            emg.locator_key = loc_key;
        }
        manifest
    }
}

impl Drop for CachedManifestState {
    /// Zeroizes `scrubbed_manifest` when dropped; `pinned_secrets` zeroizes before `region` unlock.
    ///
    /// # Arguments
    /// * `&mut self` - [`CachedManifestState`] instance leaving scope.
    ///
    /// # Returns
    /// `()` after scrubbing cached manifest metadata.
    fn drop(&mut self) {
        self.scrubbed_manifest.zeroize();
    }
}

/// Verified in-memory per-block `BLAKE3` row-tag cache avoiding full-table `vault_blocks` reads
/// across same-connection file mutations.
#[derive(Clone)]
struct CachedBlocksState {
    data_version: i64,
    identity_commitment: [u8; 48],
    blocks_manifest_salt: [u8; 32],
    blocks_manifest_nonce: [u8; 12],
    chaff_ids: Vec<Uuid>,
    row_tags: std::collections::BTreeMap<Uuid, [u8; 32]>,
}

impl Drop for CachedBlocksState {
    /// Zeroizes all cached 32-byte `BLAKE3` block row tags and clears chaff UUID vectors on drop.
    ///
    /// # Arguments
    /// * `self` - [`CachedBlocksState`] instance being dropped.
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

/// Pre-authentication `(kdf_salt, dek_salt, dek_nonce)` stamp of an unlock slot in `vault_key_slots`.
pub type PreAuthSlotDekStamp = ([u8; 16], [u8; 32], [u8; 12]);

/// Pre-authentication `(identity_commitment, Vec<(slot_id, PreAuthSlotDekStamp)>)` snapshot across
/// all enrolled unlock slots in `vault_key_slots`.
pub type PreAuthAllSlotDekStamps = ([u8; 48], Vec<(Uuid, PreAuthSlotDekStamp)>);

/// Authenticated handle to an unlocked local `.vault` SQLite cache holding page-locked `DEK`,
/// `BLAKE3` `SessionSubkeys`, hybrid `X25519` + `ML-KEM-1024` identity keys, `O(1)` runtime index,
/// and scoped HLC clocks.
pub struct Vault {
    db_path: PathBuf,
    conn: Connection,
    dek: LockedKey,
    subkeys: SessionSubkeys,
    hybrid_seed: LockedHybridSeed,
    public_key: HybridPublicKey,
    identity_commitment: [u8; 48],
    unlocked_via_slot_id: Uuid,
    unlocked_slot_requires_keyfile: bool,
    runtime_index: RefCell<InMemoryRuntimeIndex>,
    manifest_cache: RefCell<Option<CachedManifestState>>,
    blocks_cache: RefCell<Option<CachedBlocksState>>,
    index_data_version: Cell<Option<i64>>,
    items_verified_version: Cell<Option<i64>>,
    blocks_verified_version: Cell<Option<i64>>,
    clock: RefCell<HlcClock>,
    folder_clocks: RefCell<std::collections::BTreeMap<Uuid, HlcClock>>,
    last_maintenance_warning: RefCell<Option<String>>,
    defer_wal_checkpoint: Cell<bool>,
    wal_checkpoint_pending: Cell<bool>,
    deferred_wal_commits: Cell<usize>,
    items_mutation_epoch: Cell<u64>,
    breach_cache_mutation_epoch: Cell<u64>,
    shared_folder_required_upgrade_bytes: Cell<Option<(i64, Option<u32>)>>,
}

impl Drop for Vault {
    /// Flushes any pending deferred `PRAGMA wal_checkpoint(TRUNCATE)` before SQLite closes and
    /// page-locked `LockedKey` / `LockedHybridSeed` fields zeroize on drop.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` instance being dropped.
    ///
    /// # Returns
    /// `()` after attempting to checkpoint and truncate the `-wal` file on disk.
    fn drop(&mut self) {
        self.flush_deferred_wal_checkpoint();
    }
}

impl Vault {
    /// Returns the filesystem path of this open SQLite cache `.vault` file.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    ///
    /// # Returns
    /// Borrowed `&Path` pointing to the open `.vault` SQLite database file.
    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    /// Returns the monotonic in-process counter incremented on every `vault_items` mutation.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    ///
    /// # Returns
    /// Current `u64` in-process mutation epoch used by daemon caches to detect local writes.
    pub fn items_mutation_epoch(&self) -> u64 {
        self.items_mutation_epoch.get()
    }

    /// Returns the monotonic in-process mutation counter incremented whenever `breach_cache` is
    /// persisted or pruned on this [`Vault`] handle.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    ///
    /// # Returns
    /// Current `u64` in-process `breach_cache` mutation epoch.
    pub fn breach_cache_mutation_epoch(&self) -> u64 {
        self.breach_cache_mutation_epoch.get()
    }

    /// Returns SQLite's `PRAGMA data_version` counter for external change detection.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle querying its open SQLite connection.
    ///
    /// # Returns
    /// Current `i64` SQLite `data_version`, or `Err(VaultError::Storage)` if the pragma query fails.
    pub fn current_sqlite_data_version(&self) -> Result<i64, VaultError> {
        sqlite_data_version(&self.conn)
    }

    /// Enables or disables deferred post-commit `PRAGMA wal_checkpoint(TRUNCATE)` for interactive
    /// long-lived daemon sessions. Every mutation still commits durably via `BEGIN IMMEDIATE` with
    /// `PRAGMA synchronous = FULL` and `PRAGMA fullfsync = ON`; deferred WAL truncation runs on
    /// background idle ticks, explicit flushes, and unconditionally on [`Drop`].
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    /// * `defer` - `true` to defer routine post-commit WAL truncations; `false` to disable deferral and flush immediately.
    ///
    /// # Returns
    /// `()` after updating the deferral flag (and flushing any pending WAL checkpoint when `defer` is `false`).
    pub fn set_defer_wal_checkpoint(&self, defer: bool) {
        self.defer_wal_checkpoint.set(defer);
        if !defer {
            self.flush_deferred_wal_checkpoint();
        }
    }

    /// Flushes any pending deferred `PRAGMA wal_checkpoint(TRUNCATE)` operation, resetting
    /// `deferred_wal_commits` on success or recording a non-fatal maintenance warning if an
    /// external reader temporarily blocks WAL truncation.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    ///
    /// # Returns
    /// `()` after running `PRAGMA wal_checkpoint(TRUNCATE)` if a deferred checkpoint was pending.
    pub fn flush_deferred_wal_checkpoint(&self) {
        if !self.wal_checkpoint_pending.get() && self.deferred_wal_commits.get() == 0 {
            return;
        }
        self.wal_checkpoint_pending.set(false);
        match checkpoint(&self.conn, &self.db_path) {
            Ok(()) => {
                self.deferred_wal_commits.set(0);
            }
            Err(error) => {
                self.wal_checkpoint_pending.set(true);
                *self.last_maintenance_warning.borrow_mut() = Some(format!(
                    "vault mutation committed, but SQLite WAL checkpoint deferred: {error}"
                ));
            }
        }
    }

    /// Returns the number of consecutive local SQLite commits accumulated since the last completed
    /// `PRAGMA wal_checkpoint(TRUNCATE)` while deferred WAL checkpoint mode is enabled.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    ///
    /// # Returns
    /// Current `usize` count of deferred WAL commits (`0` immediately after a successful checkpoint).
    pub fn deferred_wal_commits(&self) -> usize {
        self.deferred_wal_commits.get()
    }

    /// Checks whether the companion `<db_path>-wal` write-ahead log on disk has reached or exceeded
    /// `DEFERRED_WAL_MAX_BYTES` (`32 MiB`).
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    ///
    /// # Returns
    /// `true` if `<db_path>-wal` exists and its length is `>= 32 MiB`; `false` otherwise.
    fn wal_exceeds_byte_budget(&self) -> bool {
        let mut wal_os = self.db_path.as_os_str().to_os_string();
        wal_os.push("-wal");
        std::fs::metadata(PathBuf::from(wal_os))
            .is_ok_and(|meta| meta.len() >= DEFERRED_WAL_MAX_BYTES)
    }

    /// Takes any non-fatal post-commit WAL checkpoint maintenance warning recorded since the last check.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    ///
    /// # Returns
    /// `Some(String)` containing the latest warning message if a WAL checkpoint was busy, or `None`.
    pub fn take_maintenance_warning(&self) -> Option<String> {
        self.last_maintenance_warning.borrow_mut().take()
    }

    /// Executes post-commit WAL maintenance, either incrementing `deferred_wal_commits` when
    /// deferred mode is active (automatically flushing at `DEFERRED_WAL_MAX_COMMITS` or `32 MiB`
    /// `.vault-wal`) or running `PRAGMA wal_checkpoint(TRUNCATE)` immediately.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle following a committed SQLite transaction.
    ///
    /// # Returns
    /// `()` after scheduling or executing WAL truncation and recording any busy-reader warning.
    pub(super) fn checkpoint_post_commit(&self) {
        if self.defer_wal_checkpoint.get()
            && !crate::failpoints::is_armed(
                &self.db_path,
                crate::failpoints::CoreFailpoint::WalCheckpoint,
            )
        {
            let next_commits = self.deferred_wal_commits.get().saturating_add(1);
            self.deferred_wal_commits.set(next_commits);
            self.wal_checkpoint_pending.set(true);
            if next_commits >= DEFERRED_WAL_MAX_COMMITS
                || (next_commits.is_multiple_of(16) && self.wal_exceeds_byte_budget())
            {
                self.flush_deferred_wal_checkpoint();
            }
            return;
        }
        self.wal_checkpoint_pending.set(false);
        match checkpoint(&self.conn, &self.db_path) {
            Ok(()) => {
                self.deferred_wal_commits.set(0);
            }
            Err(error) => {
                self.wal_checkpoint_pending.set(true);
                *self.last_maintenance_warning.borrow_mut() = Some(format!(
                    "vault mutation committed, but SQLite WAL checkpoint deferred: {error}"
                ));
            }
        }
    }

    /// Borrows the active `DEK` and `BLAKE3` domain `SessionSubkeys` as a `VaultKeyRing`.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    ///
    /// # Returns
    /// Copyable `VaultKeyRing` referencing this vault's page-locked `DEK` and `SessionSubkeys`.
    pub(super) fn key_ring(&self) -> VaultKeyRing<'_> {
        VaultKeyRing {
            dek: &self.dek,
            subkeys: &self.subkeys,
        }
    }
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

    /// Unwraps and returns the vault's 256-bit `recovery_seed` from `DEK`-authenticated
    /// `SlotsManifest` inside a page-isolated [`LockedKey`], zeroizing transient stack copies.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    ///
    /// # Returns
    /// Page-locked [`LockedKey`] holding the 32-byte `recovery_seed`, or [`VaultError`] if manifest
    /// authentication or page locking fails.
    pub fn recovery_seed(&self) -> Result<LockedKey, VaultError> {
        crate::failpoints::check(
            &self.db_path,
            crate::failpoints::CoreFailpoint::BeforeRecoverySeedUnwrap,
        )?;
        let mut seed = self.with_verified_manifest_and_secrets(|_manifest, seed, _channel| {
            Zeroizing::new(*seed)
        })?;
        LockedKey::from_mut_array(&mut seed)
    }

    /// Re-verifies an enrolled unlock slot against `current_slot_verification` before unwrapping and
    /// encoding the vault's 32-byte `recovery_seed` into an immutable 37-byte `CYQ1` [`RecoveryQrBundle`].
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    /// * `current_slot_verification` - Live step-up unlock factors verified against `vault_key_slots`.
    ///
    /// # Returns
    /// Encoded [`RecoveryQrBundle`] containing the `CYQ1` recovery code and QR representation, or
    /// [`VaultError::AuthenticationFailed`] if step-up verification fails.
    pub fn export_recovery_qr(
        &self,
        current_slot_verification: UnlockFactors<'_>,
    ) -> Result<RecoveryQrBundle, VaultError> {
        self.reverify_current_slot(current_slot_verification)?;
        let recovery_seed = self.recovery_seed()?;
        seal_recovery_seed(&recovery_seed)
    }

    /// Prepares a two-phase `CYQ1` Recovery Kit rotation purely in memory without modifying SQLite.
    ///
    /// Callers write and fsync the returned `capsule`, `checkpoint`, and quantized decoy chaff
    /// into `<data_dir>/<new_channel_id_hex>/` while leaving `<old_channel_id_hex>/` untouched,
    /// then call [`Self::commit_recovery_kit_rotation`].
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `current_slot_verification` - Human step-up unlock factors whose Master Password also binds the new Setup Capsule.
    /// * `profile` - Argon2id bootstrap KDF cost profile for sealing the new blind-pool Setup Capsule.
    ///
    /// # Returns
    /// Staged [`PreparedRecoveryKitRotation`] containing the new `CYQ1` kit, channel IDs, Setup
    /// Capsule frame, and full initial checkpoint export, or [`VaultError`] on auth or crypto failure.
    pub fn prepare_recovery_kit_rotation(
        &mut self,
        current_slot_verification: UnlockFactors<'_>,
        profile: crate::sync::BootstrapKdfProfile,
    ) -> Result<PreparedRecoveryKitRotation, VaultError> {
        self.prepare_recovery_kit_rotation_for_cutover(current_slot_verification, profile, None)
    }

    /// Prepares a two-phase `CYQ1` Recovery Kit rotation purely in memory without modifying SQLite,
    /// optionally validating `(recovered_relationship_id, recovered_policy_epoch)` during emergency
    /// recovery cutover so stale or cloud-withheld `0x02` policy deltas never resurrect revoked
    /// contacts or downgraded thresholds/cooldowns.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `current_slot_verification` - Human step-up unlock factors whose Master Password binds the new `0x01` Setup Capsule.
    /// * `profile` - Argon2id bootstrap KDF cost profile for sealing the new Setup Capsule.
    /// * `emergency_cutover_source` - Optional `(recovered_relationship_id, recovered_policy_epoch)` of the consumed `0x07` capsule.
    ///
    /// # Returns
    /// Staged [`PreparedRecoveryKitRotation`] containing the new `CYQ1` kit, channel IDs, `0x01`
    /// Setup Capsule, `0x03` initial checkpoint, and optional refreshed `0x07` Emergency Capsule.
    pub fn prepare_recovery_kit_rotation_for_cutover(
        &mut self,
        current_slot_verification: UnlockFactors<'_>,
        profile: crate::sync::BootstrapKdfProfile,
        emergency_cutover_source: Option<(Uuid, u64)>,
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
        if !manifest.sync_state.pending_file_manifests.is_empty() {
            return Err(VaultError::Crypto(
                "cannot rotate recovery kit while synced file downloads are incomplete",
            ));
        }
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
        state.dirty_shared_records = manifest.sync_state.dirty_shared_records.clone();
        state.full_shared_checkpoint_folders =
            manifest.sync_state.full_shared_checkpoint_folders.clone();
        let pending = state
            .pending_capsule
            .as_ref()
            .ok_or(VaultError::AuthenticationFailed)?;
        let capsule = crate::sync::CloudSyncFrame {
            id: pending.object_id,
            bytes: pending.bytes.clone(),
        };
        let (mut records, files, blobs, mut record_hlcs) = self
            .collect_export_records_for_channel(
                &state.channel,
                None,
                true,
                Some(&std::collections::BTreeSet::new()),
            )?;
        let mut emergency_capsule = None;
        let mut staged_emergency_policy_record = None;
        let existing_policy_row = read_record_optional(
            &self.conn,
            &self.subkeys.record_key,
            &EMERGENCY_POLICY_RECORD_ID,
        )?;
        let mut expected_emergency_policy_stamp = None;
        let validated_existing_policy = if let Some(ref row) = existing_policy_row {
            if row.kind != RecordKind::EmergencyPolicy {
                return Err(VaultError::AuthenticationFailed);
            }
            let pol = row
                .emergency_policy
                .as_ref()
                .ok_or(VaultError::AuthenticationFailed)?;
            pol.validate()?;
            expected_emergency_policy_stamp = Some((row.revision, row.max_hlc(), pol.policy_epoch));
            Some((row, pol))
        } else {
            None
        };

        let cutover_mismatch = emergency_cutover_source.and_then(|(rec_rel_id, rec_epoch)| {
            let matches_recovered = validated_existing_policy.is_some_and(|(_, pol)| {
                pol.active && pol.relationship_id == rec_rel_id && pol.policy_epoch >= rec_epoch
            });
            if matches_recovered {
                None
            } else {
                Some((rec_rel_id, rec_epoch))
            }
        });

        if let Some((rec_rel_id, rec_epoch)) = cutover_mismatch {
            // Hydrated delta stream lacked a current active policy matching the consumed `0x07`
            // capsule (e.g., disabled, reconfigured to a newer epoch whose `0x02` delta was withheld
            // or not yet synced, or mismatched relationship). Never resurrect stale/revoked contacts!
            let base_epoch =
                rec_epoch.max(validated_existing_policy.map_or(0, |(_, pol)| pol.policy_epoch));
            let next_epoch = base_epoch
                .checked_add(1)
                .ok_or(VaultError::Crypto("emergency policy epoch overflow"))?;
            let owner_name = validated_existing_policy
                .map(|(_, pol)| pol.owner_display_name.clone())
                .unwrap_or_default();
            let disabled_policy = EmergencyPolicyRecord {
                active: false,
                relationship_id: rec_rel_id,
                owner_display_name: owner_name,
                policy_epoch: next_epoch,
                threshold: crate::emergency::DEFAULT_EMERGENCY_THRESHOLD,
                cooldown_hours: crate::emergency::DEFAULT_COOLDOWN_HOURS,
                verification_question: None,
                locator_key: Zeroizing::new([0u8; 32]),
                capsule_object_id: [0u8; 16],
                guardians: Vec::new(),
            };
            disabled_policy.validate()?;
            let mut staged_clock = self.clock.borrow().clone();
            if let Some((row, _)) = validated_existing_policy {
                staged_clock.observe_local(&row.max_hlc());
            }
            let tick = staged_clock.tick(current_wall_ms()?)?;
            let (next_rev, updated_at) = match validated_existing_policy {
                Some((row, _)) => (
                    row.revision
                        .checked_add(1)
                        .ok_or(VaultError::Crypto("emergency policy revision overflow"))?,
                    state.channel_created_at_unix.max(row.updated_at_unix),
                ),
                None => (1, state.channel_created_at_unix),
            };
            let disabled_row = VaultRecord {
                kind: RecordKind::EmergencyPolicy,
                revision: next_rev,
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
                updated_at_unix: updated_at,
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
                emergency_policy: Some(disabled_policy),
                guardian_pass: None,
            };
            record_hlcs.insert(EMERGENCY_POLICY_RECORD_ID, disabled_row.max_hlc());
            if let Some(slot) = records
                .iter_mut()
                .find(|entry| entry.id == EMERGENCY_POLICY_RECORD_ID)
            {
                slot.record = disabled_row.clone();
            } else {
                records.push(crate::sync::SyncRecord {
                    id: EMERGENCY_POLICY_RECORD_ID,
                    record: disabled_row.clone(),
                });
            }
            state.emergency_recovery = None;
            staged_emergency_policy_record = Some(disabled_row);
        } else if let Some((existing_policy_row, existing_policy)) = validated_existing_policy
            && existing_policy.active
        {
            let guardian_pks = existing_policy.validated_guardian_public_keys()?;
            if guardian_pks.iter().any(|pk| pk == self.public_key()) {
                return Err(VaultError::Crypto(
                    "emergency policy cannot include owner public key as guardian",
                ));
            }
            let mut next_epoch = existing_policy
                .policy_epoch
                .checked_add(1)
                .ok_or(VaultError::Crypto("emergency policy epoch overflow"))?;
            if let Some((_, rec_epoch)) = emergency_cutover_source {
                let min_next = rec_epoch
                    .checked_add(1)
                    .ok_or(VaultError::Crypto("emergency policy epoch overflow"))?;
                next_epoch = next_epoch.max(min_next);
            }
            let new_bootstrap = crate::sync::BootstrapPayload {
                format_revision: 1,
                object_bytes: state.channel.object_bytes,
                sync_epoch: state.channel.sync_epoch,
                channel_root_secret: *state.channel.channel_root_secret,
                epoch_key: *state.channel.epoch_key,
                recovery_seed: *recovery_seed.expose(),
                hybrid_identity_seed: *self.hybrid_seed.expose(),
                channel_created_at_unix: state.channel_created_at_unix,
                capsule_updated_at_unix: state.channel_created_at_unix,
            };
            let emg_body = build_emergency_capsule_body(
                existing_policy.relationship_id,
                next_epoch,
                existing_policy.threshold,
                existing_policy.cooldown_hours,
                &guardian_pks,
                &new_bootstrap,
            )?;
            let emg_object_id = crate::sync::random_object_id()?;
            let emg_frame = seal_emergency_capsule_object(
                &existing_policy.locator_key,
                &emg_body,
                &emg_object_id,
            )?;
            let total_guardians = u8::try_from(guardian_pks.len())
                .map_err(|_| VaultError::Crypto("invalid guardian count"))?;
            let mut updated_policy = existing_policy.clone();
            updated_policy.policy_epoch = next_epoch;
            updated_policy.capsule_object_id = emg_object_id;
            updated_policy.validate()?;
            let mut staged_clock = self.clock.borrow().clone();
            staged_clock.observe_local(&existing_policy_row.max_hlc());
            let tick = staged_clock.tick(current_wall_ms()?)?;
            let next_rev = existing_policy_row
                .revision
                .checked_add(1)
                .ok_or(VaultError::Crypto("emergency policy revision overflow"))?;
            let updated_row = VaultRecord {
                kind: RecordKind::EmergencyPolicy,
                revision: next_rev,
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
                updated_at_unix: state
                    .channel_created_at_unix
                    .max(existing_policy_row.updated_at_unix),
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
                emergency_policy: Some(updated_policy.clone()),
                guardian_pass: None,
            };
            record_hlcs.insert(EMERGENCY_POLICY_RECORD_ID, updated_row.max_hlc());
            if let Some(slot) = records
                .iter_mut()
                .find(|entry| entry.id == EMERGENCY_POLICY_RECORD_ID)
            {
                slot.record = updated_row.clone();
            } else {
                records.push(crate::sync::SyncRecord {
                    id: EMERGENCY_POLICY_RECORD_ID,
                    record: updated_row.clone(),
                });
            }
            state.ignored_object_ids.insert(emg_object_id);
            state.emergency_recovery = Some(crate::sync::CloudEmergencyState {
                relationship_id: updated_policy.relationship_id,
                policy_epoch: next_epoch,
                threshold: updated_policy.threshold,
                total_guardians,
                cooldown_hours: updated_policy.cooldown_hours,
                locator_key: updated_policy.locator_key.clone(),
                capsule_object_id: emg_object_id,
                pending_emergency_capsule: None,
            });
            emergency_capsule = Some(emg_frame);
            staged_emergency_policy_record = Some(updated_row);
        }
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
        let frames = crate::sync::seal_checkpoint_owned(&state.channel, payload)?;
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
            emergency_capsule,
            channel_secrets,
            recovery_seed,
            staged_sync_state: state,
            staged_emergency_policy_record,
            expected_emergency_policy_stamp,
        })
    }

    /// Atomically commits a published [`PreparedRecoveryKitRotation`] into `SlotsManifest` under
    /// `BEGIN IMMEDIATE` once the new blind-pool channel is complete and fsynced on disk, then
    /// unconditionally flushes `PRAGMA wal_checkpoint(TRUNCATE)`.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `prepared` - In-memory rotation bundle returned by [`Self::prepare_recovery_kit_rotation`].
    /// * `published_new_chaff_ids` - Object IDs of decoy `.bin` chaff files written into `<data_dir>/<new_channel_id_hex>/`.
    ///
    /// # Returns
    /// Committed [`RecoveryQrBundle`] for user display/acknowledgment, or [`VaultError`] if the
    /// active blind channel changed concurrently or SQLite commit fails.
    pub fn commit_recovery_kit_rotation(
        &mut self,
        mut prepared: PreparedRecoveryKitRotation,
        published_new_chaff_ids: &[[u8; 16]],
    ) -> Result<RecoveryQrBundle, VaultError> {
        prepared.staged_sync_state.pending_capsule = None;
        let recovery_qr = prepared.recovery_qr;
        let old_channel_id_hex = prepared.old_channel_id_hex;
        let new_channel_id_hex = prepared.new_channel_id_hex;
        let recovery_seed = prepared.recovery_seed;
        let exported_hlcs = std::mem::take(&mut prepared.checkpoint.token.record_hlcs);
        let mut staged_sync_state = prepared.staged_sync_state;
        let staged_emergency_policy_record = prepared.staged_emergency_policy_record;
        let expected_emergency_policy_stamp = prepared.expected_emergency_policy_stamp;
        let staged_policy_hlc = staged_emergency_policy_record
            .as_ref()
            .map(VaultRecord::max_hlc);
        if !published_new_chaff_ids.is_empty() {
            let entry = staged_sync_state
                .local_chaff_ids
                .entry(new_channel_id_hex.clone())
                .or_default();
            for id in published_new_chaff_ids {
                if !staged_sync_state.applied_op_ids.contains(id) {
                    staged_sync_state.ignored_object_ids.insert(*id);
                }
                if entry.len() < 512 {
                    entry.insert(*id);
                }
            }
        }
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
        if manifest.sync_state.channel.blind_channel_id_hex()? != old_channel_id_hex {
            return Err(VaultError::Crypto(
                "sync channel changed concurrently during recovery kit rotation",
            ));
        }
        let live_existing_policy_row =
            read_record_optional(&transaction, keys.record(), &EMERGENCY_POLICY_RECORD_ID)?;
        let live_policy_stamp = match &live_existing_policy_row {
            Some(row) => {
                if row.kind != RecordKind::EmergencyPolicy {
                    return Err(VaultError::AuthenticationFailed);
                }
                let pol = row
                    .emergency_policy
                    .as_ref()
                    .ok_or(VaultError::AuthenticationFailed)?;
                Some((row.revision, row.max_hlc(), pol.policy_epoch))
            }
            None => None,
        };
        if live_policy_stamp != expected_emergency_policy_stamp {
            return Err(VaultError::Crypto(
                "emergency policy changed concurrently during recovery kit rotation",
            ));
        }
        staged_sync_state
            .file_cas_blobs
            .retain(|fid, _| manifest.sync_state.file_cas_blobs.contains_key(fid));
        for dirty_id in &manifest.sync_state.dirty_record_ids {
            if let Some(live_rec) = read_record_optional(&transaction, keys.record(), dirty_id)?
                && exported_hlcs.get(dirty_id) != Some(&live_rec.max_hlc())
            {
                staged_sync_state.dirty_record_ids.insert(*dirty_id);
                if live_rec.kind == RecordKind::File
                    && let Some(meta) = live_rec.file.as_ref()
                    && meta.local_storage.is_some()
                {
                    let raw_bytes =
                        local_file_blocks(&transaction, keys.attachment(), dirty_id, meta)?;
                    let cas_ids = sync_engine::cas_blob_ids_for_bytes(
                        &staged_sync_state.channel,
                        &raw_bytes,
                    )?;
                    staged_sync_state.file_cas_blobs.insert(*dirty_id, cas_ids);
                } else {
                    staged_sync_state.file_cas_blobs.remove(dirty_id);
                }
            }
        }
        staged_sync_state.dirty_shared_records = manifest.sync_state.dirty_shared_records.clone();
        staged_sync_state.full_shared_checkpoint_folders =
            manifest.sync_state.full_shared_checkpoint_folders.clone();
        staged_sync_state.ignored_shared_object_ids =
            manifest.sync_state.ignored_shared_object_ids.clone();
        for (ch_hex, ids) in &manifest.sync_state.local_chaff_ids {
            if staged_sync_state.local_chaff_ids.len() >= 256
                && !staged_sync_state.local_chaff_ids.contains_key(ch_hex)
            {
                continue;
            }
            let target = staged_sync_state
                .local_chaff_ids
                .entry(ch_hex.clone())
                .or_default();
            for id in ids {
                if target.len() < 512 {
                    target.insert(*id);
                }
            }
        }
        while staged_sync_state.local_chaff_ids.len() > 256 {
            let Some(oldest) = staged_sync_state
                .local_chaff_ids
                .keys()
                .find(|key| {
                    key.as_str() != new_channel_id_hex.as_str()
                        && key.as_str() != old_channel_id_hex.as_str()
                })
                .cloned()
            else {
                break;
            };
            staged_sync_state.local_chaff_ids.remove(&oldest);
        }
        if let Some(policy_record) = staged_emergency_policy_record.as_ref() {
            if live_existing_policy_row.is_some() {
                remove_random_chaff(&transaction, &mut next_index.chaff_entries, 2)?;
                let existing_chaff_count = next_index.chaff_entries.len();
                insert_fresh_chaff(&transaction, keys, &mut next_index.chaff_entries, 2)?;
                write_record_row(
                    &transaction,
                    keys,
                    &EMERGENCY_POLICY_RECORD_ID,
                    policy_record,
                    true,
                )?;
                next_index.apply_record_transition(
                    EMERGENCY_POLICY_RECORD_ID,
                    live_existing_policy_row.as_ref(),
                    Some(policy_record),
                )?;
                churn_existing_chaff(
                    &transaction,
                    keys,
                    &mut next_index.chaff_entries,
                    existing_chaff_count,
                    1,
                )?;
            } else {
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
                write_record_row(
                    &transaction,
                    keys,
                    &EMERGENCY_POLICY_RECORD_ID,
                    policy_record,
                    false,
                )?;
                next_index.apply_record_transition(
                    EMERGENCY_POLICY_RECORD_ID,
                    None,
                    Some(policy_record),
                )?;
                insert_fresh_chaff(&transaction, keys, &mut next_index.chaff_entries, 1)?;
                churn_existing_chaff(
                    &transaction,
                    keys,
                    &mut next_index.chaff_entries,
                    existing_chaff_count,
                    2,
                )?;
            }
            staged_sync_state
                .dirty_record_ids
                .remove(&EMERGENCY_POLICY_RECORD_ID);
        }
        manifest.recovery_seed = *recovery_seed.expose();
        *manifest.sync_state = staged_sync_state;
        let stamp = commit_transaction_manifest_stamped(
            &transaction,
            &self.dek,
            (&header, &slots),
            &mut manifest,
            &next_index,
            (&[], &[]),
        )?;
        let tx_dv = commit_tx_with_dv(transaction, &self.db_path)?;
        self.finish_local_mutation_with_manifest_scoped(next_index, stamp, manifest, tx_dv, false)?;
        if let Some(policy_hlc) = staged_policy_hlc {
            self.clock.borrow_mut().observe_local(&policy_hlc);
        }
        self.flush_deferred_wal_checkpoint();
        Ok(recovery_qr)
    }

    /// Returns any committed recovery-kit rotation awaiting acknowledgment and old-channel purge,
    /// allowing recovery of the new `CYQ1` kit after an interrupted IPC response or crash.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    ///
    /// # Returns
    /// `Ok(Some((PendingRecoveryRotation, RecoveryQrBundle)))` when a rotation is pending, or
    /// `Ok(None)` when no recovery-kit rotation is in flight.
    pub fn pending_recovery_rotation(
        &self,
    ) -> Result<Option<(crate::sync::PendingRecoveryRotation, RecoveryQrBundle)>, VaultError> {
        let snapshot = self.with_verified_manifest_and_secrets(|manifest, seed, _channel| {
            manifest
                .sync_state
                .pending_recovery_rotation
                .clone()
                .map(|pending| (pending, Zeroizing::new(*seed)))
        })?;
        let Some((pending, mut seed)) = snapshot else {
            return Ok(None);
        };
        let locked_seed = LockedKey::from_mut_array(&mut seed)?;
        let qr = seal_recovery_seed(&locked_seed)?;
        Ok(Some((pending, qr)))
    }

    /// Marks a committed recovery-kit rotation as acknowledged by the client so background sync
    /// can retry purging `<previous_channel_id>/` if immediate directory removal failed, without
    /// clearing `pending_recovery_rotation` until `purge_channel` actually succeeds.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    ///
    /// # Returns
    /// `Ok(Some(PendingRecoveryRotation))` with `acknowledged = true` when a pending rotation
    /// exists, `Ok(None)` otherwise, or [`VaultError`] on manifest verification or commit failure.
    pub fn acknowledge_pending_recovery_rotation(
        &mut self,
    ) -> Result<Option<crate::sync::PendingRecoveryRotation>, VaultError> {
        self.mutate_slots_manifest_conditional(|_tx, _keys, manifest| {
            let Some(mut pending) = manifest.sync_state.pending_recovery_rotation.clone() else {
                return Ok((false, None));
            };
            if !pending.acknowledged {
                pending.acknowledged = true;
                manifest.sync_state.pending_recovery_rotation = Some(pending.clone());
                return Ok((true, Some(pending)));
            }
            Ok((false, Some(pending)))
        })
    }

    /// Finalizes a two-phase recovery-kit rotation after the user acknowledges the new `CYQ1` kit
    /// and the superseded channel directory has been purged, removing stale `local_chaff_ids`
    /// entries inside `BEGIN IMMEDIATE`.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `purged_old_channel_hex` - Optional hex blind-channel ID whose local chaff tracking set should also be pruned.
    ///
    /// # Returns
    /// `Ok(())` once `pending_recovery_rotation` and old-channel chaff IDs are cleared from
    /// `SlotsManifest`, or [`VaultError`] on SQLite/manifest failure.
    pub fn clear_pending_recovery_rotation(
        &mut self,
        purged_old_channel_hex: Option<&str>,
    ) -> Result<(), VaultError> {
        self.mutate_slots_manifest_conditional(|_tx, _keys, manifest| {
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
                let _ = manifest
                    .sync_state
                    .local_chaff_ids
                    .remove(&pending.previous_channel_id);
                changed = true;
            }
            Ok((changed, ()))
        })
    }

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
            if (record.item_type == ItemType::Login && record.password.is_empty())
                || (matches!(record.item_type, ItemType::Login | ItemType::ApiCredential)
                    && !record.password.is_empty()
                    && (character_count < 12 || password_entropy_bits(&record.password) < 50.0))
            {
                issues.push(LookoutIssue::WeakPassword);
            }
            if record.item_type == ItemType::Login && record.url.is_some() && record.totp.is_none()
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

    /// Borrows the verified [`SlotsManifest`] in `O(1)` from `self.manifest_cache` when SQLite's
    /// `PRAGMA data_version` and header `(salt, nonce, slots_sha384)` match, or decrypts and
    /// populates `self.manifest_cache` on cold/external-write misses.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    /// * `f` - Closure projecting non-secret or cloned fields from the verified [`SlotsManifest`].
    ///
    /// # Returns
    /// Projected value `R`, or [`VaultError::AuthenticationFailed`] if `SlotsManifest` verification fails.
    fn with_verified_manifest<R>(
        &self,
        f: impl FnOnce(&SlotsManifest) -> R,
    ) -> Result<R, VaultError> {
        self.with_verified_manifest_and_secrets(|manifest, _seed, _channel| f(manifest))
    }

    /// Borrows the verified [`SlotsManifest`] alongside transient stack-reconstructed
    /// `(recovery_seed, SyncChannelSecrets)` from `CachedManifestState`'s page-locked
    /// `LockedBuffer<128>`, reading `0` SQLite overflow BLOB pages on warm hits and keeping root
    /// secrets out of swappable heap memory.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    /// * `f` - Non-reentrant projection closure receiving `(&SlotsManifest, &[u8; 32], &SyncChannelSecrets)`.
    ///
    /// # Returns
    /// Output `R` returned by `f`, or [`VaultError::AuthenticationFailed`] on header/manifest tampering.
    fn with_verified_manifest_and_secrets<R>(
        &self,
        f: impl FnOnce(&SlotsManifest, &[u8; 32], &crate::sync::SyncChannelSecrets) -> R,
    ) -> Result<R, VaultError> {
        self.with_verified_manifest_and_slots(
            |manifest, seed, channel, _emg_loc, _commitment, _slots| f(manifest, seed, channel),
        )
    }

    /// Borrows the verified [`SlotsManifest`] alongside transient stack-reconstructed
    /// `(recovery_seed, SyncChannelSecrets, Option<emergency_locator_key>)` from
    /// `CachedManifestState`'s page-locked `LockedBuffer<160>`.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    /// * `f` - Non-reentrant projection closure receiving `(&SlotsManifest, &[u8; 32], &SyncChannelSecrets, Option<&[u8; 32]>)`.
    ///
    /// # Returns
    /// Output `R` returned by `f`, or [`VaultError::AuthenticationFailed`] on header/manifest tampering.
    fn with_verified_manifest_and_emergency_secret<R>(
        &self,
        f: impl FnOnce(
            &SlotsManifest,
            &[u8; 32],
            &crate::sync::SyncChannelSecrets,
            Option<&[u8; 32]>,
        ) -> R,
    ) -> Result<R, VaultError> {
        self.with_verified_manifest_and_slots(
            |manifest, seed, channel, emg_loc, _commitment, _slots| {
                f(manifest, seed, channel, emg_loc)
            },
        )
    }

    /// Borrows the verified [`SlotsManifest`], transient stack-reconstructed root secrets, and the
    /// exact verified `(identity_commitment, &[KeySlot])` snapshot whose `slots_sha384` matched
    /// `CachedManifestState` (or `verify_slots_manifest`), reading `0` SQLite overflow BLOB pages
    /// on warm hits and eliminating any autocommit TOCTOU between manifest and slot-stamp reads.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    /// * `f` - Non-reentrant projection closure receiving `(&SlotsManifest, &[u8; 32], &SyncChannelSecrets, Option<&[u8; 32]>, [u8; 48], &[KeySlot])`.
    ///
    /// # Returns
    /// Output `R` returned by `f`, or [`VaultError::AuthenticationFailed`] on header/manifest tampering.
    fn with_verified_manifest_and_slots<R>(
        &self,
        f: impl FnOnce(
            &SlotsManifest,
            &[u8; 32],
            &crate::sync::SyncChannelSecrets,
            Option<&[u8; 32]>,
            [u8; 48],
            &[KeySlot],
        ) -> R,
    ) -> Result<R, VaultError> {
        let current_dv = sqlite_data_version(&self.conn)?;
        let stamps = read_verified_header_manifest_stamps(&self.conn, &self.identity_commitment)?;
        let slots = read_slots(&self.conn)?;
        let slots_hash = slots_sha384(&slots);
        {
            let guard = self.manifest_cache.borrow();
            if let Some(cached) = guard.as_ref()
                && cached.data_version == current_dv
                && bool::from(cached.identity_commitment.ct_eq(&self.identity_commitment))
                && cached.manifest_salt == stamps.slots_manifest_salt
                && cached.manifest_nonce == stamps.slots_manifest_nonce
                && cached.slots_hash == slots_hash
            {
                let (seed, channel) = cached.root_secrets();
                let emg_loc = cached.emergency_locator_key();
                return Ok(f(
                    &cached.scrubbed_manifest,
                    &seed,
                    &channel,
                    emg_loc.as_deref(),
                    self.identity_commitment,
                    &slots,
                ));
            }
        }
        let header = read_header(&self.conn)?;
        let header_commitment = header.identity_commitment();
        if !bool::from(header_commitment.ct_eq(&self.identity_commitment)) {
            return Err(VaultError::AuthenticationFailed);
        }
        let manifest = verify_slots_manifest(&self.dek, &header, &slots)?;
        *self.manifest_cache.borrow_mut() = None;
        let cached = CachedManifestState::new(
            current_dv,
            header_commitment,
            header.slots_manifest.salt,
            header.slots_manifest.nonce,
            slots_hash,
            manifest,
        )?;
        let (seed, channel) = cached.root_secrets();
        let emg_loc = cached.emergency_locator_key();
        let out = f(
            &cached.scrubbed_manifest,
            &seed,
            &channel,
            emg_loc.as_deref(),
            header_commitment,
            &slots,
        );
        *self.manifest_cache.borrow_mut() = Some(cached);
        Ok(out)
    }

    /// Reads `(is_empty, last_breach_audit_at_unix, breach_cache_mutation_epoch)` from the verified
    /// `SlotsManifest` in `O(1)` without cloning `PersistedBreachEntry` vectors or decrypting `vault_items`.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    ///
    /// # Returns
    /// Tuple `(breach_cache_is_empty, last_breach_audit_at_unix, breach_cache_mutation_epoch)`, or
    /// [`VaultError::AuthenticationFailed`] if `SlotsManifest` fails verification.
    pub fn breach_cache_meta(&self) -> Result<(bool, Option<i64>, u64), VaultError> {
        let epoch = self.breach_cache_mutation_epoch.get();
        self.with_verified_manifest(|manifest| {
            (
                manifest.security_state.breach_cache.is_empty(),
                manifest.security_state.last_breach_audit_at_unix,
                epoch,
            )
        })
    }

    /// Checks in `O(1)` whether `SlotsManifest.sync_state` has unpushed personal or shared-folder
    /// dirty records, full shared-folder checkpoints, or an uncommitted `pending_capsule` awaiting
    /// blind-pool publication.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    ///
    /// # Returns
    /// `Ok(true)` when outbound personal or shared-folder sync work is pending in SQLite,
    /// `Ok(false)` when clean, or [`VaultError`] if `SlotsManifest` verification fails.
    pub fn has_pending_outbound_sync(&self) -> Result<bool, VaultError> {
        self.with_verified_manifest(|manifest| {
            !manifest.sync_state.dirty_record_ids.is_empty()
                || manifest.sync_state.pending_capsule.is_some()
                || manifest
                    .sync_state
                    .emergency_recovery
                    .as_ref()
                    .is_some_and(|emg| emg.pending_emergency_capsule.is_some())
                || !manifest.sync_state.retired_emergency_capsule_ids.is_empty()
                || !manifest.sync_state.dirty_shared_records.is_empty()
                || !manifest
                    .sync_state
                    .full_shared_checkpoint_folders
                    .is_empty()
        })
    }

    /// Snapshots all pending shared-folder outbound push work (`0x05` delta sets and `0x06` full
    /// checkpoint markers) persisted inside `DEK`-encrypted `CloudSyncState` in `O(|dirty_folders|)`.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    ///
    /// # Returns
    /// Ordered `Vec<PendingSharedFolderPush>` covering every shared folder with pending outbound sync
    /// work, or [`VaultError`] if `SlotsManifest` verification fails.
    pub fn pending_shared_folder_pushes(
        &self,
    ) -> Result<Vec<crate::sync::PendingSharedFolderPush>, VaultError> {
        self.with_verified_manifest(|manifest| {
            let mut folder_ids = std::collections::BTreeSet::new();
            folder_ids.extend(manifest.sync_state.dirty_shared_records.keys().copied());
            folder_ids.extend(
                manifest
                    .sync_state
                    .full_shared_checkpoint_folders
                    .iter()
                    .copied(),
            );
            let mut out = Vec::with_capacity(folder_ids.len());
            for folder_id in folder_ids {
                let full_checkpoint = manifest
                    .sync_state
                    .full_shared_checkpoint_folders
                    .contains(&folder_id);
                let dirty_record_ids = manifest
                    .sync_state
                    .dirty_shared_records
                    .get(&folder_id)
                    .cloned()
                    .unwrap_or_default();
                if full_checkpoint || !dirty_record_ids.is_empty() {
                    out.push(crate::sync::PendingSharedFolderPush {
                        folder_id,
                        full_checkpoint,
                        dirty_record_ids,
                    });
                }
            }
            out
        })
    }

    /// Persists a `0x06` full shared-folder checkpoint marker for `folder_id` inside `CloudSyncState`
    /// (for example, after adopting incoming peer shared-folder merges that require checkpoint convergence).
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `folder_id` - Shared-folder [`Uuid`] requiring an outbound `0x06` checkpoint push.
    ///
    /// # Returns
    /// `Ok(())` once committed in `SlotsManifest` (or no-op if `folder_id` is already marked or not a
    /// live shared folder), or [`VaultError`] on validation/SQLite failure.
    pub fn mark_shared_folder_full_checkpoint_needed(
        &mut self,
        folder_id: &Uuid,
    ) -> Result<(), VaultError> {
        self.mutate_slots_manifest_conditional(|_tx, _keys, manifest| {
            let shared_folder_ids = decode_uuid_set_base64(
                &manifest.runtime_index.shared_folder_ids_base64,
                MAX_INDEX_SHARED_FOLDERS,
            )?;
            let changed = shared_folder_ids.contains(folder_id)
                && manifest
                    .sync_state
                    .full_shared_checkpoint_folders
                    .insert(*folder_id);
            Ok((changed, ()))
        })
    }

    /// Atomically acknowledges a completed shared-folder blind-pool push inside `BEGIN IMMEDIATE`,
    /// clearing only `dirty_shared_records` and `full_shared_checkpoint_folders` entries whose causal
    /// HLC timestamps, member roster, and folder revision were not modified concurrently mid-push.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `receipt` - [`crate::sync::SharedFolderPushReceipt`] captured when exporting the pushed bundle.
    ///
    /// # Returns
    /// `Ok(())` once acknowledged dirty markers are pruned in `SlotsManifest`, or [`VaultError`] on failure.
    pub fn commit_shared_folder_push(
        &mut self,
        receipt: &crate::sync::SharedFolderPushReceipt,
    ) -> Result<(), VaultError> {
        self.mutate_slots_manifest(|transaction, keys, manifest| {
            let shared_folder_ids = decode_uuid_set_base64(
                &manifest.runtime_index.shared_folder_ids_base64,
                MAX_INDEX_SHARED_FOLDERS,
            )?;
            if !shared_folder_ids.contains(&receipt.folder_id) {
                manifest
                    .sync_state
                    .dirty_shared_records
                    .remove(&receipt.folder_id);
                manifest
                    .sync_state
                    .full_shared_checkpoint_folders
                    .remove(&receipt.folder_id);
                sync_engine::validate_sync_state(&manifest.sync_state)?;
                return Ok(());
            }
            if receipt.pushed_full_checkpoint {
                if let Some(dirty_set) = manifest
                    .sync_state
                    .dirty_shared_records
                    .get(&receipt.folder_id)
                    .cloned()
                {
                    let mut remaining = dirty_set;
                    for id in remaining.clone() {
                        let unchanged = match receipt.exported_record_hlcs.get(&id) {
                            Some(exported_hlc) => {
                                read_record_optional(transaction, keys.record(), &id)?.is_none_or(
                                    |rec| {
                                        rec.folder_id != Some(receipt.folder_id)
                                            || rec.max_hlc() == *exported_hlc
                                    },
                                )
                            }
                            None => read_record_optional(transaction, keys.record(), &id)?
                                .is_none_or(|rec| rec.folder_id != Some(receipt.folder_id)),
                        };
                        if unchanged {
                            remaining.remove(&id);
                        }
                    }
                    if remaining.is_empty() {
                        manifest
                            .sync_state
                            .dirty_shared_records
                            .remove(&receipt.folder_id);
                    } else {
                        manifest
                            .sync_state
                            .dirty_shared_records
                            .insert(receipt.folder_id, remaining);
                    }
                }
                let folder_unchanged =
                    read_record_optional(transaction, keys.record(), &receipt.folder_id)?
                        .is_some_and(|folder| {
                            folder.kind == RecordKind::SharedFolder
                                && folder.revision == receipt.folder_revision
                                && folder.max_hlc() == receipt.folder_hlc
                        });
                let current_members = manifest
                    .runtime_index
                    .shared_folder_members_base64
                    .get(&receipt.folder_id)
                    .map(|encoded| decode_uuid_set_base64(encoded, MAX_INDEX_SHARED_MEMBERS))
                    .transpose()?
                    .unwrap_or_default();
                let no_remaining_dirty = !manifest
                    .sync_state
                    .dirty_shared_records
                    .contains_key(&receipt.folder_id);
                if folder_unchanged
                    && current_members == receipt.exported_member_ids
                    && no_remaining_dirty
                {
                    manifest
                        .sync_state
                        .full_shared_checkpoint_folders
                        .remove(&receipt.folder_id);
                }
            } else if let Some(mut remaining) = manifest
                .sync_state
                .dirty_shared_records
                .remove(&receipt.folder_id)
            {
                for id in &receipt.requested_delta_ids {
                    let unchanged = match receipt.exported_record_hlcs.get(id) {
                        Some(exported_hlc) => read_record_optional(transaction, keys.record(), id)?
                            .is_none_or(|rec| {
                                rec.folder_id != Some(receipt.folder_id)
                                    || rec.max_hlc() == *exported_hlc
                            }),
                        None => read_record_optional(transaction, keys.record(), id)?
                            .is_none_or(|rec| rec.folder_id != Some(receipt.folder_id)),
                    };
                    if unchanged {
                        remaining.remove(id);
                    }
                }
                if !remaining.is_empty() {
                    manifest
                        .sync_state
                        .dirty_shared_records
                        .insert(receipt.folder_id, remaining);
                }
            }
            sync_engine::validate_sync_state(&manifest.sync_state)?;
            Ok(())
        })
    }

    /// Borrows the verified [`crate::lookout::VaultSecurityState`] in place without cloning its
    /// `262,144`-entry `breach_cache` vector, populating `manifest_cache` on cold misses and reading
    /// only inline Page-1 header stamps on warm hits.
    ///
    /// Note: `f` executes while holding an immutable borrow of `manifest_cache`; callers must
    /// extract any needed projection data and return before invoking other [`Vault`] methods.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    /// * `f` - Non-reentrant fallible projection closure borrowing `&VaultSecurityState`.
    ///
    /// # Returns
    /// Output `R` returned by `f`, or [`VaultError`] if `SlotsManifest` verification or `f` fails.
    pub fn project_with_security_state<R>(
        &self,
        f: impl FnOnce(&crate::lookout::VaultSecurityState) -> Result<R, VaultError>,
    ) -> Result<R, VaultError> {
        self.with_verified_manifest(|manifest| f(&manifest.security_state))?
    }

    /// Reads the `DEK`-encrypted [`crate::lookout::VaultSecurityState`] from `SlotsManifest`,
    /// reusing and populating the verified in-memory `manifest_cache` when SQLite's
    /// `PRAGMA data_version` and header salt/nonce are unchanged.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    ///
    /// # Returns
    /// Cloned [`crate::lookout::VaultSecurityState`], or [`VaultError::AuthenticationFailed`] if
    /// `vault_header`, `vault_key_slots`, or `SlotsManifest` fails authentication.
    pub fn security_state(&self) -> Result<crate::lookout::VaultSecurityState, VaultError> {
        self.with_verified_manifest(|manifest| manifest.security_state.clone())
    }

    /// Conditionally mutates `SlotsManifest` inside a `BEGIN IMMEDIATE` transaction, reusing the
    /// warm `manifest_cache` via verified inline Page-1 header stamps (`0` overflow-page reads on
    /// warm hits). When `mutate` returns `Ok((false, out))`, restores `manifest_cache` without
    /// writing to SQLite; when `Ok((true, out))`, validates, re-seals, commits, and synchronizes
    /// `manifest_cache` and `runtime_index` at the committed `tx_dv`.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `mutate` - Fallible closure receiving `(&Transaction, VaultKeyRing, &mut SlotsManifest)` and returning `(changed, R)`.
    ///
    /// # Returns
    /// Output `R` returned by `mutate`, or [`VaultError`] on validation or SQLite failure.
    pub(super) fn mutate_slots_manifest_conditional<R>(
        &mut self,
        mutate: impl FnOnce(
            &Transaction<'_>,
            VaultKeyRing<'_>,
            &mut SlotsManifest,
        ) -> Result<(bool, R), VaultError>,
    ) -> Result<R, VaultError> {
        let runtime_index_was_dv = self.index_data_version.get();
        let prior_cache = self.manifest_cache.borrow_mut().take();
        let keys = VaultKeyRing::new(&self.dek, &self.subkeys);
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let tx_dv = sqlite_data_version(&transaction)?;
        let stamps = read_verified_header_manifest_stamps(&transaction, &self.identity_commitment)?;
        let slots = read_slots(&transaction)?;
        let slots_hash = slots_sha384(&slots);
        let (identity_commitment, mut manifest, cache_salt_nonce) = if let Some(cached) =
            prior_cache
            && cached.data_version == tx_dv
            && bool::from(cached.identity_commitment.ct_eq(&self.identity_commitment))
            && cached.manifest_salt == stamps.slots_manifest_salt
            && cached.manifest_nonce == stamps.slots_manifest_nonce
            && cached.slots_hash == slots_hash
        {
            let salt_nonce = (cached.manifest_salt, cached.manifest_nonce);
            (
                self.identity_commitment,
                cached.into_hydrated_manifest(),
                salt_nonce,
            )
        } else {
            let header = read_header(&transaction)?;
            let header_commitment = header.identity_commitment();
            if !bool::from(header_commitment.ct_eq(&self.identity_commitment)) {
                return Err(VaultError::AuthenticationFailed);
            }
            let manifest = verify_slots_manifest(&self.dek, &header, &slots)?;
            (
                header_commitment,
                manifest,
                (header.slots_manifest.salt, header.slots_manifest.nonce),
            )
        };
        let (changed, result) = mutate(&transaction, keys, &mut manifest)?;
        if !changed {
            let refreshed_index = if runtime_index_was_dv != Some(tx_dv) {
                Some(InMemoryRuntimeIndex::from_persisted(
                    &manifest.runtime_index,
                )?)
            } else {
                None
            };
            drop(transaction);
            if sqlite_data_version(&self.conn).ok() == Some(tx_dv) {
                if let Some(loaded) = refreshed_index {
                    self.observe_index_hlc_floors(&loaded);
                    *self.runtime_index.borrow_mut() = loaded;
                }
                *self.manifest_cache.borrow_mut() = Some(CachedManifestState::new(
                    tx_dv,
                    identity_commitment,
                    cache_salt_nonce.0,
                    cache_salt_nonce.1,
                    slots_hash,
                    manifest,
                )?);
                self.index_data_version.set(Some(tx_dv));
            } else {
                *self.manifest_cache.borrow_mut() = None;
                *self.blocks_cache.borrow_mut() = None;
                self.index_data_version.set(None);
                self.items_verified_version.set(None);
                self.blocks_verified_version.set(None);
            }
            return Ok(result);
        }
        sync_engine::validate_sync_state(&manifest.sync_state)?;
        manifest.security_state.validate()?;
        let refreshed_index = if runtime_index_was_dv != Some(tx_dv) {
            Some(InMemoryRuntimeIndex::from_persisted(
                &manifest.runtime_index,
            )?)
        } else {
            None
        };
        let wrapped = wrap_slots_manifest(
            &self.dek,
            FORMAT_VERSION,
            &manifest,
            &identity_commitment,
            &slots_hash,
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
        let stamp = (wrapped.salt, wrapped.nonce, slots_hash);
        let committed_dv = commit_tx_with_dv(transaction, &self.db_path)?;
        self.checkpoint_post_commit();
        if sqlite_data_version(&self.conn).ok() == Some(committed_dv) {
            if let Some(loaded) = refreshed_index {
                self.observe_index_hlc_floors(&loaded);
                *self.runtime_index.borrow_mut() = loaded;
            }
            *self.manifest_cache.borrow_mut() = Some(CachedManifestState::new(
                committed_dv,
                identity_commitment,
                stamp.0,
                stamp.1,
                stamp.2,
                manifest,
            )?);
            self.index_data_version.set(Some(committed_dv));
        } else {
            *self.manifest_cache.borrow_mut() = None;
            *self.blocks_cache.borrow_mut() = None;
            self.index_data_version.set(None);
            self.items_verified_version.set(None);
            self.blocks_verified_version.set(None);
        }
        Ok(result)
    }

    /// Atomically mutates `SlotsManifest` inside a `BEGIN IMMEDIATE` transaction, reusing the warm
    /// in-memory `manifest_cache` via inline Page-1 header stamp probes (`0` `wrapped_slots_manifest`
    /// overflow-page reads on warm hits), re-wrapping under a fresh single-use subkey, and refreshing
    /// `self.manifest_cache` post-commit.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `mutate` - Fallible closure receiving `(&Transaction, VaultKeyRing, &mut SlotsManifest)`.
    ///
    /// # Returns
    /// Output `R` returned by `mutate` once committed, or [`VaultError`] on validation/SQLite failure.
    fn mutate_slots_manifest<R>(
        &mut self,
        mutate: impl FnOnce(
            &Transaction<'_>,
            VaultKeyRing<'_>,
            &mut SlotsManifest,
        ) -> Result<R, VaultError>,
    ) -> Result<R, VaultError> {
        self.mutate_slots_manifest_conditional(|tx, keys, manifest| {
            mutate(tx, keys, manifest).map(|out| (true, out))
        })
    }

    /// Atomically mutates `SlotsManifest.security_state` inside a `BEGIN IMMEDIATE` transaction,
    /// validates the updated posture, seals `SlotsManifest` under a fresh single-use subkey, and
    /// updates `self.manifest_cache` with the newly committed `(salt, nonce, slots_hash, data_version)`
    /// stamp so subsequent same-connection operations remain coherent.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `mutate` - Fallible closure updating `VaultSecurityState` in place.
    ///
    /// # Returns
    /// Output `R` returned by `mutate` once committed, or [`VaultError`] on validation/SQLite failure.
    fn mutate_security_state<R>(
        &mut self,
        mutate: impl FnOnce(&mut crate::lookout::VaultSecurityState) -> Result<R, VaultError>,
    ) -> Result<R, VaultError> {
        self.mutate_slots_manifest(|_tx, _keys, manifest| mutate(&mut manifest.security_state))
    }

    /// Snoozes the 6-month Lookout checkup nudge for `30` days (`LOOKOUT_SNOOZE_INTERVAL_SECS`)
    /// inside `DEK`-encrypted `SlotsManifest`.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `now_unix` - Current Unix epoch timestamp in seconds from which the 30-day snooze is computed.
    ///
    /// # Returns
    /// `i64` Unix timestamp (`lookout_nudge_snoozed_until_unix`) when the snooze expires, or
    /// [`VaultError`] on manifest update failure.
    pub fn snooze_lookout_nudge(&mut self, now_unix: i64) -> Result<i64, VaultError> {
        let until = now_unix.saturating_add(crate::lookout::LOOKOUT_SNOOZE_INTERVAL_SECS);
        self.mutate_security_state(|state| {
            state.lookout_nudge_snoozed_until_unix = Some(until);
            Ok(until)
        })
    }

    /// Stamps `last_master_password_auth_unix` inside `DEK`-encrypted `SlotsManifest` after human
    /// `Master Password + 512-bit .key` verification succeeds, returning the next `due_at_unix`.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `now_unix` - Current Unix epoch timestamp in seconds of the verified human authentication.
    ///
    /// # Returns
    /// Next `i64` Unix epoch deadline at which periodic Master Password re-entry becomes due, or
    /// [`VaultError`] on SQLite/manifest commit failure.
    pub fn record_master_password_verified(&mut self, now_unix: i64) -> Result<i64, VaultError> {
        self.mutate_security_state(|state| {
            state.last_master_password_auth_unix = Some(now_unix);
            Ok(state.master_password_due_at_unix())
        })
    }

    /// Updates the periodic Master Password cadence (`7` days or `30` days) inside `SlotsManifest`,
    /// returning the updated `due_at_unix`.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `cadence_secs` - Requested re-verification interval in seconds (validated against allowed cadence tiers).
    ///
    /// # Returns
    /// Recomputed `i64` Unix epoch `due_at_unix` timestamp, or [`VaultError::Crypto`] if
    /// `cadence_secs` is not an allowed cadence duration.
    pub fn set_master_password_cadence(&mut self, cadence_secs: u64) -> Result<i64, VaultError> {
        let validated = crate::lookout::validate_master_password_cadence_secs(cadence_secs)?;
        self.mutate_security_state(|state| {
            state.master_password_cadence_secs = validated;
            Ok(state.master_password_due_at_unix())
        })
    }

    /// Decrypts the singleton [`IntegrationSettingsRecord`] transiently without retaining raw API
    /// keys in `Vault` memory. Returns [`IntegrationSettingsRecord::default()`] when unconfigured.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    ///
    /// # Returns
    /// Validated [`IntegrationSettingsRecord`] (which zeroizes on drop), or
    /// [`VaultError::AuthenticationFailed`] if the singleton row is corrupted or has the wrong kind.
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
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `settings` - Validated breach/alias provider configuration and API credentials to store.
    ///
    /// # Returns
    /// Monotonic `u64` revision of the persisted singleton integration settings record, or
    /// [`VaultError`] if validation or SQLite commit fails.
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
            emergency_policy: None,
            guardian_pass: None,
        };
        if is_update {
            self.update_covered(&INTEGRATION_SETTINGS_RECORD_ID, &record)?;
        } else {
            self.insert_covered(INTEGRATION_SETTINGS_RECORD_ID, &record)?;
        }
        Ok(revision)
    }

    /// Reads and validates the singleton [`EmergencyPolicyRecord`] (`"system:emergency-policy:v1"`)
    /// in `O(1)` via a single SQLite primary-key point lookup.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    ///
    /// # Returns
    /// `Ok(Some(EmergencyPolicyRecord))` if configured (active or disabled), `Ok(None)` if never
    /// configured, or [`VaultError::AuthenticationFailed`] if the singleton row is tampered.
    pub fn emergency_policy(&self) -> Result<Option<EmergencyPolicyRecord>, VaultError> {
        self.ensure_pool_verified()?;
        let Some(record) = read_record_optional(
            &self.conn,
            &self.subkeys.record_key,
            &EMERGENCY_POLICY_RECORD_ID,
        )?
        else {
            return Ok(None);
        };
        if record.kind != RecordKind::EmergencyPolicy {
            return Err(VaultError::AuthenticationFailed);
        }
        let policy = record
            .emergency_policy
            .clone()
            .ok_or(VaultError::AuthenticationFailed)?;
        policy
            .validate()
            .map_err(|_| VaultError::AuthenticationFailed)?;
        Ok(Some(policy))
    }

    /// Re-verifies human step-up `UnlockFactors`, validates `spec` (rejecting self-enrollment and
    /// duplicate guardian public keys), seals a `524,288`-byte `0x07` Emergency Capsule and
    /// per-guardian `CYGI1-...` invite tokens, and atomically commits [`EmergencyPolicyRecord`] +
    /// [`crate::sync::CloudEmergencyState`] without invalidating warm `100k` item summary caches.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `current_slot_verification` - Live human step-up unlock factors verified against `vault_key_slots`.
    /// * `spec` - Desired [`EmergencyPolicySpec`] (`threshold`, `cooldown_hours`, `guardians`, etc.).
    /// * `now_unix` - Current Unix epoch timestamp in seconds supplied by the caller.
    ///
    /// # Returns
    /// [`ConfiguredEmergencyRecovery`] carrying the committed policy, `CYGI1` invite tokens, and
    /// `0x07` [`crate::sync::CloudSyncFrame`] staged for `<data_dir>` publication, or [`VaultError`].
    pub fn configure_emergency_recovery(
        &mut self,
        current_slot_verification: UnlockFactors<'_>,
        spec: EmergencyPolicySpec,
        now_unix: i64,
    ) -> Result<ConfiguredEmergencyRecovery, VaultError> {
        self.reverify_current_slot(current_slot_verification)?;
        let owner_name = spec.owner_display_name.trim().to_owned();
        let question = spec
            .verification_question
            .map(|q| q.trim().to_owned())
            .filter(|q| !q.is_empty());
        if spec.guardians.is_empty()
            || spec.guardians.len() > MAX_EMERGENCY_GUARDIANS
            || !is_allowed_cooldown_hours(spec.cooldown_hours)
            || !crate::envelope::valid_text(
                &owner_name,
                MAX_EMERGENCY_DISPLAY_NAME_CHARS,
                false,
                false,
            )
            || question.as_deref().is_some_and(|q| {
                !crate::envelope::valid_text(q, MAX_EMERGENCY_QUESTION_CHARS, false, false)
            })
        {
            return Err(VaultError::Crypto(
                "invalid emergency recovery policy parameters",
            ));
        }
        let total_guardians = u8::try_from(spec.guardians.len())
            .map_err(|_| VaultError::Crypto("invalid guardian count"))?;
        if spec.threshold == 0 || spec.threshold > total_guardians {
            return Err(VaultError::Crypto("invalid emergency recovery threshold"));
        }
        let sync_snapshot = self.sync_state()?;
        if let Some(required_object_bytes) = sync_snapshot.required_upgrade_object_bytes {
            return Err(VaultError::UpdateRequired {
                required_object_bytes,
            });
        }
        let owner_fp = self.public_key().short_fingerprint();
        let mut seen_fp = std::collections::BTreeSet::new();
        let mut enrolled_guardians = Vec::with_capacity(spec.guardians.len());
        let mut guardian_pks = Vec::with_capacity(spec.guardians.len());
        for (idx, input) in spec.guardians.into_iter().enumerate() {
            let label = input.label.trim().to_owned();
            if !crate::envelope::valid_text(&label, MAX_EMERGENCY_DISPLAY_NAME_CHARS, false, false)
            {
                return Err(VaultError::Crypto("invalid trusted contact label"));
            }
            if input.public_key_bundle.max_supported_object_bytes
                < sync_snapshot.channel.object_bytes
            {
                return Err(VaultError::Crypto(
                    "trusted contact key bundle does not support vault object size",
                ));
            }
            let pk = input.public_key_bundle.to_public_key()?;
            let fp = pk.short_fingerprint();
            if pk == *self.public_key() || fp == owner_fp {
                return Err(VaultError::Crypto(
                    "cannot enroll your own vault as a trusted contact",
                ));
            }
            if !seen_fp.insert(fp.clone()) {
                return Err(VaultError::Crypto(
                    "duplicate trusted contact public key fingerprint",
                ));
            }
            let guardian_index = u8::try_from(idx.saturating_add(1))
                .map_err(|_| VaultError::Crypto("invalid guardian index"))?;
            enrolled_guardians.push(EnrolledGuardianMeta {
                guardian_index,
                label,
                fingerprint: fp,
                public_key_bundle: RecipientKeyBundle::from_public_key(&pk),
            });
            guardian_pks.push(pk);
        }

        self.ensure_blocks_verified_if_needed()?;
        let tick = self.next_hlc_tick_scoped(None)?;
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
        let existing_row =
            read_record_optional(&transaction, keys.record(), &EMERGENCY_POLICY_RECORD_ID)?;
        let existing_policy = match &existing_row {
            Some(row) => {
                if row.kind != RecordKind::EmergencyPolicy {
                    return Err(VaultError::AuthenticationFailed);
                }
                let pol = row
                    .emergency_policy
                    .as_ref()
                    .ok_or(VaultError::AuthenticationFailed)?;
                pol.validate()
                    .map_err(|_| VaultError::AuthenticationFailed)?;
                Some(pol.clone())
            }
            None => None,
        };
        let same_roster = existing_policy.as_ref().is_some_and(|pol| {
            pol.active
                && pol.threshold == spec.threshold
                && pol.cooldown_hours == spec.cooldown_hours
                && pol.guardians.len() == enrolled_guardians.len()
                && pol
                    .guardians
                    .iter()
                    .zip(enrolled_guardians.iter())
                    .all(|(left, right)| left.fingerprint == right.fingerprint)
        });
        let (relationship_id, locator_key) =
            if same_roster && let Some(pol) = existing_policy.as_ref() {
                (pol.relationship_id, pol.locator_key.clone())
            } else {
                let rel_id = generate_uuid()?;
                let mut fresh_loc = Zeroizing::new([0u8; 32]);
                loop {
                    getrandom::fill(fresh_loc.as_mut_slice()).map_err(|_| VaultError::Rng)?;
                    if !bool::from(fresh_loc.as_slice().ct_eq(&[0u8; 32])) {
                        break;
                    }
                }
                (rel_id, fresh_loc)
            };
        let base_epoch = existing_policy
            .as_ref()
            .map_or(0, |pol| pol.policy_epoch)
            .max(
                manifest
                    .sync_state
                    .emergency_recovery
                    .as_ref()
                    .map_or(0, |emg| emg.policy_epoch),
            );
        let policy_epoch = base_epoch
            .checked_add(1)
            .ok_or(VaultError::Crypto("emergency policy epoch overflow"))?;
        let channel_hex = manifest.sync_state.channel.blind_channel_id_hex()?;
        let mut prior_capsule_ids = Vec::with_capacity(4);
        if let Some(pol) = existing_policy.as_ref()
            && pol.capsule_object_id != [0u8; 16]
        {
            prior_capsule_ids.push(pol.capsule_object_id);
        }
        if let Some(emg) = manifest.sync_state.emergency_recovery.as_ref() {
            if emg.capsule_object_id != [0u8; 16] {
                prior_capsule_ids.push(emg.capsule_object_id);
            }
            if let Some(pending) = emg.pending_emergency_capsule.as_ref() {
                if pending.object_id != [0u8; 16] {
                    prior_capsule_ids.push(pending.object_id);
                }
                if let Some(prev_obj) = pending.previous_object_id
                    && prev_obj != [0u8; 16]
                {
                    prior_capsule_ids.push(prev_obj);
                }
            }
        }
        let previous_capsule_object_id = manifest
            .sync_state
            .emergency_recovery
            .as_ref()
            .and_then(|emg| {
                emg.pending_emergency_capsule
                    .as_ref()
                    .map(|pending| pending.previous_object_id)
                    .unwrap_or_else(|| {
                        (emg.capsule_object_id != [0u8; 16]).then_some(emg.capsule_object_id)
                    })
            })
            .or_else(|| {
                existing_policy.as_ref().and_then(|pol| {
                    (pol.capsule_object_id != [0u8; 16]).then_some(pol.capsule_object_id)
                })
            });

        let bootstrap_payload = crate::sync::BootstrapPayload {
            format_revision: 1,
            object_bytes: manifest.sync_state.channel.object_bytes,
            sync_epoch: manifest.sync_state.channel.sync_epoch,
            channel_root_secret: *manifest.sync_state.channel.channel_root_secret,
            epoch_key: *manifest.sync_state.channel.epoch_key,
            recovery_seed: manifest.recovery_seed,
            hybrid_identity_seed: *self.hybrid_seed.expose(),
            channel_created_at_unix: manifest.sync_state.channel_created_at_unix,
            capsule_updated_at_unix: now_unix.max(manifest.sync_state.channel_created_at_unix),
        };
        let capsule_body = build_emergency_capsule_body(
            relationship_id,
            policy_epoch,
            spec.threshold,
            spec.cooldown_hours,
            &guardian_pks,
            &bootstrap_payload,
        )?;
        let capsule_object_id = crate::sync::random_object_id()?;
        let capsule_frame =
            seal_emergency_capsule_object(&locator_key, &capsule_body, &capsule_object_id)?;

        let mut invites = Vec::with_capacity(enrolled_guardians.len());
        for (meta, pk) in enrolled_guardians.iter().zip(guardian_pks.iter()) {
            let invite = GuardianInvitePayload::seal(GuardianInviteSpec {
                relationship_id,
                policy_epoch,
                owner_display_name: &owner_name,
                guardian_index: meta.guardian_index,
                guardian_pk: pk,
                threshold: spec.threshold,
                total_guardians,
                cooldown_hours: spec.cooldown_hours,
                verification_question: question.as_deref(),
                locator_key: &locator_key,
            })?;
            invites.push((meta.clone(), invite.encode_token()?));
        }

        let policy = EmergencyPolicyRecord {
            active: true,
            relationship_id,
            owner_display_name: owner_name,
            policy_epoch,
            threshold: spec.threshold,
            cooldown_hours: spec.cooldown_hours,
            verification_question: question,
            locator_key: locator_key.clone(),
            capsule_object_id,
            guardians: enrolled_guardians,
        };
        policy.validate()?;

        let (revision, hlc, updated_at_unix, is_update) = match &existing_row {
            Some(prev) => (
                prev.revision
                    .checked_add(1)
                    .ok_or(VaultError::Crypto("emergency policy revision overflow"))?,
                prev.max_hlc().max(tick),
                now_unix.max(prev.updated_at_unix),
                true,
            ),
            None => (1, tick, now_unix, false),
        };
        let record = VaultRecord {
            kind: RecordKind::EmergencyPolicy,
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
            integration_settings: None,
            emergency_policy: Some(policy.clone()),
            guardian_pass: None,
        };

        if is_update {
            remove_random_chaff(&transaction, &mut next_index.chaff_entries, 2)?;
            let existing_chaff_count = next_index.chaff_entries.len();
            insert_fresh_chaff(&transaction, keys, &mut next_index.chaff_entries, 2)?;
            write_record_row(
                &transaction,
                keys,
                &EMERGENCY_POLICY_RECORD_ID,
                &record,
                true,
            )?;
            next_index.apply_record_transition(
                EMERGENCY_POLICY_RECORD_ID,
                existing_row.as_ref(),
                Some(&record),
            )?;
            churn_existing_chaff(
                &transaction,
                keys,
                &mut next_index.chaff_entries,
                existing_chaff_count,
                1,
            )?;
        } else {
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
            write_record_row(
                &transaction,
                keys,
                &EMERGENCY_POLICY_RECORD_ID,
                &record,
                false,
            )?;
            next_index.apply_record_transition(EMERGENCY_POLICY_RECORD_ID, None, Some(&record))?;
            insert_fresh_chaff(&transaction, keys, &mut next_index.chaff_entries, 1)?;
            churn_existing_chaff(
                &transaction,
                keys,
                &mut next_index.chaff_entries,
                existing_chaff_count,
                2,
            )?;
        }
        manifest
            .sync_state
            .retired_emergency_capsule_ids
            .remove(&capsule_object_id);
        if let Some(chaff) = manifest.sync_state.local_chaff_ids.get_mut(&channel_hex) {
            chaff.remove(&capsule_object_id);
            if chaff.is_empty() {
                manifest.sync_state.local_chaff_ids.remove(&channel_hex);
            }
        }
        manifest
            .sync_state
            .ignored_object_ids
            .insert(capsule_object_id);
        manifest.sync_state.emergency_recovery = Some(crate::sync::CloudEmergencyState {
            relationship_id,
            policy_epoch,
            threshold: spec.threshold,
            total_guardians,
            cooldown_hours: spec.cooldown_hours,
            locator_key,
            capsule_object_id,
            pending_emergency_capsule: Some(crate::sync::PendingEmergencyCapsule {
                policy_epoch,
                object_id: capsule_object_id,
                previous_object_id: previous_capsule_object_id,
                bytes: capsule_frame.bytes.clone(),
            }),
        });
        for old_id in prior_capsule_ids {
            if old_id != capsule_object_id && Some(old_id) != previous_capsule_object_id {
                sync_engine::retire_emergency_capsule_id(
                    &mut manifest.sync_state,
                    &channel_hex,
                    old_id,
                );
            }
        }
        let stamp = commit_transaction_manifest_stamped(
            &transaction,
            &self.dek,
            (&header, &slots),
            &mut manifest,
            &next_index,
            (&[EMERGENCY_POLICY_RECORD_ID], &[]),
        )?;
        let tx_dv = commit_tx_with_dv(transaction, &self.db_path)?;
        self.finish_local_mutation_with_manifest_scoped(next_index, stamp, manifest, tx_dv, false)?;
        self.flush_deferred_wal_checkpoint();
        Ok(ConfiguredEmergencyRecovery {
            policy,
            invites,
            capsule_frame,
            previous_capsule_object_id,
        })
    }

    /// Returns any staged [`crate::sync::PendingEmergencyCapsule`] awaiting publication to `<data_dir>`.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    ///
    /// # Returns
    /// `Ok(Some(PendingEmergencyCapsule))` if a `0x07` write is pending, `Ok(None)` otherwise, or [`VaultError`].
    pub fn pending_emergency_capsule(
        &self,
    ) -> Result<Option<crate::sync::PendingEmergencyCapsule>, VaultError> {
        self.with_verified_manifest(|manifest| {
            manifest
                .sync_state
                .emergency_recovery
                .as_ref()
                .and_then(|emg| emg.pending_emergency_capsule.clone())
        })
    }

    /// Acknowledges that `<object_id>.bin` (`0x07` Emergency Capsule) has been written and fsynced to
    /// `<data_dir>/<channel_hex>/`, clearing `pending_emergency_capsule` and moving any superseded
    /// `previous_object_id` into `retired_emergency_capsule_ids` for mandatory unlink.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `object_id` - 16-byte `.bin` filename identifier of the published `0x07` capsule.
    ///
    /// # Returns
    /// `Ok(Some(previous_object_id))` when a superseded `0x07` capsule was queued in
    /// `retired_emergency_capsule_ids`, `Ok(None)` otherwise, or [`VaultError`] on SQLite failure.
    pub fn commit_pending_emergency_capsule(
        &mut self,
        object_id: &[u8; 16],
    ) -> Result<Option<[u8; 16]>, VaultError> {
        let out = self.mutate_slots_manifest_conditional(|_tx, _keys, manifest| {
            let channel_hex = manifest.sync_state.channel.blind_channel_id_hex()?;
            let Some(emg) = manifest.sync_state.emergency_recovery.as_mut() else {
                return Ok((false, None));
            };
            let Some(pending) = emg.pending_emergency_capsule.as_ref() else {
                return Ok((false, None));
            };
            if &pending.object_id != object_id {
                return Ok((false, None));
            }
            let previous = pending.previous_object_id;
            emg.capsule_object_id = *object_id;
            emg.policy_epoch = pending.policy_epoch.max(emg.policy_epoch);
            emg.pending_emergency_capsule = None;
            manifest
                .sync_state
                .retired_emergency_capsule_ids
                .remove(object_id);
            if let Some(chaff) = manifest.sync_state.local_chaff_ids.get_mut(&channel_hex) {
                chaff.remove(object_id);
                if chaff.is_empty() {
                    manifest.sync_state.local_chaff_ids.remove(&channel_hex);
                }
            }
            manifest.sync_state.ignored_object_ids.insert(*object_id);
            if let Some(prev_id) = previous
                && prev_id != *object_id
            {
                sync_engine::retire_emergency_capsule_id(
                    &mut manifest.sync_state,
                    &channel_hex,
                    prev_id,
                );
            }
            Ok((true, previous.filter(|prev| prev != object_id)))
        })?;
        self.flush_deferred_wal_checkpoint();
        Ok(out)
    }

    /// Re-verifies human step-up `UnlockFactors`, writes a monotonically higher disabled
    /// [`EmergencyPolicyRecord`] (`active = false, policy_epoch = prev + 1`) so paired devices
    /// converge cleanly, clears `CloudSyncState.emergency_recovery`, and records all retired `0x07`
    /// `object_id`s in `retired_emergency_capsule_ids` for mandatory unlink.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `current_slot_verification` - Live human step-up unlock factors verified against `vault_key_slots`.
    /// * `now_unix` - Current Unix epoch timestamp in seconds supplied by the caller.
    ///
    /// # Returns
    /// `Ok(Vec<[u8; 16]>)` containing every retired `0x07` capsule object ID queued for unlink
    /// (empty when already inactive), or [`VaultError`] on authentication or SQLite failure.
    pub fn disable_emergency_recovery(
        &mut self,
        current_slot_verification: UnlockFactors<'_>,
        now_unix: i64,
    ) -> Result<Vec<[u8; 16]>, VaultError> {
        self.reverify_current_slot(current_slot_verification)?;
        self.ensure_blocks_verified_if_needed()?;
        let existing_check = read_record_optional(
            &self.conn,
            &self.subkeys.record_key,
            &EMERGENCY_POLICY_RECORD_ID,
        )?;
        let Some(prev_check) = existing_check else {
            return Ok(Vec::new());
        };
        if prev_check.kind != RecordKind::EmergencyPolicy {
            return Err(VaultError::AuthenticationFailed);
        }
        let prev_pol = prev_check
            .emergency_policy
            .as_ref()
            .ok_or(VaultError::AuthenticationFailed)?;
        prev_pol
            .validate()
            .map_err(|_| VaultError::AuthenticationFailed)?;
        if !prev_pol.active {
            return Ok(Vec::new());
        }

        let tick = self.next_hlc_tick_scoped(None)?;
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
        let existing = read_record_row(&transaction, keys.record(), &EMERGENCY_POLICY_RECORD_ID)?;
        if existing.kind != RecordKind::EmergencyPolicy {
            return Err(VaultError::AuthenticationFailed);
        }
        let existing_pol = existing
            .emergency_policy
            .as_ref()
            .ok_or(VaultError::AuthenticationFailed)?;
        if !existing_pol.active {
            return Ok(Vec::new());
        }
        let next_epoch = existing_pol
            .policy_epoch
            .max(
                manifest
                    .sync_state
                    .emergency_recovery
                    .as_ref()
                    .map_or(0, |emg| emg.policy_epoch),
            )
            .checked_add(1)
            .ok_or(VaultError::Crypto("emergency policy epoch overflow"))?;
        let retired_object_id = existing_pol.capsule_object_id;
        let disabled_policy = EmergencyPolicyRecord {
            active: false,
            relationship_id: existing_pol.relationship_id,
            owner_display_name: String::new(),
            policy_epoch: next_epoch,
            threshold: DEFAULT_EMERGENCY_THRESHOLD,
            cooldown_hours: DEFAULT_COOLDOWN_HOURS,
            verification_question: None,
            locator_key: Zeroizing::new([0u8; 32]),
            capsule_object_id: [0u8; 16],
            guardians: Vec::new(),
        };
        disabled_policy.validate()?;
        let next_rev = existing
            .revision
            .checked_add(1)
            .ok_or(VaultError::Crypto("emergency policy revision overflow"))?;
        let record = VaultRecord {
            kind: RecordKind::EmergencyPolicy,
            revision: next_rev,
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
            updated_at_unix: now_unix.max(existing.updated_at_unix),
            folder_id: None,
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            trashed_at_unix: None,
            hlc: existing.max_hlc().max(tick),
            clocks: None,
            shared_folder: None,
            file: None,
            integration_settings: None,
            emergency_policy: Some(disabled_policy),
            guardian_pass: None,
        };
        remove_random_chaff(&transaction, &mut next_index.chaff_entries, 2)?;
        let existing_chaff_count = next_index.chaff_entries.len();
        insert_fresh_chaff(&transaction, keys, &mut next_index.chaff_entries, 2)?;
        write_record_row(
            &transaction,
            keys,
            &EMERGENCY_POLICY_RECORD_ID,
            &record,
            true,
        )?;
        next_index.apply_record_transition(
            EMERGENCY_POLICY_RECORD_ID,
            Some(&existing),
            Some(&record),
        )?;
        churn_existing_chaff(
            &transaction,
            keys,
            &mut next_index.chaff_entries,
            existing_chaff_count,
            1,
        )?;
        let channel_hex = manifest.sync_state.channel.blind_channel_id_hex()?;
        let mut retired_set = std::collections::BTreeSet::new();
        if retired_object_id != [0u8; 16] {
            retired_set.insert(retired_object_id);
        }
        if let Some(emg) = manifest.sync_state.emergency_recovery.take() {
            for id in [
                Some(emg.capsule_object_id),
                emg.pending_emergency_capsule.as_ref().map(|p| p.object_id),
                emg.pending_emergency_capsule
                    .as_ref()
                    .and_then(|p| p.previous_object_id),
            ]
            .into_iter()
            .flatten()
            {
                if id != [0u8; 16] {
                    retired_set.insert(id);
                }
            }
        }
        for id in &retired_set {
            sync_engine::retire_emergency_capsule_id(&mut manifest.sync_state, &channel_hex, *id);
        }
        let stamp = commit_transaction_manifest_stamped(
            &transaction,
            &self.dek,
            (&header, &slots),
            &mut manifest,
            &next_index,
            (&[EMERGENCY_POLICY_RECORD_ID], &[]),
        )?;
        let tx_dv = commit_tx_with_dv(transaction, &self.db_path)?;
        self.finish_local_mutation_with_manifest_scoped(next_index, stamp, manifest, tx_dv, false)?;
        self.flush_deferred_wal_checkpoint();
        Ok(retired_set.into_iter().collect())
    }

    /// Authenticates and unwraps a `CYGI1-...` (or `.coyote-guardian`) invite addressed to this
    /// vault's post-quantum `HybridPublicKey`, storing or updating the [`GuardianPassMeta`] row in
    /// `O(|guardian_pass_ids|)` without bumping `items_mutation_epoch`.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked contact `Vault` session handle.
    /// * `invite_token` - Armored `CYGI1-...` token or JSON `.coyote-guardian` payload.
    /// * `now_unix` - Acceptance Unix epoch timestamp in seconds.
    ///
    /// # Returns
    /// `(pass_id, GuardianPassMeta)` persisted in `vault_items`, or [`VaultError`] if the invite is
    /// invalid, addressed to a different vault, or exceeds [`MAX_INDEX_GUARDIAN_PASSES`] (`64`).
    pub fn accept_guardian_invite(
        &mut self,
        invite_token: &str,
        now_unix: i64,
    ) -> Result<(Uuid, GuardianPassMeta), VaultError> {
        self.ensure_blocks_verified_if_needed()?;
        let invite = GuardianInvitePayload::decode_token(invite_token)?;
        let mut pass = invite.open_into_pass(&self.hybrid_seed, &self.public_key, now_unix)?;
        let canonical_id =
            crate::emergency::derive_guardian_pass_id(&pass.relationship_id, &self.public_key);
        let mut tick = self.next_hlc_tick_scoped(None)?;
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
        let existing_row = read_record_optional(&transaction, keys.record(), &canonical_id)?;
        match existing_row {
            Some(prev) => {
                if prev.folder_id.is_some()
                    || next_index
                        .unresolved_personal_folder_members
                        .contains_key(&canonical_id)
                    || next_index.files_by_parent.contains_key(&canonical_id)
                {
                    return Err(VaultError::AuthenticationFailed);
                }
                let prev_floor =
                    prev.updated_at_unix
                        .max(prev.guardian_pass.as_ref().map_or(0, |meta| {
                            meta.accepted_at_unix.max(
                                meta.active_claim
                                    .as_ref()
                                    .map_or(0, |c| c.last_observed_unix.max(c.started_at_unix)),
                            )
                        }));
                if now_unix.saturating_add(crate::emergency::GUARDIAN_CLOCK_ROLLBACK_TOLERANCE_SECS)
                    < prev_floor
                {
                    return Err(VaultError::Crypto(
                        "system clock moved backward during waiting period",
                    ));
                }
                match prev.kind {
                    RecordKind::GuardianPass => {
                        let prev_meta = prev
                            .guardian_pass
                            .as_ref()
                            .ok_or(VaultError::AuthenticationFailed)?;
                        if pass.policy_epoch < prev_meta.policy_epoch {
                            return Err(VaultError::AuthenticationFailed);
                        }
                        pass.accepted_at_unix = prev_meta.accepted_at_unix;
                        if prev_meta.guardian_index == pass.guardian_index
                            && bool::from(
                                prev_meta
                                    .locator_key
                                    .as_slice()
                                    .ct_eq(pass.locator_key.as_slice()),
                            )
                            && let Some(ref claim_ref) = prev_meta.active_claim
                        {
                            let mut claim = claim_ref.clone();
                            let min_unlocks = claim
                                .started_at_unix
                                .checked_add(i64::from(pass.cooldown_hours).saturating_mul(3600))
                                .ok_or(VaultError::Crypto("waiting timer timestamp overflow"))?;
                            claim.unlocks_at_unix = claim.unlocks_at_unix.max(min_unlocks);
                            claim.last_observed_unix = claim
                                .last_observed_unix
                                .max(now_unix.max(claim.started_at_unix));
                            pass.active_claim = Some(claim);
                        }
                    }
                    RecordKind::Tombstone => {
                        if next_index.guardian_pass_ids.len() >= MAX_INDEX_GUARDIAN_PASSES {
                            return Err(VaultError::Crypto(
                                "maximum trusted contact pass limit (64) reached",
                            ));
                        }
                        if pass.accepted_at_unix < prev_floor {
                            pass.accepted_at_unix = prev_floor;
                        }
                    }
                    _ => return Err(VaultError::AuthenticationFailed),
                }
                pass.validate()?;
                if prev.max_hlc() >= tick {
                    let mut clock = self.clock.borrow_mut();
                    clock.observe_local(&prev.max_hlc());
                    tick = next_hlc_tick_from_clocks(
                        &mut clock,
                        &mut self.folder_clocks.borrow_mut(),
                        None,
                    )?;
                }
                let next_rev = prev
                    .revision
                    .checked_add(1)
                    .ok_or(VaultError::Crypto("guardian pass revision overflow"))?;
                let updated = VaultRecord {
                    kind: RecordKind::GuardianPass,
                    revision: next_rev,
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
                    updated_at_unix: now_unix.max(prev_floor),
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
                    emergency_policy: None,
                    guardian_pass: Some(pass.clone()),
                };
                remove_random_chaff(&transaction, &mut next_index.chaff_entries, 2)?;
                let existing_chaff_count = next_index.chaff_entries.len();
                insert_fresh_chaff(&transaction, keys, &mut next_index.chaff_entries, 2)?;
                write_record_row(&transaction, keys, &canonical_id, &updated, true)?;
                next_index.apply_record_transition(canonical_id, Some(&prev), Some(&updated))?;
                churn_existing_chaff(
                    &transaction,
                    keys,
                    &mut next_index.chaff_entries,
                    existing_chaff_count,
                    1,
                )?;
            }
            None => {
                if next_index.guardian_pass_ids.len() >= MAX_INDEX_GUARDIAN_PASSES {
                    return Err(VaultError::Crypto(
                        "maximum trusted contact pass limit (64) reached",
                    ));
                }
                if next_index
                    .unresolved_personal_folder_members
                    .contains_key(&canonical_id)
                    || next_index.files_by_parent.contains_key(&canonical_id)
                {
                    return Err(VaultError::AuthenticationFailed);
                }
                pass.validate()?;
                let record = VaultRecord {
                    kind: RecordKind::GuardianPass,
                    revision: 1,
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
                    emergency_policy: None,
                    guardian_pass: Some(pass.clone()),
                };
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
                write_record_row(&transaction, keys, &canonical_id, &record, false)?;
                next_index.apply_record_transition(canonical_id, None, Some(&record))?;
                insert_fresh_chaff(&transaction, keys, &mut next_index.chaff_entries, 1)?;
                churn_existing_chaff(
                    &transaction,
                    keys,
                    &mut next_index.chaff_entries,
                    existing_chaff_count,
                    2,
                )?;
            }
        }
        let stamp = commit_transaction_manifest_stamped(
            &transaction,
            &self.dek,
            (&header, &slots),
            &mut manifest,
            &next_index,
            (&[canonical_id], &[]),
        )?;
        let tx_dv = commit_tx_with_dv(transaction, &self.db_path)?;
        self.finish_local_mutation_with_manifest_scoped(next_index, stamp, manifest, tx_dv, false)?;
        self.flush_deferred_wal_checkpoint();
        Ok((canonical_id, pass))
    }

    /// Lists all accepted [`GuardianPassMeta`] rows in `O(|guardian_pass_ids|)` via primary-key
    /// point reads driven by `runtime_index.guardian_pass_ids` (`0` full-vault scans).
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    ///
    /// # Returns
    /// `Vec<(Uuid, GuardianPassMeta)>` ordered by `(accepted_at_unix, pass_id)`, or [`VaultError`].
    pub fn list_guardian_passes(&self) -> Result<Vec<(Uuid, GuardianPassMeta)>, VaultError> {
        self.ensure_pool_verified()?;
        let ids: Vec<Uuid> = self
            .runtime_index
            .borrow()
            .guardian_pass_ids
            .iter()
            .copied()
            .collect();
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            let record = read_record_optional(&self.conn, &self.subkeys.record_key, &id)?
                .ok_or(VaultError::AuthenticationFailed)?;
            if record.kind != RecordKind::GuardianPass {
                return Err(VaultError::AuthenticationFailed);
            }
            validate_wire_record(&id, &record)?;
            let meta = record
                .guardian_pass
                .clone()
                .ok_or(VaultError::AuthenticationFailed)?;
            out.push((id, meta));
        }
        out.sort_by(|left, right| {
            left.1
                .accepted_at_unix
                .cmp(&right.1.accepted_at_unix)
                .then_with(|| left.0.cmp(&right.0))
        });
        Ok(out)
    }

    /// Reads a single [`GuardianPassMeta`] by `pass_id` in `O(1)`.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    /// * `pass_id` - Primary-key [`Uuid`] of the `RecordKind::GuardianPass` row.
    ///
    /// # Returns
    /// Validated [`GuardianPassMeta`], or [`VaultError::ItemNotFound`] / [`VaultError::AuthenticationFailed`].
    pub fn get_guardian_pass(&self, pass_id: &Uuid) -> Result<GuardianPassMeta, VaultError> {
        self.get_guardian_pass_with_floor(pass_id)
            .map(|(meta, _)| meta)
    }

    /// Reads a single [`GuardianPassMeta`] by `pass_id` alongside its full persisted causal
    /// wall-clock floor (`max(record.updated_at_unix, accepted_at_unix, claim_floor)`) in `O(1)`.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    /// * `pass_id` - Primary-key [`Uuid`] of the `RecordKind::GuardianPass` row.
    ///
    /// # Returns
    /// `(GuardianPassMeta, causal_floor_unix)`, or [`VaultError::ItemNotFound`] / [`VaultError::AuthenticationFailed`].
    pub fn get_guardian_pass_with_floor(
        &self,
        pass_id: &Uuid,
    ) -> Result<(GuardianPassMeta, i64), VaultError> {
        self.ensure_pool_verified()?;
        if is_reserved_system_record_id(pass_id)
            || !self
                .runtime_index
                .borrow()
                .guardian_pass_ids
                .contains(pass_id)
        {
            return Err(VaultError::ItemNotFound(*pass_id));
        }
        let record = read_record_optional(&self.conn, &self.subkeys.record_key, pass_id)?
            .ok_or(VaultError::AuthenticationFailed)?;
        if record.kind != RecordKind::GuardianPass {
            return Err(VaultError::AuthenticationFailed);
        }
        validate_wire_record(pass_id, &record)?;
        let meta = record
            .guardian_pass
            .clone()
            .ok_or(VaultError::AuthenticationFailed)?;
        let claim_floor = meta.active_claim.as_ref().map_or(0, |claim| {
            claim.last_observed_unix.max(claim.started_at_unix)
        });
        let floor_unix = record
            .updated_at_unix
            .max(meta.accepted_at_unix)
            .max(claim_floor);
        Ok((meta, floor_unix))
    }

    /// Updates `active_claim` on a contact's [`GuardianPassMeta`] in `O(1)` without bumping
    /// `items_mutation_epoch`.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `pass_id` - [`Uuid`] of the target `RecordKind::GuardianPass` row.
    /// * `active_claim` - New [`PendingGuardianClaim`] (or `None` to clear/cancel an active claim).
    /// * `now_unix` - Current Unix epoch timestamp in seconds.
    ///
    /// # Returns
    /// Updated [`GuardianPassMeta`], or [`VaultError`] if `pass_id` is missing or `active_claim` fails validation.
    pub fn update_guardian_pass_claim(
        &mut self,
        pass_id: &Uuid,
        active_claim: Option<PendingGuardianClaim>,
        now_unix: i64,
    ) -> Result<GuardianPassMeta, VaultError> {
        self.ensure_pool_verified()?;
        if is_reserved_system_record_id(pass_id)
            || !self
                .runtime_index
                .borrow()
                .guardian_pass_ids
                .contains(pass_id)
        {
            return Err(VaultError::ItemNotFound(*pass_id));
        }
        let existing = read_record_row(&self.conn, &self.subkeys.record_key, pass_id)?;
        if existing.kind != RecordKind::GuardianPass {
            return Err(VaultError::ItemNotFound(*pass_id));
        }
        let mut meta = existing
            .guardian_pass
            .clone()
            .ok_or(VaultError::AuthenticationFailed)?;
        let prev_claim_floor = meta
            .active_claim
            .as_ref()
            .map_or(0, |prev| prev.last_observed_unix.max(prev.started_at_unix));
        let causal_floor_unix = meta
            .accepted_at_unix
            .max(existing.updated_at_unix)
            .max(prev_claim_floor);
        let validated_claim =
            match active_claim {
                Some(mut next_claim) => {
                    if now_unix
                        .saturating_add(crate::emergency::GUARDIAN_CLOCK_ROLLBACK_TOLERANCE_SECS)
                        < causal_floor_unix
                        || next_claim.last_observed_unix.saturating_add(
                            crate::emergency::GUARDIAN_CLOCK_ROLLBACK_TOLERANCE_SECS,
                        ) < causal_floor_unix
                    {
                        return Err(VaultError::Crypto(
                            "system clock moved backward during waiting period",
                        ));
                    }
                    let is_new_claim = meta.active_claim.as_ref().is_none_or(|prev| {
                        !bool::from(prev.request_id.ct_eq(&next_claim.request_id))
                    });
                    if is_new_claim {
                        if next_claim.started_at_unix.saturating_add(
                            crate::emergency::GUARDIAN_CLOCK_ROLLBACK_TOLERANCE_SECS,
                        ) < causal_floor_unix
                        {
                            return Err(VaultError::Crypto(
                                "system clock moved backward during waiting period",
                            ));
                        }
                        if next_claim.started_at_unix < causal_floor_unix {
                            next_claim.started_at_unix = causal_floor_unix;
                        }
                        if next_claim.last_observed_unix < next_claim.started_at_unix {
                            next_claim.last_observed_unix = next_claim.started_at_unix;
                        }
                        let min_unlocks = next_claim
                            .started_at_unix
                            .checked_add(i64::from(meta.cooldown_hours).saturating_mul(3600))
                            .ok_or(VaultError::Crypto("waiting timer timestamp overflow"))?;
                        if next_claim.unlocks_at_unix < min_unlocks {
                            next_claim.unlocks_at_unix = min_unlocks;
                        }
                    } else if next_claim.last_observed_unix < prev_claim_floor {
                        next_claim.last_observed_unix = prev_claim_floor;
                    }
                    Some(next_claim)
                }
                None => None,
            };
        meta.active_claim = validated_claim;
        meta.validate()?;
        let tick = self.next_hlc_tick_scoped(None)?;
        let next_rev = existing
            .revision
            .checked_add(1)
            .ok_or(VaultError::Crypto("guardian pass revision overflow"))?;
        let updated = VaultRecord {
            kind: RecordKind::GuardianPass,
            revision: next_rev,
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
            updated_at_unix: now_unix.max(causal_floor_unix),
            folder_id: None,
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            trashed_at_unix: None,
            hlc: existing.max_hlc().max(tick),
            clocks: None,
            shared_folder: None,
            file: None,
            integration_settings: None,
            emergency_policy: None,
            guardian_pass: Some(meta.clone()),
        };
        self.update_covered_with_epoch(pass_id, &updated, false)?;
        Ok(meta)
    }

    /// Seals `[relationship_id || locator_key]` from `pass_id` to `recovery_pk` as a `CYEL1-...`
    /// armored locator reply token.
    ///
    /// # Arguments
    /// * `self` - Unlocked guardian `Vault` session handle.
    /// * `pass_id` - [`Uuid`] of the `RecordKind::GuardianPass` row.
    /// * `recovery_pk` - Validated recovering-device [`HybridPublicKey`] from `active_claim`.
    ///
    /// # Returns
    /// Armored `CYEL1-...` token `String`, or [`VaultError`] if `pass_id` is missing or KEM sealing fails.
    pub fn seal_guardian_locator_reply(
        &self,
        pass_id: &Uuid,
        recovery_pk: &HybridPublicKey,
    ) -> Result<String, VaultError> {
        let pass = self.get_guardian_pass(pass_id)?;
        let reply = crate::emergency::EmergencyLocatorReply::seal(
            pass.relationship_id,
            &pass.locator_key,
            recovery_pk,
        )?;
        reply.encode_token()
    }

    /// Decapsulates the guardian's Shamir share $y_i$ from `challenge` using this vault's
    /// [`LockedHybridSeed`] (zeroizing expanded `ML-KEM-1024` private keys) and re-encapsulates
    /// `[guardian_index || y_i]` to `recovery_pk` as a `CYRS1-...` armored share reply token.
    ///
    /// # Arguments
    /// * `self` - Unlocked guardian `Vault` session handle.
    /// * `pass_id` - [`Uuid`] of the `RecordKind::GuardianPass` row.
    /// * `challenge` - Validated Step-2 [`EmergencyShareChallenge`] (`CYEC1`).
    /// * `params` - Validated [`EmergencyCapsuleParams`] extracted from `challenge`.
    /// * `recovery_pk` - Validated recovering-device [`HybridPublicKey`] from `active_claim`.
    ///
    /// # Returns
    /// Armored `CYRS1-...` token `String`, or [`VaultError::AuthenticationFailed`] on mismatch.
    pub fn approve_guardian_share_challenge(
        &self,
        pass_id: &Uuid,
        challenge: &EmergencyShareChallenge,
        params: &EmergencyCapsuleParams,
        recovery_pk: &HybridPublicKey,
    ) -> Result<String, VaultError> {
        let pass = self.get_guardian_pass(pass_id)?;
        if challenge.relationship_id != pass.relationship_id
            || challenge.grant.guardian_index != pass.guardian_index
        {
            return Err(VaultError::AuthenticationFailed);
        }
        let reply = crate::emergency::EmergencyShareReply::approve_from_challenge(
            challenge,
            params,
            recovery_pk,
            &self.hybrid_seed,
            &self.public_key,
        )?;
        reply.encode_token()
    }

    /// Permanently deletes a contact's [`GuardianPassMeta`] (`pass_id`) by replacing it with a
    /// scrubbed [`RecordKind::Tombstone`] under symmetric chaff cover without bumping `items_mutation_epoch`.
    ///
    /// # Arguments
    /// * `self` - Mutable unlocked `Vault` session handle.
    /// * `pass_id` - [`Uuid`] of the `RecordKind::GuardianPass` row to delete.
    /// * `now_unix` - Deletion Unix epoch timestamp in seconds.
    ///
    /// # Returns
    /// `Ok(())` once committed and WAL-flushed, or [`VaultError::ItemNotFound`] if `pass_id` is absent.
    pub fn delete_guardian_pass(
        &mut self,
        pass_id: &Uuid,
        now_unix: i64,
    ) -> Result<(), VaultError> {
        self.ensure_blocks_verified_if_needed()?;
        if is_reserved_system_record_id(pass_id)
            || !self
                .runtime_index
                .borrow()
                .guardian_pass_ids
                .contains(pass_id)
        {
            return Err(VaultError::ItemNotFound(*pass_id));
        }
        let tick = self.next_hlc_tick_scoped(None)?;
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
        if !next_index.guardian_pass_ids.contains(pass_id) {
            return Err(VaultError::ItemNotFound(*pass_id));
        }
        let existing = read_record_row(&transaction, keys.record(), pass_id)?;
        if existing.kind != RecordKind::GuardianPass {
            return Err(VaultError::ItemNotFound(*pass_id));
        }
        let prev_pass_floor = existing.guardian_pass.as_ref().map_or(0, |meta| {
            meta.accepted_at_unix.max(
                meta.active_claim
                    .as_ref()
                    .map_or(0, |c| c.last_observed_unix.max(c.started_at_unix)),
            )
        });
        let mut tombstone = existing.scrubbed_tombstone(existing.max_hlc().max(tick));
        tombstone.revision = existing
            .revision
            .checked_add(1)
            .ok_or(VaultError::Crypto("guardian pass revision overflow"))?;
        tombstone.updated_at_unix = now_unix.max(existing.updated_at_unix).max(prev_pass_floor);
        remove_random_chaff(&transaction, &mut next_index.chaff_entries, 2)?;
        let existing_chaff_count = next_index.chaff_entries.len();
        insert_fresh_chaff(&transaction, keys, &mut next_index.chaff_entries, 2)?;
        write_record_row(&transaction, keys, pass_id, &tombstone, true)?;
        next_index.apply_record_transition(*pass_id, Some(&existing), Some(&tombstone))?;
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
            (&[*pass_id], &[]),
        )?;
        let tx_dv = commit_tx_with_dv(transaction, &self.db_path)?;
        self.finish_local_mutation_with_manifest_scoped(next_index, stamp, manifest, tx_dv, false)?;
        self.flush_deferred_wal_checkpoint();
        Ok(())
    }

    /// Tombstones any unmaterialized personal `RecordKind::File` rows (`local_storage.is_none()`)
    /// and clears `pending_file_manifests` inside one `BEGIN IMMEDIATE` transaction prior to
    /// emergency recovery channel cutover so missing `<old_channel>` `0x04` CAS slices never abort
    /// `prepare_recovery_kit_rotation_for_cutover` with `VaultError::FileNotFound`.
    ///
    /// # Arguments
    /// * `&mut self` - Mutable unlocked [`Vault`] handle prior to recovery-kit cutover preparation.
    ///
    /// # Returns
    /// Count of unmaterialized `RecordKind::File` rows tombstoned or pending manifests cleared, or [`VaultError`].
    pub(super) fn tombstone_unmaterialized_pending_files_for_cutover(
        &mut self,
    ) -> Result<usize, VaultError> {
        self.ensure_blocks_verified_if_needed()?;
        let has_any_candidates = !self.runtime_index.borrow().file_parents.is_empty()
            || self.with_verified_manifest(|m| !m.sync_state.pending_file_manifests.is_empty())?;
        if !has_any_candidates {
            return Ok(0);
        }
        let mutation_probe = self.take_mutation_cache_probe_without_epoch();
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
        let candidate_ids: std::collections::BTreeSet<Uuid> = manifest
            .sync_state
            .pending_file_manifests
            .keys()
            .copied()
            .chain(next_index.file_parents.keys().copied())
            .collect();
        let mut unmaterialized = Vec::new();
        for file_id in candidate_ids {
            if let Some(rec) = read_record_optional(&transaction, keys.record(), &file_id)?
                && rec.kind == RecordKind::File
                && rec
                    .file
                    .as_ref()
                    .is_none_or(|meta| meta.local_storage.is_none())
            {
                unmaterialized.push((file_id, rec));
            }
        }
        let cleared_manifests = manifest.sync_state.pending_file_manifests.len();
        if unmaterialized.is_empty() && cleared_manifests == 0 {
            let slots_hash = slots_sha384(&slots);
            let stamp = (
                header.slots_manifest.salt,
                header.slots_manifest.nonce,
                slots_hash,
            );
            let tx_dv = sqlite_data_version(&transaction)?;
            drop(transaction);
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
            return Ok(0);
        }
        manifest.sync_state.pending_file_manifests.clear();
        if unmaterialized.is_empty() {
            let stamp = commit_transaction_manifest_stamped(
                &transaction,
                &self.dek,
                (&header, &slots),
                &mut manifest,
                &next_index,
                (&[], &[]),
            )?;
            let tx_dv = commit_tx_with_dv(transaction, &self.db_path)?;
            self.finish_local_mutation_with_manifest_scoped(
                next_index, stamp, manifest, tx_dv, false,
            )?;
            self.flush_deferred_wal_checkpoint();
            return Ok(cleared_manifests);
        }

        let now = current_unix_time()?;
        let mut personal_clock = self.clock.borrow().clone();
        let mut folder_clocks = self.folder_clocks.borrow().clone();
        observe_clocks_from_index(&mut personal_clock, &mut folder_clocks, &next_index);
        remove_random_chaff(&transaction, &mut next_index.chaff_entries, 2)?;
        let existing_chaff_count = next_index.chaff_entries.len();
        insert_fresh_chaff(&transaction, keys, &mut next_index.chaff_entries, 2)?;
        let mut dirty_ids = Vec::with_capacity(unmaterialized.len());
        let mut purged_set = std::collections::BTreeSet::new();
        let mut evicted_shared_rows = 0usize;
        for (id, record) in unmaterialized {
            manifest.sync_state.file_cas_blobs.remove(&id);
            purged_set.insert(id);
            if let Some(fid) = record.folder_id {
                delete_row(&transaction, &id)?;
                next_index.apply_record_transition(id, Some(&record), None)?;
                manifest.sync_state.dirty_record_ids.remove(&id);
                if let Some(dirty_set) = manifest.sync_state.dirty_shared_records.get_mut(&fid) {
                    dirty_set.remove(&id);
                    if dirty_set.is_empty() {
                        manifest.sync_state.dirty_shared_records.remove(&fid);
                    }
                }
                evicted_shared_rows = evicted_shared_rows.saturating_add(1);
                continue;
            }
            personal_clock.observe_local(&record.max_hlc());
            let tick = next_hlc_tick_from_clocks(&mut personal_clock, &mut folder_clocks, None)?;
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
        if evicted_shared_rows > 0 {
            insert_fresh_chaff(
                &transaction,
                keys,
                &mut next_index.chaff_entries,
                evicted_shared_rows,
            )?;
        }
        churn_existing_chaff(
            &transaction,
            keys,
            &mut next_index.chaff_entries,
            existing_chaff_count,
            1,
        )?;
        let dropped_count = purged_set.len().max(cleared_manifests);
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
        self.finish_local_mutation_with_manifest_scoped(next_index, stamp, manifest, tx_dv, true)?;
        self.flush_deferred_wal_checkpoint();
        Ok(dropped_count)
    }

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
    fn change_trash_state(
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

    /// Advances the in-memory personal and per-shared-folder `HlcClock` instances to be at least as
    /// recent as the HLC floors persisted in `index`.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    /// * `index` - Hydrated `InMemoryRuntimeIndex` containing `max_personal_hlc` and `folder_hlc_floors`.
    ///
    /// # Returns
    /// `()` after fast-forwarding in-memory HLC clocks to the observed floors.
    fn observe_index_hlc_floors(&self, index: &InMemoryRuntimeIndex) {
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
    fn clear_verified_versions_without_epoch(&self) {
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
    fn invalidate_verified_versions(&self) {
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
    fn take_mutation_cache_probe(&self) -> (Option<i64>, Option<CachedManifestState>) {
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
    fn take_mutation_cache_probe_without_epoch(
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
    fn ensure_blocks_verified_if_needed(&self) -> Result<(), VaultError> {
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
    fn finish_local_mutation_with_manifest(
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
    fn finish_local_mutation_with_manifest_scoped(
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
    fn install_committed_blocks_cache(&self, mut committed: CommittedBlocksCache, tx_dv: i64) {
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
    fn reverify_current_slot(&self, factors: UnlockFactors<'_>) -> Result<Uuid, VaultError> {
        self.verify_slot(factors)
    }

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
    fn insert_covered(&mut self, id: Uuid, record: &VaultRecord) -> Result<(), VaultError> {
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
    fn insert_covered_with_epoch(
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
    fn update_covered(&mut self, id: &Uuid, record: &VaultRecord) -> Result<(), VaultError> {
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
    fn update_covered_with_epoch(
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
            hlc: tick,
            clocks: None,
            shared_folder: None,
            file: Some(meta),
            integration_settings: None,
            emergency_policy: None,
            guardian_pass: None,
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
    fn verify_cached_block_pool_partition(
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
    fn verify_cached_block_pool_blocks(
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
                hlc: tick,
                clocks: None,
                shared_folder: None,
                file: None,
                integration_settings: None,
                emergency_policy: None,
                guardian_pass: None,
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
    fn file_record(&self, file_id: &Uuid) -> Result<VaultRecord, VaultError> {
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
    fn validate_folder_id(&self, folder_id: Option<Uuid>) -> Result<(), VaultError> {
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
    fn attachment_count_for(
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
    fn validate_personal_folder_id(&self, folder_id: Option<Uuid>) -> Result<(), VaultError> {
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
            hlc: self.next_hlc_tick_scoped(None)?,
            clocks: None,
            shared_folder: None,
            file: None,
            integration_settings: None,
            emergency_policy: None,
            guardian_pass: None,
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
            hlc: self.next_hlc_tick_scoped(Some(folder_id))?,
            clocks: None,
            shared_folder: Some(meta),
            file: None,
            integration_settings: None,
            emergency_policy: None,
            guardian_pass: None,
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
            hlc: self.next_hlc_tick_scoped(Some(folder_id))?,
            clocks: None,
            shared_folder: Some(meta),
            file: None,
            integration_settings: None,
            emergency_policy: None,
            guardian_pass: None,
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
    fn export_shared_folder_records_inner(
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
    fn export_shared_folder_records_for_record(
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

    /// Verifies that this vault's hybrid public-key fingerprint matches `meta.owner_fingerprint`
    /// before permitting member invitation or revocation.
    ///
    /// # Arguments
    /// * `self` - Unlocked `Vault` session handle.
    /// * `meta` - Shared-folder metadata containing `owner_fingerprint`.
    ///
    /// # Returns
    /// `Ok(())` when `self` is the folder owner, or `Err(VaultError::Crypto)` otherwise.
    fn require_folder_owner(&self, meta: &SharedFolderMeta) -> Result<(), VaultError> {
        if meta.owner_fingerprint != self.public_key.short_fingerprint() {
            return Err(VaultError::Crypto("folder owner credentials required"));
        }
        Ok(())
    }
}

/// Determines whether a `RecordKind::Real` record carries a non-empty primary secret (`password`,
/// payment `card_number`, identity `id_number`, SSH `private_key`, or note body) for
/// [`ItemSummary::has_password`].
///
/// # Arguments
/// * `record` - Decrypted `VaultRecord` being summarized.
///
/// # Returns
/// `true` if the item's category-appropriate primary secret field is non-empty, or `false` otherwise.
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

/// Projects a [`FileSummary`] from a decrypted `RecordKind::File` `VaultRecord` without reading
/// `vault_blocks`.
///
/// # Arguments
/// * `id` - Primary-key UUID of the file record.
/// * `record` - Decrypted `VaultRecord` expected to have `kind == RecordKind::File`.
///
/// # Returns
/// `Some(FileSummary)` when `record` is a valid file metadata record, or `None` otherwise.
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

/// Aggregated structural projections and chaff inventory produced by a full `scan_metadata` pass.
struct MetadataScan {
    real: Vec<ItemSummary>,
    files: Vec<FileSummary>,
    folders: Vec<SharedFolderSummary>,
    personal_folders: Vec<PersonalFolderSummary>,
    personal_folder_members: std::collections::BTreeMap<Uuid, std::collections::BTreeSet<Uuid>>,
    unresolved_personal_folder_members:
        std::collections::BTreeMap<Uuid, std::collections::BTreeSet<Uuid>>,
    guardian_pass_ids: std::collections::BTreeSet<Uuid>,
    tombstones: Vec<(Uuid, i64, u64)>,
    index: Vec<(Uuid, RecordKind, Option<Uuid>, Option<Uuid>)>,
    chaff: Vec<(Uuid, u64)>,
    live_file_blocks: std::collections::BTreeSet<Uuid>,
}

/// Converts a proleptic Gregorian UTC civil date `(year, month, day)` into days since
/// `1970-01-01` using Howard Hinnant's civil-calendar algorithm.
///
/// # Arguments
/// * `year` - Gregorian year (e.g. `2026`).
/// * `month` - Calendar month in `1..=12`.
/// * `day` - Day of month in `1..=31`.
///
/// # Returns
/// Signed `i64` day offset relative to the Unix epoch (`1970-01-01`).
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

/// Computes the effective Unix expiration timestamp for an API credential or payment card item
/// (evaluating payment cards at `23:59:59 UTC` on the last day of their expiry month).
///
/// # Arguments
/// * `record` - Decrypted `VaultRecord` whose structured `details` are inspected.
///
/// # Returns
/// `Some(i64)` Unix epoch second of expiration when configured and within bounds, or `None`.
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

/// Returns the UTF-8 byte length of an optional `String` as `u64` (`0` when `None`).
///
/// # Arguments
/// * `value` - Optional string reference to measure.
///
/// # Returns
/// `u64` UTF-8 byte length of the string, or `0` if `None`.
fn opt_str_bytes(value: Option<&String>) -> u64 {
    value.map_or(0, |text| text.len() as u64)
}

/// Sums the logical UTF-8 byte footprint across all user-facing fields, tags, custom fields,
/// password history entries, and category-specific `ItemDetails` of `record`.
///
/// # Arguments
/// * `record` - Decrypted `VaultRecord` to measure for [`ItemSummary::total_size_bytes`].
///
/// # Returns
/// Saturating `u64` aggregate logical payload byte count (excluding AEAD padding and attachments).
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

/// Fast-forwards `personal_clock` and per-folder `folder_clocks` to at least the persisted HLC
/// floors stored in `index` so newly minted local ticks never regress below merged history.
///
/// # Arguments
/// * `personal_clock` - Mutable personal-scope `HlcClock` to advance past `index.max_personal_hlc`.
/// * `folder_clocks` - Mutable map of shared-folder `HlcClock` instances keyed by folder UUID.
/// * `index` - Hydrated `InMemoryRuntimeIndex` carrying persisted HLC floors.
///
/// # Returns
/// `()` after observing all personal and shared-folder HLC floor timestamps.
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

/// Verifies in `O(1)` via `SELECT COUNT(*) FROM vault_items` that the physical SQLite item table
/// matches `index.total_rows()`, maintains at least [`MIN_CHAFF_RESERVE`] decoys, and is quantized
/// to [`CHAFF_BUCKET_QUANTUM`].
///
/// # Arguments
/// * `conn` - Open SQLite connection or active transaction.
/// * `index` - Authenticated `InMemoryRuntimeIndex` loaded from `SlotsManifest`.
///
/// # Returns
/// `Ok(())` when physical row counts match `index` and quantization invariants hold, or
/// [`VaultError::AuthenticationFailed`] if rows were added or deleted outside `SlotsManifest`.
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

/// Cross-checks a full decrypted `MetadataScan` against every structural count, chaff
/// `(Uuid, revision)` pair, folder set, `file_parents` entry, and `shared_folder_members` map in
/// `index` to detect any substitution, replay, or partial-rollback tampering.
///
/// # Arguments
/// * `scanned` - Full `vault_items` scan result returned by `scan_metadata`.
/// * `index` - Authenticated `InMemoryRuntimeIndex` from `SlotsManifest`.
///
/// # Returns
/// `Ok(())` if `scanned` and `index` match identically, or `Err(VaultError::AuthenticationFailed)` otherwise.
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
    if scanned.personal_folder_members != index.personal_folder_members
        || scanned.unresolved_personal_folder_members != index.unresolved_personal_folder_members
    {
        return Err(VaultError::AuthenticationFailed);
    }
    let mut scanned_files_by_parent =
        std::collections::BTreeMap::<Uuid, std::collections::BTreeSet<Uuid>>::new();
    for file in &scanned.files {
        if let Some(pid) = file.parent_id {
            scanned_files_by_parent
                .entry(pid)
                .or_default()
                .insert(file.id);
        }
    }
    if scanned_files_by_parent != index.files_by_parent {
        return Err(VaultError::AuthenticationFailed);
    }
    let mut scanned_trashed = std::collections::BTreeSet::new();
    for summary in &scanned.real {
        if summary.trashed_at_unix.is_some() {
            scanned_trashed.insert(summary.id);
        }
    }
    for file in &scanned.files {
        if file.trashed_at_unix.is_some() {
            scanned_trashed.insert(file.id);
        }
    }
    if scanned_trashed != index.trashed_record_ids
        || scanned.guardian_pass_ids != index.guardian_pass_ids
    {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(())
}

/// Projects an [`ItemSummary`] for `record` inside an active SQLite transaction, reading attached
/// file records only when `index.file_parents` contains entries referencing `id`.
///
/// # Arguments
/// * `conn` - Active SQLite transaction connection.
/// * `record_key` - Page-locked `coyote.record.v2\0` `XChaCha20-Poly1305` subkey.
/// * `index` - Current `InMemoryRuntimeIndex` supplying `personal_folder_ids` and `file_parents`.
/// * `id` - UUID of the `RecordKind::Real` item being summarized.
/// * `record` - Decrypted `VaultRecord` for `id`.
///
/// # Returns
/// Projected [`ItemSummary`] matching [`Vault::get_item_summary`], or [`VaultError`] on file read failure.
fn summarize_item_in_tx(
    conn: &Connection,
    record_key: &LockedKey,
    index: &InMemoryRuntimeIndex,
    id: Uuid,
    record: &VaultRecord,
) -> Result<ItemSummary, VaultError> {
    let effective_personal_folder_id = record
        .personal_folder_id
        .filter(|folder_id| index.personal_folder_ids.contains(folder_id));
    let item_is_trashed = record.trashed_at_unix.is_some();
    let mut attached_count = 0usize;
    let mut attached_bytes = 0u64;
    if let Some(child_ids) = index.files_by_parent.get(&id) {
        for file_id in child_ids {
            if let Some(file_record) = read_record_optional(conn, record_key, file_id)?
                && file_record.kind == RecordKind::File
            {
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
        }
    }
    Ok(build_item_summary(
        id,
        record,
        effective_personal_folder_id,
        attached_count,
        attached_bytes,
    ))
}

/// Loads `(Header, Vec<KeySlot>, SlotsManifest, InMemoryRuntimeIndex)` inside an active
/// `BEGIN IMMEDIATE` transaction, reusing the nonce-, `slots_sha384`-, and `data_version`-verified
/// cached [`SlotsManifest`] and [`InMemoryRuntimeIndex`] when no external connection or uncached
/// internal write altered `vault_header`, `vault_key_slots`, or `vault_items`.
///
/// # Arguments
/// * `transaction` - Active `BEGIN IMMEDIATE` SQLite transaction.
/// * `dek` - Page-locked 256-bit vault Data Encryption Key.
/// * `runtime_index` - Cached in-memory runtime index cell matching the prior `SlotsManifest`.
/// * `probe` - Prior `(was_items_verified, prior_cache)` snapshot from [`Vault::take_mutation_cache_probe`].
///
/// # Returns
/// Authenticated tuple `(Header, Vec<KeySlot>, SlotsManifest, InMemoryRuntimeIndex)`, or
/// [`VaultError::AuthenticationFailed`] if any header, slot, manifest, or row-count check fails.
fn load_cached_transaction_state(
    transaction: &Transaction<'_>,
    dek: &LockedKey,
    runtime_index: &RefCell<InMemoryRuntimeIndex>,
    probe: (Option<i64>, Option<CachedManifestState>),
) -> Result<(Header, Vec<KeySlot>, SlotsManifest, InMemoryRuntimeIndex), VaultError> {
    let (was_items_verified, prior_cache) = probe;
    let tx_dv = sqlite_data_version(transaction)?;
    let slots = read_slots(transaction)?;
    let slots_hash = slots_sha384(&slots);
    if was_items_verified == Some(tx_dv)
        && let Some(cached) = prior_cache
        && cached.data_version == tx_dv
        && cached.slots_hash == slots_hash
    {
        let stamps = read_header_manifest_stamps(transaction)?;
        if bool::from(
            stamps
                .identity_commitment()
                .ct_eq(&cached.identity_commitment),
        ) && cached.manifest_salt == stamps.slots_manifest_salt
            && cached.manifest_nonce == stamps.slots_manifest_nonce
        {
            let next_index = runtime_index.borrow().clone();
            return Ok((
                stamps.into_stamp_only_header(),
                slots,
                cached.into_hydrated_manifest(),
                next_index,
            ));
        }
    }
    let header = read_header(transaction)?;
    let manifest = verify_slots_manifest(dek, &header, &slots)?;
    let index = InMemoryRuntimeIndex::from_persisted(&manifest.runtime_index)?;
    verify_item_pool_counts(transaction, &index)?;
    Ok((header, slots, manifest, index))
}

/// Tuple `(slots_manifest_salt, slots_manifest_nonce, slots_sha384)` authenticating a cached [`SlotsManifest`].
type ManifestCacheStamp = ([u8; 32], [u8; 12], [u8; 48]);

/// Serializes `index` into `manifest.runtime_index`, records `dirty_ids`, marks rotated Velocity
/// Guard exposure targets remediated, validates sync and security state, seals `manifest` under a
/// fresh single-use subkey, updates `vault_header`, and returns `(salt, nonce, slots_sha384)` for
/// `manifest_cache` stamping.
///
/// # Arguments
/// * `transaction` - Active `BEGIN IMMEDIATE` SQLite transaction.
/// * `dek` - Page-locked 256-bit vault Data Encryption Key.
/// * `header_slots` - Tuple `(&Header, &[KeySlot])` supplying `identity_commitment` and `slots_sha384` AAD.
/// * `manifest` - Mutable `SlotsManifest` to update and re-encrypt.
/// * `index` - Updated `InMemoryRuntimeIndex` reflecting all row transitions in `transaction`.
/// * `dirty_and_rotated` - Tuple `(dirty_ids, rotated_targets)` tracking blind-sync dirty records and remediated secrets.
///
/// # Returns
/// [`ManifestCacheStamp`] once `vault_header` is updated, or [`VaultError`] on dirty-set overflow,
/// validation error, or SQLite failure.
fn commit_transaction_manifest_stamped(
    transaction: &Transaction<'_>,
    dek: &LockedKey,
    header_slots: (&Header, &[KeySlot]),
    manifest: &mut SlotsManifest,
    index: &InMemoryRuntimeIndex,
    dirty_and_rotated: (&[Uuid], &[Uuid]),
) -> Result<ManifestCacheStamp, VaultError> {
    let (header, slots) = header_slots;
    let (dirty_ids, rotated_targets) = dirty_and_rotated;
    manifest.runtime_index = index.to_persisted()?;
    for id in dirty_ids {
        manifest.sync_state.dirty_record_ids.insert(*id);
    }
    manifest
        .sync_state
        .dirty_shared_records
        .retain(|fid, ids| index.shared_folder_ids.contains(fid) && !ids.is_empty());
    manifest
        .sync_state
        .full_shared_checkpoint_folders
        .retain(|fid| index.shared_folder_ids.contains(fid));
    let dirty_shared_total = manifest
        .sync_state
        .dirty_shared_records
        .values()
        .map(std::collections::BTreeSet::len)
        .try_fold(0usize, usize::checked_add)
        .ok_or(VaultError::Crypto(
            "too many unsynced changes pending; sync your Vault Data Folder first",
        ))?;
    if manifest.sync_state.dirty_record_ids.len() > sync_engine::MAX_DIRTY_RECORD_IDS
        || dirty_shared_total > sync_engine::MAX_DIRTY_RECORD_IDS
        || manifest.sync_state.dirty_shared_records.len() > MAX_INDEX_SHARED_FOLDERS
        || manifest.sync_state.full_shared_checkpoint_folders.len() > MAX_INDEX_SHARED_FOLDERS
    {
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
    Ok((wrapped.salt, wrapped.nonce, hash))
}

/// Projects a single decrypted [`VaultRecord`] into an optional [`crate::lookout::BreachAuditCandidate`]
/// carrying its zeroizing SHA-1 password digest, normalized email, and `coyote.v2.watchtower-hmac`
/// cache tags (skipping non-`Real` or trashed records).
///
/// # Arguments
/// * `item_id` - Primary-key [`Uuid`] of the decrypted `vault_items` row.
/// * `record` - Validated non-chaff [`VaultRecord`].
/// * `hmac_key` - Page-locked `coyote.v2.watchtower-hmac` session subkey.
///
/// # Returns
/// `Some(BreachAuditCandidate)` for active non-trashed `RecordKind::Real` records, or `None` otherwise.
fn project_breach_candidate_from_record(
    item_id: &Uuid,
    record: &VaultRecord,
    hmac_key: &LockedKey,
) -> Option<crate::lookout::BreachAuditCandidate> {
    use sha1::Sha1;

    if record.kind != RecordKind::Real || record.trashed_at_unix.is_some() {
        return None;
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
            let mut digest = Sha1::digest(record.password.as_bytes());
            sha1_out.copy_from_slice(digest.as_slice());
            digest.zeroize();
            let tag = blake3_keyed_tag(
                hmac_key,
                &[
                    b"breach\0",
                    b"P",
                    item_id.as_bytes(),
                    record.password.as_bytes(),
                ],
            );
            (Some(sha1_out), Some(tag))
        } else {
            (None, None)
        };
    let raw_email = if !record.username.is_empty() && looks_like_email_addr(&record.username) {
        Some(Zeroizing::new(record.username.trim().to_ascii_lowercase()))
    } else if let Some(crate::envelope::ItemDetails::Identity(identity)) = &record.details
        && let Some(addr) = identity.email.as_deref()
        && looks_like_email_addr(addr)
    {
        Some(Zeroizing::new(addr.trim().to_ascii_lowercase()))
    } else {
        None
    };
    let email_hmac_tag = raw_email.as_ref().map(|addr| {
        blake3_keyed_tag(
            hmac_key,
            &[b"breach\0", b"E", item_id.as_bytes(), addr.as_bytes()],
        )
    });
    Some(crate::lookout::BreachAuditCandidate {
        item_id: *item_id,
        title: record.title.clone(),
        item_type: record.item_type,
        password_updated_at_unix,
        url: record.url.clone(),
        email: raw_email,
        password_sha1,
        password_hmac_tag,
        email_hmac_tag,
    })
}

/// Records outbound shared-folder `0x05` delta or `0x06` full-checkpoint dirty queues inside
/// `DEK`-encrypted [`crate::sync::CloudSyncState`] for a local record transition `(previous -> current)`.
///
/// # Arguments
/// * `sync_state` - Mutable [`crate::sync::CloudSyncState`] inside an active `BEGIN IMMEDIATE` transaction.
/// * `index` - Updated [`InMemoryRuntimeIndex`] reflecting `current` in `shared_folder_ids`.
/// * `id` - Primary-key [`Uuid`] of the mutated record.
/// * `previous` - Prior decrypted [`VaultRecord`] (`None` on insert).
/// * `current` - Resulting [`VaultRecord`] (`None` on physical row removal during tombstone compaction).
///
/// # Returns
/// `()` after updating `dirty_shared_records` and `full_shared_checkpoint_folders` in place.
fn record_shared_sync_transition(
    sync_state: &mut crate::sync::CloudSyncState,
    index: &InMemoryRuntimeIndex,
    id: Uuid,
    previous: Option<&VaultRecord>,
    current: Option<&VaultRecord>,
) {
    if let Some(prev) = previous {
        if prev.kind == RecordKind::SharedFolder && current.is_none() {
            let fid = prev.folder_id.unwrap_or(id);
            sync_state.dirty_shared_records.remove(&fid);
            sync_state.full_shared_checkpoint_folders.remove(&fid);
        } else if prev.kind != RecordKind::SharedFolder
            && let Some(old_fid) = prev.folder_id
            && (current.is_none() || current.and_then(|rec| rec.folder_id) != Some(old_fid))
        {
            if let Some(records) = sync_state.dirty_shared_records.get_mut(&old_fid) {
                records.remove(&id);
                if records.is_empty() {
                    sync_state.dirty_shared_records.remove(&old_fid);
                }
            }
            if index.shared_folder_ids.contains(&old_fid) {
                sync_state.full_shared_checkpoint_folders.insert(old_fid);
            }
        }
    }
    if let Some(curr) = current {
        if curr.kind == RecordKind::SharedFolder {
            let fid = curr.folder_id.unwrap_or(id);
            sync_state.full_shared_checkpoint_folders.insert(fid);
        } else if matches!(
            curr.kind,
            RecordKind::Real | RecordKind::File | RecordKind::Tombstone
        ) && let Some(fid) = curr.folder_id
            && index.shared_folder_ids.contains(&fid)
        {
            sync_state
                .dirty_shared_records
                .entry(fid)
                .or_default()
                .insert(id);
        }
    }
}

/// Advances and returns a monotonic [`HlcTimestamp`] from either `personal_clock` (`folder_id == None`)
/// or the corresponding `folder_clocks` entry (seeded with the personal HLC floor and node ID).
///
/// # Arguments
/// * `personal_clock` - Mutable personal-scope `HlcClock`.
/// * `folder_clocks` - Mutable map of per-shared-folder `HlcClock` instances.
/// * `folder_id` - Optional shared-folder UUID selecting folder-scoped causality.
///
/// # Returns
/// Next monotonic [`HlcTimestamp`] stamped with the current UTC millisecond wall clock, or
/// [`VaultError`] if system time precedes the Unix epoch or logical counter overflows.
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

/// Borrowed pair of mutable personal and per-shared-folder HLC clocks passed into `scan_metadata`.
type ScopedClockRefs<'a> = (
    &'a mut HlcClock,
    &'a mut std::collections::BTreeMap<Uuid, HlcClock>,
);

/// Parses a strictly lowercase hyphenated 36-character UUID string from SQLite primary-key text,
/// rejecting uppercase, non-hyphenated, or non-canonical representations as tampering.
///
/// # Arguments
/// * `raw` - Raw SQLite primary-key string (`slot_id` or `block_id`).
///
/// # Returns
/// Parsed canonical `Uuid`, or `Err(VaultError::AuthenticationFailed)` if `raw` is not lowercase hyphenated.
fn parse_canonical_uuid(raw: &str) -> Result<Uuid, VaultError> {
    let parsed = Uuid::parse_str(raw).map_err(|_| VaultError::AuthenticationFailed)?;
    let mut uuid_buf = [0u8; uuid::fmt::Hyphenated::LENGTH];
    if parsed.hyphenated().encode_lower(&mut uuid_buf) != raw {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(parsed)
}

/// Parses a `vault_items.id` primary-key string, mapping `INTEGRATION_SETTINGS_ROW_KEY` to
/// `INTEGRATION_SETTINGS_RECORD_ID` while rejecting raw UUID strings equal to that reserved ID.
///
/// # Arguments
/// * `raw` - Raw `vault_items.id` column text.
///
/// # Returns
/// Canonical `Uuid` for the row, or `Err(VaultError::AuthenticationFailed)` if malformed or colliding.
fn parse_record_row_id(raw: &str) -> Result<Uuid, VaultError> {
    if raw == INTEGRATION_SETTINGS_ROW_KEY {
        return Ok(INTEGRATION_SETTINGS_RECORD_ID);
    }
    if raw == EMERGENCY_POLICY_ROW_KEY {
        return Ok(EMERGENCY_POLICY_RECORD_ID);
    }
    let parsed = parse_canonical_uuid(raw)?;
    if is_reserved_system_record_id(&parsed) {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(parsed)
}

/// Decodes `FileMeta.local_storage.block_ids_base64`, verifies the chunk count matches
/// `ceil(max(byte_len, 1) / 65536)`, and inserts each unique block UUID into `live_file_blocks`.
///
/// # Arguments
/// * `record` - Decrypted `RecordKind::File` record to inspect.
/// * `live_file_blocks` - Accumulator set enforcing global block-ID uniqueness across all live files.
///
/// # Returns
/// `Ok(())` if the file's local block list is well-formed and disjoint from other files, or
/// `Err(VaultError::AuthenticationFailed)` on count mismatch or duplicate block reuse.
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

/// Verifies `BlocksManifest` against the sorted `SHA-384` digest of `vault_blocks` and confirms
/// that `live_file_blocks` and `BlocksManifest` chaff block IDs form an exact disjoint partition
/// of all rows in `vault_blocks`.
///
/// # Arguments
/// * `conn` - Open SQLite connection or active transaction.
/// * `dek` - Page-locked 256-bit vault Data Encryption Key.
/// * `live_file_blocks` - Set of all `block_id` UUIDs referenced by live `RecordKind::File` rows.
///
/// # Returns
/// `Ok(())` when every `vault_blocks` row is accounted for as either live file data or manifest chaff,
/// or `Err(VaultError::AuthenticationFailed)` on orphan, missing, or overlapping blocks.
fn verify_block_pool_partition(
    conn: &Connection,
    dek: &LockedKey,
    live_file_blocks: &std::collections::BTreeSet<Uuid>,
) -> Result<(), VaultError> {
    verify_block_pool_blocks(conn, dek, live_file_blocks, true)
}

/// Streams `vault_blocks`, unwraps `BlocksManifest` under `dek`, and verifies `live_file_blocks`
/// against `chaff_ids` (enforcing exact disjoint partition cardinality when `exact_partition` is
/// `true`, or non-chaff subset membership when `exact_partition` is `false`).
///
/// # Arguments
/// * `conn` - Open SQLite connection or active transaction.
/// * `dek` - Page-locked 256-bit vault Data Encryption Key.
/// * `live_file_blocks` - Complete or filtered set of `block_id` UUIDs from `RecordKind::File` rows.
/// * `exact_partition` - `true` when `live_file_blocks` covers every `RecordKind::File` in the vault.
///
/// # Returns
/// `Ok(())` when `vault_blocks` and `BlocksManifest` satisfy all block invariants, or
/// `Err(VaultError::AuthenticationFailed)` on orphan, missing, or overlapping blocks.
fn verify_block_pool_blocks(
    conn: &Connection,
    dek: &LockedKey,
    live_file_blocks: &std::collections::BTreeSet<Uuid>,
    exact_partition: bool,
) -> Result<(), VaultError> {
    let header = read_header(conn)?;
    let (hash, row_tags) = stream_blocks_row_tags(conn)?;
    let total = row_tags.len();
    let manifest = unwrap_blocks_manifest(
        dek,
        &header.blocks_manifest,
        &header.identity_commitment(),
        &hash,
    )?;
    let chaff_ids = decode_manifest_block_ids(&manifest.chaff_ids_base64)?;
    let unique_chaff: std::collections::BTreeSet<Uuid> = chaff_ids.iter().copied().collect();
    let combined = live_file_blocks.len().saturating_add(unique_chaff.len());
    let count_invalid = if exact_partition {
        combined != total
    } else {
        combined > total
    };
    if manifest.version != FORMAT_VERSION
        || manifest.total_blocks as usize != total
        || chaff_ids.len() < MIN_BLOCK_CHAFF_RESERVE
        || unique_chaff.len() != chaff_ids.len()
        || count_invalid
        || unique_chaff.iter().any(|id| live_file_blocks.contains(id))
        || !unique_chaff.iter().all(|id| row_tags.contains_key(id))
        || !live_file_blocks.iter().all(|id| row_tags.contains_key(id))
    {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(())
}

/// Projects a decrypted `RecordKind::Real` `VaultRecord` into a secret-free [`ItemSummary`],
/// extracting `ItemLink` targets, custom field labels, expiration metadata, and total byte size.
///
/// # Arguments
/// * `id` - Primary-key UUID of the item.
/// * `record` - Decrypted `RecordKind::Real` record.
/// * `effective_personal_folder_id` - Validated personal folder UUID (`None` if unfiled or dangling).
/// * `attachment_count` - Active attachment count computed for this item (`0` if the item is trashed).
/// * `attachment_bytes` - Aggregate byte size of attachments counted toward this item.
///
/// # Returns
/// Constructed [`ItemSummary`] ready for list rendering without retaining secret values.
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
    let mut additional_urls = Vec::new();
    for field in &record.custom_fields {
        if field.kind == CustomFieldKind::Url {
            let trimmed = field.value.trim();
            if !trimmed.is_empty() {
                additional_urls.push(trimmed.to_owned());
            }
        } else if field.kind == CustomFieldKind::ItemLink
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
        additional_urls,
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

/// Number of encrypted `vault_items` rows streamed per SQLite batch into `project_scan_batch`.
const PARALLEL_SCAN_BATCH_ROWS: usize = 4096;
/// Bounded `512`-row cursor batch size used by [`Vault::visit_summaries_streaming`] to keep peak
/// summary memory `< 2 MB` inside `< 20 MB` mobile AutoFill Jetsam envelopes.
const STREAMING_SUMMARY_BATCH_ROWS: usize = 512;
/// Minimum batch size (`256` rows) required before spawning scoped parallel worker threads.
const PARALLEL_SCAN_MIN_ROWS: usize = 256;
/// Upper cap (`8`) on scoped worker threads used by `project_scan_batch`.
const PARALLEL_SCAN_MAX_WORKERS: usize = 8;

/// Raw `(row_id, nonce, ciphertext)` tuple streamed from `vault_items` prior to AEAD decryption.
type RawScanRow = (Uuid, [u8; XCHACHA_NONCE_BYTES], Vec<u8>);

/// Per-row summary projection produced by worker threads during `scan_metadata` after zeroizing
/// the transient `VaultRecord`.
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
    /// Zeroizes any unconsumed summary, folder, HLC, or tombstone metadata remaining inside a
    /// `ProjectedScanRow` (including on early-error unwinds).
    ///
    /// # Arguments
    /// * `self` - Projected scan row leaving scope.
    ///
    /// # Returns
    /// `()` after scrubbing all remaining scalar and summary fields.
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

/// Decodes and validates the vector of local `vault_blocks` UUIDs for a `RecordKind::File` record
/// inside a parallel scan worker before cross-row deduplication.
///
/// # Arguments
/// * `record` - Decrypted `RecordKind::File` record.
///
/// # Returns
/// `Vec<Uuid>` of local chunk block IDs (empty if `local_storage` is `None`), or
/// `Err(VaultError::AuthenticationFailed)` if the chunk count disagrees with `byte_len`.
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

/// Decrypts a single `RawScanRow` using reusable `scratch` memory, validates its wire schema,
/// projects its non-secret summary/index metadata into a `ProjectedScanRow`, and immediately
/// zeroizes the full `VaultRecord`.
///
/// # Arguments
/// * `record_key` - Page-locked `coyote.record.v2\0` `XChaCha20-Poly1305` subkey.
/// * `owner_fingerprint` - Optional short public-key fingerprint used to compute `SharedFolderSummary::is_owner`.
/// * `row` - Borrowed `(id, nonce, ciphertext)` tuple read from `vault_items`.
/// * `scratch` - Reusable `Zeroizing<Vec<u8>>` decryption buffer avoiding per-row heap churn.
///
/// # Returns
/// `ProjectedScanRow` containing only non-secret summary and index fields, or
/// [`VaultError::AuthenticationFailed`] if AEAD authentication or wire validation fails.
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

/// Decrypts and projects a batch of `RawScanRow` items either single-threaded (`< 256` rows) or
/// in parallel across up to `8` scoped worker threads (`std::thread::scope`), giving each worker
/// its own `Zeroizing<Vec<u8>>` scratch buffer and preserving deterministic row order.
///
/// # Arguments
/// * `record_key` - Page-locked `coyote.record.v2\0` `XChaCha20-Poly1305` subkey shared read-only across workers.
/// * `owner_fingerprint` - Optional short public-key fingerprint for shared-folder ownership flags.
/// * `batch` - Slice of up to `4,096` raw `(id, nonce, ciphertext)` rows read from SQLite.
/// * `scratch` - Caller's reusable `Zeroizing<Vec<u8>>` decryption buffer used on the single-threaded path.
///
/// # Returns
/// Ordered `Vec<ProjectedScanRow>` matching `batch`, or [`VaultError::AuthenticationFailed`] if any
/// row fails AEAD authentication, wire validation, or worker execution.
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

/// Folds a batch of `ProjectedScanRow` items sequentially into `MetadataScan`, advancing optional
/// HLC clocks, enforcing global `output.live_file_blocks` uniqueness, and accumulating active vs.
/// trashed attachment counts and byte totals per parent item.
///
/// # Arguments
/// * `projected` - Ordered batch of decrypted row projections from `project_scan_batch`.
/// * `output` - Mutable `MetadataScan` accumulator receiving summaries, index entries, tombstones,
///   chaff, and `live_file_blocks`.
/// * `clocks` - Optional mutable personal and per-shared-folder `HlcClock` references to observe row HLCs.
/// * `personal_folder_ids` - Set of discovered `RecordKind::PersonalFolder` UUIDs for post-scan link filtering.
/// * `attachment_totals` - Map from `parent_id` to `(active_count, active_bytes, trashed_bytes)`.
///
/// # Returns
/// `Ok(())` when all batch rows fold cleanly, or `Err(VaultError::AuthenticationFailed)` on duplicate file block IDs.
fn fold_projected_scan_rows(
    projected: Vec<ProjectedScanRow>,
    output: &mut MetadataScan,
    clocks: &mut Option<ScopedClockRefs<'_>>,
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
            if !output.live_file_blocks.insert(block_id) {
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
            if let Some(pfid) = summary.personal_folder_id {
                output
                    .personal_folder_members
                    .entry(pfid)
                    .or_default()
                    .insert(row.id);
            }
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
        if row.kind == RecordKind::GuardianPass {
            output.guardian_pass_ids.insert(row.id);
        }
    }
    Ok(())
}

/// Streams all rows from `vault_items ORDER BY id` in `4,096`-row cursor batches, decrypts and
/// projects summaries across multi-core worker threads, reconciles personal-folder links and
/// attachment byte totals, enforces `64`-row chaff quantization, and optionally verifies the
/// complete `vault_blocks` partition against `BlocksManifest`.
///
/// # Arguments
/// * `conn` - Open SQLite connection or active transaction.
/// * `keys` - Borrowed `VaultKeyRing` providing `DEK` and `record_key`.
/// * `clocks` - Optional mutable personal and per-shared-folder `HlcClock` references to observe scanned HLCs.
/// * `owner_fingerprint` - Optional short public-key fingerprint for shared-folder ownership resolution.
/// * `verify_blocks` - When `true`, also runs `verify_block_pool_partition` over discovered file block IDs.
///
/// # Returns
/// Validated `MetadataScan` projection across the entire `vault_items` pool, or
/// [`VaultError::AuthenticationFailed`] if any row, duplicate ID, chaff invariant, or block manifest fails.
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
        personal_folder_members: std::collections::BTreeMap::new(),
        unresolved_personal_folder_members: std::collections::BTreeMap::new(),
        guardian_pass_ids: std::collections::BTreeSet::new(),
        tombstones: Vec::new(),
        index: Vec::new(),
        chaff: Vec::new(),
        live_file_blocks: std::collections::BTreeSet::new(),
    };
    let mut ids = std::collections::HashSet::with_capacity(CHAFF_BUCKET_QUANTUM);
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
            crate::failpoints::record_db_decrypt_evaluations(conn.path(), batch.len());
            let projected =
                project_scan_batch(keys.record(), owner_fingerprint, &batch, &mut scratch)?;
            batch.clear();
            fold_projected_scan_rows(
                projected,
                &mut output,
                &mut clocks,
                &mut personal_folder_ids,
                &mut attachment_totals,
            )?;
        }
    }
    if !batch.is_empty() {
        crate::failpoints::record_db_decrypt_evaluations(conn.path(), batch.len());
        let projected = project_scan_batch(keys.record(), owner_fingerprint, &batch, &mut scratch)?;
        batch.clear();
        fold_projected_scan_rows(
            projected,
            &mut output,
            &mut clocks,
            &mut personal_folder_ids,
            &mut attachment_totals,
        )?;
    }
    let unresolved_keys: Vec<Uuid> = output
        .personal_folder_members
        .keys()
        .filter(|folder_id| !personal_folder_ids.contains(*folder_id))
        .copied()
        .collect();
    for folder_id in unresolved_keys {
        if let Some(members) = output.personal_folder_members.remove(&folder_id) {
            output
                .unresolved_personal_folder_members
                .insert(folder_id, members);
        }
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
        verify_block_pool_partition(conn, keys.dek, &output.live_file_blocks)?;
    }
    Ok(output)
}

/// Zeroize-on-drop sorted `(Uuid, revision)` chaff lookup table used by
/// `stream_verified_summaries_in_batches`.
struct SortedChaffLookup(Vec<(Uuid, u64)>);

impl SortedChaffLookup {
    /// Builds a UUID-sorted chaff revision table from `entries`, rejecting duplicate chaff UUIDs.
    ///
    /// # Arguments
    /// * `entries` - Slice of `(chaff_id, revision)` pairs from `InMemoryRuntimeIndex`.
    ///
    /// # Returns
    /// Sorted `SortedChaffLookup`, or `Err(VaultError::AuthenticationFailed)` on duplicate UUIDs.
    fn from_entries(entries: &[(Uuid, u64)]) -> Result<Self, VaultError> {
        let mut sorted = entries.to_vec();
        sorted.sort_unstable_by_key(|&(id, _)| id);
        for pair in sorted.windows(2) {
            if let [left, right] = pair
                && left.0 == right.0
            {
                for (_, rev) in &mut sorted {
                    rev.zeroize();
                }
                return Err(VaultError::AuthenticationFailed);
            }
        }
        Ok(Self(sorted))
    }

    /// Verifies that `(id, revision)` matches an expected chaff row in `O(log |chaff|)`.
    ///
    /// # Arguments
    /// * `self` - Sorted chaff revision lookup table.
    /// * `id` - Candidate `RecordKind::Chaff` row UUID.
    /// * `revision` - Decrypted chaff revision counter.
    ///
    /// # Returns
    /// `Ok(())` when `(id, revision)` matches `InMemoryRuntimeIndex`, or
    /// `Err(VaultError::AuthenticationFailed)` otherwise.
    fn verify_row(&self, id: &Uuid, revision: u64) -> Result<(), VaultError> {
        let pos = self
            .0
            .binary_search_by_key(id, |&(cid, _)| cid)
            .map_err(|_| VaultError::AuthenticationFailed)?;
        if self.0.get(pos).map(|&(_, rev)| rev) != Some(revision) {
            return Err(VaultError::AuthenticationFailed);
        }
        Ok(())
    }

    /// Returns the number of expected chaff rows in `self`.
    ///
    /// # Arguments
    /// * `self` - Sorted chaff revision lookup table.
    ///
    /// # Returns
    /// Expected chaff row count.
    fn len(&self) -> usize {
        self.0.len()
    }
}

impl Drop for SortedChaffLookup {
    /// Zeroizes all cached chaff revision counters when `SortedChaffLookup` leaves scope.
    ///
    /// # Arguments
    /// * `self` - Mutable `SortedChaffLookup` being dropped.
    ///
    /// # Returns
    /// `()` after scrubbing every chaff revision counter.
    fn drop(&mut self) {
        for (_, rev) in &mut self.0 {
            rev.zeroize();
        }
        self.0.clear();
    }
}

/// Incremental structural parity counters and live block accumulator checked against
/// `InMemoryRuntimeIndex` during `stream_verified_summaries_in_batches` so `100,000`-item scans
/// require `O(1)` counter RAM.
#[derive(Default)]
struct StreamingIndexCounters {
    non_chaff_rows: usize,
    chaff_rows: usize,
    real_rows: usize,
    active_real_rows: usize,
    file_rows: usize,
    files_with_parent_rows: usize,
    shared_folder_rows: usize,
    personal_folder_rows: usize,
    shared_member_rows: usize,
    resolved_pf_member_rows: usize,
    unresolved_pf_member_rows: usize,
    trashed_rows: usize,
    guardian_pass_rows: usize,
    live_file_blocks: std::collections::BTreeSet<Uuid>,
}

/// Folds one `512`-row batch of decrypted `ProjectedScanRow` items against `index`, resolving
/// `personal_folder_id` and `files_by_parent` attachment totals in `O(1)` / `O(|item_attachments|)`
/// and emitting each verified [`ItemSummary`] immediately to `on_summary` before the batch drops.
///
/// # Arguments
/// * `conn` - Open SQLite connection used only when an item has attached `files_by_parent` entries.
/// * `record_key` - Page-locked `coyote.record.v2\0` `XChaCha20-Poly1305` subkey.
/// * `index` - Authenticated `InMemoryRuntimeIndex` from `SlotsManifest`.
/// * `expected_chaff` - Sorted `(Uuid, revision)` chaff lookup table from `index.chaff_entries`.
/// * `projected` - Decrypted batch of up to `512` `ProjectedScanRow` items.
/// * `counters` - Mutable structural parity counters and live file block set accumulated across batches.
/// * `on_summary` - Caller visitor receiving each `RecordKind::Real` [`ItemSummary`].
///
/// # Returns
/// `Ok(())` when all rows in `projected` pass structural verification and `on_summary`, or
/// [`VaultError`] on tampering or callback error.
fn fold_and_emit_streaming_batch<F>(
    conn: &Connection,
    record_key: &LockedKey,
    index: &InMemoryRuntimeIndex,
    expected_chaff: &SortedChaffLookup,
    projected: Vec<ProjectedScanRow>,
    counters: &mut StreamingIndexCounters,
    on_summary: &mut F,
) -> Result<(), VaultError>
where
    F: FnMut(ItemSummary) -> Result<(), VaultError>,
{
    for mut row in projected {
        if row.kind == RecordKind::Chaff {
            expected_chaff.verify_row(&row.id, row.chaff_revision)?;
            counters.chaff_rows = counters.chaff_rows.saturating_add(1);
            continue;
        }
        counters.non_chaff_rows = counters.non_chaff_rows.saturating_add(1);
        for block_id in std::mem::take(&mut row.file_blocks) {
            if !counters.live_file_blocks.insert(block_id) {
                return Err(VaultError::AuthenticationFailed);
            }
        }
        if row.kind != RecordKind::SharedFolder
            && let Some(fid) = row.folder_id
        {
            if !index
                .shared_folder_members
                .get(&fid)
                .is_some_and(|set| set.contains(&row.id))
            {
                return Err(VaultError::AuthenticationFailed);
            }
            counters.shared_member_rows = counters.shared_member_rows.saturating_add(1);
        }
        match row.kind {
            RecordKind::Real => {
                let Some(mut summary) = row.real_summary.take() else {
                    return Err(VaultError::AuthenticationFailed);
                };
                counters.real_rows = counters.real_rows.saturating_add(1);
                if summary.trashed_at_unix.is_some() {
                    if !index.trashed_record_ids.contains(&row.id) {
                        return Err(VaultError::AuthenticationFailed);
                    }
                    counters.trashed_rows = counters.trashed_rows.saturating_add(1);
                } else {
                    if index.trashed_record_ids.contains(&row.id) {
                        return Err(VaultError::AuthenticationFailed);
                    }
                    counters.active_real_rows = counters.active_real_rows.saturating_add(1);
                }
                if let Some(raw_pfid) = summary.personal_folder_id {
                    if index.personal_folder_ids.contains(&raw_pfid) {
                        if !index
                            .personal_folder_members
                            .get(&raw_pfid)
                            .is_some_and(|set| set.contains(&row.id))
                        {
                            return Err(VaultError::AuthenticationFailed);
                        }
                        counters.resolved_pf_member_rows =
                            counters.resolved_pf_member_rows.saturating_add(1);
                    } else {
                        if !index
                            .unresolved_personal_folder_members
                            .get(&raw_pfid)
                            .is_some_and(|set| set.contains(&row.id))
                        {
                            return Err(VaultError::AuthenticationFailed);
                        }
                        counters.unresolved_pf_member_rows =
                            counters.unresolved_pf_member_rows.saturating_add(1);
                        summary.personal_folder_id = None;
                    }
                }
                if let Some(child_ids) = index.files_by_parent.get(&summary.id) {
                    let mut active_count = 0usize;
                    let mut active_bytes = 0u64;
                    let mut trashed_bytes = 0u64;
                    for file_id in child_ids {
                        let Some(mut file_record) =
                            read_record_optional(conn, record_key, file_id)?
                        else {
                            return Err(VaultError::AuthenticationFailed);
                        };
                        if file_record.kind != RecordKind::File
                            || file_record.file.as_ref().and_then(|m| m.parent_id)
                                != Some(summary.id)
                        {
                            file_record.zeroize();
                            return Err(VaultError::AuthenticationFailed);
                        }
                        let byte_len = file_record
                            .file
                            .as_ref()
                            .map_or(0, |meta| u64::from(meta.byte_len));
                        let file_trashed = file_record.trashed_at_unix.is_some();
                        file_record.zeroize();
                        if !file_trashed {
                            active_count = active_count.saturating_add(1);
                            active_bytes = active_bytes.saturating_add(byte_len);
                        } else {
                            trashed_bytes = trashed_bytes.saturating_add(byte_len);
                        }
                    }
                    if summary.trashed_at_unix.is_none() {
                        summary.attachment_count = active_count;
                        summary.attachment_bytes = active_bytes;
                        summary.total_size_bytes =
                            summary.total_size_bytes.saturating_add(active_bytes);
                    } else {
                        let all_bytes = active_bytes.saturating_add(trashed_bytes);
                        summary.attachment_count = 0;
                        summary.attachment_bytes = all_bytes;
                        summary.total_size_bytes =
                            summary.total_size_bytes.saturating_add(all_bytes);
                    }
                }
                on_summary(summary)?;
            }
            RecordKind::File => {
                if row.file_summary.is_none()
                    || index.file_parents.get(&row.id) != Some(&row.parent_id)
                {
                    return Err(VaultError::AuthenticationFailed);
                }
                counters.file_rows = counters.file_rows.saturating_add(1);
                if let Some(pid) = row.parent_id {
                    if !index
                        .files_by_parent
                        .get(&pid)
                        .is_some_and(|set| set.contains(&row.id))
                    {
                        return Err(VaultError::AuthenticationFailed);
                    }
                    counters.files_with_parent_rows =
                        counters.files_with_parent_rows.saturating_add(1);
                }
                if row.file_trashed {
                    if !index.trashed_record_ids.contains(&row.id) {
                        return Err(VaultError::AuthenticationFailed);
                    }
                    counters.trashed_rows = counters.trashed_rows.saturating_add(1);
                } else if index.trashed_record_ids.contains(&row.id) {
                    return Err(VaultError::AuthenticationFailed);
                }
            }
            RecordKind::PersonalFolder => {
                if row.personal_folder.is_none() || !index.personal_folder_ids.contains(&row.id) {
                    return Err(VaultError::AuthenticationFailed);
                }
                counters.personal_folder_rows = counters.personal_folder_rows.saturating_add(1);
            }
            RecordKind::SharedFolder => {
                let Some(ref sf) = row.shared_folder else {
                    return Err(VaultError::AuthenticationFailed);
                };
                if !index.shared_folder_ids.contains(&sf.folder_id) {
                    return Err(VaultError::AuthenticationFailed);
                }
                counters.shared_folder_rows = counters.shared_folder_rows.saturating_add(1);
            }
            RecordKind::GuardianPass => {
                if !index.guardian_pass_ids.contains(&row.id) {
                    return Err(VaultError::AuthenticationFailed);
                }
                counters.guardian_pass_rows = counters.guardian_pass_rows.saturating_add(1);
            }
            RecordKind::Tombstone
            | RecordKind::IntegrationSettings
            | RecordKind::EmergencyPolicy => {}
            RecordKind::Chaff => return Err(VaultError::AuthenticationFailed),
        }
    }
    Ok(())
}

/// Streams `vault_items ORDER BY id` in bounded `512`-row batches across scoped parallel decryption
/// workers, verifying strict primary-key monotonicity (`O(1)` uniqueness without a `100k` `HashSet`),
/// `64`-row chaff quantization, and exact structural equivalence with `index` while invoking
/// `on_summary` immediately after each batch.
///
/// # Arguments
/// * `conn` - Open SQLite connection.
/// * `keys` - Borrowed `VaultKeyRing` providing `record_key`.
/// * `index` - Authenticated `InMemoryRuntimeIndex` from `SlotsManifest`.
/// * `on_summary` - Visitor callback invoked for each verified `RecordKind::Real` [`ItemSummary`].
///
/// # Returns
/// `BTreeSet<Uuid>` of live `vault_blocks` chunk IDs discovered across `RecordKind::File` rows, or
/// [`VaultError`] if any row, chaff reserve, index cardinality, or visitor callback fails.
fn stream_verified_summaries_in_batches<F>(
    conn: &Connection,
    keys: VaultKeyRing<'_>,
    index: &InMemoryRuntimeIndex,
    on_summary: &mut F,
) -> Result<std::collections::BTreeSet<Uuid>, VaultError>
where
    F: FnMut(ItemSummary) -> Result<(), VaultError>,
{
    let expected_chaff = SortedChaffLookup::from_entries(&index.chaff_entries)?;
    let mut statement =
        conn.prepare("SELECT id, nonce, ciphertext FROM vault_items ORDER BY id")?;
    let mut rows = statement.query([])?;
    let mut prev_raw_id: Option<String> = None;
    let mut counters = StreamingIndexCounters::default();
    let mut scratch = Zeroizing::new(Vec::with_capacity(2048));
    let mut batch: Vec<RawScanRow> = Vec::with_capacity(STREAMING_SUMMARY_BATCH_ROWS);

    while let Some(row) = rows.next()? {
        let raw_id = row
            .get_ref(0)?
            .as_str()
            .map_err(|_| VaultError::AuthenticationFailed)?;
        if prev_raw_id.as_deref().is_some_and(|prev| raw_id <= prev) {
            return Err(VaultError::AuthenticationFailed);
        }
        prev_raw_id = Some(raw_id.to_owned());
        let nonce_slice = row
            .get_ref(1)?
            .as_bytes()
            .map_err(|_| VaultError::AuthenticationFailed)?;
        let ciphertext_slice = row
            .get_ref(2)?
            .as_bytes()
            .map_err(|_| VaultError::AuthenticationFailed)?;
        let id = parse_record_row_id(raw_id)?;
        let nonce = bytes_to_array::<XCHACHA_NONCE_BYTES>(nonce_slice)?;
        batch.push((id, nonce, ciphertext_slice.to_vec()));
        if batch.len() >= STREAMING_SUMMARY_BATCH_ROWS {
            crate::failpoints::record_db_decrypt_evaluations(conn.path(), batch.len());
            let projected = project_scan_batch(keys.record(), None, &batch, &mut scratch)?;
            batch.clear();
            fold_and_emit_streaming_batch(
                conn,
                keys.record(),
                index,
                &expected_chaff,
                projected,
                &mut counters,
                on_summary,
            )?;
        }
    }
    if !batch.is_empty() {
        crate::failpoints::record_db_decrypt_evaluations(conn.path(), batch.len());
        let projected = project_scan_batch(keys.record(), None, &batch, &mut scratch)?;
        batch.clear();
        fold_and_emit_streaming_batch(
            conn,
            keys.record(),
            index,
            &expected_chaff,
            projected,
            &mut counters,
            on_summary,
        )?;
    }

    let total_rows = counters.non_chaff_rows.saturating_add(counters.chaff_rows);
    let expected_shared_members: usize = index
        .shared_folder_members
        .values()
        .map(std::collections::BTreeSet::len)
        .sum();
    let expected_resolved_pf_members: usize = index
        .personal_folder_members
        .values()
        .map(std::collections::BTreeSet::len)
        .sum();
    let expected_unresolved_pf_members: usize = index
        .unresolved_personal_folder_members
        .values()
        .map(std::collections::BTreeSet::len)
        .sum();
    let expected_files_with_parent: usize = index
        .files_by_parent
        .values()
        .map(std::collections::BTreeSet::len)
        .sum();
    if total_rows == 0
        || !total_rows.is_multiple_of(CHAFF_BUCKET_QUANTUM)
        || counters.chaff_rows < MIN_CHAFF_RESERVE
        || counters.non_chaff_rows != index.non_chaff_rows as usize
        || counters.chaff_rows != expected_chaff.len()
        || counters.real_rows != index.total_real_items as usize
        || counters.active_real_rows != index.active_real_items as usize
        || counters.file_rows != index.file_parents.len()
        || counters.files_with_parent_rows != expected_files_with_parent
        || counters.shared_folder_rows != index.shared_folder_ids.len()
        || counters.personal_folder_rows != index.personal_folder_ids.len()
        || counters.shared_member_rows != expected_shared_members
        || counters.resolved_pf_member_rows != expected_resolved_pf_members
        || counters.unresolved_pf_member_rows != expected_unresolved_pf_members
        || counters.trashed_rows != index.trashed_record_ids.len()
        || counters.guardian_pass_rows != index.guardian_pass_ids.len()
    {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(counters.live_file_blocks)
}

/// Zeroize-capable wrapper around a vector of `(Uuid, VaultRecord)` pairs staged for sync export.
struct ExportRecords(Vec<(Uuid, VaultRecord)>);

impl Zeroize for ExportRecords {
    /// Zeroizes every `VaultRecord` stored in the export staging vector.
    ///
    /// # Arguments
    /// * `self` - Mutable `ExportRecords` buffer to scrub.
    ///
    /// # Returns
    /// `()` after scrubbing each contained `VaultRecord` in place.
    fn zeroize(&mut self) {
        for (_, record) in &mut self.0 {
            record.zeroize();
        }
    }
}

impl ZeroizeOnDrop for ExportRecords {}

impl Drop for ExportRecords {
    /// Automatically scrubs every staged `VaultRecord` when an `ExportRecords` buffer is dropped.
    ///
    /// # Arguments
    /// * `self` - Mutable `ExportRecords` wrapper leaving scope.
    ///
    /// # Returns
    /// `()` after invoking [`Zeroize::zeroize`].
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Decrypted non-chaff `(Uuid, VaultRecord)` list returned by `scan_items_filtered_inner`.
struct ScannedItems {
    records: Vec<(Uuid, VaultRecord)>,
}

impl ScannedItems {
    /// Transfers ownership of the decrypted `(Uuid, VaultRecord)` vector without cloning while
    /// leaving an empty `ScannedItems` shell (each moved [`VaultRecord`] zeroizes via its own `Drop`).
    ///
    /// # Arguments
    /// * `self` - Owned `ScannedItems` container to consume.
    ///
    /// # Returns
    /// Extracted `Vec<(Uuid, VaultRecord)>`.
    pub(super) fn into_records(mut self) -> Vec<(Uuid, VaultRecord)> {
        std::mem::take(&mut self.records)
    }
}

impl Zeroize for ScannedItems {
    /// Scrubs every `(Uuid, VaultRecord)` entry in `self.records` and clears the vector.
    ///
    /// # Arguments
    /// * `self` - Mutable `ScannedItems` container to zeroize.
    ///
    /// # Returns
    /// `()` after zeroizing all decrypted records in place.
    fn zeroize(&mut self) {
        for (_, record) in &mut self.records {
            record.zeroize();
        }
        self.records.clear();
    }
}

impl ZeroizeOnDrop for ScannedItems {}

impl Drop for ScannedItems {
    /// Automatically scrubs all remaining `VaultRecord`s when `ScannedItems` is dropped.
    ///
    /// # Arguments
    /// * `self` - Mutable `ScannedItems` container leaving scope.
    ///
    /// # Returns
    /// `()` after invoking [`Zeroize::zeroize`].
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Per-row outcome produced by parallel worker threads during `scan_items_matching_inner`.
struct DecryptedFilteredRow {
    is_chaff: bool,
    file_blocks: Vec<Uuid>,
    retained: Option<(Uuid, VaultRecord)>,
}

/// Decrypts and wire-validates a single raw `(id, nonce, ciphertext)` row using `scratch`,
/// extracting live file block IDs when `verify_blocks` is `true` and retaining `(id, record)`
/// strictly when `predicate` matches (dropping and zeroizing unmatched `VaultRecord`s immediately).
///
/// # Arguments
/// * `record_key` - Page-locked `coyote.record.v2\0` `XChaCha20-Poly1305` subkey.
/// * `row` - Borrowed `(Uuid, [u8; 24], Vec<u8>)` SQLite cursor row.
/// * `verify_blocks` - Whether live `RecordKind::File` block IDs should be extracted for pool verification.
/// * `predicate` - Filter deciding whether to retain a validated non-chaff `(id, VaultRecord)`.
/// * `scratch` - Per-worker reusable `Zeroizing<Vec<u8>>` decryption buffer.
///
/// # Returns
/// `DecryptedFilteredRow` for batch folding, or [`VaultError::AuthenticationFailed`] on tampering.
fn decrypt_filtered_scan_row<F>(
    record_key: &LockedKey,
    row: &RawScanRow,
    verify_blocks: bool,
    predicate: &F,
    scratch: &mut Zeroizing<Vec<u8>>,
) -> Result<DecryptedFilteredRow, VaultError>
where
    F: Fn(&Uuid, &VaultRecord) -> bool + Sync,
{
    let (id, nonce, ciphertext) = row;
    let record = decrypt_record_with_scratch(record_key, id, nonce, ciphertext, scratch)?;
    if record.kind == RecordKind::Chaff {
        return Ok(DecryptedFilteredRow {
            is_chaff: true,
            file_blocks: Vec::new(),
            retained: None,
        });
    }
    validate_wire_record(id, &record)?;
    let mut file_blocks = Vec::new();
    if verify_blocks && record.kind == RecordKind::File {
        let mut local_set = std::collections::BTreeSet::new();
        collect_and_verify_live_file_blocks(&record, &mut local_set)?;
        file_blocks.extend(local_set);
    }
    let retained = predicate(id, &record).then_some((*id, record));
    Ok(DecryptedFilteredRow {
        is_chaff: false,
        file_blocks,
        retained,
    })
}

/// Decrypts a `<= 4,096`-row SQLite batch across `1..=8` scoped worker threads using per-worker
/// reusable `Zeroizing<Vec<u8>>` scratch buffers and stack AAD.
///
/// # Arguments
/// * `record_key` - Page-locked `coyote.record.v2\0` `XChaCha20-Poly1305` subkey.
/// * `batch` - Slice of raw `(id, nonce, ciphertext)` rows read from `vault_items`.
/// * `verify_blocks` - Whether to collect `RecordKind::File` block IDs for partition verification.
/// * `predicate` - Filter selecting which validated non-chaff records are retained in `ScannedItems`.
/// * `scratch` - Reusable `Zeroizing<Vec<u8>>` buffer used on single-threaded small batches.
///
/// # Returns
/// Ordered `Vec<DecryptedFilteredRow>` matching `batch`, or [`VaultError::AuthenticationFailed`].
fn decrypt_filtered_scan_batch<F>(
    record_key: &LockedKey,
    batch: &[RawScanRow],
    verify_blocks: bool,
    predicate: &F,
    scratch: &mut Zeroizing<Vec<u8>>,
) -> Result<Vec<DecryptedFilteredRow>, VaultError>
where
    F: Fn(&Uuid, &VaultRecord) -> bool + Sync,
{
    let workers = if batch.len() >= PARALLEL_SCAN_MIN_ROWS {
        std::thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(1)
            .clamp(1, PARALLEL_SCAN_MAX_WORKERS)
    } else {
        1
    };
    if workers <= 1 {
        let mut out = Vec::with_capacity(batch.len());
        for row in batch {
            out.push(decrypt_filtered_scan_row(
                record_key,
                row,
                verify_blocks,
                predicate,
                scratch,
            )?);
        }
        return Ok(out);
    }
    let chunk_len = batch.len().div_ceil(workers).max(1);
    std::thread::scope(|scope| -> Result<Vec<DecryptedFilteredRow>, VaultError> {
        let mut handles = Vec::with_capacity(workers);
        for slice in batch.chunks(chunk_len) {
            handles.push(
                scope.spawn(move || -> Result<Vec<DecryptedFilteredRow>, VaultError> {
                    let mut worker_scratch = Zeroizing::new(Vec::with_capacity(2048));
                    let mut out = Vec::with_capacity(slice.len());
                    for row in slice {
                        out.push(decrypt_filtered_scan_row(
                            record_key,
                            row,
                            verify_blocks,
                            predicate,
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

/// Streams `vault_items ORDER BY id` in `4,096`-row batches decrypted across multi-core worker
/// threads, verifies `64`-row bucket quantization, `MIN_CHAFF_RESERVE`, wire validity, and optional
/// `BlocksManifest` partition integrity, and retains only non-chaff records matching `predicate`.
///
/// # Arguments
/// * `conn` - Open SQLite connection or active transaction.
/// * `keys` - Borrowed `VaultKeyRing` providing `DEK` and `record_key`.
/// * `verify_blocks` - When `true`, verifies `BlocksManifest` against all discovered file block IDs.
/// * `predicate` - Thread-safe filter retaining only matching `(id, VaultRecord)` pairs.
///
/// # Returns
/// `ScannedItems` containing all authenticated non-chaff records matching `predicate`, or
/// [`VaultError::AuthenticationFailed`] on AEAD, schema, chaff-count, or block-pool tampering.
fn scan_items_matching_inner<F>(
    conn: &Connection,
    keys: VaultKeyRing<'_>,
    verify_blocks: bool,
    predicate: F,
) -> Result<ScannedItems, VaultError>
where
    F: Fn(&Uuid, &VaultRecord) -> bool + Sync,
{
    let mut statement =
        conn.prepare("SELECT id, nonce, ciphertext FROM vault_items ORDER BY id")?;
    let mut rows = statement.query([])?;
    let mut chaff_count = 0usize;
    let mut non_chaff_count = 0usize;
    let mut records = Vec::new();
    let mut ids = std::collections::HashSet::with_capacity(CHAFF_BUCKET_QUANTUM);
    let mut live_file_blocks = std::collections::BTreeSet::new();
    let mut scratch = Zeroizing::new(Vec::with_capacity(2048));
    let mut batch: Vec<RawScanRow> = Vec::with_capacity(PARALLEL_SCAN_BATCH_ROWS);

    let mut fold_batch = |decoded: Vec<DecryptedFilteredRow>| -> Result<(), VaultError> {
        for item in decoded {
            if item.is_chaff {
                chaff_count = chaff_count.saturating_add(1);
                continue;
            }
            non_chaff_count = non_chaff_count.saturating_add(1);
            if verify_blocks {
                for block_id in item.file_blocks {
                    if !live_file_blocks.insert(block_id) {
                        return Err(VaultError::AuthenticationFailed);
                    }
                }
            }
            if let Some(pair) = item.retained {
                records.push(pair);
            }
        }
        Ok(())
    };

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
            crate::failpoints::record_db_decrypt_evaluations(conn.path(), batch.len());
            let decoded = decrypt_filtered_scan_batch(
                keys.record(),
                &batch,
                verify_blocks,
                &predicate,
                &mut scratch,
            )?;
            batch.clear();
            fold_batch(decoded)?;
        }
    }
    if !batch.is_empty() {
        crate::failpoints::record_db_decrypt_evaluations(conn.path(), batch.len());
        let decoded = decrypt_filtered_scan_batch(
            keys.record(),
            &batch,
            verify_blocks,
            &predicate,
            &mut scratch,
        )?;
        batch.clear();
        fold_batch(decoded)?;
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

/// Decrypts all rows in `vault_items ORDER BY id` across multi-core `4,096`-row batches, filters
/// out `RecordKind::Chaff` decoys while verifying `64`-row bucket quantization and
/// `MIN_CHAFF_RESERVE`, validates non-chaff wire records, and optionally verifies `vault_blocks`.
///
/// # Arguments
/// * `conn` - Open SQLite connection or active transaction.
/// * `keys` - Borrowed `VaultKeyRing` providing `DEK` and `record_key`.
/// * `verify_blocks` - When `true`, verifies `BlocksManifest` against all discovered file block IDs.
///
/// # Returns
/// `ScannedItems` containing all authenticated non-chaff `(Uuid, VaultRecord)` pairs, or
/// [`VaultError::AuthenticationFailed`] on AEAD, schema, chaff-count, or block-pool tampering.
fn scan_items_filtered_inner(
    conn: &Connection,
    keys: VaultKeyRing<'_>,
    verify_blocks: bool,
) -> Result<ScannedItems, VaultError> {
    scan_items_matching_inner(conn, keys, verify_blocks, |_, _| true)
}

/// Performs a primary-key SQLite point lookup in `vault_items` for `id` and decrypts its
/// `XChaCha20-Poly1305` envelope under row-bound AAD if present.
///
/// # Arguments
/// * `conn` - Open SQLite connection or active transaction.
/// * `record_key` - Page-locked `coyote.record.v2\0` `XChaCha20-Poly1305` subkey.
/// * `id` - Logical record UUID (mapped via `canonical_record_row_id`).
///
/// # Returns
/// `Ok(Some(VaultRecord))` when present and authentic, `Ok(None)` when absent, or
/// [`VaultError::AuthenticationFailed`] if AEAD tag verification or unpadding fails.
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
    crate::failpoints::record_db_decrypt_evaluations(conn.path(), 1);
    Ok(Some(decrypt_record(record_key, id, &envelope)?))
}

/// Reads and decrypts a required `vault_items` row by primary-key `id`, returning
/// [`VaultError::ItemNotFound`] when no row exists for `id`.
///
/// # Arguments
/// * `conn` - Open SQLite connection or active transaction.
/// * `record_key` - Page-locked `coyote.record.v2\0` `XChaCha20-Poly1305` subkey.
/// * `id` - Primary-key UUID of the required `vault_items` row.
///
/// # Returns
/// Decrypted [`VaultRecord`], or [`VaultError::ItemNotFound`] if absent, or
/// [`VaultError::AuthenticationFailed`] on AEAD failure.
fn read_record_row(
    conn: &Connection,
    record_key: &LockedKey,
    id: &Uuid,
) -> Result<VaultRecord, VaultError> {
    read_record_optional(conn, record_key, id)?.ok_or(VaultError::ItemNotFound(*id))
}

/// Validates a remote/merged non-chaff `VaultRecord` against strict wire invariants (collapsing
/// validation errors to [`VaultError::AuthenticationFailed`]) before encrypting and writing it to
/// `vault_items`.
///
/// # Arguments
/// * `conn` - Active SQLite transaction connection.
/// * `keys` - Borrowed `VaultKeyRing` providing `record_key`.
/// * `id` - Target primary-key UUID.
/// * `record` - Merged or remote `VaultRecord` to validate and encrypt.
/// * `update` - `true` to execute `UPDATE ... WHERE id = ?1`; `false` to execute `INSERT`.
///
/// # Returns
/// `Ok(())` once the row is encrypted and written, or [`VaultError::AuthenticationFailed`] /
/// [`VaultError::ItemNotFound`] on validation or SQLite row-count failure.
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

/// Validates (for non-chaff records), 512-byte-pads, encrypts under a fresh 24-byte `XNonce` and
/// row-ID-bound AAD, and inserts or updates a single `vault_items` row using cached prepared statements.
///
/// # Arguments
/// * `conn` - Active SQLite transaction connection.
/// * `keys` - Borrowed `VaultKeyRing` providing `record_key`.
/// * `id` - Primary-key UUID of the `vault_items` row.
/// * `record` - `VaultRecord` (real, folder, file, tombstone, settings, or chaff) to seal.
/// * `update` - `true` to `UPDATE` an existing row; `false` to `INSERT` a new row.
///
/// # Returns
/// `Ok(())` when exactly `1` row is written, or [`VaultError::Crypto`] /
/// [`VaultError::ItemNotFound`] / [`VaultError::Storage`] on failure.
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

/// Physically deletes a single row from `vault_items` by primary-key `id` (under
/// `PRAGMA secure_delete = ON`), requiring exactly `1` row to be removed.
///
/// # Arguments
/// * `conn` - Active SQLite transaction connection.
/// * `id` - Primary-key UUID of the `vault_items` row to remove (chaff or compacted tombstone).
///
/// # Returns
/// `Ok(())` when the row is deleted, or [`VaultError::ItemNotFound`] if `id` was absent.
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

/// Samples a uniform unbiased random index in `0..len` from the OS CSPRNG using rejection sampling
/// to eliminate modulo bias.
///
/// # Arguments
/// * `len` - Exclusive upper bound of the index range (must be `>= 1`).
///
/// # Returns
/// Uniformly distributed `usize` index `< len`, or [`VaultError::AuthenticationFailed`] if
/// `len == 0`, or [`VaultError::Rng`] on OS CSPRNG failure.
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

/// Selects `count` uniform random decoy entries from `entries`, removes them from the in-memory
/// chaff vector, and deletes their rows from `vault_items`.
///
/// # Arguments
/// * `conn` - Active SQLite transaction connection.
/// * `entries` - Mutable `(Uuid, revision)` chaff tracking list from `InMemoryRuntimeIndex`.
/// * `count` - Number of random chaff rows to delete.
///
/// # Returns
/// `Ok(())` after removing `count` chaff rows, or [`VaultError::AuthenticationFailed`] if fewer
/// than `count` chaff entries exist or an indexed chaff row is missing in SQLite.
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

/// Generates and inserts `count` fresh `RecordKind::Chaff` decoy rows with random UUIDs and random
/// multi-block padded payloads at `revision = 1`, appending them to `entries`.
///
/// # Arguments
/// * `conn` - Active SQLite transaction connection.
/// * `keys` - Borrowed `VaultKeyRing` providing `record_key`.
/// * `entries` - Mutable `(Uuid, revision)` chaff tracking list to append new decoys to.
/// * `count` - Number of fresh decoy rows to insert into `vault_items`.
///
/// # Returns
/// `Ok(())` once all `count` decoy rows are inserted and tracked, or [`VaultError`] on RNG or SQLite error.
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

/// Re-encrypts `count` distinct randomly chosen existing chaff rows (within `0..eligible_len`) with
/// fresh random padded chaff payloads, incremented revisions, and fresh 24-byte `XNonce` values to
/// mask in-place item updates.
///
/// # Arguments
/// * `conn` - Active SQLite transaction connection.
/// * `keys` - Borrowed `VaultKeyRing` providing `record_key`.
/// * `entries` - Mutable slice of `(Uuid, revision)` chaff entries.
/// * `eligible_len` - Prefix length of pre-existing chaff entries eligible for in-place churn.
/// * `count` - Number of distinct existing chaff rows to re-encrypt.
///
/// # Returns
/// `Ok(())` once `count` chaff rows are re-encrypted and their tracked revisions incremented, or
/// [`VaultError::AuthenticationFailed`] if `eligible_len < count` or a chaff row is missing.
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

/// Computes the non-decreasing 64-row-quantized total `vault_items` bucket size required to hold
/// `non_chaff` real/structural rows plus at least [`MIN_CHAFF_RESERVE`] (`16`) decoys without
/// shrinking below `current_total`.
///
/// # Arguments
/// * `non_chaff` - Target count of non-chaff rows after a batch import or CRDT merge.
/// * `current_total` - Current total `vault_items` row high-water mark.
///
/// # Returns
/// Quantized total row count (a multiple of [`CHAFF_BUCKET_QUANTUM`] `>= current_total`), or
/// `Err(VaultError::Crypto)` on arithmetic overflow.
fn quantized_total(non_chaff: usize, current_total: usize) -> Result<usize, VaultError> {
    let computed = non_chaff
        .checked_add(MIN_CHAFF_RESERVE)
        .ok_or(VaultError::Crypto("item count overflow"))?
        .div_ceil(CHAFF_BUCKET_QUANTUM)
        .checked_mul(CHAFF_BUCKET_QUANTUM)
        .ok_or(VaultError::Crypto("item count overflow"))?;
    Ok(computed.max(current_total))
}

/// Rebalances `vault_items` decoy rows so `entries.len() == target` (removing excess random chaff
/// or inserting fresh decoys) and churns `2` pre-existing chaff rows in place.
///
/// # Arguments
/// * `conn` - Active SQLite transaction connection.
/// * `keys` - Borrowed `VaultKeyRing` providing `record_key`.
/// * `entries` - Mutable `(Uuid, revision)` chaff inventory from `InMemoryRuntimeIndex`.
/// * `target` - Required post-transaction chaff row count (`>= MIN_CHAFF_RESERVE`).
///
/// # Returns
/// `Ok(())` once `entries.len() == target` and `2` existing chaff rows are churned, or
/// [`VaultError`] on failure.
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

/// Checks whether `slot.factor_mask` carries the mandatory `FACTOR_KEYFILE` bit required for all
/// valid Coyote unlock slots.
///
/// # Arguments
/// * `slot` - Candidate `KeySlot` row from `vault_key_slots`.
/// * `_factors` - Presented `UnlockFactors` (all valid `UnlockFactors` carry a 512-bit `LockedKey`).
///
/// # Returns
/// `true` if `slot.factor_mask` includes `FACTOR_KEYFILE`, or `false` otherwise.
fn slot_keyfile_matches(slot: &KeySlot, _factors: &UnlockFactors<'_>) -> bool {
    slot.factor_mask & FACTOR_KEYFILE != 0
}

/// Internal error classification distinguishing pre-KDF hardware-key mismatches from Argon2id/AEAD
/// failures while iterating across candidate `vault_key_slots`.
enum SlotUnlockError {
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

/// Computes a deterministic, length-prefixed 48-byte `SHA-384` digest across all `KeySlot` rows
/// sorted lexicographically by `slot_id_text`, binding every slot column into `SlotsManifest` AAD.
///
/// # Arguments
/// * `slots` - Slice of `KeySlot` rows from `vault_key_slots`.
///
/// # Returns
/// 48-byte `[u8; 48]` `SHA-384` digest over the canonical ordered slot table.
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

/// Feeds a 64-bit little-endian byte length prefix followed by `bytes` into `hasher` to prevent
/// boundary-shifting collisions across variable-length fields.
///
/// # Arguments
/// * `hasher` - Mutable `Sha384` digest state.
/// * `bytes` - Raw field slice to length-prefix and absorb.
///
/// # Returns
/// `()` after updating `hasher`.
fn hash_field(hasher: &mut Sha384, bytes: &[u8]) {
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

/// Best-effort cleanup removing a partially initialized `.vault` database file alongside any
/// companion `-wal` and `-shm` SQLite files when vault initialization fails.
///
/// # Arguments
/// * `path` - Base `.vault` filesystem path whose main, `-wal`, and `-shm` files should be unlinked.
///
/// # Returns
/// `()` after attempting removal of all three paths.
fn cleanup_vault_files(path: &Path) {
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
fn sqlite_data_version(conn: &Connection) -> Result<i64, VaultError> {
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

/// Allocates a bounded (`1..=MAX_RECORD_CIPHERTEXT_BYTES`) `Zeroizing<Vec<u8>>` buffer filled with
/// OS CSPRNG bytes for in-place Distress header and slot overwriting.
///
/// # Arguments
/// * `length` - Exact byte length matching the existing SQLite column blob to overwrite in place.
///
/// # Returns
/// CSPRNG-filled `Zeroizing<Vec<u8>>` of `length` bytes, or [`VaultError::AuthenticationFailed`] /
/// [`VaultError::Rng`] if `length` is out of bounds or RNG fails.
fn random_header_bytes(length: usize) -> Result<Zeroizing<Vec<u8>>, VaultError> {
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
fn random_header_bytes_bounded(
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

/// Generates a fresh hybrid `X25519` + `ML-KEM-1024` identity seed, 256-bit `recovery_seed`, and
/// initial blind-sync Setup Capsule state, then delegates to `initialize_with_identity`.
///
/// # Arguments
/// * `path` - Pre-created `.vault` filesystem path.
/// * `enrollment` - Primary human unlock slot credentials and Argon2id `KdfParams`.
///
/// # Returns
/// Initialized and unlocked [`Vault`] handle, or [`VaultError`] on cryptographic or SQLite failure.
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

/// Estimates character-pool password entropy in bits (`char_count * log2(pool_size)`) for Lookout
/// weak-password detection without retaining any copy of `password`.
///
/// # Arguments
/// * `password` - Candidate password slice to evaluate.
///
/// # Returns
/// Estimated `f64` Shannon character-class entropy in bits (`0.0` for an empty password).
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

/// Converts a Unix epoch timestamp in seconds into its UTC proleptic Gregorian `(year, month)` pair
/// for payment-card expiration comparisons.
///
/// # Arguments
/// * `now_unix` - Unix timestamp in seconds since `1970-01-01T00:00:00Z`.
///
/// # Returns
/// Tuple `(year, month)` with `month` in `1..=12`, or `Err(VaultError::Crypto)` on integer overflow.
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

/// Reads the current system wall clock in whole seconds since the Unix epoch.
///
/// # Arguments
/// * None.
///
/// # Returns
/// Current `i64` Unix epoch timestamp in seconds, or `Err(VaultError::Crypto)` if the system clock
/// precedes `UNIX_EPOCH` or overflows `i64`.
fn current_unix_time() -> Result<i64, VaultError> {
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
fn current_wall_ms() -> Result<u64, VaultError> {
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
fn generate_uuid() -> Result<Uuid, VaultError> {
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

/// Updates an existing `vault_key_slots` row in place by `slot.slot_id_text` during Master Password
/// and KDF credential rotation.
///
/// # Arguments
/// * `transaction` - Active `BEGIN IMMEDIATE` SQLite transaction.
/// * `slot` - Re-keyed `KeySlot` preserving `slot_id` and mandatory Device Key binding.
///
/// # Returns
/// `Ok(())` when `1` row is updated, or [`VaultError::SlotNotFound`] if `slot_id` was missing.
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

/// Checks pre-AEAD ciphertext framing for `BlocksManifest`: non-empty 512-byte padded payload plus
/// 16-byte AES-256-GCM tag, bounded by `MAX_RECORD_CIPHERTEXT_BYTES`.
///
/// # Arguments
/// * `ciphertext` - Raw `wrapped_blocks_manifest` blob read from `vault_header`.
///
/// # Returns
/// `true` if `ciphertext` has valid 512-byte block padding + 16-byte tag within bounds, or `false` otherwise.
fn valid_manifest_ciphertext(ciphertext: &[u8]) -> bool {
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
fn valid_slots_manifest_ciphertext(ciphertext: &[u8]) -> bool {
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
fn read_header(conn: &Connection) -> Result<Header, VaultError> {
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
struct HeaderManifestStamps {
    cipher_suite: u8,
    dek_commitment: [u8; 32],
    wrapped_identity: DerivedAeadEnvelope,
    slots_manifest_salt: [u8; 32],
    slots_manifest_nonce: [u8; 12],
    blocks_manifest_salt: [u8; 32],
    blocks_manifest_nonce: [u8; 12],
}

impl HeaderManifestStamps {
    /// Computes the 48-byte `SHA-384` `identity_commitment` from inline `vault_header` columns.
    ///
    /// # Arguments
    /// * `self` - Validated [`HeaderManifestStamps`] projection.
    ///
    /// # Returns
    /// 48-byte `[u8; 48]` `SHA-384` identity commitment digest.
    fn identity_commitment(&self) -> [u8; 48] {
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
    fn into_stamp_only_header(self) -> Header {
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
fn read_header_manifest_stamps(conn: &Connection) -> Result<HeaderManifestStamps, VaultError> {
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
fn read_verified_header_manifest_stamps(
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

/// Deletes a single `vault_blocks` row by `block_id` under `PRAGMA secure_delete = ON`, requiring
/// exactly `1` row to be removed.
///
/// # Arguments
/// * `conn` - Active SQLite transaction connection.
/// * `id` - Primary-key `block_id` UUID to delete.
///
/// # Returns
/// `Ok(())` when `1` block row is deleted, or `Err(VaultError::AuthenticationFailed)` if `id` was absent.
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

/// Batch size (`256` rows = `16 MiB` bounded RAM) streamed when computing parallel `vault_blocks` `BLAKE3` row tags.
const BLOCKS_HASH_BATCH_ROWS: usize = 256;

/// Sorted map of `vault_blocks` UUIDs to their 32-byte `BLAKE3` per-row commitments.
type BlockRowTagMap = std::collections::BTreeMap<Uuid, [u8; 32]>;
/// Verified `BlocksManifest`, decoded chaff UUID list, and per-row `BLAKE3` tag map.
type VerifiedBlocksManifestWithTags = (BlocksManifest, Vec<Uuid>, BlockRowTagMap);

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
fn stream_blocks_row_tags(conn: &Connection) -> Result<([u8; 48], BlockRowTagMap), VaultError> {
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
fn verify_blocks_manifest_with_tags(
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
struct CommittedBlocksCache {
    blocks_manifest_salt: [u8; 32],
    blocks_manifest_nonce: [u8; 12],
    chaff_ids: Vec<Uuid>,
    row_tags: std::collections::BTreeMap<Uuid, [u8; 32]>,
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
struct StagedBlockPool {
    identity_commitment: [u8; 48],
    blocks_manifest_salt: [u8; 32],
    blocks_manifest_nonce: [u8; 12],
    chaff_ids: Vec<Uuid>,
    previous_block_total: usize,
    row_tags: std::collections::BTreeMap<Uuid, [u8; 32]>,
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
    fn load(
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
    fn insert_block(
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
    fn update_block(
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
    fn delete_block(&mut self, conn: &Connection, id: &Uuid) -> Result<(), VaultError> {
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
    fn insert_fresh_chaff_blocks(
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
    fn churn_one_chaff_and_seal_with_check(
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
    fn seal_manifest(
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
    fn rebalance_and_seal(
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
    fn into_unchanged_cache(mut self) -> CommittedBlocksCache {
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

/// Validates pre-AEAD framing on an incoming `SharedFolderSyncBundle` ciphertext (`4,096`-byte
/// padded payload + `16`-byte Poly1305 tag, non-empty, `<= MAX_SYNC_BUNDLE_CIPHERTEXT_BYTES`).
///
/// # Arguments
/// * `ciphertext` - Raw `encrypted_items.ciphertext` slice from a `SharedFolderSyncBundle`.
///
/// # Returns
/// `Ok(())` when framing bounds hold, or `Err(VaultError::AuthenticationFailed)` otherwise.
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
fn folder_grant_aad(folder_id: Uuid, key_epoch: u64, object_bytes: u32) -> Vec<u8> {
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
fn validate_wire_record(id: &Uuid, record: &VaultRecord) -> Result<(), VaultError> {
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
fn materialize_synced_file(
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
enum MergeOutcome {
    Inserted,
    Merged,
    Unchanged,
}

/// Result of merging a single incoming record via `merge_record_row_indexed`.
struct MergeStepOutput {
    outcome: MergeOutcome,
    blocks_mutated: bool,
    previous_kind: Option<RecordKind>,
    final_record: VaultRecord,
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
fn merge_record_row_indexed(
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

/// Rejects `SharedFolderSyncBundle` recipient grant lists containing duplicate `(ephemeral_x25519_pk,
/// payload.nonce)` envelopes so grant-count parity cannot be padded with replayed ciphertexts.
///
/// # Arguments
/// * `grants` - Slice of hybrid-sealed `SealedShareEnvelope` grants attached to a shared-folder bundle.
///
/// # Returns
/// `Ok(())` when all grant envelopes are pairwise distinct, or `Err(VaultError::AuthenticationFailed)` on duplicates.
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
fn validate_incoming_parent_relations_targeted(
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
fn reconcile_post_merge_attachments_targeted(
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
            emergency_policy: None,
            guardian_pass: None,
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
                emergency_policy: None,
                guardian_pass: None,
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

    #[test]
    fn spliced_block_pool_partition_fails_closed_in_streaming_and_materialized_summaries_and_list_files()
    -> Result<(), VaultError> {
        use crate::failpoints::{
            install_db_block_read_counter, install_db_header_blob_read_counter,
        };

        let directory = tempfile::TempDir::new().map_err(VaultError::Io)?;

        // 1. Attack A: Splice an authentic `blocks_manifest` + `vault_blocks` snapshot containing
        // an unreferenced non-chaff block into a 0-file vault (`total = 16`, `chaff = 15`, `live = 0`).
        let orphan_path = directory.path().join("orphan_block_splice.vault");
        let key_a = LockedKey::generate()?;
        let pw_a = SecretString::from("orphan-block-splice-password");
        let mut vault_a = Vault::init_with_enrollment(
            &orphan_path,
            NewSlotEnrollment {
                label: "primary".into(),
                master_password: &pw_a,
                keyfile_factor: &key_a,
                yubikey: None,
                kdf_params: KdfParams::new_for_testing()?,
            },
        )?;
        let item_a = vault_a.add_item(&VaultRecord {
            kind: RecordKind::Real,
            revision: 1,
            title: "Splice Guard Item".into(),
            username: "guard@example.com".into(),
            password: "super-secret-password".into(),
            item_type: ItemType::Login,
            totp: None,
            details: None,
            custom_fields: Vec::new(),
            password_history: Vec::new(),
            history_cleared_hlc: HlcTimestamp::default(),
            url: Some("https://guard.example.com".into()),
            notes: None,
            updated_at_unix: 1_700_000_000,
            folder_id: None,
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            trashed_at_unix: None,
            hlc: HlcTimestamp::default(),
            clocks: None,
            shared_folder: None,
            file: None,
            integration_settings: None,
            emergency_policy: None,
            guardian_pass: None,
        })?;
        let file_a = vault_a.add_file(NewFileInput {
            filename: "spliced.bin".into(),
            mime_type: "application/octet-stream".into(),
            bytes: b"authenticated-attachment-bytes",
            notes: None,
            folder_id: None,
            parent_id: Some(item_a),
            updated_at_unix: 1_700_000_010,
        })?;

        // Verify warm `visit_summaries_streaming`, `list_summaries`, `list_files`, and
        // `list_files_filtered` perform 0 `vault_blocks` reads and 0 header overflow-BLOB reads.
        {
            let block_reads = install_db_block_read_counter(orphan_path.clone());
            let header_blob_reads = install_db_header_blob_read_counter(orphan_path.clone());
            let mut visited = 0usize;
            vault_a.visit_summaries_streaming(|_| {
                visited = visited.saturating_add(1);
                Ok(())
            })?;
            assert_eq!(visited, 1);
            assert_eq!(vault_a.list_summaries()?.len(), 1);
            assert_eq!(vault_a.list_files()?.len(), 1);
            assert_eq!(vault_a.list_files_filtered(None, Some(item_a))?.len(), 1);
            assert_eq!(block_reads.reads(), 0);
            assert_eq!(header_blob_reads.reads(), 0);
        }

        // Snapshot `(blocks_manifest_salt, blocks_manifest_nonce, wrapped_blocks_manifest)` and
        // all `vault_blocks` rows while `file_a` is live (`1` file block + `15` chaff blocks).
        drop(vault_a);
        let (snap_salt, snap_nonce, snap_wrapped, snap_blocks) = {
            let raw = Connection::open(&orphan_path)?;
            let header_cols = raw.query_row(
                "SELECT blocks_manifest_salt, blocks_manifest_nonce, wrapped_blocks_manifest
                 FROM vault_header WHERE id = 1",
                [],
                |row| {
                    Ok((
                        row.get::<_, Vec<u8>>(0)?,
                        row.get::<_, Vec<u8>>(1)?,
                        row.get::<_, Vec<u8>>(2)?,
                    ))
                },
            )?;
            let mut stmt = raw.prepare(
                "SELECT block_id, nonce, ciphertext FROM vault_blocks ORDER BY block_id",
            )?;
            let mut rows = stmt.query([])?;
            let mut blocks = Vec::new();
            while let Some(r) = rows.next()? {
                blocks.push((
                    r.get::<_, String>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                ));
            }
            (header_cols.0, header_cols.1, header_cols.2, blocks)
        };

        // Permanently delete `file_a` so `SlotsManifest` legitimately has 0 files, then splice back
        // the 1-file `BlocksManifest` + `vault_blocks` snapshot.
        let mut vault_a = Vault::open_with_factors(
            &orphan_path,
            UnlockFactors {
                master_password: &pw_a,
                keyfile_factor: &key_a,
                hardware_provider: None,
                target_slot_id: None,
            },
        )?;
        let _ = vault_a.trash_file(&file_a)?;
        let _ = vault_a.empty_trash()?;
        assert!(vault_a.list_files()?.is_empty());
        drop(vault_a);

        {
            let mut raw = Connection::open(&orphan_path)?;
            let tx = raw.transaction()?;
            tx.execute("DELETE FROM vault_blocks", [])?;
            for (bid, nonce, ct) in &snap_blocks {
                tx.execute(
                    "INSERT INTO vault_blocks (block_id, nonce, ciphertext) VALUES (?1, ?2, ?3)",
                    params![bid, nonce, ct],
                )?;
            }
            tx.execute(
                "UPDATE vault_header
                 SET blocks_manifest_salt = ?1, blocks_manifest_nonce = ?2, wrapped_blocks_manifest = ?3
                 WHERE id = 1",
                params![snap_salt, snap_nonce, snap_wrapped],
            )?;
            tx.commit()?;
        }

        let reopened_orphan = Vault::open_with_factors(
            &orphan_path,
            UnlockFactors {
                master_password: &pw_a,
                keyfile_factor: &key_a,
                hardware_provider: None,
                target_slot_id: None,
            },
        )?;
        assert!(matches!(
            reopened_orphan.visit_summaries_streaming(|_| Ok(())),
            Err(VaultError::AuthenticationFailed)
        ));
        assert!(matches!(
            reopened_orphan.list_summaries(),
            Err(VaultError::AuthenticationFailed)
        ));
        assert!(matches!(
            reopened_orphan.list_files(),
            Err(VaultError::AuthenticationFailed)
        ));
        assert!(matches!(
            reopened_orphan.list_files_filtered(None, Some(item_a)),
            Err(VaultError::AuthenticationFailed)
        ));
        drop(reopened_orphan);

        // 2. Attack B: Live `RecordKind::File` references a block ID that is simultaneously listed
        // inside `BlocksManifest.chaff_ids`.
        let overlap_path = directory.path().join("chaff_overlap_splice.vault");
        let key_b = LockedKey::generate()?;
        let pw_b = SecretString::from("chaff-overlap-splice-password");
        let mut vault_b = Vault::init_with_enrollment(
            &overlap_path,
            NewSlotEnrollment {
                label: "primary".into(),
                master_password: &pw_b,
                keyfile_factor: &key_b,
                yubikey: None,
                kdf_params: KdfParams::new_for_testing()?,
            },
        )?;
        let item_b = vault_b.add_item(&VaultRecord {
            kind: RecordKind::Real,
            revision: 1,
            title: "Overlap Guard Item".into(),
            username: "overlap@example.com".into(),
            password: "another-secret-password".into(),
            item_type: ItemType::Login,
            totp: None,
            details: None,
            custom_fields: Vec::new(),
            password_history: Vec::new(),
            history_cleared_hlc: HlcTimestamp::default(),
            url: Some("https://overlap.example.com".into()),
            notes: None,
            updated_at_unix: 1_700_000_100,
            folder_id: None,
            favorite: false,
            personal_folder_id: None,
            tags: Vec::new(),
            trashed_at_unix: None,
            hlc: HlcTimestamp::default(),
            clocks: None,
            shared_folder: None,
            file: None,
            integration_settings: None,
            emergency_policy: None,
            guardian_pass: None,
        })?;
        let _ = vault_b.add_file(NewFileInput {
            filename: "overlap.bin".into(),
            mime_type: "application/octet-stream".into(),
            bytes: b"live-file-chunk-marked-chaff",
            notes: None,
            folder_id: None,
            parent_id: Some(item_b),
            updated_at_unix: 1_700_000_110,
        })?;

        // Seal a forged-partition `BlocksManifest` under `vault_b.dek` marking ALL 16 blocks
        // (including the file's live data block) as `chaff_ids`.
        {
            let header = read_header(&vault_b.conn)?;
            let (table_hash, row_tags) = stream_blocks_row_tags(&vault_b.conn)?;
            let all_ids_as_chaff: Vec<Uuid> = row_tags.keys().copied().collect();
            let forged_manifest = wrap_blocks_manifest(
                &vault_b.dek,
                &BlocksManifest {
                    version: FORMAT_VERSION,
                    total_blocks: u32::try_from(row_tags.len())
                        .map_err(|_| VaultError::AuthenticationFailed)?,
                    chaff_ids_base64: encode_block_ids(&all_ids_as_chaff),
                },
                &header.identity_commitment(),
                &table_hash,
            )?;
            vault_b.conn.execute(
                "UPDATE vault_header
                 SET blocks_manifest_salt = ?1, blocks_manifest_nonce = ?2, wrapped_blocks_manifest = ?3
                 WHERE id = 1",
                params![
                    forged_manifest.salt.as_slice(),
                    forged_manifest.nonce.as_slice(),
                    forged_manifest.ciphertext
                ],
            )?;
        }
        drop(vault_b);

        let reopened_overlap = Vault::open_with_factors(
            &overlap_path,
            UnlockFactors {
                master_password: &pw_b,
                keyfile_factor: &key_b,
                hardware_provider: None,
                target_slot_id: None,
            },
        )?;
        assert!(matches!(
            reopened_overlap.visit_summaries_streaming(|_| Ok(())),
            Err(VaultError::AuthenticationFailed)
        ));
        assert!(matches!(
            reopened_overlap.list_summaries(),
            Err(VaultError::AuthenticationFailed)
        ));
        assert!(matches!(
            reopened_overlap.list_files(),
            Err(VaultError::AuthenticationFailed)
        ));
        assert!(matches!(
            reopened_overlap.list_files_filtered(None, Some(item_b)),
            Err(VaultError::AuthenticationFailed)
        ));
        Ok(())
    }

    #[test]
    fn configure_emergency_recovery_rotates_locator_on_threshold_or_cooldown_change()
    -> Result<(), VaultError> {
        let directory = tempfile::tempdir()?;
        let owner_path = directory.path().join("emg_rotate.vault");
        let owner_key = LockedKey::generate()?;
        let owner_pw = SecretString::from("emg-rotate-owner-password");
        let mut owner = Vault::init_with_enrollment(
            &owner_path,
            NewSlotEnrollment {
                label: "primary".into(),
                master_password: &owner_pw,
                keyfile_factor: &owner_key,
                yubikey: None,
                kdf_params: KdfParams::new_for_testing()?,
            },
        )?;

        let make_contact_bundle = |idx: usize| -> Result<RecipientKeyBundle, VaultError> {
            let c_path = directory.path().join(format!("guardian_{idx}.vault"));
            let c_key = LockedKey::generate()?;
            let c_pw = SecretString::from("guardian-test-password");
            let c_vault = Vault::init_with_enrollment(
                &c_path,
                NewSlotEnrollment {
                    label: "guardian".into(),
                    master_password: &c_pw,
                    keyfile_factor: &c_key,
                    yubikey: None,
                    kdf_params: KdfParams::new_for_testing()?,
                },
            )?;
            Ok(RecipientKeyBundle::from_public_key(c_vault.public_key()))
        };

        let g1 = make_contact_bundle(1)?;
        let g2 = make_contact_bundle(2)?;
        let g3 = make_contact_bundle(3)?;
        let guardians = || {
            vec![
                GuardianEnrollmentInput {
                    label: "G1".into(),
                    public_key_bundle: g1.clone(),
                },
                GuardianEnrollmentInput {
                    label: "G2".into(),
                    public_key_bundle: g2.clone(),
                },
                GuardianEnrollmentInput {
                    label: "G3".into(),
                    public_key_bundle: g3.clone(),
                },
            ]
        };

        let cfg_1 = owner.configure_emergency_recovery(
            UnlockFactors {
                master_password: &owner_pw,
                keyfile_factor: &owner_key,
                hardware_provider: None,
                target_slot_id: None,
            },
            EmergencyPolicySpec {
                owner_display_name: "Owner v1".into(),
                threshold: 1,
                cooldown_hours: 0,
                verification_question: Some("First lake?".into()),
                guardians: guardians(),
            },
            1_700_000_100,
        )?;

        // Metadata-only edit (same roster, same threshold, same cooldown) preserves relationship & locator.
        let cfg_2 = owner.configure_emergency_recovery(
            UnlockFactors {
                master_password: &owner_pw,
                keyfile_factor: &owner_key,
                hardware_provider: None,
                target_slot_id: None,
            },
            EmergencyPolicySpec {
                owner_display_name: "Owner v2".into(),
                threshold: 1,
                cooldown_hours: 0,
                verification_question: Some("Second lake?".into()),
                guardians: guardians(),
            },
            1_700_000_200,
        )?;
        assert_eq!(cfg_2.policy.policy_epoch, 2);
        assert_eq!(cfg_2.policy.relationship_id, cfg_1.policy.relationship_id);
        assert_eq!(
            cfg_2.policy.locator_key.as_slice(),
            cfg_1.policy.locator_key.as_slice()
        );

        // Quorum edit (`1-of-3` -> `2-of-3`) MUST rotate `(relationship_id, locator_key)`.
        let cfg_3 = owner.configure_emergency_recovery(
            UnlockFactors {
                master_password: &owner_pw,
                keyfile_factor: &owner_key,
                hardware_provider: None,
                target_slot_id: None,
            },
            EmergencyPolicySpec {
                owner_display_name: "Owner v2".into(),
                threshold: 2,
                cooldown_hours: 0,
                verification_question: Some("Second lake?".into()),
                guardians: guardians(),
            },
            1_700_000_300,
        )?;
        assert_eq!(cfg_3.policy.policy_epoch, 3);
        assert_ne!(cfg_3.policy.relationship_id, cfg_2.policy.relationship_id);
        assert_ne!(
            cfg_3.policy.locator_key.as_slice(),
            cfg_2.policy.locator_key.as_slice()
        );

        // Waiting-period edit (`0h` -> `48h`) MUST rotate `(relationship_id, locator_key)`.
        let cfg_4 = owner.configure_emergency_recovery(
            UnlockFactors {
                master_password: &owner_pw,
                keyfile_factor: &owner_key,
                hardware_provider: None,
                target_slot_id: None,
            },
            EmergencyPolicySpec {
                owner_display_name: "Owner v2".into(),
                threshold: 2,
                cooldown_hours: 48,
                verification_question: Some("Second lake?".into()),
                guardians: guardians(),
            },
            1_700_000_400,
        )?;
        assert_eq!(cfg_4.policy.policy_epoch, 4);
        assert_ne!(cfg_4.policy.relationship_id, cfg_3.policy.relationship_id);
        assert_ne!(
            cfg_4.policy.locator_key.as_slice(),
            cfg_3.policy.locator_key.as_slice()
        );
        Ok(())
    }

    #[test]
    fn preauth_all_slot_dek_stamps_and_cutover_tombstone_epoch_hygiene() -> Result<(), VaultError> {
        let directory = tempfile::tempdir()?;
        let vault_path = directory.path().join("all_stamps.vault");
        let key_1 = LockedKey::generate()?;
        let key_2 = LockedKey::generate()?;
        let pw = SecretString::from("all-stamps-test-password");
        let mut vault = Vault::init_with_enrollment(
            &vault_path,
            NewSlotEnrollment {
                label: "slot-1".into(),
                master_password: &pw,
                keyfile_factor: &key_1,
                yubikey: None,
                kdf_params: KdfParams::new_for_testing()?,
            },
        )?;
        let slot_1 = vault.unlocked_via_slot_id;
        let slot_2 = vault.add_slot(
            UnlockFactors {
                master_password: &pw,
                keyfile_factor: &key_1,
                hardware_provider: None,
                target_slot_id: None,
            },
            NewSlotEnrollment {
                label: "slot-2".into(),
                master_password: &pw,
                keyfile_factor: &key_2,
                yubikey: None,
                kdf_params: KdfParams::new_for_testing()?,
            },
        )?;

        // Cutover fast check on empty vault and vault with materialized local attachment must NOT bump `items_mutation_epoch`.
        let epoch_empty = vault.items_mutation_epoch();
        assert_eq!(
            vault.tombstone_unmaterialized_pending_files_for_cutover()?,
            0
        );
        assert_eq!(vault.items_mutation_epoch(), epoch_empty);

        let _file_id = vault.add_file(NewFileInput {
            filename: "materialized.txt".into(),
            mime_type: "text/plain".into(),
            bytes: b"local-bytes",
            notes: None,
            folder_id: None,
            parent_id: None,
            updated_at_unix: 1_700_000_500,
        })?;
        let epoch_materialized = vault.items_mutation_epoch();
        assert_eq!(
            vault.tombstone_unmaterialized_pending_files_for_cutover()?,
            0
        );
        assert_eq!(vault.items_mutation_epoch(), epoch_materialized);
        drop(vault);

        let (commitment, all_stamps) = Vault::inspect_preauth_all_slot_dek_stamps(&vault_path)?;
        assert_eq!(
            commitment,
            Vault::inspect_preauth_identity_commitment(&vault_path)?
        );
        assert_eq!(all_stamps.len(), 2);
        let mut expected_ids = vec![slot_1, slot_2];
        expected_ids.sort();
        assert_eq!(
            all_stamps.iter().map(|(id, _)| *id).collect::<Vec<_>>(),
            expected_ids
        );

        // Stage-1 Distress shred rotates `dek_salt` and `dek_nonce` on ALL slots while preserving `identity_commitment` and `kdf_salt`.
        Vault::shred_slot_keys_and_manifests_at_path(&vault_path)?;
        let (post_shred_commitment, post_shred_stamps) =
            Vault::inspect_preauth_all_slot_dek_stamps(&vault_path)?;
        assert_eq!(post_shred_commitment, commitment);
        assert_eq!(post_shred_stamps.len(), 2);
        for ((id_before, stamp_before), (id_after, stamp_after)) in
            all_stamps.iter().zip(post_shred_stamps.iter())
        {
            assert_eq!(id_before, id_after);
            assert_eq!(stamp_before.0, stamp_after.0);
            assert_ne!(stamp_before.1, stamp_after.1);
            assert_ne!(stamp_before.2, stamp_after.2);
        }

        // `> MAX_UNLOCK_SLOTS` (`17`) rows and `0` rows MUST fail closed with `VaultError::AuthenticationFailed`.
        {
            let raw = Connection::open(&vault_path)?;
            let sample_row: (i64, Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) = raw.query_row(
                "SELECT factor_mask, kdf_params, dek_salt, dek_nonce, wrapped_dek
                 FROM vault_key_slots LIMIT 1",
                [],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )?;
            for idx in 0..16u128 {
                let extra_id = Uuid::from_u128(0x9000_0000_0000_0000_0000_0000_0000_0000 + idx);
                raw.execute(
                    "INSERT INTO vault_key_slots
                     (slot_id, factor_mask, kdf_params, yubikey_challenge, yubikey_config, dek_salt, dek_nonce, wrapped_dek)
                     VALUES (?1, ?2, ?3, NULL, NULL, ?4, ?5, ?6)",
                    params![
                        extra_id.to_string(),
                        sample_row.0,
                        sample_row.1,
                        sample_row.2,
                        sample_row.3,
                        sample_row.4,
                    ],
                )?;
            }
        }
        assert!(matches!(
            Vault::inspect_preauth_all_slot_dek_stamps(&vault_path),
            Err(VaultError::AuthenticationFailed)
        ));
        {
            let raw = Connection::open(&vault_path)?;
            raw.execute("DELETE FROM vault_key_slots", [])?;
        }
        assert!(matches!(
            Vault::inspect_preauth_all_slot_dek_stamps(&vault_path),
            Err(VaultError::AuthenticationFailed)
        ));
        Ok(())
    }
}
