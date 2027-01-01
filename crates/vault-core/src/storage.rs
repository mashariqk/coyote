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

mod emergency_store;
mod files_store;
mod folders;
mod records;
mod records_scan;
mod runtime_index;
mod slots;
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
    /// Whether the item enforces Step-Up authentication before viewing, autofilling, or mutating.
    pub require_step_up: bool,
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
    /// Base64-encoded OpenSSH binary public-key blob for `0`-decrypt `ssh-agent` identity listing.
    pub ssh_public_key_blob_base64: Option<String>,
    /// OpenSSH `SHA256:<base64>` fingerprint projected for `0`-decrypt `ssh-agent` display.
    pub ssh_fingerprint: Option<String>,
    /// Whether this SSH key item opts into serving signatures over the built-in `ssh-agent`.
    pub ssh_agent_enabled: bool,
    /// Whether this Login item carries a synced WebAuthn passkey credential.
    pub has_passkey: bool,
    /// Canonical Relying Party ID projected from `record.passkey` for `0`-decrypt matching.
    pub passkey_rp_id: Option<String>,
    /// Base64URL credential ID projected from `record.passkey` for `0`-decrypt matching.
    pub passkey_credential_id_b64url: Option<String>,
    /// Account username projected from `record.passkey` for non-secret picker labels.
    pub passkey_user_name: Option<String>,
    /// Base64URL WebAuthn `user.id` handle projected from `record.passkey` for `0`-decrypt identity sync.
    pub passkey_user_handle_b64url: Option<String>,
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
    pub(super) cipher_suite: u8,
    pub(super) dek_commitment: [u8; 32],
    pub(super) wrapped_identity: DerivedAeadEnvelope,
    pub(super) slots_manifest: DerivedAeadEnvelope,
    pub(super) blocks_manifest: DerivedAeadEnvelope,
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
    pub(super) slot_id_text: String,
    pub(super) slot_id: Uuid,
    pub(super) factor_mask: u8,
    pub(super) params: KdfParams,
    pub(super) kdf_params_blob: Vec<u8>,
    pub(super) yubikey_challenge: Option<[u8; 32]>,
    pub(super) yubikey_config_blob: Option<Vec<u8>>,
    pub(super) yubikey_config: Option<YubiKeyConfig>,
    pub(super) wrapped_dek: DerivedAeadEnvelope,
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
    pub(super) recovery_seed: LockedKey,
    pub(super) staged_sync_state: crate::sync::CloudSyncState,
    pub(super) staged_emergency_policy_record: Option<VaultRecord>,
    pub(super) expected_emergency_policy_stamp: Option<(u64, HlcTimestamp, u64)>,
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

use self::files_store::*;
use self::folders::*;
use self::records_scan::*;
pub use self::runtime_index::PreAuthAllSlotDekStamps;
pub use self::runtime_index::PreAuthSlotDekStamp;
pub use self::runtime_index::validate_runtime_index_roundtrip;
use self::runtime_index::*;
pub use self::slots::validate_folder_name;
pub use self::slots::validate_personal_folder_name;
pub use self::slots::validate_slot_label;
use self::slots::*;

/// Authenticated handle to an unlocked local `.vault` SQLite cache holding page-locked `DEK`,
/// `BLAKE3` `SessionSubkeys`, hybrid `X25519` + `ML-KEM-1024` identity keys, `O(1)` runtime index,
/// and scoped HLC clocks.
pub struct Vault {
    pub(super) db_path: PathBuf,
    pub(super) conn: Connection,
    pub(super) dek: LockedKey,
    pub(super) subkeys: SessionSubkeys,
    pub(super) hybrid_seed: LockedHybridSeed,
    pub(super) public_key: HybridPublicKey,
    pub(super) identity_commitment: [u8; 48],
    pub(super) unlocked_via_slot_id: Uuid,
    pub(super) unlocked_slot_requires_keyfile: bool,
    pub(in crate::storage) runtime_index: RefCell<InMemoryRuntimeIndex>,
    pub(in crate::storage) manifest_cache: RefCell<Option<CachedManifestState>>,
    pub(in crate::storage) blocks_cache: RefCell<Option<CachedBlocksState>>,
    pub(super) index_data_version: Cell<Option<i64>>,
    pub(super) items_verified_version: Cell<Option<i64>>,
    pub(super) blocks_verified_version: Cell<Option<i64>>,
    pub(super) clock: RefCell<HlcClock>,
    pub(super) folder_clocks: RefCell<std::collections::BTreeMap<Uuid, HlcClock>>,
    pub(super) last_maintenance_warning: RefCell<Option<String>>,
    pub(super) defer_wal_checkpoint: Cell<bool>,
    pub(super) wal_checkpoint_pending: Cell<bool>,
    pub(super) deferred_wal_commits: Cell<usize>,
    pub(super) items_mutation_epoch: Cell<u64>,
    pub(super) breach_cache_mutation_epoch: Cell<u64>,
    pub(super) shared_folder_required_upgrade_bytes: Cell<Option<(i64, Option<u32>)>>,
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
    pub(super) fn wal_exceeds_byte_budget(&self) -> bool {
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
            require_step_up: false,
            hlc: HlcTimestamp::default(),
            clocks: None,
            shared_folder: None,
            file: None,
            integration_settings: None,
            emergency_policy: None,
            guardian_pass: None,
            passkey: None,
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
                require_step_up: false,
                hlc: HlcTimestamp::default(),
                clocks: None,
                shared_folder: None,
                file: None,
                integration_settings: None,
                emergency_policy: None,
                guardian_pass: None,
                passkey: None,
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
            require_step_up: false,
            hlc: HlcTimestamp::default(),
            clocks: None,
            shared_folder: None,
            file: None,
            integration_settings: None,
            emergency_policy: None,
            guardian_pass: None,
            passkey: None,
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
            require_step_up: false,
            hlc: HlcTimestamp::default(),
            clocks: None,
            shared_folder: None,
            file: None,
            integration_settings: None,
            emergency_policy: None,
            guardian_pass: None,
            passkey: None,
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
