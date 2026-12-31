// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! `#![forbid(unsafe_code)]` handle-based `UniFFI` mobile controller ([`CoyoteMobileVault`])
//! orchestrating `coyote-vault-core` and `coyote-vault-integrations` for iOS and Android.
//!
//! Security & `100k`-scale invariants:
//! - Holds decrypted `Vault` and lazy `ZeroizeOnDrop` `MobileSummaryIndex` projections strictly
//!   in Rust memory while unlocked; `lock()` bumps `session_epoch`, flushes deferred WAL commits,
//!   and immediately drops and zeroizes all vault keys and summaries without blocking on cloud/SAF I/O.
//! - Enforces the cross-process `10-in-10s` Anti-Harvesting Velocity Guard across every secret-bearing
//!   mobile operation (`get_item_detail`, `get_login_detail`, `get_item_secret`, `generate_totp`,
//!   `autofill_fill_credential`, `get_file_bytes`), sealing `<state_dir>/velocity-window.bin` across
//!   per-fill extension locks, recording encrypted [`HarvestIncident`] forensics in `SlotsManifest`,
//!   persisting `<state_dir>/harvest-lock.flag` (`0600`), and cold-locking before releasing target `#10`.
//! - Screens password submissions pre-slot via [`verify_mobile_distress_candidate`], quiescing all
//!   in-memory SQLite WAL handles (`guard.unlocked = None`) **before** [`execute_verified_mobile_distress`]
//!   neutralizes local credentials and SQLite headers while returning opaque [`MobileVaultError::AuthenticationFailed`].

#![forbid(unsafe_code)]

use std::{
    cmp::Ordering,
    collections::{HashMap, VecDeque},
    fs,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering as AtomicOrdering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use coyote_vault_core::{
    VaultError,
    autofill::{
        AutofillMatchRank, ParsedAutofillOrigin, PassphraseGeneratorSpec, PasswordGeneratorSpec,
        generate_eff_passphrase, generate_random_password, match_stored_url_against_origin,
        record_matches_autofill_origin,
    },
    crypto::{DerivedAeadEnvelope, KdfParams, aead_open_with_subkey, aead_seal_with_subkey},
    emergency::{
        EmergencyCapsuleBody, EmergencyCapsuleParams, EmergencyLocatorReply,
        EmergencyRecoveryRequest, EmergencyShareChallenge, EmergencyShareReply,
        GUARDIAN_CLOCK_ROLLBACK_TOLERANCE_SECS, PendingGuardianClaim, compute_emergency_request_id,
        shamir_combine_key, unseal_emergency_bootstrap,
    },
    envelope::{
        ApiCredentialDetails, CardDetails, CustomField, CustomFieldKind, IdentityDetails,
        ItemDetails, ItemType, ProviderMode, RecordKind, SshKeyDetails, VaultRecord,
    },
    files::{DEFAULT_MIME_TYPE, FileSummary, MAX_FILE_BYTES, NewFileInput},
    keyfile::{derive_keyfile_slices_factor, generate_keyfile_bytes},
    lookout::{
        CompromisedItemRef, HarvestIncident, HarvestTriggerReason, LookoutIssue, SecretAccessKind,
    },
    memory::{LockedHybridSeed, LockedKey},
    pqc::{HybridPublicKey, RecipientKeyBundle, derive_public_key_from_seed},
    recovery_qr::{open_recovery_qr, seal_recovery_seed},
    sharing::FolderInviteEnvelope,
    ssh::generate_openssh_keypair,
    storage::{
        BootstrapOptions, EmergencyPolicySpec, GuardianEnrollmentInput, ItemSummary,
        NewSlotEnrollment, UnlockFactors, Vault,
    },
    sync::{
        BootstrapKdfProfile, HlcTimestamp, SYNC_OBJECT_BYTES_V1, blind_channel_id_hex,
        derive_sync_root_key, hex_lower,
    },
    totp::TotpConfig,
};
use coyote_vault_integrations::{ProviderRegistry, RandomAliasKind};
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    keystore::{
        MAX_MOBILE_PASSWORD_BYTES, MOBILE_EMERGENCY_CEREMONY_KEY_SERVICE, MOBILE_SLOT_KEY_SERVICE,
        PRIMARY_DEVICE_KEY_ACCOUNT, PRIMARY_EMERGENCY_CEREMONY_ACCOUNT, PersistedVelocityEntry,
        clear_harvest_lock_flag, clear_mobile_distress_pin, create_and_seal_device_key,
        create_private_dir, enroll_mobile_distress_pin, enrolled_biometric_slot_ids,
        execute_verified_mobile_distress, has_enrolled_biometric_slot, has_enrolled_distress_pin,
        has_harvest_lock_flag, is_local_vault_shredded_or_unopenable, load_biometric_split_halves,
        load_device_key_factor, load_velocity_window, persist_biometric_split_halves,
        persist_harvest_lock_flag, save_velocity_window, seal_authenticated_slot_stamp,
        seal_device_key_material, verify_mobile_distress_candidate, wipe_authenticated_slot_stamp,
        wipe_biometric_directory, wipe_biometric_directory_verified,
        wipe_mobile_emergency_ceremony_artifacts, wipe_velocity_window, write_private_file_atomic,
        zero_wipe_and_unlink,
    },
    mobile_sync::{
        DirectoryBlindPoolTransport, find_bootstrap_capsule_frame,
        find_latest_emergency_capsule_on_transport, flush_capsules_and_quantize_preemptible,
        ingest_old_channel_for_emergency_cutover, list_bounded_channel_ids,
        publish_emergency_cutover_channel, publish_shared_revocation_bundle_preemptible,
        sync_vault_with_transport, sync_vault_with_transport_preemptible,
    },
    models::{
        MobileAliasKind, MobileApiCredentialDetails, MobileAutofillCandidate,
        MobileAutofillCredential, MobileBlindPoolTransport, MobileCardDetails,
        MobileCompromisedItemView, MobileCustomField, MobileEmergencyCeremonyStatus,
        MobileEmergencyChallenge, MobileEmergencyInvite, MobileEmergencyRequestInspection,
        MobileEmergencyStatus, MobileFileSummary, MobileGuardianInput, MobileGuardianPassView,
        MobileHarvestIncidentView, MobileIdentityDetails, MobileItemDetail, MobileItemInput,
        MobileItemSummary, MobileItemType, MobileLoginDetail, MobileLookoutFinding,
        MobileLookoutReport, MobilePersonalFolderView, MobileRecoveryKitView, MobileSecretField,
        MobileSecureStore, MobileSharedFolderMemberView, MobileSharedFolderView,
        MobileSshKeyAlgorithm, MobileSshKeyDetails, MobileSshKeypair, MobileSyncReport,
        MobileTotpCode, MobileVaultCreated, MobileVaultError, MobileVaultStatus,
    },
};

/// Sliding window (`10` seconds) for the mobile Anti-Harvesting Velocity Guard.
const MOBILE_HARVEST_WINDOW: Duration = Duration::from_secs(10);
/// Sliding window in milliseconds (`10,000` ms) persisted across AutoFill fills.
const MOBILE_HARVEST_WINDOW_MS: i64 = 10_000;
/// Maximum clock-rollback tolerance (`60,000` ms) before clamping cross-process velocity timestamps.
const MOBILE_VELOCITY_ROLLBACK_CLAMP_MS: i64 = 60_000;
/// Distinct secret-bearing target threshold (`10` items) triggering immediate cold-lock.
const MOBILE_HARVEST_MAX_TARGETS: usize = 10;
/// Maximum AutoFill candidates returned per origin query (`64`).
const MAX_AUTOFILL_CANDIDATES: usize = 64;
/// Rate-limit window (`60` seconds) for non-destructive `verify_distress_pin` checks.
const VERIFY_DISTRESS_WINDOW: Duration = Duration::from_secs(60);
/// Maximum `verify_distress_pin` evaluations permitted within [`VERIFY_DISTRESS_WINDOW`] (`5`).
const VERIFY_DISTRESS_MAX_ATTEMPTS: usize = 5;
/// OWASP RFC 9106 Argon2id floor (`19,456 KiB` = `19 MiB`) used exclusively for 256-bit+512-bit
/// high-entropy biometric split-secret slots so iOS AutoFill extensions stay `< 20 MB` Jetsam RAM.
const BIOMETRIC_AUTOFILL_M_COST_KIB: u32 = 19_456;
/// Time-to-live (`7` days) for an in-progress Trusted Contact Emergency Recovery ceremony.
const MOBILE_EMERGENCY_CEREMONY_TTL_SECS: i64 = 7 * 24 * 3600;
/// Maximum encrypted `<state_dir>/emergency-recovery/active.bin` byte size (`256 KiB`).
const MAX_MOBILE_CEREMONY_FILE_BYTES: u64 = 256 * 1024;
/// Subkey label sealing `<state_dir>/emergency-recovery/active.bin`.
const MOBILE_CEREMONY_STATE_SUBKEY: &[u8] = b"coyote:v1:cnsa2:mobile-emergency-ceremony-subkey";
/// Associated Data authenticating `<state_dir>/emergency-recovery/active.bin`.
const MOBILE_CEREMONY_STATE_AAD: &[u8] = b"coyote:v1:cnsa2:mobile-emergency-ceremony-aad:v1";

/// Discovered `0x07` Emergency Capsule stored inside [`PersistedMobileEmergencyCeremony`].
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct DiscoveredMobileEmergencyCapsule {
    channel_hex: String,
    capsule_object_id: [u8; 16],
    capsule_body: EmergencyCapsuleBody,
}

/// Sealed pre-auth Trusted Contact Emergency Recovery state persisted at
/// `<state_dir>/emergency-recovery/active.bin`.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct PersistedMobileEmergencyCeremony {
    #[zeroize(skip)]
    format_version: u8,
    requester_note: Option<String>,
    #[zeroize(skip)]
    created_at_unix: i64,
    #[zeroize(skip)]
    expires_at_unix: i64,
    recovery_seed_base64: Zeroizing<String>,
    #[serde(default)]
    recovery_public_key: Option<RecipientKeyBundle>,
    discovered: Option<DiscoveredMobileEmergencyCapsule>,
    collected_shares: Vec<(u8, [u8; 32])>,
}

/// Builds a single packed `\0`-delimited lowercase search buffer (`title\0username\0subtitle...`)
/// and returns `(packed_lower, title_lower_end)` for allocation-free search and sort comparisons.
///
/// # Arguments
/// * `summary` - Borrowed [`ItemSummary`] projection.
///
/// # Returns
/// * `(String, usize)` containing the packed lowercase buffer and byte end of the lowercase title.
fn build_packed_lower_buffer(summary: &ItemSummary) -> (String, usize) {
    let title_lower = summary.title.to_lowercase();
    let title_lower_end = title_lower.len();
    let extra_cap = summary.username.len()
        + summary.subtitle.len()
        + summary.url.as_ref().map_or(0, String::len)
        + summary
            .additional_urls
            .iter()
            .map(|u| u.len().saturating_add(1))
            .sum::<usize>()
        + summary
            .tags
            .iter()
            .map(|t| t.len().saturating_add(1))
            .sum::<usize>()
        + 8;
    let mut packed_lower = String::with_capacity(title_lower_end.saturating_add(extra_cap));
    packed_lower.push_str(&title_lower);
    packed_lower.push('\0');
    for ch in summary.username.chars().flat_map(char::to_lowercase) {
        packed_lower.push(ch);
    }
    packed_lower.push('\0');
    for ch in summary.subtitle.chars().flat_map(char::to_lowercase) {
        packed_lower.push(ch);
    }
    if let Some(ref url) = summary.url {
        packed_lower.push('\0');
        for ch in url.chars().flat_map(char::to_lowercase) {
            packed_lower.push(ch);
        }
    }
    for extra_url in &summary.additional_urls {
        packed_lower.push('\0');
        for ch in extra_url.chars().flat_map(char::to_lowercase) {
            packed_lower.push(ch);
        }
    }
    for tag in &summary.tags {
        packed_lower.push('\0');
        for ch in tag.chars().flat_map(char::to_lowercase) {
            packed_lower.push(ch);
        }
    }
    (packed_lower, title_lower_end)
}

/// Single pre-lowercased item entry inside `MobileSummaryIndex`, avoiding all heap allocations
/// during `100k`-item search token matching and partial-sort comparisons.
#[derive(Zeroize, ZeroizeOnDrop)]
struct IndexedMobileEntry {
    summary: ItemSummary,
    packed_lower: String,
    #[zeroize(skip)]
    title_lower_end: usize,
}

impl IndexedMobileEntry {
    /// Builds an [`IndexedMobileEntry`] with a single packed lowercase search/sort buffer.
    ///
    /// # Arguments
    /// * `summary` - Non-secret [`ItemSummary`] projection.
    ///
    /// # Returns
    /// * Pre-indexed [`IndexedMobileEntry`].
    fn new(summary: ItemSummary) -> Self {
        let (packed_lower, title_lower_end) = build_packed_lower_buffer(&summary);
        Self {
            summary,
            packed_lower,
            title_lower_end,
        }
    }

    /// Returns the pre-computed lowercase title slice with zero heap allocations.
    ///
    /// # Arguments
    /// * `&self` - Indexed entry.
    ///
    /// # Returns
    /// * Borrowed lowercase title `&str`.
    #[inline]
    fn title_lower(&self) -> &str {
        self.packed_lower.get(..self.title_lower_end).unwrap_or("")
    }
}

/// Pre-ranked active [`ItemType::Login`] candidate cached for `< 20 MB` AutoFill origin search so
/// live search keystrokes run with `0` SQLite decrypts.
#[derive(Zeroize, ZeroizeOnDrop)]
struct CachedOriginLoginEntry {
    #[zeroize(skip)]
    id: Uuid,
    #[zeroize(skip)]
    base_rank: AutofillMatchRank,
    title: String,
    username: String,
    url: Option<String>,
    has_totp: bool,
    favorite: bool,
    updated_at_unix: i64,
    #[zeroize(skip)]
    expires_at_unix: Option<i64>,
    packed_lower: String,
    #[zeroize(skip)]
    title_lower_end: usize,
}

impl CachedOriginLoginEntry {
    /// Projects a verified active login [`ItemSummary`] into a zeroize-on-drop origin cache entry.
    ///
    /// # Arguments
    /// * `summary` - Verified active login [`ItemSummary`].
    /// * `base_rank` - Highest [`AutofillMatchRank`] matched against the active request origin.
    ///
    /// # Returns
    /// * [`CachedOriginLoginEntry`].
    fn from_summary(summary: &ItemSummary, base_rank: AutofillMatchRank) -> Self {
        let (packed_lower, title_lower_end) = build_packed_lower_buffer(summary);
        Self {
            id: summary.id,
            base_rank,
            title: summary.title.clone(),
            username: summary.username.clone(),
            url: summary.url.clone(),
            has_totp: summary.has_totp,
            favorite: summary.favorite,
            updated_at_unix: summary.updated_at_unix,
            expires_at_unix: summary.expires_at_unix,
            packed_lower,
            title_lower_end,
        }
    }

    /// Returns the pre-computed lowercase title slice with zero heap allocations.
    ///
    /// # Arguments
    /// * `&self` - Cached origin login entry.
    ///
    /// # Returns
    /// * Borrowed lowercase title `&str`.
    #[inline]
    fn title_lower(&self) -> &str {
        self.packed_lower.get(..self.title_lower_end).unwrap_or("")
    }
}

/// Bounded per-origin AutoFill candidate cache validated against
/// `(canonical_origin_key, items_mutation_epoch, sqlite_data_version)` and zeroized on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
struct CachedAutofillOrigin {
    canonical_origin_key: String,
    mutation_epoch: u64,
    sqlite_data_version: i64,
    entries: Vec<CachedOriginLoginEntry>,
}

/// Lazy `100k`-scale in-memory summary index validated against `(items_mutation_epoch, sqlite_data_version)`
/// with `O(1)` point upserts/removals and zeroize-on-drop semantics.
struct MobileSummaryIndex {
    mutation_epoch: u64,
    sqlite_data_version: i64,
    entries: Vec<IndexedMobileEntry>,
    index_by_id: HashMap<Uuid, usize>,
}

impl Drop for MobileSummaryIndex {
    /// Zeroizes all cached entries and clears the UUID lookup table on drop.
    ///
    /// # Arguments
    /// * `&mut self` - Dropping summary index.
    ///
    /// # Returns
    /// * `()`.
    fn drop(&mut self) {
        self.entries.clear();
        self.index_by_id.clear();
    }
}

impl MobileSummaryIndex {
    /// Hydrates a fresh `MobileSummaryIndex` from `vault`.
    ///
    /// # Arguments
    /// * `vault` - Unlocked [`Vault`].
    ///
    /// # Returns
    /// * `Ok(MobileSummaryIndex)` or `Err(MobileVaultError)`.
    fn hydrate(vault: &Vault) -> Result<Self, MobileVaultError> {
        let mutation_epoch = vault.items_mutation_epoch();
        let sqlite_data_version = vault.current_sqlite_data_version()?;
        let est_cap = vault.item_count().unwrap_or(0);
        let mut entries = Vec::with_capacity(est_cap);
        let mut index_by_id = HashMap::with_capacity(est_cap);
        vault.visit_summaries_streaming(|summary| {
            let idx = entries.len();
            index_by_id.insert(summary.id, idx);
            entries.push(IndexedMobileEntry::new(summary));
            Ok(())
        })?;
        Ok(Self {
            mutation_epoch,
            sqlite_data_version,
            entries,
            index_by_id,
        })
    }

    /// Checks whether this index matches `vault`'s current `(items_mutation_epoch, sqlite_data_version)`.
    ///
    /// # Arguments
    /// * `&self` - Summary index.
    /// * `vault` - Unlocked [`Vault`].
    ///
    /// # Returns
    /// * `Ok(bool)` indicating cache freshness, or `Err(MobileVaultError)`.
    fn is_fresh(&self, vault: &Vault) -> Result<bool, MobileVaultError> {
        let current_epoch = vault.items_mutation_epoch();
        if self.mutation_epoch != current_epoch {
            return Ok(false);
        }
        let current_dv = vault.current_sqlite_data_version()?;
        Ok(self.sqlite_data_version == current_dv)
    }

    /// Updates or inserts a single [`ItemSummary`] in `O(1)` and refreshes dual-epoch stamps.
    ///
    /// # Arguments
    /// * `&mut self` - Summary index.
    /// * `summary` - Updated [`ItemSummary`].
    /// * `mutation_epoch` - Latest `vault.items_mutation_epoch()`.
    /// * `sqlite_data_version` - Latest `vault.current_sqlite_data_version()`.
    ///
    /// # Returns
    /// * `()`.
    fn upsert(&mut self, summary: ItemSummary, mutation_epoch: u64, sqlite_data_version: i64) {
        let id = summary.id;
        let indexed = IndexedMobileEntry::new(summary);
        if let Some(&slot) = self.index_by_id.get(&id) {
            if let Some(existing) = self.entries.get_mut(slot) {
                *existing = indexed;
            }
        } else {
            let slot = self.entries.len();
            self.entries.push(indexed);
            self.index_by_id.insert(id, slot);
        }
        self.mutation_epoch = mutation_epoch;
        self.sqlite_data_version = sqlite_data_version;
    }

    /// Removes `item_id` in `O(1)` via `swap_remove` and refreshes dual-epoch stamps.
    ///
    /// # Arguments
    /// * `&mut self` - Summary index.
    /// * `item_id` - Removed [`Uuid`].
    /// * `mutation_epoch` - Latest `vault.items_mutation_epoch()`.
    /// * `sqlite_data_version` - Latest `vault.current_sqlite_data_version()`.
    ///
    /// # Returns
    /// * `()`.
    fn remove(&mut self, item_id: &Uuid, mutation_epoch: u64, sqlite_data_version: i64) {
        if let Some(slot) = self.index_by_id.remove(item_id) {
            let _ = self.entries.swap_remove(slot);
            if let Some(moved) = self.entries.get(slot) {
                self.index_by_id.insert(moved.summary.id, slot);
            }
        }
        self.mutation_epoch = mutation_epoch;
        self.sqlite_data_version = sqlite_data_version;
    }
}

/// Cached `O(1)` status flags bound to `(items_mutation_epoch, sqlite_data_version)`.
struct CachedStatusFlags {
    mutation_epoch: u64,
    sqlite_data_version: i64,
    blind_channel_id: Option<String>,
    simplelogin_configured: bool,
    emergency_recovery_active: bool,
}

/// Unlocked in-memory session state inside [`CoyoteMobileVault`].
struct UnlockedMobileState {
    vault: Vault,
    summary_index: Option<MobileSummaryIndex>,
    autofill_origin_cache: Option<CachedAutofillOrigin>,
    status_cache: Option<CachedStatusFlags>,
    distress_configured_cache: Option<bool>,
}

impl Drop for UnlockedMobileState {
    /// Zeroizes all cached indices and flushes any deferred WAL checkpoint commits before dropping
    /// and zeroizing the open [`Vault`].
    ///
    /// # Arguments
    /// * `&mut self` - Dropping unlocked state.
    ///
    /// # Returns
    /// * `()`.
    fn drop(&mut self) {
        self.autofill_origin_cache = None;
        self.summary_index = None;
        self.status_cache = None;
        self.distress_configured_cache = None;
        self.vault.flush_deferred_wal_checkpoint();
    }
}

/// Internal mutex-protected state of [`CoyoteMobileVault`].
struct MobileControllerInner {
    state_dir: PathBuf,
    vault_path: PathBuf,
    store: Arc<dyn MobileSecureStore>,
    providers: ProviderRegistry,
    use_testing_kdf: bool,
    locked_by_harvest_guard: bool,
    in_process_velocity_instants: VecDeque<(Instant, Uuid)>,
    verify_distress_attempts: VecDeque<Instant>,
    guardian_claim_timers: HashMap<(Uuid, [u8; 32]), (i64, Instant)>,
    unlocked: Option<UnlockedMobileState>,
}

/// Opaque, thread-safe `UniFFI` vault controller shared by Coyote iOS and Coyote Android.
#[derive(uniffi::Object)]
pub struct CoyoteMobileVault {
    session_epoch: AtomicU64,
    sync_mutex: Mutex<()>,
    inner: Mutex<MobileControllerInner>,
}

#[uniffi::export]
impl CoyoteMobileVault {
    /// Constructs a [`CoyoteMobileVault`] rooted at `state_dir` (e.g., iOS App Group
    /// `group.com.coyotevault.shared` container or Android `context.noBackupFilesDir`) backed by `store`.
    ///
    /// # Arguments
    /// * `state_dir` - Private app/group directory where `vaults/primary.vault` resides.
    /// * `store` - Platform [`MobileSecureStore`] callback bridge.
    ///
    /// # Returns
    /// * `Ok(Arc<CoyoteMobileVault>)` or `Err(MobileVaultError)`.
    #[uniffi::constructor]
    pub fn new(
        state_dir: String,
        store: Box<dyn MobileSecureStore>,
    ) -> Result<Arc<Self>, MobileVaultError> {
        Self::build_internal(PathBuf::from(state_dir), Arc::from(store), false)
    }

    /// Returns the current non-secret lock, item-count, biometric, sync, Distress, Velocity Guard,
    /// and emergency posture in `O(1)` (`0` `vault_items` decrypts!).
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    ///
    /// # Returns
    /// * `Ok(MobileVaultStatus)` or `Err(MobileVaultError)`.
    pub fn status(&self) -> Result<MobileVaultStatus, MobileVaultError> {
        let mut guard = self.lock_inner()?;
        if has_harvest_lock_flag(&guard.state_dir) {
            guard.unlocked = None;
            guard.locked_by_harvest_guard = true;
        }
        let vault_exists = is_nonempty_regular_file(&guard.vault_path);
        let locked_by_harvest = guard.locked_by_harvest_guard;
        let bio_enrolled =
            vault_exists && !locked_by_harvest && has_enrolled_biometric_slot(&guard.state_dir);

        let state_dir = guard.state_dir.clone();
        let vault_path = guard.vault_path.clone();
        let store = Arc::clone(&guard.store);

        if let Some(ref mut active) = guard.unlocked {
            let posture = active.vault.status_posture()?;
            let active_count = u32::try_from(posture.active_real_items).unwrap_or(u32::MAX);
            let pending_incidents = u32::try_from(
                posture
                    .security_state
                    .harvest_incidents
                    .iter()
                    .filter(|inc| inc.acknowledged_at_unix.is_none())
                    .count(),
            )
            .unwrap_or(u32::MAX);
            let epoch = active.vault.items_mutation_epoch();
            let dv = active.vault.current_sqlite_data_version()?;

            let cache_hit = active
                .status_cache
                .as_ref()
                .is_some_and(|c| c.mutation_epoch == epoch && c.sqlite_data_version == dv);
            if !cache_hit {
                let channel = active.vault.sync_channel_id_hex().ok();
                let sl_configured = active
                    .vault
                    .integration_settings()
                    .map(|s| {
                        s.simplelogin_mode == ProviderMode::Byok
                            && s.simplelogin_api_key
                                .as_deref()
                                .is_some_and(|k| !k.trim().is_empty())
                    })
                    .unwrap_or(false);
                let emg_active = active
                    .vault
                    .emergency_policy()
                    .ok()
                    .flatten()
                    .is_some_and(|p| p.active);
                active.status_cache = Some(CachedStatusFlags {
                    mutation_epoch: epoch,
                    sqlite_data_version: dv,
                    blind_channel_id: channel,
                    simplelogin_configured: sl_configured,
                    emergency_recovery_active: emg_active,
                });
            }
            let distress_cfg = match active.distress_configured_cache {
                Some(v) => v,
                None => {
                    let v = has_enrolled_distress_pin(&state_dir, store.as_ref(), &vault_path);
                    active.distress_configured_cache = Some(v);
                    v
                }
            };
            let fp = Some(active.vault.public_key().short_fingerprint());
            let (channel, sl_configured, emg_active) = match active.status_cache {
                Some(ref c) => (
                    c.blind_channel_id.clone(),
                    c.simplelogin_configured,
                    c.emergency_recovery_active,
                ),
                None => (None, false, false),
            };
            return Ok(MobileVaultStatus {
                vault_exists,
                unlocked: true,
                biometric_enrolled: bio_enrolled,
                locked_by_harvest_guard: locked_by_harvest,
                active_item_count: active_count,
                blind_channel_id: channel,
                public_key_fingerprint: fp,
                simplelogin_configured: sl_configured,
                emergency_recovery_active: emg_active,
                distress_configured: distress_cfg,
                pending_harvest_incidents: pending_incidents,
            });
        }

        Ok(MobileVaultStatus {
            vault_exists,
            unlocked: false,
            biometric_enrolled: bio_enrolled,
            locked_by_harvest_guard: locked_by_harvest,
            active_item_count: 0,
            blind_channel_id: None,
            public_key_fingerprint: None,
            simplelogin_configured: false,
            emergency_recovery_active: false,
            distress_configured: false,
            pending_harvest_incidents: 0,
        })
    }

    /// Initializes a brand-new encrypted vault, seals its 512-bit Device Key and slot integrity
    /// stamp inside [`MobileSecureStore`], optionally enrolls biometric AutoFill, publishes the
    /// initial `512 KiB` blind pool (`Quantum: 8`, `>= 3` decoys) when `initial_transport` is
    /// provided, and returns the immutable 37-byte `CYQ1` Recovery Kit.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `master_password` - User's chosen Master Password.
    /// * `device_label` - Human-readable mobile device label (e.g., `"iPhone"` or `"Pixel"`).
    /// * `enroll_biometric` - Whether to immediately enroll a hardware-biometric AutoFill slot.
    /// * `initial_transport` - Optional [`MobileBlindPoolTransport`] to seed the Vault Data Folder.
    ///
    /// # Returns
    /// * `Ok(MobileVaultCreated)` carrying the `CYQ1` QR matrix and grouped code, or `Err(MobileVaultError)`.
    pub fn create_vault(
        &self,
        master_password: String,
        device_label: String,
        enroll_biometric: bool,
        initial_transport: Option<Box<dyn MobileBlindPoolTransport>>,
    ) -> Result<MobileVaultCreated, MobileVaultError> {
        let pw_zero = Zeroizing::new(master_password);
        validate_password_input(&pw_zero)?;
        let clean_label = sanitize_label(&device_label, "Mobile Device");

        let mut guard = self.lock_inner()?;
        self.bump_session_epoch();
        guard.unlocked = None;
        if is_nonempty_regular_file(&guard.vault_path) {
            return Err(MobileVaultError::InvalidInput {
                reason: "A local vault cache already exists in this container.".to_owned(),
            });
        }
        let _ = wipe_authenticated_slot_stamp(guard.store.as_ref());
        remove_sqlite_and_sidecars(&guard.vault_path);
        if let Some(parent) = guard.vault_path.parent() {
            create_private_dir(parent)?;
        }

        let keyfile_factor =
            create_and_seal_device_key(guard.store.as_ref(), PRIMARY_DEVICE_KEY_ACCOUNT)?;
        let kdf_params = make_human_kdf(guard.use_testing_kdf)?;
        let secret_pw = SecretString::from(pw_zero.as_str().to_owned());

        let mut vault = match Vault::init_with_enrollment(
            &guard.vault_path,
            NewSlotEnrollment {
                label: clean_label.clone(),
                master_password: &secret_pw,
                keyfile_factor: &keyfile_factor,
                yubikey: None,
                kdf_params,
            },
        ) {
            Ok(v) => v,
            Err(err) => {
                let _ = guard.store.delete_secret(
                    MOBILE_SLOT_KEY_SERVICE.to_owned(),
                    PRIMARY_DEVICE_KEY_ACCOUNT.to_owned(),
                );
                remove_sqlite_and_sidecars(&guard.vault_path);
                return Err(err.into());
            }
        };

        let mut bio_ok = false;
        if enroll_biometric {
            bio_ok = enroll_biometric_internal(
                &mut vault,
                &guard.state_dir,
                guard.store.as_ref(),
                &secret_pw,
                &keyfile_factor,
                &clean_label,
            )
            .is_ok();
        }

        let post_create_result: Result<(_, _, String), MobileVaultError> = (|| {
            if let Some(ref transport) = initial_transport {
                let _ = sync_vault_with_transport(&mut vault, transport.as_ref())?;
            }
            sync_or_wipe_authenticated_slot_stamp(guard.store.as_ref(), &vault);
            let seed = vault.recovery_seed()?;
            let qr = seal_recovery_seed(&seed)?;
            let channel_id = vault.sync_channel_id_hex()?;
            Ok((seed, qr, channel_id))
        })();
        let (_seed, qr, channel_id) = match post_create_result {
            Ok(tuple) => tuple,
            Err(err) => {
                drop(vault);
                wipe_biometric_directory(&guard.state_dir, guard.store.as_ref());
                let _ = guard.store.delete_secret(
                    MOBILE_SLOT_KEY_SERVICE.to_owned(),
                    PRIMARY_DEVICE_KEY_ACCOUNT.to_owned(),
                );
                let _ = wipe_authenticated_slot_stamp(guard.store.as_ref());
                remove_sqlite_and_sidecars(&guard.vault_path);
                return Err(err);
            }
        };
        let fp = vault.public_key().short_fingerprint();
        vault.set_defer_wal_checkpoint(true);

        let _ = clear_harvest_lock_flag(&guard.state_dir);
        wipe_velocity_window(&guard.state_dir, guard.store.as_ref(), false);
        guard.in_process_velocity_instants.clear();
        guard.locked_by_harvest_guard = false;
        guard.unlocked = Some(new_unlocked_state(vault, false));

        Ok(MobileVaultCreated {
            blind_channel_id: channel_id,
            recovery_compact_code: qr.compact_code.clone(),
            recovery_grouped_code: qr.grouped_code.clone(),
            recovery_qr_size: u32::try_from(qr.qr_size).unwrap_or(41),
            recovery_qr_modules: qr.qr_modules.clone(),
            public_key_fingerprint: fp,
            biometric_enrolled: bio_ok,
        })
    }

    /// Connects this mobile device to an existing synced Vault Data Folder using the user's
    /// immutable 37-byte `CYQ1` Recovery Kit and current Master Password, staging into a temporary
    /// `.vault` cache first and refusing unauthenticated overwrite when `primary.vault` already exists.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `transport` - [`MobileBlindPoolTransport`] pointing at the user's Vault Data Folder.
    /// * `recovery_qr_code` - Scanned or pasted `CYQ1` Recovery Kit code.
    /// * `master_password` - Current Master Password authenticating the Setup Capsule.
    /// * `enroll_biometric` - Whether to immediately enroll a hardware-biometric AutoFill slot.
    ///
    /// # Returns
    /// * `Ok(MobileSyncReport)` once bootstrapped and synchronized, or `Err(MobileVaultError)`.
    pub fn connect_vault_with_cyq1(
        &self,
        transport: Box<dyn MobileBlindPoolTransport>,
        recovery_qr_code: String,
        master_password: String,
        enroll_biometric: bool,
    ) -> Result<MobileSyncReport, MobileVaultError> {
        let qr_zero = Zeroizing::new(recovery_qr_code);
        let pw_zero = Zeroizing::new(master_password);
        if pw_zero.is_empty() || pw_zero.len() > MAX_MOBILE_PASSWORD_BYTES {
            return Err(MobileVaultError::AuthenticationFailed);
        }

        let (vaults_dir, use_testing_kdf) = {
            let guard = self.lock_inner()?;
            if is_nonempty_regular_file(&guard.vault_path) {
                return Err(MobileVaultError::InvalidInput {
                    reason: "A local vault already exists on this device. Reset the existing vault after authenticating before pairing another folder.".to_owned(),
                });
            }
            let dir = guard
                .vault_path
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| guard.state_dir.join("vaults"));
            (dir, guard.use_testing_kdf)
        };
        create_private_dir(&vaults_dir)?;

        let recovery_seed =
            open_recovery_qr(qr_zero.trim()).map_err(|_| MobileVaultError::AuthenticationFailed)?;
        let sync_root = derive_sync_root_key(recovery_seed.expose())?;
        let channel_hex = blind_channel_id_hex(&sync_root, SYNC_OBJECT_BYTES_V1)?;
        let capsule_frame = find_bootstrap_capsule_frame(
            transport.as_ref(),
            &channel_hex,
            &sync_root,
            pw_zero.as_bytes(),
        )?;

        let device_key_material = generate_keyfile_bytes()?;
        let staged_trimmed = Zeroizing::new(device_key_material.trim_ascii().to_owned());
        let staged_canonical = Zeroizing::new(format!("{}\n", staged_trimmed.as_str()));
        let staged_factor = derive_keyfile_slices_factor(&[staged_canonical.as_bytes()])?;
        let kdf_params = make_human_kdf(use_testing_kdf)?;
        let staging_path = vaults_dir.join(format!(".bootstrap-{}.vault", Uuid::new_v4()));

        let report = {
            let mut staged_vault = match Vault::create_from_bootstrap_capsule(
                &staging_path,
                pw_zero.as_bytes(),
                &recovery_seed,
                &capsule_frame,
                kdf_params,
                &staged_factor,
            ) {
                Ok(v) => v,
                Err(err) => {
                    remove_sqlite_and_sidecars(&staging_path);
                    return Err(err.into());
                }
            };
            match sync_vault_with_transport(&mut staged_vault, transport.as_ref()) {
                Ok(rep) => rep,
                Err(err) => {
                    drop(staged_vault);
                    remove_sqlite_and_sidecars(&staging_path);
                    return Err(err);
                }
            }
        };
        remove_sidecars_only(&staging_path);
        drop(staged_factor);

        let mut guard = self.lock_inner()?;
        if is_nonempty_regular_file(&guard.vault_path) {
            remove_sqlite_and_sidecars(&staging_path);
            return Err(MobileVaultError::InvalidInput {
                reason: "A local vault already exists on this device. Reset the existing vault after authenticating before pairing another folder.".to_owned(),
            });
        }
        self.bump_session_epoch();
        guard.unlocked = None;
        let _ = wipe_authenticated_slot_stamp(guard.store.as_ref());
        remove_sqlite_and_sidecars(&guard.vault_path);
        wipe_biometric_directory(&guard.state_dir, guard.store.as_ref());
        let _ =
            clear_mobile_distress_pin(&guard.state_dir, guard.store.as_ref(), &guard.vault_path);

        if let Err(err) = fs::rename(&staging_path, &guard.vault_path) {
            remove_sqlite_and_sidecars(&staging_path);
            return Err(MobileVaultError::Storage {
                reason: err.to_string(),
            });
        }

        let keyfile_factor = match seal_device_key_material(
            guard.store.as_ref(),
            PRIMARY_DEVICE_KEY_ACCOUNT,
            device_key_material.as_str(),
        ) {
            Ok(f) => f,
            Err(err) => {
                remove_sqlite_and_sidecars(&guard.vault_path);
                return Err(err);
            }
        };

        let secret_pw = SecretString::from(pw_zero.as_str().to_owned());
        let mut vault = Vault::open_with_factors(
            &guard.vault_path,
            UnlockFactors {
                master_password: &secret_pw,
                keyfile_factor: &keyfile_factor,
                hardware_provider: None,
                target_slot_id: None,
            },
        )
        .map_err(|err| {
            remove_sqlite_and_sidecars(&guard.vault_path);
            let _ = guard.store.delete_secret(
                MOBILE_SLOT_KEY_SERVICE.to_owned(),
                PRIMARY_DEVICE_KEY_ACCOUNT.to_owned(),
            );
            MobileVaultError::from(err)
        })?;

        if enroll_biometric {
            let _ = enroll_biometric_internal(
                &mut vault,
                &guard.state_dir,
                guard.store.as_ref(),
                &secret_pw,
                &keyfile_factor,
                "Mobile Biometrics",
            );
        }

        sync_or_wipe_authenticated_slot_stamp(guard.store.as_ref(), &vault);
        vault.set_defer_wal_checkpoint(true);
        let _ = clear_harvest_lock_flag(&guard.state_dir);
        wipe_velocity_window(&guard.state_dir, guard.store.as_ref(), false);
        guard.in_process_velocity_instants.clear();
        guard.locked_by_harvest_guard = false;
        guard.unlocked = Some(new_unlocked_state(vault, false));
        Ok(report)
    }

    /// Convenience wrapper around [`Self::connect_vault_with_cyq1`] accepting a local POSIX
    /// directory path (for security-scoped folder mounts and tests).
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `data_dir_path` - Local Vault Data Folder path.
    /// * `recovery_qr_code` - Scanned or pasted `CYQ1` code.
    /// * `master_password` - Current Master Password.
    /// * `enroll_biometric` - Whether to enroll biometric AutoFill.
    ///
    /// # Returns
    /// * `Ok(MobileSyncReport)` or `Err(MobileVaultError)`.
    pub fn connect_vault_directory_with_cyq1(
        &self,
        data_dir_path: String,
        recovery_qr_code: String,
        master_password: String,
        enroll_biometric: bool,
    ) -> Result<MobileSyncReport, MobileVaultError> {
        let transport = DirectoryBlindPoolTransport::new(PathBuf::from(data_dir_path))?;
        self.connect_vault_with_cyq1(
            Box::new(transport),
            recovery_qr_code,
            master_password,
            enroll_biometric,
        )
    }

    /// Authenticates `current_master_password` + 512-bit Device Key (screening pre-slot for any
    /// enrolled Distress PIN first) and resets the local mobile vault cache without touching `data_dir`.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `current_master_password` - Active human Master Password.
    ///
    /// # Returns
    /// * `Ok(())` once local credentials and `primary.vault` are removed, or `Err(MobileVaultError)`.
    pub fn reset_local_vault(
        &self,
        current_master_password: String,
    ) -> Result<(), MobileVaultError> {
        let pw_zero = Zeroizing::new(current_master_password);
        let mut guard = self.lock_inner()?;
        if !is_nonempty_regular_file(&guard.vault_path) {
            self.bump_session_epoch();
            guard.unlocked = None;
            remove_sqlite_and_sidecars(&guard.vault_path);
            return Ok(());
        }
        screen_distress_quiescing_guard(&mut guard, &self.session_epoch, &pw_zero)?;
        if pw_zero.is_empty() || pw_zero.len() > MAX_MOBILE_PASSWORD_BYTES {
            return Err(MobileVaultError::AuthenticationFailed);
        }
        let keyfile_factor =
            load_device_key_factor(guard.store.as_ref(), PRIMARY_DEVICE_KEY_ACCOUNT)?;
        let secret_pw = SecretString::from(pw_zero.as_str().to_owned());
        if let Some(ref active) = guard.unlocked {
            active
                .vault
                .verify_slot(UnlockFactors {
                    master_password: &secret_pw,
                    keyfile_factor: &keyfile_factor,
                    hardware_provider: None,
                    target_slot_id: None,
                })
                .map_err(|_| MobileVaultError::AuthenticationFailed)?;
        } else {
            let _ = Vault::open_with_factors(
                &guard.vault_path,
                UnlockFactors {
                    master_password: &secret_pw,
                    keyfile_factor: &keyfile_factor,
                    hardware_provider: None,
                    target_slot_id: None,
                },
            )
            .map_err(|_| MobileVaultError::AuthenticationFailed)?;
        }

        self.bump_session_epoch();
        wipe_all_local_vault_artifacts(&mut guard);
        Ok(())
    }

    /// Removes a post-Distress or provably unopenable `primary.vault` cache **strictly** when
    /// `primary.vault` exists on disk AND pre-authentication SQLite header/slot inspection +
    /// [`MobileSecureStore`] checks prove its unlock headers, slots, or mandatory Device Key were
    /// shredded/destroyed—failing closed with [`MobileVaultError::AuthenticationFailed`] on every
    /// intact vault so [`Self::reset_local_vault`] is never weakened.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    ///
    /// # Returns
    /// * `Ok(())` once unbricked, `Err(MobileVaultError::NotFound)` if no `primary.vault` exists,
    ///   or `Err(MobileVaultError::AuthenticationFailed)` if `primary.vault` is still intact.
    pub fn reset_shredded_local_vault(&self) -> Result<(), MobileVaultError> {
        let mut guard = self.lock_inner()?;
        if guard.unlocked.is_some() {
            return Err(MobileVaultError::AuthenticationFailed);
        }
        let exists = fs::symlink_metadata(&guard.vault_path)
            .is_ok_and(|m| m.is_file() && !m.file_type().is_symlink());
        if !exists {
            return Err(MobileVaultError::NotFound);
        }
        let shredded = is_local_vault_shredded_or_unopenable(
            &guard.state_dir,
            guard.store.as_ref(),
            &guard.vault_path,
        )?;
        if !shredded {
            return Err(MobileVaultError::AuthenticationFailed);
        }
        self.bump_session_epoch();
        wipe_all_local_vault_artifacts(&mut guard);
        Ok(())
    }

    /// Unlocks the local mobile vault using the user's Master Password + OS-sealed 512-bit Device
    /// Key, screening pre-slot for any enrolled Emergency Distress PIN first without eagerly
    /// hydrating `100k` item summaries.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `master_password` - Submitted Master Password (or Distress PIN under coercion).
    ///
    /// # Returns
    /// * `Ok(MobileVaultStatus)` on unlock, or opaque `Err(MobileVaultError::AuthenticationFailed)`.
    pub fn unlock_with_password(
        &self,
        master_password: String,
    ) -> Result<MobileVaultStatus, MobileVaultError> {
        let pw_zero = Zeroizing::new(master_password);
        let mut guard = self.lock_inner()?;
        self.bump_session_epoch();
        guard.unlocked = None;
        if !is_nonempty_regular_file(&guard.vault_path) {
            return Err(MobileVaultError::AuthenticationFailed);
        }

        screen_distress_quiescing_guard(&mut guard, &self.session_epoch, &pw_zero)?;
        if pw_zero.is_empty() || pw_zero.len() > MAX_MOBILE_PASSWORD_BYTES {
            return Err(MobileVaultError::AuthenticationFailed);
        }

        let keyfile_factor =
            load_device_key_factor(guard.store.as_ref(), PRIMARY_DEVICE_KEY_ACCOUNT)?;
        let secret_pw = SecretString::from(pw_zero.as_str().to_owned());
        let vault = Vault::open_with_factors(
            &guard.vault_path,
            UnlockFactors {
                master_password: &secret_pw,
                keyfile_factor: &keyfile_factor,
                hardware_provider: None,
                target_slot_id: None,
            },
        )
        .map_err(|_| MobileVaultError::AuthenticationFailed)?;

        sync_or_wipe_authenticated_slot_stamp(guard.store.as_ref(), &vault);
        vault.set_defer_wal_checkpoint(true);
        let _ = clear_harvest_lock_flag(&guard.state_dir);
        wipe_velocity_window(&guard.state_dir, guard.store.as_ref(), false);
        guard.in_process_velocity_instants.clear();
        guard.locked_by_harvest_guard = false;
        guard.unlocked = Some(new_unlocked_state(vault, false));
        drop(guard);
        self.status()
    }

    /// Enrolls a `< 20 MB` RAM hardware-biometric split-secret AutoFill slot after re-verifying
    /// the human Master Password + 512-bit Device Key (revoking any previously enrolled biometric slot).
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `current_master_password` - Active human Master Password.
    /// * `device_label` - Human-readable biometric slot label.
    ///
    /// # Returns
    /// * `Ok(())` once enrolled, or `Err(MobileVaultError)`.
    pub fn enroll_biometric_autofill(
        &self,
        current_master_password: String,
        device_label: String,
    ) -> Result<(), MobileVaultError> {
        let pw_zero = Zeroizing::new(current_master_password);
        let mut guard = self.lock_inner()?;
        if guard.unlocked.is_none() {
            return Err(MobileVaultError::AuthenticationFailed);
        }
        screen_distress_quiescing_guard(&mut guard, &self.session_epoch, &pw_zero)?;
        if pw_zero.is_empty() || pw_zero.len() > MAX_MOBILE_PASSWORD_BYTES {
            return Err(MobileVaultError::AuthenticationFailed);
        }

        let state_dir = guard.state_dir.clone();
        let store = Arc::clone(&guard.store);
        let keyfile_factor = load_device_key_factor(store.as_ref(), PRIMARY_DEVICE_KEY_ACCOUNT)?;
        let secret_pw = SecretString::from(pw_zero.as_str().to_owned());
        let label = sanitize_label(&device_label, "Mobile Biometrics");
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        invalidate_stale_caches_pre_mutation(active);
        enroll_biometric_internal(
            &mut active.vault,
            &state_dir,
            store.as_ref(),
            &secret_pw,
            &keyfile_factor,
            &label,
        )?;
        active.vault.flush_deferred_wal_checkpoint();
        sync_or_wipe_authenticated_slot_stamp(store.as_ref(), &active.vault);
        Ok(())
    }

    /// Revokes any enrolled hardware-biometric split-secret AutoFill slot and wipes its OS Keychain
    /// / Keystore and `.bio` split-secret artifacts after re-verifying the human Master Password +
    /// 512-bit Device Key.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `current_master_password` - Active human Master Password.
    ///
    /// # Returns
    /// * `Ok(())` once revoked and verified wiped, or `Err(MobileVaultError)`.
    pub fn revoke_biometric_autofill(
        &self,
        current_master_password: String,
    ) -> Result<(), MobileVaultError> {
        let pw_zero = Zeroizing::new(current_master_password);
        let mut guard = self.lock_inner()?;
        let (_secret_pw, keyfile_factor) =
            verify_human_step_up_on_guard(&mut guard, &self.session_epoch, &pw_zero)?;
        let secret_pw = SecretString::from(pw_zero.as_str().to_owned());
        let state_dir = guard.state_dir.clone();
        let store = Arc::clone(&guard.store);
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        invalidate_stale_caches_pre_mutation(active);

        let mut slot_ids = enrolled_biometric_slot_ids(&state_dir);
        for summary in active.vault.list_slots()? {
            if summary.label.starts_with("biometric:") && !slot_ids.contains(&summary.slot_id) {
                slot_ids.push(summary.slot_id);
            }
        }
        for bio_slot_id in slot_ids {
            let _ = active.vault.revoke_slot(
                UnlockFactors {
                    master_password: &secret_pw,
                    keyfile_factor: &keyfile_factor,
                    hardware_provider: None,
                    target_slot_id: None,
                },
                &bio_slot_id,
            );
        }
        active.vault.flush_deferred_wal_checkpoint();
        sync_or_wipe_authenticated_slot_stamp(store.as_ref(), &active.vault);
        if !wipe_biometric_directory_verified(&state_dir, store.as_ref()) {
            return Err(MobileVaultError::Storage {
                reason: "Failed to verify removal of local biometric split-secret artifacts."
                    .to_owned(),
            });
        }
        Ok(())
    }

    /// Unlocks the vault via the hardware-biometric split-secret slot (`19 MiB` RFC 9106 Argon2id
    /// floor, `< 20 MB` Jetsam RAM for iOS `ASCredentialProviderViewController` and Android
    /// `CoyoteAutofillService`) **without** eagerly loading `100k` item summaries, failing closed
    /// if the persistent `harvest-lock.flag` requires a human Master Password unlock.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `prompt` - Localized OS biometric prompt string.
    ///
    /// # Returns
    /// * `Ok(MobileVaultStatus)` on unlock, or `Err(MobileVaultError)`.
    pub fn unlock_with_biometric_fast(
        &self,
        prompt: String,
    ) -> Result<MobileVaultStatus, MobileVaultError> {
        let mut guard = self.lock_inner()?;
        if guard.locked_by_harvest_guard || has_harvest_lock_flag(&guard.state_dir) {
            self.bump_session_epoch();
            guard.unlocked = None;
            guard.locked_by_harvest_guard = true;
            return Err(MobileVaultError::HarvestLocked);
        }
        self.bump_session_epoch();
        guard.unlocked = None;
        if !is_nonempty_regular_file(&guard.vault_path) {
            return Err(MobileVaultError::AuthenticationFailed);
        }
        let (slot_id, os_half, file_factor) =
            load_biometric_split_halves(&guard.state_dir, guard.store.as_ref(), &prompt)?;
        let vault = Vault::open_with_factors(
            &guard.vault_path,
            UnlockFactors {
                master_password: &os_half,
                keyfile_factor: &file_factor,
                hardware_provider: None,
                target_slot_id: Some(slot_id),
            },
        )
        .map_err(|_| MobileVaultError::AuthenticationFailed)?;

        vault.set_defer_wal_checkpoint(true);
        guard.unlocked = Some(new_unlocked_state(vault, true));
        drop(guard);
        self.status()
    }

    /// Immediately bumps `session_epoch` (preempting any in-flight cloud/SAF sync), flushes
    /// deferred SQLite WAL commits, and drops and zeroizes all in-memory `DEK`s, subkeys, and
    /// cached item summaries without blocking on network/SAF I/O.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    ///
    /// # Returns
    /// * `()`.
    pub fn lock(&self) {
        self.bump_session_epoch();
        if let Ok(mut guard) = self.inner.lock() {
            if let Some(ref active) = guard.unlocked {
                active.vault.flush_deferred_wal_checkpoint();
            }
            guard.unlocked = None;
        }
    }

    /// Enrolls an Emergency Distress PIN after re-verifying the current Master Password + Device Key.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `current_master_password` - Active human Master Password.
    /// * `distress_pin` - New Emergency Distress PIN (`>= 8` chars, distinct from Master Password).
    ///
    /// # Returns
    /// * `Ok(())` or `Err(MobileVaultError)`.
    pub fn set_distress_pin(
        &self,
        current_master_password: String,
        distress_pin: String,
    ) -> Result<(), MobileVaultError> {
        let cur_zero = Zeroizing::new(current_master_password);
        let pin_zero = Zeroizing::new(distress_pin);
        let mut guard = self.lock_inner()?;
        let _ = verify_human_step_up_on_guard(&mut guard, &self.session_epoch, &cur_zero)?;

        let state_dir = guard.state_dir.clone();
        let vault_path = guard.vault_path.clone();
        let store = Arc::clone(&guard.store);
        let use_test_kdf = guard.use_testing_kdf;

        let kdf = make_human_kdf(use_test_kdf)?;
        enroll_mobile_distress_pin(
            &state_dir,
            store.as_ref(),
            &vault_path,
            cur_zero.as_str(),
            pin_zero.as_str(),
            kdf,
        )?;
        if let Some(ref mut active) = guard.unlocked {
            active.distress_configured_cache = Some(true);
        }
        Ok(())
    }

    /// Verifies a remembered Emergency Distress PIN on an active **unlocked** session in a
    /// rate-limited (`5` per `60s`), non-destructive check that NEVER triggers Distress shredding
    /// or locks the vault.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `candidate_pin` - Remembered Distress PIN candidate to test.
    ///
    /// # Returns
    /// * `Ok(true)` if `candidate_pin` matches the enrolled Distress PIN, `Ok(false)` otherwise,
    ///   or `Err(MobileVaultError)` if locked or rate-limited.
    pub fn verify_distress_pin(&self, candidate_pin: String) -> Result<bool, MobileVaultError> {
        let pin_zero = Zeroizing::new(candidate_pin);
        let mut guard = self.lock_inner()?;
        if guard.unlocked.is_none() {
            return Err(MobileVaultError::AuthenticationFailed);
        }
        let now = Instant::now();
        while let Some(&front) = guard.verify_distress_attempts.front() {
            if now.saturating_duration_since(front) > VERIFY_DISTRESS_WINDOW {
                guard.verify_distress_attempts.pop_front();
            } else {
                break;
            }
        }
        if guard.verify_distress_attempts.len() >= VERIFY_DISTRESS_MAX_ATTEMPTS {
            return Err(MobileVaultError::InvalidInput {
                reason: "Too many Distress PIN verification attempts. Wait 60 seconds and retry."
                    .to_owned(),
            });
        }
        guard.verify_distress_attempts.push_back(now);

        let state_dir = guard.state_dir.clone();
        let vault_path = guard.vault_path.clone();
        let store = Arc::clone(&guard.store);
        let matched =
            verify_mobile_distress_candidate(&state_dir, store.as_ref(), &vault_path, &pin_zero)?;
        Ok(matched.is_some())
    }

    /// Clears any enrolled Emergency Distress PIN after re-verifying the current Master Password.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `current_master_password` - Active human Master Password.
    ///
    /// # Returns
    /// * `Ok(())` or `Err(MobileVaultError)`.
    pub fn clear_distress_pin(
        &self,
        current_master_password: String,
    ) -> Result<(), MobileVaultError> {
        let cur_zero = Zeroizing::new(current_master_password);
        let mut guard = self.lock_inner()?;
        let _ = verify_human_step_up_on_guard(&mut guard, &self.session_epoch, &cur_zero)?;

        let state_dir = guard.state_dir.clone();
        let vault_path = guard.vault_path.clone();
        let store = Arc::clone(&guard.store);
        clear_mobile_distress_pin(&state_dir, store.as_ref(), &vault_path)?;
        if let Some(ref mut active) = guard.unlocked {
            active.distress_configured_cache = Some(false);
        }
        Ok(())
    }

    /// Rotates the human Master Password across unlocked slots and seals a refreshed `0x01` Setup
    /// Capsule while preserving the device's 512-bit Device Key and immutable `CYQ1` Recovery Kit
    /// (flushing the rotated `0x01` Setup Capsule to `transport` when provided).
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `current_master_password` - Active human Master Password.
    /// * `new_master_password` - Newly chosen Master Password (`1..=1024` bytes).
    /// * `transport` - Optional [`MobileBlindPoolTransport`] flushing the rotated `0x01` capsule immediately.
    ///
    /// # Returns
    /// * `Ok(())` once rotated, or `Err(MobileVaultError)`.
    pub fn rotate_master_password(
        &self,
        current_master_password: String,
        new_master_password: String,
        transport: Option<Box<dyn MobileBlindPoolTransport>>,
    ) -> Result<(), MobileVaultError> {
        let cur_zero = Zeroizing::new(current_master_password);
        let new_zero = Zeroizing::new(new_master_password);
        validate_password_input(&new_zero)?;

        let start_epoch = {
            let mut guard = self.lock_inner()?;
            let (cur_secret, keyfile_factor) =
                verify_human_step_up_on_guard(&mut guard, &self.session_epoch, &cur_zero)?;
            if verify_mobile_distress_candidate(
                &guard.state_dir,
                guard.store.as_ref(),
                &guard.vault_path,
                &new_zero,
            )?
            .is_some()
            {
                return Err(MobileVaultError::InvalidInput {
                    reason: "New Master Password must differ from your Emergency Distress PIN."
                        .to_owned(),
                });
            }
            let use_test_kdf = guard.use_testing_kdf;
            let store = Arc::clone(&guard.store);
            let Some(ref mut active) = guard.unlocked else {
                return Err(MobileVaultError::AuthenticationFailed);
            };
            invalidate_stale_caches_pre_mutation(active);
            let slots = active.vault.list_slots()?;
            let human_slot = slots
                .iter()
                .find(|s| !s.label.starts_with("biometric:"))
                .ok_or(MobileVaultError::AuthenticationFailed)?;
            let new_secret = SecretString::from(new_zero.as_str().to_owned());
            let new_kdf = make_human_kdf(use_test_kdf)?;
            let _ = active.vault.rotate_slot_credentials(
                UnlockFactors {
                    master_password: &cur_secret,
                    keyfile_factor: &keyfile_factor,
                    hardware_provider: None,
                    target_slot_id: Some(human_slot.slot_id),
                },
                NewSlotEnrollment {
                    label: human_slot.label.clone(),
                    master_password: &new_secret,
                    keyfile_factor: &keyfile_factor,
                    yubikey: None,
                    kdf_params: new_kdf,
                },
            )?;
            active.vault.flush_deferred_wal_checkpoint();
            sync_or_wipe_authenticated_slot_stamp(store.as_ref(), &active.vault);
            active.status_cache = None;
            self.session_epoch.load(AtomicOrdering::SeqCst)
        };

        if let Some(ref pool_transport) = transport {
            let _ = self.flush_capsules_preemptibly(start_epoch, pool_transport.as_ref())?;
        }
        Ok(())
    }

    /// Re-verifies the human Master Password + 512-bit Device Key and exports the vault's current
    /// immutable 37-byte `CYQ1` Recovery Kit QR matrix and grouped code.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `current_master_password` - Active human Master Password.
    ///
    /// # Returns
    /// * `Ok(MobileRecoveryKitView)` or `Err(MobileVaultError)`.
    pub fn export_recovery_kit(
        &self,
        current_master_password: String,
    ) -> Result<MobileRecoveryKitView, MobileVaultError> {
        let cur_zero = Zeroizing::new(current_master_password);
        let mut guard = self.lock_inner()?;
        let (cur_secret, keyfile_factor) =
            verify_human_step_up_on_guard(&mut guard, &self.session_epoch, &cur_zero)?;
        let Some(ref active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        let qr = active.vault.export_recovery_qr(UnlockFactors {
            master_password: &cur_secret,
            keyfile_factor: &keyfile_factor,
            hardware_provider: None,
            target_slot_id: None,
        })?;
        let channel_id = active.vault.sync_channel_id_hex()?;
        let fp = active.vault.public_key().short_fingerprint();
        Ok(MobileRecoveryKitView {
            blind_channel_id: channel_id,
            recovery_compact_code: qr.compact_code.clone(),
            recovery_grouped_code: qr.grouped_code.clone(),
            recovery_qr_size: u32::try_from(qr.qr_size).unwrap_or(41),
            recovery_qr_modules: qr.qr_modules.clone(),
            public_key_fingerprint: fp,
        })
    }

    /// Rotates the vault's 37-byte `CYQ1` Recovery Kit (`recovery_seed` and 64-hex blind channel),
    /// publishing the new channel's `0x01` Setup Capsule, `0x03` checkpoint, `0x04` CAS slices,
    /// refreshed `0x07` Emergency Capsule, and Quantum-8 decoys outside the controller lock when
    /// `transport` is provided.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `current_master_password` - Active human Master Password.
    /// * `transport` - Optional [`MobileBlindPoolTransport`] receiving `<new_channel_id_hex>/`.
    ///
    /// # Returns
    /// * `Ok(MobileRecoveryKitView)` carrying the newly rotated `CYQ1` kit, or `Err(MobileVaultError)`.
    pub fn rotate_recovery_kit(
        &self,
        current_master_password: String,
        transport: Option<Box<dyn MobileBlindPoolTransport>>,
    ) -> Result<MobileRecoveryKitView, MobileVaultError> {
        let _sync_guard = self
            .sync_mutex
            .lock()
            .map_err(|_| MobileVaultError::AuthenticationFailed)?;
        let cur_zero = Zeroizing::new(current_master_password);

        let (start_epoch, prepared) = {
            let mut guard = self.lock_inner()?;
            let (cur_secret, keyfile_factor) =
                verify_human_step_up_on_guard(&mut guard, &self.session_epoch, &cur_zero)?;
            let profile = if guard.use_testing_kdf {
                BootstrapKdfProfile::Testing
            } else {
                BootstrapKdfProfile::Production
            };
            let Some(ref mut active) = guard.unlocked else {
                return Err(MobileVaultError::AuthenticationFailed);
            };
            let prep = active.vault.prepare_recovery_kit_rotation(
                UnlockFactors {
                    master_password: &cur_secret,
                    keyfile_factor: &keyfile_factor,
                    hardware_provider: None,
                    target_slot_id: None,
                },
                profile,
            )?;
            (self.session_epoch.load(AtomicOrdering::SeqCst), prep)
        };

        let minted_chaff = if let Some(ref pool_transport) = transport {
            self.ensure_session_epoch(start_epoch)?;
            publish_emergency_cutover_channel(pool_transport.as_ref(), &prepared)?
        } else {
            Vec::new()
        };

        let mut guard = self.lock_inner()?;
        if self.session_epoch.load(AtomicOrdering::SeqCst) != start_epoch
            || guard.unlocked.is_none()
        {
            if let Some(ref pool_transport) = transport
                && prepared.new_channel_id_hex != prepared.old_channel_id_hex
            {
                rollback_published_rotation_channel(
                    pool_transport.as_ref(),
                    &prepared,
                    &minted_chaff,
                );
            }
            return Err(MobileVaultError::AuthenticationFailed);
        }
        let store = Arc::clone(&guard.store);
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        invalidate_stale_caches_pre_mutation(active);
        let new_channel = prepared.new_channel_id_hex.clone();
        let qr = active
            .vault
            .commit_recovery_kit_rotation(prepared, &minted_chaff)?;
        active.vault.flush_deferred_wal_checkpoint();
        sync_or_wipe_authenticated_slot_stamp(store.as_ref(), &active.vault);
        active.status_cache = None;
        let fp = active.vault.public_key().short_fingerprint();

        Ok(MobileRecoveryKitView {
            blind_channel_id: new_channel,
            recovery_compact_code: qr.compact_code.clone(),
            recovery_grouped_code: qr.grouped_code.clone(),
            recovery_qr_size: u32::try_from(qr.qr_size).unwrap_or(41),
            recovery_qr_modules: qr.qr_modules.clone(),
            public_key_fingerprint: fp,
        })
    }

    /// Lists recorded Anti-Harvesting Velocity Guard incidents stored inside `DEK`-encrypted `SlotsManifest`.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    ///
    /// # Returns
    /// * `Ok(Vec<MobileHarvestIncidentView>)` ordered newest-first, or `Err(MobileVaultError)`.
    pub fn list_harvest_incidents(
        &self,
    ) -> Result<Vec<MobileHarvestIncidentView>, MobileVaultError> {
        let guard = self.lock_inner()?;
        let Some(ref active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        let posture = active.vault.status_posture()?;
        let mut out: Vec<MobileHarvestIncidentView> = posture
            .security_state
            .harvest_incidents
            .iter()
            .rev()
            .map(harvest_incident_to_mobile)
            .collect();
        out.truncate(16);
        Ok(out)
    }

    /// Acknowledges all pending Anti-Harvesting Velocity Guard incidents after re-verifying the
    /// human Master Password + 512-bit Device Key.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `current_master_password` - Active human Master Password.
    ///
    /// # Returns
    /// * `Ok(())` once acknowledged, or `Err(MobileVaultError)`.
    pub fn acknowledge_harvest_incident(
        &self,
        current_master_password: String,
    ) -> Result<(), MobileVaultError> {
        let cur_zero = Zeroizing::new(current_master_password);
        let mut guard = self.lock_inner()?;
        let _ = verify_human_step_up_on_guard(&mut guard, &self.session_epoch, &cur_zero)?;
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        invalidate_stale_caches_pre_mutation(active);
        let now_unix = current_unix_secs();
        let posture = active.vault.status_posture()?;
        let unacked_ids: Vec<Uuid> = posture
            .security_state
            .harvest_incidents
            .iter()
            .filter(|inc| inc.acknowledged_at_unix.is_none())
            .map(|inc| inc.incident_id)
            .collect();
        for inc_id in unacked_ids {
            active
                .vault
                .acknowledge_harvest_incident(&inc_id, now_unix)?;
        }
        refresh_summary_stamps_only(active)?;
        Ok(())
    }

    /// Queries paginated, non-secret item summaries from the lazy `100k`-scale `MobileSummaryIndex`
    /// using conjunctive token matching and `select_nth_unstable_by` partial sorting (`< 5 ms`,
    /// `0` heap allocations per comparison, `0` SQLite decrypts on warm hits).
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `search_query` - Optional case-insensitive conjunctive search query.
    /// * `category` - Optional [`MobileItemType`] filter.
    /// * `personal_folder_id` - Optional Personal Folder UUID filter.
    /// * `folder_id` - Optional Shared Folder UUID filter.
    /// * `favorites_only` - Restrict results to favorited items.
    /// * `include_trashed` - When `true`, returns only Trash items; when `false`, active items only.
    /// * `offset` - Zero-based pagination offset.
    /// * `limit` - Maximum items returned (`1..=200`).
    ///
    /// # Returns
    /// * `Ok(Vec<MobileItemSummary>)` or `Err(MobileVaultError)`.
    #[allow(clippy::too_many_arguments)]
    pub fn query_items(
        &self,
        search_query: Option<String>,
        category: Option<MobileItemType>,
        personal_folder_id: Option<String>,
        folder_id: Option<String>,
        favorites_only: bool,
        include_trashed: bool,
        offset: u32,
        limit: u32,
    ) -> Result<Vec<MobileItemSummary>, MobileVaultError> {
        let target_personal = parse_optional_uuid(personal_folder_id.as_deref())?;
        let target_shared = parse_optional_uuid(folder_id.as_deref())?;
        let target_type = category.map(ItemType::from);
        let tokens: Vec<Zeroizing<String>> = search_query
            .as_deref()
            .unwrap_or("")
            .split_whitespace()
            .take(16)
            .map(|tok| Zeroizing::new(tok.to_lowercase()))
            .collect();
        let capped_limit = (limit as usize).clamp(1, 200);
        let skip_n = offset as usize;

        let mut guard = self.lock_inner()?;
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        let index = ensure_summary_index(active)?;

        let mut matched_indices: Vec<usize> = Vec::new();
        for (idx, entry) in index.entries.iter().enumerate() {
            let s = &entry.summary;
            if s.trashed_at_unix.is_some() != include_trashed {
                continue;
            }
            if favorites_only && !s.favorite {
                continue;
            }
            if let Some(kind) = target_type
                && s.item_type != kind
            {
                continue;
            }
            if let Some(pfid) = target_personal
                && s.personal_folder_id != Some(pfid)
            {
                continue;
            }
            if let Some(sfid) = target_shared
                && s.folder_id != Some(sfid)
            {
                continue;
            }
            if !tokens.is_empty()
                && !tokens
                    .iter()
                    .all(|tok| entry.packed_lower.contains(tok.as_str()))
            {
                continue;
            }
            matched_indices.push(idx);
        }

        let total = matched_indices.len();
        let start = skip_n.min(total);
        let end = start.saturating_add(capped_limit).min(total);
        if start >= end {
            return Ok(Vec::new());
        }

        let entries = &index.entries;
        let cmp_entries = |&ia: &usize, &ib: &usize| -> Ordering {
            match (entries.get(ia), entries.get(ib)) {
                (Some(a), Some(b)) => b
                    .summary
                    .favorite
                    .cmp(&a.summary.favorite)
                    .then_with(|| a.title_lower().cmp(b.title_lower()))
                    .then_with(|| a.summary.title.cmp(&b.summary.title))
                    .then_with(|| a.summary.id.cmp(&b.summary.id)),
                _ => ia.cmp(&ib),
            }
        };

        if matched_indices.len() > end {
            let _ = matched_indices.select_nth_unstable_by(end - 1, &cmp_entries);
        }
        if let Some(prefix) = matched_indices.get_mut(..end) {
            if start > 0 && start < prefix.len() {
                let _ = prefix.select_nth_unstable_by(start, &cmp_entries);
            }
            if let Some(window) = prefix.get_mut(start..) {
                window.sort_unstable_by(&cmp_entries);
            }
        }

        let slice = matched_indices.get(start..end).unwrap_or_default();
        let mut out = Vec::with_capacity(slice.len());
        for &idx in slice {
            if let Some(entry) = entries.get(idx) {
                out.push(summary_to_mobile(&entry.summary));
            }
        }
        Ok(out)
    }

    /// Ranks non-secret login autofill candidates (evaluating BOTH primary `url` and
    /// `ItemSummary.additional_urls`) for a validated `https://`, loopback `http://`, or signed
    /// Android APK `android://<64-hex-sha256>@<package>` origin.
    ///
    /// Serves from `MobileSummaryIndex` in `0` SQLite decrypts when already warm, or streams
    /// `vault_items` in bounded `512`-row `< 2 MB` batches via [`Vault::visit_summaries_streaming`]
    /// into a `ZeroizeOnDrop` per-origin candidate cache when `summary_index` is `None` so
    /// subsequent AutoFill live-search keystrokes run with `0` SQLite decrypts.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `request_origin` - Web URL/origin or `android://<cert_sha256>@<package>` identifier.
    /// * `search_query` - Optional conjunctive user filter string.
    ///
    /// # Returns
    /// * `Ok(Vec<MobileAutofillCandidate>)` or `Err(MobileVaultError)`.
    pub fn autofill_candidates_for_origin(
        &self,
        request_origin: String,
        search_query: Option<String>,
    ) -> Result<Vec<MobileAutofillCandidate>, MobileVaultError> {
        let parsed_origin = ParsedAutofillOrigin::parse(&request_origin)?;
        let tokens: Vec<Zeroizing<String>> = search_query
            .as_deref()
            .unwrap_or("")
            .split_whitespace()
            .take(16)
            .map(|tok| Zeroizing::new(tok.to_lowercase()))
            .collect();
        let now_unix = current_unix_secs();

        let mut guard = self.lock_inner()?;
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };

        if let Some(ref idx) = active.summary_index
            && !idx.is_fresh(&active.vault)?
        {
            active.summary_index = None;
        }

        if active.summary_index.is_none() {
            let canonical_key = parsed_origin.canonical_origin();
            let cur_epoch = active.vault.items_mutation_epoch();
            let cur_dv = active.vault.current_sqlite_data_version()?;
            let origin_cache_fresh = active.autofill_origin_cache.as_ref().is_some_and(|c| {
                c.canonical_origin_key == canonical_key
                    && c.mutation_epoch == cur_epoch
                    && c.sqlite_data_version == cur_dv
            });
            if !origin_cache_fresh {
                active.autofill_origin_cache = None;
                let mut matched_entries: Vec<CachedOriginLoginEntry> = Vec::new();
                active.vault.visit_summaries_streaming(|s| {
                    if s.item_type == ItemType::Login
                        && s.trashed_at_unix.is_none()
                        && !s.expires_at_unix.is_some_and(|exp| exp <= now_unix)
                        && let Some(base_rank) = best_origin_match_rank(
                            s.url.as_deref(),
                            &s.additional_urls,
                            &parsed_origin,
                        )
                    {
                        matched_entries.push(CachedOriginLoginEntry::from_summary(&s, base_rank));
                    }
                    Ok(())
                })?;
                matched_entries.sort_unstable_by(compare_cached_origin_entries);
                active.autofill_origin_cache = Some(CachedAutofillOrigin {
                    canonical_origin_key: canonical_key,
                    mutation_epoch: cur_epoch,
                    sqlite_data_version: cur_dv,
                    entries: matched_entries,
                });
            }

            let cache = active
                .autofill_origin_cache
                .as_ref()
                .ok_or(MobileVaultError::AuthenticationFailed)?;
            let mut out = Vec::with_capacity(cache.entries.len().min(MAX_AUTOFILL_CANDIDATES));
            for entry in &cache.entries {
                if entry.expires_at_unix.is_some_and(|exp| exp <= now_unix) {
                    continue;
                }
                if !tokens.is_empty()
                    && !tokens
                        .iter()
                        .all(|tok| entry.packed_lower.contains(tok.as_str()))
                {
                    continue;
                }
                out.push(autofill_candidate_from_cached_entry(entry));
                if out.len() >= MAX_AUTOFILL_CANDIDATES {
                    break;
                }
            }
            return Ok(out);
        }

        let index = ensure_summary_index(active)?;
        let mut ranked: Vec<(AutofillMatchRank, usize)> = Vec::new();
        for (idx, entry) in index.entries.iter().enumerate() {
            let s = &entry.summary;
            if s.item_type != ItemType::Login
                || s.trashed_at_unix.is_some()
                || s.expires_at_unix.is_some_and(|exp| exp <= now_unix)
            {
                continue;
            }
            let Some(rank) =
                best_origin_match_rank(s.url.as_deref(), &s.additional_urls, &parsed_origin)
            else {
                continue;
            };
            if !tokens.is_empty()
                && !tokens
                    .iter()
                    .all(|tok| entry.packed_lower.contains(tok.as_str()))
            {
                continue;
            }
            ranked.push((rank, idx));
        }

        let entries = &index.entries;
        let cmp_ranked = |&(ra, ia): &(AutofillMatchRank, usize),
                          &(rb, ib): &(AutofillMatchRank, usize)| {
            match (entries.get(ia), entries.get(ib)) {
                (Some(a), Some(b)) => compare_autofill_indexed(ra, a, rb, b),
                _ => ia.cmp(&ib),
            }
        };

        if ranked.len() > MAX_AUTOFILL_CANDIDATES {
            let _ = ranked.select_nth_unstable_by(MAX_AUTOFILL_CANDIDATES - 1, &cmp_ranked);
            ranked.truncate(MAX_AUTOFILL_CANDIDATES);
        }
        ranked.sort_unstable_by(&cmp_ranked);

        let mut out = Vec::with_capacity(ranked.len());
        for (rank, idx) in ranked {
            if let Some(entry) = entries.get(idx) {
                out.push(autofill_candidate_from_summary(rank, &entry.summary));
            }
        }
        Ok(out)
    }

    /// Decrypts a single login credential in `O(1)` (`1` primary-key lookup, `< 20 MB` Jetsam-safe
    /// at `100k` items) for iOS/Android OS AutoFill strictly after enforcing the cross-process
    /// `10-in-10s` Velocity Guard and re-verifying `record_matches_autofill_origin` in Rust.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `request_origin` - Validated `https://`, loopback `http://`, or `android://<sha256>@<pkg>` origin.
    /// * `item_id` - Requested login item UUID string.
    ///
    /// # Returns
    /// * `Ok(MobileAutofillCredential)` or `Err(MobileVaultError)` (`HarvestLocked` on 10th burst target).
    pub fn autofill_fill_credential(
        &self,
        request_origin: String,
        item_id: String,
    ) -> Result<MobileAutofillCredential, MobileVaultError> {
        let parsed_origin = ParsedAutofillOrigin::parse(&request_origin)?;
        let uuid = parse_uuid(&item_id)?;
        let now_unix = current_unix_secs();

        let mut guard = self.lock_inner()?;
        check_and_record_velocity_guard(
            &mut guard,
            &self.session_epoch,
            uuid,
            false,
            SecretAccessKind::AutofillFill,
        )?;
        let Some(ref active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        let record = active.vault.get_item(&uuid)?;
        if record.item_type != ItemType::Login
            || record.trashed_at_unix.is_some()
            || record_matches_autofill_origin(&record, &parsed_origin).is_none()
        {
            return Err(MobileVaultError::AuthenticationFailed);
        }
        let totp_code = record
            .totp
            .as_deref()
            .filter(|t| !t.trim().is_empty())
            .and_then(|raw| TotpConfig::parse(raw).ok())
            .and_then(|cfg| cfg.generate_at(u64::try_from(now_unix).unwrap_or(0)).ok())
            .map(|snap| snap.code.as_str().to_owned());

        Ok(MobileAutofillCredential {
            item_id: uuid.to_string(),
            title: record.title.clone(),
            username: record.username.clone(),
            password: record.password.clone(),
            totp_code,
        })
    }

    /// Decrypts a single item's unified detail view (covering all 6 [`MobileItemType`] categories)
    /// under the cross-process `10-in-10s` Velocity Guard.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `item_id` - Item UUID string.
    ///
    /// # Returns
    /// * `Ok(MobileItemDetail)` or `Err(MobileVaultError)`.
    pub fn get_item_detail(&self, item_id: String) -> Result<MobileItemDetail, MobileVaultError> {
        let uuid = parse_uuid(&item_id)?;
        let mut guard = self.lock_inner()?;
        check_and_record_velocity_guard(
            &mut guard,
            &self.session_epoch,
            uuid,
            false,
            SecretAccessKind::ItemReveal,
        )?;
        let Some(ref active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        let record = active.vault.get_item(&uuid)?;
        if record.kind != RecordKind::Real {
            return Err(MobileVaultError::NotFound);
        }
        let attachment_count = active
            .vault
            .list_files_filtered(None, Some(uuid))
            .map(|files| {
                u32::try_from(files.iter().filter(|f| f.trashed_at_unix.is_none()).count())
                    .unwrap_or(u32::MAX)
            })
            .unwrap_or(0);
        Ok(record_to_mobile_detail(uuid, &record, attachment_count))
    }

    /// Decrypts a single item's Login detail view under the cross-process `10-in-10s` Velocity Guard.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `item_id` - Item UUID string.
    ///
    /// # Returns
    /// * `Ok(MobileLoginDetail)` or `Err(MobileVaultError)`.
    pub fn get_login_detail(&self, item_id: String) -> Result<MobileLoginDetail, MobileVaultError> {
        let detail = self.get_item_detail(item_id)?;
        Ok(MobileLoginDetail {
            item_id: detail.item_id.clone(),
            revision: detail.revision,
            title: detail.title.clone(),
            username: detail.username.clone(),
            password: detail.password.clone(),
            url: detail.url.clone(),
            notes: detail.notes.clone(),
            has_totp: detail.has_totp,
            favorite: detail.favorite,
            tags: detail.tags.clone(),
            custom_fields: detail.custom_fields.clone(),
        })
    }

    /// Decrypts a single secret field for concealed/expiring clipboard copy under the `10-in-10s`
    /// Velocity Guard.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `item_id` - Item UUID string.
    /// * `field` - Requested [`MobileSecretField`].
    ///
    /// # Returns
    /// * `Ok(String)` decrypted secret value, or `Err(MobileVaultError)`.
    pub fn get_item_secret(
        &self,
        item_id: String,
        field: MobileSecretField,
    ) -> Result<String, MobileVaultError> {
        let uuid = parse_uuid(&item_id)?;
        let mut guard = self.lock_inner()?;
        check_and_record_velocity_guard(
            &mut guard,
            &self.session_epoch,
            uuid,
            false,
            SecretAccessKind::SecretCopy,
        )?;
        let Some(ref active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        let record = active.vault.get_item(&uuid)?;
        let value = match field {
            MobileSecretField::PasswordOrPrimary => match record.item_type {
                ItemType::SecureNote => record.notes.clone().unwrap_or_default(),
                ItemType::PaymentCard => match &record.details {
                    Some(ItemDetails::PaymentCard(c)) => c.card_number.clone(),
                    _ => String::new(),
                },
                ItemType::Identity => match &record.details {
                    Some(ItemDetails::Identity(id)) => id
                        .id_number
                        .clone()
                        .unwrap_or_else(|| record.password.clone()),
                    _ => record.password.clone(),
                },
                ItemType::SshKey => match &record.details {
                    Some(ItemDetails::SshKey(s)) => s.private_key.clone(),
                    _ => String::new(),
                },
                _ => record.password.clone(),
            },
            MobileSecretField::Notes => record.notes.clone().unwrap_or_default(),
            MobileSecretField::CardCvv => match &record.details {
                Some(ItemDetails::PaymentCard(c)) => c.cvv.clone().unwrap_or_default(),
                _ => String::new(),
            },
            MobileSecretField::CardPin => match &record.details {
                Some(ItemDetails::PaymentCard(c)) => c.pin.clone().unwrap_or_default(),
                _ => String::new(),
            },
            MobileSecretField::IdentityIdNumber => match &record.details {
                Some(ItemDetails::Identity(id)) => id.id_number.clone().unwrap_or_default(),
                _ => String::new(),
            },
            MobileSecretField::CustomField { index } => record
                .custom_fields
                .get(index as usize)
                .map(|f| f.value.clone())
                .unwrap_or_default(),
        };
        if value.is_empty() {
            return Err(MobileVaultError::NotFound);
        }
        Ok(value)
    }

    /// Generates the current live TOTP verification code for `item_id` under the `10-in-10s` Velocity Guard.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `item_id` - Item UUID string.
    ///
    /// # Returns
    /// * `Ok(MobileTotpCode)` or `Err(MobileVaultError)`.
    pub fn generate_totp(&self, item_id: String) -> Result<MobileTotpCode, MobileVaultError> {
        let uuid = parse_uuid(&item_id)?;
        let mut guard = self.lock_inner()?;
        check_and_record_velocity_guard(
            &mut guard,
            &self.session_epoch,
            uuid,
            false,
            SecretAccessKind::TotpCode,
        )?;
        let Some(ref active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        let record = active.vault.get_item(&uuid)?;
        let raw_totp = record
            .totp
            .as_deref()
            .ok_or_else(|| MobileVaultError::InvalidInput {
                reason: "Item has no 2FA secret configured.".to_owned(),
            })?;
        let snap = TotpConfig::parse(raw_totp)?.generate_now()?;
        Ok(MobileTotpCode {
            code: snap.code.as_str().to_owned(),
            period: snap.period,
            seconds_remaining: snap.seconds_remaining,
            digits: snap.digits,
        })
    }

    /// Creates or updates any of the 6 [`MobileItemType`] categories (`Login`, `SecureNote`,
    /// `PaymentCard`, `Identity`, `SshKey`, `ApiCredential`), stripping bare `"https://"` / `"http://"`
    /// placeholder URLs, supporting explicit `clear_totp`, enforcing human Step-Up on shared-folder
    /// promotion, flushing WAL on secret rotation, and updating `MobileSummaryIndex` in `O(1)`.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `input` - Unified [`MobileItemInput`] payload.
    ///
    /// # Returns
    /// * `Ok(String)` committed item UUID string, or `Err(MobileVaultError)`.
    pub fn save_item(&self, mut input: MobileItemInput) -> Result<String, MobileVaultError> {
        let clean_title = input.title.trim().to_owned();
        if clean_title.is_empty() {
            input.zeroize();
            return Err(MobileVaultError::InvalidInput {
                reason: "Item title cannot be empty.".to_owned(),
            });
        }
        let target_id = parse_optional_uuid(input.item_id.as_deref())?;
        let target_personal = parse_optional_uuid(input.personal_folder_id.as_deref())?;
        let target_shared = parse_optional_uuid(input.folder_id.as_deref())?;

        let mut guard = self.lock_inner()?;
        if guard.unlocked.is_none() {
            input.zeroize();
            return Err(MobileVaultError::AuthenticationFailed);
        }

        let existing_record = if let Some(existing_id) = target_id {
            let Some(ref active) = guard.unlocked else {
                input.zeroize();
                return Err(MobileVaultError::AuthenticationFailed);
            };
            let loaded = active.vault.get_item(&existing_id)?;
            if loaded.kind != RecordKind::Real {
                input.zeroize();
                return Err(MobileVaultError::NotFound);
            }
            Some(loaded)
        } else {
            None
        };

        let existing_folder = existing_record.as_ref().and_then(|r| r.folder_id);
        if existing_folder.is_some() && target_shared != existing_folder {
            input.zeroize();
            return Err(MobileVaultError::InvalidInput {
                reason:
                    "Use unshare_item_to_personal to clone a shared item out of a Shared Folder."
                        .to_owned(),
            });
        }
        // Promoting an unshared/new item into a Shared Folder requires non-biometric human Step-Up!
        if target_shared.is_some() && existing_folder != target_shared {
            let step_pw = Zeroizing::new(input.step_up_master_password.take().unwrap_or_default());
            let _ = verify_human_step_up_on_guard(&mut guard, &self.session_epoch, &step_pw)?;
        }

        let Some(ref mut active) = guard.unlocked else {
            input.zeroize();
            return Err(MobileVaultError::AuthenticationFailed);
        };
        invalidate_stale_caches_pre_mutation(active);

        let canonical_username = match input.item_type {
            MobileItemType::Login | MobileItemType::SshKey => input.username.trim().to_owned(),
            _ => String::new(),
        };
        let canonical_password = Zeroizing::new(match input.item_type {
            MobileItemType::Login | MobileItemType::ApiCredential => input.password.clone(),
            _ => String::new(),
        });

        let mut secret_rotated = false;
        let mut record = match existing_record {
            Some(mut existing) => {
                if existing.password != canonical_password.as_str() {
                    secret_rotated = true;
                }
                existing.item_type = ItemType::from(input.item_type);
                existing
            }
            None => VaultRecord {
                kind: RecordKind::Real,
                revision: 1,
                title: String::new(),
                username: String::new(),
                password: String::new(),
                item_type: ItemType::from(input.item_type),
                totp: None,
                details: None,
                custom_fields: Vec::new(),
                password_history: Vec::new(),
                history_cleared_hlc: HlcTimestamp::default(),
                url: None,
                notes: None,
                updated_at_unix: current_unix_secs(),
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
            },
        };

        record.title = clean_title;
        record.username = canonical_username;
        record.password = canonical_password.as_str().to_owned();
        record.url = normalize_optional_url(input.url.as_deref());
        record.notes = normalize_optional_multiline(input.notes.as_deref());
        record.favorite = input.favorite;
        record.folder_id = target_shared;
        record.personal_folder_id = if target_shared.is_some() {
            None
        } else {
            target_personal
        };
        record.tags = input
            .tags
            .iter()
            .map(|t| t.trim().to_owned())
            .filter(|t| !t.is_empty())
            .collect();

        if input.clear_totp {
            if record.totp.is_some() {
                secret_rotated = true;
            }
            record.totp = None;
        } else if let Some(ref raw_totp) = input.totp_uri {
            let trimmed = raw_totp.trim();
            if !trimmed.is_empty() {
                let _ = TotpConfig::parse(trimmed)?;
                if record.totp.as_deref() != Some(trimmed) {
                    secret_rotated = true;
                }
                record.totp = Some(trimmed.to_owned());
            }
        }

        let preserved_links: Vec<CustomField> = record
            .custom_fields
            .iter()
            .filter(|cf| cf.kind == CustomFieldKind::ItemLink)
            .cloned()
            .collect();
        let mut parsed_fields = parse_mobile_custom_fields(&input.custom_fields)?;
        for link in preserved_links {
            if !parsed_fields
                .iter()
                .any(|cf| cf.kind == CustomFieldKind::ItemLink && cf.value == link.value)
            {
                parsed_fields.push(link);
            }
        }
        record.custom_fields = parsed_fields;

        let new_details = build_item_details_from_input(&input)?;
        if record.details != new_details {
            secret_rotated = true;
        }
        record.details = new_details;
        input.zeroize();

        let commit_res = if let Some(id) = target_id {
            active.vault.update_item(&id, &record).map(|_| id)
        } else {
            active.vault.add_item(&record)
        };
        record.zeroize();
        let committed_id = commit_res?;
        if secret_rotated {
            active.vault.flush_deferred_wal_checkpoint();
        }
        upsert_cached_summary(active, &committed_id)?;
        Ok(committed_id.to_string())
    }

    /// Creates or updates a [`MobileItemType::Login`] item (`item_id = None` creates a new item;
    /// `Some(uuid)` updates an existing [`ItemType::Login`] record, rejecting non-Login item types),
    /// stripping bare `"https://"` / `"http://"` placeholder URLs and updating `MobileSummaryIndex` in `O(1)`.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `item_id` - Optional existing Login item UUID string to update.
    /// * `title` - Login title (`1..=256` chars).
    /// * `username` - Login username or email.
    /// * `password` - Login password.
    /// * `url` - Optional website URL or `android://<sha256>@<pkg>` URI.
    /// * `totp_uri` - Optional `otpauth://` or Base32 TOTP seed.
    /// * `preserve_existing_totp` - Keep existing TOTP seed when `totp_uri` is `None`.
    /// * `notes` - Optional encrypted notes.
    /// * `favorite` - Favorite flag.
    /// * `tags` - Tag list.
    ///
    /// # Returns
    /// * `Ok(String)` committed item UUID string, or `Err(MobileVaultError)`.
    #[allow(clippy::too_many_arguments)]
    pub fn save_login(
        &self,
        item_id: Option<String>,
        title: String,
        username: String,
        password: String,
        url: Option<String>,
        totp_uri: Option<String>,
        preserve_existing_totp: bool,
        notes: Option<String>,
        favorite: bool,
        tags: Vec<String>,
    ) -> Result<String, MobileVaultError> {
        let mut existing_pfid = None;
        let mut existing_sfid = None;
        let mut existing_cfs = Vec::new();
        if let Some(ref raw_id) = item_id
            && !raw_id.trim().is_empty()
        {
            let uid = parse_uuid(raw_id)?;
            let guard = self.lock_inner()?;
            let Some(ref active) = guard.unlocked else {
                return Err(MobileVaultError::AuthenticationFailed);
            };
            let loaded = active.vault.get_item(&uid)?;
            if loaded.kind != RecordKind::Real || loaded.item_type != ItemType::Login {
                return Err(MobileVaultError::InvalidInput {
                    reason: "save_login can only update Login items.".to_owned(),
                });
            }
            existing_pfid = loaded.personal_folder_id.map(|u| u.to_string());
            existing_sfid = loaded.folder_id.map(|u| u.to_string());
            existing_cfs = custom_fields_to_mobile(&loaded.custom_fields);
        }
        let clear_totp = match totp_uri.as_deref() {
            Some(s) if s.trim().is_empty() => true,
            None => !preserve_existing_totp,
            _ => false,
        };
        self.save_item(MobileItemInput {
            item_id,
            item_type: MobileItemType::Login,
            title,
            username,
            password,
            url,
            notes,
            totp_uri,
            clear_totp,
            favorite,
            personal_folder_id: existing_pfid,
            folder_id: existing_sfid,
            step_up_master_password: None,
            tags,
            custom_fields: existing_cfs,
            card: None,
            identity: None,
            ssh_key: None,
            api_credential: None,
        })
    }

    /// Moves `item_id` into encrypted Trash (or restores it when `trashed == false`).
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `item_id` - Target item UUID string.
    /// * `trashed` - `true` to move to Trash; `false` to restore.
    ///
    /// # Returns
    /// * `Ok(())` or `Err(MobileVaultError)`.
    pub fn set_item_trashed(&self, item_id: String, trashed: bool) -> Result<(), MobileVaultError> {
        let uuid = parse_uuid(&item_id)?;
        let mut guard = self.lock_inner()?;
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        invalidate_stale_caches_pre_mutation(active);
        let (_, summary) = if trashed {
            active.vault.trash_item_with_summary(&uuid)?
        } else {
            active.vault.restore_item_with_summary(&uuid)?
        };
        let epoch = active.vault.items_mutation_epoch();
        let dv = active.vault.current_sqlite_data_version()?;
        if let Some(ref mut idx) = active.summary_index {
            idx.upsert(summary, epoch, dv);
        }
        Ok(())
    }

    /// Permanently deletes `item_id` (and any attached files) by replacing them with scrubbed CRDT
    /// tombstones and immediately flushing the SQLite WAL checkpoint.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `item_id` - Target item UUID string.
    ///
    /// # Returns
    /// * `Ok(())` once scrubbed and deleted, or `Err(MobileVaultError)`.
    pub fn delete_item(&self, item_id: String) -> Result<(), MobileVaultError> {
        let uuid = parse_uuid(&item_id)?;
        let mut guard = self.lock_inner()?;
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        invalidate_stale_caches_pre_mutation(active);
        active.vault.delete_item(&uuid)?;
        active.vault.flush_deferred_wal_checkpoint();
        remove_cached_summary(active, &uuid)?;
        Ok(())
    }

    /// Permanently purges all items and files currently inside encrypted Trash and immediately
    /// flushes the SQLite WAL checkpoint.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    ///
    /// # Returns
    /// * `Ok(u32)` count of permanently deleted Trash records, or `Err(MobileVaultError)`.
    pub fn empty_trash(&self) -> Result<u32, MobileVaultError> {
        let mut guard = self.lock_inner()?;
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        invalidate_stale_caches_pre_mutation(active);
        let removed = active.vault.empty_trash_entries()?;
        active.vault.flush_deferred_wal_checkpoint();
        let epoch = active.vault.items_mutation_epoch();
        let dv = active.vault.current_sqlite_data_version()?;
        if let Some(ref mut idx) = active.summary_index {
            for (id, _) in &removed {
                idx.remove(id, epoch, dv);
            }
        }
        Ok(u32::try_from(removed.len()).unwrap_or(u32::MAX))
    }

    /// Lists all Personal Folders (`RecordKind::PersonalFolder`) sorted case-insensitively by name.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    ///
    /// # Returns
    /// * `Ok(Vec<MobilePersonalFolderView>)` or `Err(MobileVaultError)`.
    pub fn list_personal_folders(&self) -> Result<Vec<MobilePersonalFolderView>, MobileVaultError> {
        let guard = self.lock_inner()?;
        let Some(ref active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        let mut out: Vec<MobilePersonalFolderView> = active
            .vault
            .list_personal_folders()?
            .into_iter()
            .map(|f| MobilePersonalFolderView {
                folder_id: f.folder_id.to_string(),
                name: f.name.clone(),
                revision: f.revision,
                updated_at_unix: f.updated_at_unix,
            })
            .collect();
        out.sort_by_key(|a| a.name.to_lowercase());
        Ok(out)
    }

    /// Creates a new encrypted Personal Folder (`RecordKind::PersonalFolder`).
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `name` - Personal folder display name (`1..=128` chars).
    ///
    /// # Returns
    /// * `Ok(String)` created folder UUID string, or `Err(MobileVaultError)`.
    pub fn create_personal_folder(&self, name: String) -> Result<String, MobileVaultError> {
        let mut guard = self.lock_inner()?;
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        invalidate_stale_caches_pre_mutation(active);
        let fid = active.vault.create_personal_folder(name.trim())?;
        refresh_summary_stamps_only(active)?;
        Ok(fid.to_string())
    }

    /// Renames an existing Personal Folder (`folder_id`).
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `folder_id` - Personal folder UUID string.
    /// * `new_name` - Updated folder display name (`1..=128` chars).
    ///
    /// # Returns
    /// * `Ok(())` or `Err(MobileVaultError)`.
    pub fn rename_personal_folder(
        &self,
        folder_id: String,
        new_name: String,
    ) -> Result<(), MobileVaultError> {
        let fid = parse_uuid(&folder_id)?;
        let mut guard = self.lock_inner()?;
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        invalidate_stale_caches_pre_mutation(active);
        active.vault.rename_personal_folder(&fid, new_name.trim())?;
        refresh_summary_stamps_only(active)?;
        Ok(())
    }

    /// Deletes Personal Folder `folder_id`, unfiling any member items back to unfiled personal
    /// scope and updating affected entries in `MobileSummaryIndex` in `O(|affected|)`.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `folder_id` - Personal folder UUID string.
    ///
    /// # Returns
    /// * `Ok(())` or `Err(MobileVaultError)`.
    pub fn delete_personal_folder(&self, folder_id: String) -> Result<(), MobileVaultError> {
        let fid = parse_uuid(&folder_id)?;
        let mut guard = self.lock_inner()?;
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        invalidate_stale_caches_pre_mutation(active);
        let unfiled_ids = active.vault.delete_personal_folder(&fid)?;
        active.vault.flush_deferred_wal_checkpoint();
        if active.summary_index.is_some() {
            let mut all_ok = true;
            for id in &unfiled_ids {
                if upsert_cached_summary(active, id).is_err() {
                    active.summary_index = None;
                    all_ok = false;
                    break;
                }
            }
            if all_ok {
                refresh_summary_stamps_only(active)?;
            }
        }
        Ok(())
    }

    /// Lists all post-quantum Shared Folders (`RecordKind::SharedFolder`) enrolled in this vault.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    ///
    /// # Returns
    /// * `Ok(Vec<MobileSharedFolderView>)` or `Err(MobileVaultError)`.
    pub fn list_shared_folders(&self) -> Result<Vec<MobileSharedFolderView>, MobileVaultError> {
        let guard = self.lock_inner()?;
        let Some(ref active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        let mut out: Vec<MobileSharedFolderView> = active
            .vault
            .list_shared_folders()?
            .into_iter()
            .map(|f| MobileSharedFolderView {
                folder_id: f.folder_id.to_string(),
                name: f.name.clone(),
                key_epoch: f.key_epoch,
                member_count: u32::try_from(f.member_count).unwrap_or(u32::MAX),
                is_owner: f.is_owner,
            })
            .collect();
        out.sort_by_key(|a| a.name.to_lowercase());
        Ok(out)
    }

    /// Lists the owner and invited member roster for Shared Folder `folder_id`.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `folder_id` - Shared folder UUID string.
    ///
    /// # Returns
    /// * `Ok(Vec<MobileSharedFolderMemberView>)` or `Err(MobileVaultError)`.
    pub fn list_shared_folder_members(
        &self,
        folder_id: String,
    ) -> Result<Vec<MobileSharedFolderMemberView>, MobileVaultError> {
        let fid = parse_uuid(&folder_id)?;
        let guard = self.lock_inner()?;
        let Some(ref active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        let rec = active.vault.shared_folder_record(&fid)?;
        let meta = rec
            .shared_folder
            .as_ref()
            .ok_or(MobileVaultError::NotFound)?;
        let mut roster = Vec::with_capacity(meta.members.len().saturating_add(1));
        if !meta
            .members
            .iter()
            .any(|m| m.fingerprint == meta.owner_fingerprint)
        {
            roster.push(MobileSharedFolderMemberView {
                label: "Owner".to_owned(),
                fingerprint: meta.owner_fingerprint.clone(),
                is_owner: true,
            });
        }
        for m in &meta.members {
            roster.push(MobileSharedFolderMemberView {
                label: m.label.clone(),
                fingerprint: m.fingerprint.clone(),
                is_owner: m.fingerprint == meta.owner_fingerprint,
            });
        }
        Ok(roster)
    }

    /// Creates a new owner-managed post-quantum Shared Folder (`RecordKind::SharedFolder`) so
    /// mobile devices can collaborate over `<data_dir>/<shared_channel>/` `0x05`/`0x06` pools.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `folder_name` - Shared folder title (`1..=256` chars).
    ///
    /// # Returns
    /// * `Ok(String)` created shared folder UUID string, or `Err(MobileVaultError)`.
    pub fn create_shared_folder(&self, folder_name: String) -> Result<String, MobileVaultError> {
        let mut guard = self.lock_inner()?;
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        invalidate_stale_caches_pre_mutation(active);
        let folder_id = active.vault.create_shared_folder(folder_name.trim())?;
        refresh_summary_stamps_only(active)?;
        Ok(folder_id.to_string())
    }

    /// Invites a canonical `.coyote-contact` ([`RecipientKeyBundle`]) JSON card to owner-managed
    /// Shared Folder `folder_id` and returns the serialized [`FolderInviteEnvelope`] JSON.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `folder_id` - Shared folder UUID string.
    /// * `member_label` - Human-readable member label (`1..=64` chars).
    /// * `contact_card_json` - Recipient's canonical `.coyote-contact` [`RecipientKeyBundle`] JSON.
    ///
    /// # Returns
    /// * `Ok(String)` serialized [`FolderInviteEnvelope`] JSON, or `Err(MobileVaultError)`.
    pub fn invite_shared_folder_member_json(
        &self,
        folder_id: String,
        member_label: String,
        contact_card_json: String,
    ) -> Result<String, MobileVaultError> {
        let fid = parse_uuid(&folder_id)?;
        let bundle = parse_canonical_contact_card(&contact_card_json)?;
        let mut guard = self.lock_inner()?;
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        invalidate_stale_caches_pre_mutation(active);
        let envelope = active.vault.invite_folder_member(
            &fid,
            &sanitize_label(&member_label, "Member"),
            &bundle,
        )?;
        refresh_summary_stamps_only(active)?;
        serde_json::to_string(&envelope).map_err(|_| MobileVaultError::InvalidInput {
            reason: "Failed to serialize shared-folder invite.".to_owned(),
        })
    }

    /// Accepts a serialized [`FolderInviteEnvelope`] JSON into this mobile vault.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `invite_json` - Serialized [`FolderInviteEnvelope`] JSON from the folder owner.
    ///
    /// # Returns
    /// * `Ok(String)` accepted shared folder UUID string, or `Err(MobileVaultError)`.
    pub fn accept_shared_folder_invite_json(
        &self,
        invite_json: String,
    ) -> Result<String, MobileVaultError> {
        let inv_zero = Zeroizing::new(invite_json);
        let envelope: FolderInviteEnvelope = serde_json::from_str(inv_zero.trim())
            .map_err(|_| MobileVaultError::AuthenticationFailed)?;
        let mut guard = self.lock_inner()?;
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        invalidate_stale_caches_pre_mutation(active);
        let folder_id = active.vault.accept_folder_invite(&envelope)?;
        refresh_summary_stamps_only(active)?;
        Ok(folder_id.to_string())
    }

    /// Revokes `member_fingerprint` from owner-managed Shared Folder `folder_id` (advancing
    /// `key_epoch` with a fresh 256-bit `FEK` and post-quantum grants for surviving members) after
    /// re-verifying human Step-Up credentials, optionally publishing the re-keyed `0x06` bundle to
    /// `transport` outside the controller lock.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `current_master_password` - Active human Master Password.
    /// * `folder_id` - Shared folder UUID string.
    /// * `member_fingerprint` - Grouped or lowercase 32-hex member fingerprint to revoke.
    /// * `transport` - Optional [`MobileBlindPoolTransport`] publishing the re-keyed `0x06` bundle.
    ///
    /// # Returns
    /// * `Ok(())` once revoked, or `Err(MobileVaultError)`.
    pub fn revoke_shared_folder_member(
        &self,
        current_master_password: String,
        folder_id: String,
        member_fingerprint: String,
        transport: Option<Box<dyn MobileBlindPoolTransport>>,
    ) -> Result<(), MobileVaultError> {
        let _sync_guard = self
            .sync_mutex
            .lock()
            .map_err(|_| MobileVaultError::AuthenticationFailed)?;
        let cur_zero = Zeroizing::new(current_master_password);
        let fid = parse_uuid(&folder_id)?;

        let (start_epoch, bundle) = {
            let mut guard = self.lock_inner()?;
            let _ = verify_human_step_up_on_guard(&mut guard, &self.session_epoch, &cur_zero)?;
            let Some(ref mut active) = guard.unlocked else {
                return Err(MobileVaultError::AuthenticationFailed);
            };
            invalidate_stale_caches_pre_mutation(active);
            let b = active
                .vault
                .revoke_folder_member(&fid, &member_fingerprint)?;
            active.vault.flush_deferred_wal_checkpoint();
            refresh_summary_stamps_only(active)?;
            (self.session_epoch.load(AtomicOrdering::SeqCst), b)
        };

        if let Some(ref pool_transport) = transport {
            let check_preempted = || self.ensure_session_epoch(start_epoch);
            let mut with_vault =
                |step: &mut dyn FnMut(&mut Vault) -> Result<(), MobileVaultError>| {
                    self.with_epoch_bound_vault(start_epoch, step)
                };
            publish_shared_revocation_bundle_preemptible(
                &mut with_vault,
                &check_preempted,
                pool_transport.as_ref(),
                fid,
                &bundle,
            )?;
        }
        Ok(())
    }

    /// Assigns personal `item_id` into Shared Folder `folder_id` (or clones/tombstones back to
    /// personal scope when `folder_id` is `None`) after verifying non-biometric human Step-Up
    /// credentials (`Master Password + Device Key`).
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `current_master_password` - Active human Master Password.
    /// * `item_id` - Item UUID string.
    /// * `folder_id` - Optional target Shared Folder UUID string.
    ///
    /// # Returns
    /// * `Ok(())` once updated, or `Err(MobileVaultError)`.
    pub fn assign_item_to_shared_folder(
        &self,
        current_master_password: String,
        item_id: String,
        folder_id: Option<String>,
    ) -> Result<(), MobileVaultError> {
        let target_fid = parse_optional_uuid(folder_id.as_deref())?;
        let Some(fid) = target_fid else {
            let _ = self.unshare_item_to_personal(current_master_password, item_id)?;
            return Ok(());
        };
        let pw_zero = Zeroizing::new(current_master_password);
        let iid = parse_uuid(&item_id)?;

        let mut guard = self.lock_inner()?;
        let _ = verify_human_step_up_on_guard(&mut guard, &self.session_epoch, &pw_zero)?;
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        invalidate_stale_caches_pre_mutation(active);
        let mut record = active.vault.get_item(&iid)?;
        if record.folder_id.is_some() && record.folder_id != Some(fid) {
            record.zeroize();
            return Err(MobileVaultError::InvalidInput {
                reason: "Unshare item to personal scope before moving to another Shared Folder."
                    .to_owned(),
            });
        }
        record.folder_id = Some(fid);
        record.personal_folder_id = None;
        let update_res = active.vault.update_item(&iid, &record);
        record.zeroize();
        let _ = update_res?;
        upsert_cached_summary(active, &iid)?;
        Ok(())
    }

    /// Clones a shared-folder item (`item_id`) and any attached files into a fresh personal item
    /// UUID (`folder_id = None`) and tombstones the original shared UUID (`delete_item`) so peers
    /// converge cleanly over CRDT sync, gated behind human Step-Up authentication.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `current_master_password` - Active human Master Password.
    /// * `item_id` - Shared item UUID string to unshare.
    ///
    /// # Returns
    /// * `Ok(String)` newly minted personal item UUID string, or `Err(MobileVaultError)`.
    pub fn unshare_item_to_personal(
        &self,
        current_master_password: String,
        item_id: String,
    ) -> Result<String, MobileVaultError> {
        let pw_zero = Zeroizing::new(current_master_password);
        let iid = parse_uuid(&item_id)?;

        let mut guard = self.lock_inner()?;
        let _ = verify_human_step_up_on_guard(&mut guard, &self.session_epoch, &pw_zero)?;
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        invalidate_stale_caches_pre_mutation(active);
        let existing = active.vault.get_item(&iid)?;
        if existing.kind != RecordKind::Real {
            return Err(MobileVaultError::NotFound);
        }
        if existing.folder_id.is_none() {
            return Err(MobileVaultError::InvalidInput {
                reason: "Item is already in your personal vault.".to_owned(),
            });
        }
        if existing.trashed_at_unix.is_some() {
            return Err(MobileVaultError::InvalidInput {
                reason: "Restore item from Trash before unsharing.".to_owned(),
            });
        }

        let attached_summaries: Vec<FileSummary> = active
            .vault
            .list_files_filtered(None, Some(iid))?
            .into_iter()
            .filter(|f| f.trashed_at_unix.is_none())
            .collect();
        let mut attached_payloads = Vec::with_capacity(attached_summaries.len());
        for fs_meta in attached_summaries {
            attached_payloads.push(active.vault.get_file(&fs_meta.id)?);
        }

        let now_unix = current_unix_secs();
        let mut cloned = existing;
        cloned.revision = 1;
        cloned.folder_id = None;
        cloned.personal_folder_id = None;
        cloned.updated_at_unix = now_unix;
        cloned.hlc = HlcTimestamp::default();
        cloned.clocks = None;

        let new_id = active.vault.add_item(&cloned)?;
        cloned.zeroize();

        for dec_file in &attached_payloads {
            let add_res = active.vault.add_file(NewFileInput {
                filename: dec_file.summary.filename.clone(),
                mime_type: dec_file.summary.mime_type.clone(),
                notes: dec_file.summary.notes.clone(),
                updated_at_unix: now_unix,
                folder_id: None,
                parent_id: Some(new_id),
                bytes: dec_file.bytes.as_slice(),
            });
            if let Err(err) = add_res {
                let _ = active.vault.delete_item(&new_id);
                active.summary_index = None;
                return Err(err.into());
            }
        }

        active.vault.delete_item(&iid)?;
        active.vault.flush_deferred_wal_checkpoint();
        remove_cached_summary(active, &iid)?;
        upsert_cached_summary(active, &new_id)?;
        Ok(new_id.to_string())
    }

    /// Lists non-secret encrypted file metadata (`<= 12 MiB` files) without decrypting `64 KiB`
    /// `vault_blocks` chunks (`0` SQLite reads when `attached_to_item_id` has no attachments!).
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `attached_to_item_id` - Optional parent item UUID filter.
    /// * `include_trashed` - When `true`, returns trashed files; when `false`, active files only.
    ///
    /// # Returns
    /// * `Ok(Vec<MobileFileSummary>)` or `Err(MobileVaultError)`.
    pub fn list_files(
        &self,
        attached_to_item_id: Option<String>,
        include_trashed: bool,
    ) -> Result<Vec<MobileFileSummary>, MobileVaultError> {
        let parent_uuid = parse_optional_uuid(attached_to_item_id.as_deref())?;
        let guard = self.lock_inner()?;
        let Some(ref active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        let files = active.vault.list_files_filtered(None, parent_uuid)?;
        Ok(files
            .into_iter()
            .filter(|f| f.trashed_at_unix.is_some() == include_trashed)
            .map(file_summary_to_mobile)
            .collect())
    }

    /// Encrypts and stores a file or item attachment (`<= 12 MiB`) into the quantized `64 KiB`
    /// `vault_blocks` pool, inheriting any parent item's `folder_id` automatically.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `filename` - Sanitized filename (`1..=255` chars, no path separators).
    /// * `mime_type` - MIME content type (defaults to `"application/octet-stream"` when blank).
    /// * `bytes` - Raw plaintext bytes (`<= 12,582,912` bytes), zeroized on drop.
    /// * `attached_to_item_id` - Optional parent item UUID string.
    /// * `folder_id` - Optional Shared Folder UUID string.
    ///
    /// # Returns
    /// * `Ok(String)` created file UUID string, or `Err(MobileVaultError)`.
    pub fn add_file_bytes(
        &self,
        filename: String,
        mime_type: String,
        bytes: Vec<u8>,
        attached_to_item_id: Option<String>,
        folder_id: Option<String>,
    ) -> Result<String, MobileVaultError> {
        let zero_bytes = Zeroizing::new(bytes);
        if zero_bytes.len() > MAX_FILE_BYTES {
            return Err(MobileVaultError::InvalidInput {
                reason: "Encrypted file attachments cannot exceed 12 MiB.".to_owned(),
            });
        }
        let parent_uuid = parse_optional_uuid(attached_to_item_id.as_deref())?;
        let explicit_folder = parse_optional_uuid(folder_id.as_deref())?;
        let clean_mime = {
            let trimmed = mime_type.trim();
            if trimmed.is_empty() {
                DEFAULT_MIME_TYPE.to_owned()
            } else {
                trimmed.to_owned()
            }
        };

        let mut guard = self.lock_inner()?;
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        invalidate_stale_caches_pre_mutation(active);
        let resolved_folder = if let Some(pid) = parent_uuid {
            let parent = active.vault.get_item(&pid)?;
            explicit_folder.or(parent.folder_id)
        } else {
            explicit_folder
        };

        let fid = active.vault.add_file(NewFileInput {
            filename: filename.trim().to_owned(),
            mime_type: clean_mime,
            notes: None,
            updated_at_unix: current_unix_secs(),
            folder_id: resolved_folder,
            parent_id: parent_uuid,
            bytes: zero_bytes.as_slice(),
        })?;
        if let Some(pid) = parent_uuid {
            upsert_cached_summary(active, &pid)?;
        } else {
            refresh_summary_stamps_only(active)?;
        }
        Ok(fid.to_string())
    }

    /// Decrypts and verifies (`SHA-384`) the full plaintext bytes of `file_id` after enforcing the
    /// cross-process `10-in-10s` Velocity Guard (grouping attached files under their parent item).
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `file_id` - File UUID string.
    ///
    /// # Returns
    /// * `Ok(Vec<u8>)` verified plaintext file bytes, or `Err(MobileVaultError)`.
    pub fn get_file_bytes(&self, file_id: String) -> Result<Vec<u8>, MobileVaultError> {
        let fid = parse_uuid(&file_id)?;
        let mut guard = self.lock_inner()?;
        let (target_id, is_standalone_file) = {
            let Some(ref active) = guard.unlocked else {
                return Err(MobileVaultError::AuthenticationFailed);
            };
            let meta = active.vault.get_file_summary(&fid)?;
            match meta.parent_id {
                Some(pid) => (pid, false),
                None => (fid, true),
            }
        };
        check_and_record_velocity_guard(
            &mut guard,
            &self.session_epoch,
            target_id,
            is_standalone_file,
            SecretAccessKind::FileRead,
        )?;
        let Some(ref active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        let decrypted = active.vault.get_file(&fid)?;
        Ok(decrypted.bytes.as_slice().to_vec())
    }

    /// Permanently deletes encrypted file `file_id` and flushes the SQLite WAL checkpoint.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `file_id` - File UUID string.
    ///
    /// # Returns
    /// * `Ok(())` once deleted, or `Err(MobileVaultError)`.
    pub fn delete_file(&self, file_id: String) -> Result<(), MobileVaultError> {
        let fid = parse_uuid(&file_id)?;
        let mut guard = self.lock_inner()?;
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        invalidate_stale_caches_pre_mutation(active);
        let parent_id = active
            .vault
            .get_file_summary(&fid)
            .ok()
            .and_then(|s| s.parent_id);
        active.vault.delete_file(&fid)?;
        active.vault.flush_deferred_wal_checkpoint();
        if let Some(pid) = parent_id {
            if upsert_cached_summary(active, &pid).is_err() {
                active.summary_index = None;
            }
        } else {
            refresh_summary_stamps_only(active)?;
        }
        Ok(())
    }

    /// Runs a Step-Up authenticated local Lookout vault audit (`weak`, `reused`, `missing_two_factor`,
    /// `expired`, `expiring_soon`) in pure Rust without transmitting passwords over the network.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `current_master_password` - Active human Master Password.
    ///
    /// # Returns
    /// * `Ok(MobileLookoutReport)` or `Err(MobileVaultError)`.
    pub fn run_lookout_audit(
        &self,
        current_master_password: String,
    ) -> Result<MobileLookoutReport, MobileVaultError> {
        let pw_zero = Zeroizing::new(current_master_password);
        let mut guard = self.lock_inner()?;
        let _ = verify_human_step_up_on_guard(&mut guard, &self.session_epoch, &pw_zero)?;
        let Some(ref active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        let report = active.vault.audit_lookout(current_unix_secs())?;
        let findings = report
            .items
            .iter()
            .map(|item| MobileLookoutFinding {
                item_id: item.item_id.to_string(),
                title: item.title.clone(),
                item_type: MobileItemType::from(item.item_type),
                issues: item
                    .issues
                    .iter()
                    .map(|iss| match iss {
                        LookoutIssue::WeakPassword => "weak_password".to_owned(),
                        LookoutIssue::ReusedPassword => "reused_password".to_owned(),
                        LookoutIssue::MissingTwoFactor => "missing_two_factor".to_owned(),
                        LookoutIssue::Expired => "expired".to_owned(),
                        LookoutIssue::ExpiringSoon => "expiring_soon".to_owned(),
                    })
                    .collect(),
            })
            .collect();
        Ok(MobileLookoutReport {
            health_score: report.health_score,
            weak_passwords: u32::try_from(report.weak_passwords).unwrap_or(u32::MAX),
            reused_passwords: u32::try_from(report.reused_passwords).unwrap_or(u32::MAX),
            missing_two_factor: u32::try_from(report.missing_two_factor).unwrap_or(u32::MAX),
            expiring_or_expired: u32::try_from(report.expiring_or_expired).unwrap_or(u32::MAX),
            findings,
        })
    }

    /// Generates an unbiased CSPRNG random password in Rust (`lowercase = true`).
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `length` - Password length (`12..=128`).
    /// * `uppercase` - Include `A..=Z`.
    /// * `digits` - Include `2..=9`.
    /// * `symbols` - Include ASCII symbols.
    ///
    /// # Returns
    /// * `Ok(String)` generated password, or `Err(MobileVaultError)`.
    pub fn generate_password(
        &self,
        length: u8,
        uppercase: bool,
        digits: bool,
        symbols: bool,
    ) -> Result<String, MobileVaultError> {
        self.generate_password_full(length, true, uppercase, digits, symbols)
    }

    /// Generates an unbiased CSPRNG random password with full character-class controls in Rust.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `length` - Password length (`12..=128`).
    /// * `lowercase` - Include `a..=z`.
    /// * `uppercase` - Include `A..=Z`.
    /// * `digits` - Include `2..=9`.
    /// * `symbols` - Include ASCII symbols.
    ///
    /// # Returns
    /// * `Ok(String)` generated password, or `Err(MobileVaultError)`.
    pub fn generate_password_full(
        &self,
        length: u8,
        lowercase: bool,
        uppercase: bool,
        digits: bool,
        symbols: bool,
    ) -> Result<String, MobileVaultError> {
        let out = generate_random_password(&PasswordGeneratorSpec {
            length: usize::from(length),
            lowercase,
            uppercase,
            digits,
            symbols,
        })?;
        Ok(out.as_str().to_owned())
    }

    /// Generates an unbiased CSPRNG EFF Short Wordlist #2 passphrase (`separator = '-'`) in Rust.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `words` - Number of words (`4..=12`).
    /// * `capitalize` - Title-case each word.
    /// * `include_number` - Append a random digit.
    ///
    /// # Returns
    /// * `Ok(String)` generated passphrase, or `Err(MobileVaultError)`.
    pub fn generate_passphrase(
        &self,
        words: u8,
        capitalize: bool,
        include_number: bool,
    ) -> Result<String, MobileVaultError> {
        self.generate_passphrase_full(words, "-".to_owned(), capitalize, include_number)
    }

    /// Generates an unbiased CSPRNG EFF Short Wordlist #2 passphrase with configurable separator.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `words` - Number of words (`4..=12`).
    /// * `separator` - Single-character word separator (e.g., `"-"`, `"."`, `"_"`).
    /// * `capitalize` - Title-case each word.
    /// * `include_number` - Append a random digit.
    ///
    /// # Returns
    /// * `Ok(String)` generated passphrase, or `Err(MobileVaultError)`.
    pub fn generate_passphrase_full(
        &self,
        words: u8,
        separator: String,
        capitalize: bool,
        include_number: bool,
    ) -> Result<String, MobileVaultError> {
        let mut chars = separator.chars();
        let sep = chars.next().unwrap_or('-');
        if chars.next().is_some() || sep.is_control() {
            return Err(MobileVaultError::InvalidInput {
                reason: "Passphrase separator must be a single printable character.".to_owned(),
            });
        }
        let out = generate_eff_passphrase(&PassphraseGeneratorSpec {
            words: usize::from(words),
            separator: sep,
            capitalize,
            include_number,
        })?;
        Ok(out.as_str().to_owned())
    }

    /// Generates an OpenSSH (`Ed25519`, `ECDSA-P256`, or `ECDSA-P384`) keypair in pure Rust.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `algorithm` - Requested [`MobileSshKeyAlgorithm`].
    /// * `comment` - Optional OpenSSH key comment.
    ///
    /// # Returns
    /// * `Ok(MobileSshKeypair)` or `Err(MobileVaultError)`.
    pub fn generate_ssh_keypair(
        &self,
        algorithm: MobileSshKeyAlgorithm,
        comment: Option<String>,
    ) -> Result<MobileSshKeypair, MobileVaultError> {
        let generated = generate_openssh_keypair(algorithm.into(), comment.as_deref())?;
        Ok(MobileSshKeypair {
            key_type: generated.key_type,
            public_key: generated.public_key,
            private_key: generated.private_key.as_str().to_owned(),
            fingerprint: generated.fingerprint,
        })
    }

    /// Stores or clears a synced BYOK SimpleLogin API key inside `system:integrations:v1`.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `api_key` - Optional SimpleLogin API key (`None` or empty disables BYOK SimpleLogin).
    /// * `custom_base_url` - Optional custom SimpleLogin HTTPS host.
    ///
    /// # Returns
    /// * `Ok(())` or `Err(MobileVaultError)`.
    pub fn configure_simplelogin(
        &self,
        api_key: Option<String>,
        custom_base_url: Option<String>,
    ) -> Result<(), MobileVaultError> {
        let key_zero = api_key.map(Zeroizing::new);
        let mut guard = self.lock_inner()?;
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        invalidate_stale_caches_pre_mutation(active);
        let mut settings = active.vault.integration_settings()?;
        match key_zero
            .as_ref()
            .map(|k| Zeroizing::new(k.trim().to_owned()))
            .filter(|k| !k.is_empty())
        {
            Some(clean_key) => {
                settings.simplelogin_mode = ProviderMode::Byok;
                settings.simplelogin_api_key = Some(clean_key);
                settings.simplelogin_base_url = custom_base_url
                    .map(|u| u.trim().to_owned())
                    .filter(|u| !u.is_empty());
            }
            None => {
                settings.simplelogin_mode = ProviderMode::Disabled;
                settings.simplelogin_api_key = None;
            }
        }
        let _ = active.vault.set_integration_settings(settings)?;
        active.status_cache = None;
        refresh_summary_stamps_only(active)?;
        Ok(())
    }

    /// Mints a random SimpleLogin word alias using the SSRF-hardened `rustls` integration client.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `note` - Optional domain/context note attached to the alias.
    ///
    /// # Returns
    /// * `Ok(String)` created email alias address, or `Err(MobileVaultError)`.
    pub fn create_simplelogin_alias(
        &self,
        note: Option<String>,
    ) -> Result<String, MobileVaultError> {
        self.create_simplelogin_alias_with_kind(MobileAliasKind::Word, note)
    }

    /// Mints a random SimpleLogin email alias (`Word` or `Uuid`) outside the controller lock so
    /// outbound HTTPS requests never block `lock()` on backgrounding.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `kind` - [`MobileAliasKind`] (`Word` or `Uuid`).
    /// * `note` - Optional domain/context note attached to the alias.
    ///
    /// # Returns
    /// * `Ok(String)` created email alias address, or `Err(MobileVaultError)`.
    pub fn create_simplelogin_alias_with_kind(
        &self,
        kind: MobileAliasKind,
        note: Option<String>,
    ) -> Result<String, MobileVaultError> {
        let (start_epoch, provider) = {
            let guard = self.lock_inner()?;
            let Some(ref active) = guard.unlocked else {
                return Err(MobileVaultError::AuthenticationFailed);
            };
            let s = active.vault.integration_settings()?;
            let provider =
                guard
                    .providers
                    .alias_provider(&s)
                    .map_err(|e| MobileVaultError::Network {
                        reason: e.to_string(),
                    })?;
            (self.session_epoch.load(AtomicOrdering::SeqCst), provider)
        };
        let created = provider
            .create_random(RandomAliasKind::from(kind), note.as_deref())
            .map_err(|e| MobileVaultError::Network {
                reason: e.to_string(),
            })?;
        self.ensure_session_epoch(start_epoch)?;
        Ok(created.alias.clone())
    }

    /// Synchronizes the unlocked mobile vault against a callback [`MobileBlindPoolTransport`]
    /// without holding the controller mutex across cloud/SAF I/O so `lock()` preempts immediately.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `transport` - Platform [`MobileBlindPoolTransport`].
    ///
    /// # Returns
    /// * `Ok(MobileSyncReport)` or `Err(MobileVaultError)`.
    pub fn sync_with_transport(
        &self,
        transport: Box<dyn MobileBlindPoolTransport>,
    ) -> Result<MobileSyncReport, MobileVaultError> {
        let _sync_guard = self
            .sync_mutex
            .lock()
            .map_err(|_| MobileVaultError::AuthenticationFailed)?;
        let start_epoch = {
            let guard = self.lock_inner()?;
            if guard.unlocked.is_none() {
                return Err(MobileVaultError::AuthenticationFailed);
            }
            self.session_epoch.load(AtomicOrdering::SeqCst)
        };

        let check_preempted = || self.ensure_session_epoch(start_epoch);
        let mut with_vault = |step: &mut dyn FnMut(&mut Vault) -> Result<(), MobileVaultError>| {
            self.with_epoch_bound_vault(start_epoch, step)
        };
        let report = sync_vault_with_transport_preemptible(
            &mut with_vault,
            &check_preempted,
            transport.as_ref(),
        )?;

        let mut guard = self.lock_inner()?;
        if self.session_epoch.load(AtomicOrdering::SeqCst) != start_epoch {
            return Err(MobileVaultError::AuthenticationFailed);
        }
        if let Some(ref mut active) = guard.unlocked {
            invalidate_stale_caches_pre_mutation(active);
        }
        Ok(report)
    }

    /// Synchronizes the unlocked mobile vault against a local POSIX directory.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `data_dir_path` - Path to the Vault Data Folder.
    ///
    /// # Returns
    /// * `Ok(MobileSyncReport)` or `Err(MobileVaultError)`.
    pub fn sync_directory(
        &self,
        data_dir_path: String,
    ) -> Result<MobileSyncReport, MobileVaultError> {
        let transport = DirectoryBlindPoolTransport::new(PathBuf::from(data_dir_path))?;
        self.sync_with_transport(Box::new(transport))
    }

    /// Exports this vault's canonical post-quantum `.coyote-contact` ([`RecipientKeyBundle`])
    /// public-key card as JSON, 100% wire-compatible with Coyote Desktop and `coyote export-pubkey`.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    ///
    /// # Returns
    /// * `Ok(String)` serialized [`RecipientKeyBundle`] JSON, or `Err(MobileVaultError)`.
    pub fn export_contact_card_json(&self) -> Result<String, MobileVaultError> {
        let guard = self.lock_inner()?;
        let Some(ref active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        let bundle = RecipientKeyBundle::from_public_key(active.vault.public_key());
        serde_json::to_string_pretty(&bundle).map_err(|_| MobileVaultError::InvalidInput {
            reason: "Failed to serialize contact card.".to_owned(),
        })
    }

    /// Configures `ADR-036` Trusted Contact Emergency Recovery (`2-of-3`, `1-of-1`, up to `8`
    /// contacts) after re-verifying the human Master Password + Device Key, immediately flushing
    /// the `0x07` Emergency Capsule and Quantum-8 decoys outside the controller lock when
    /// `transport` is provided.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `current_master_password` - Active human Master Password.
    /// * `owner_display_name` - Owner name displayed on contacts' Guardian Passes.
    /// * `threshold` - Quorum `M` (`1..=guardians.len()`).
    /// * `cooldown_hours` - Waiting timer (`0 | 24 | 48 | 72`).
    /// * `verification_question` - Optional personal live-call prompt.
    /// * `guardians` - Enrolled contacts (`1..=8`) with canonical `.coyote-contact` JSON cards.
    /// * `transport` - Optional [`MobileBlindPoolTransport`] flushing `0x07` immediately when configured.
    ///
    /// # Returns
    /// * `Ok(Vec<MobileEmergencyInvite>)` containing `CYGI1-...` tokens, or `Err(MobileVaultError)`.
    #[allow(clippy::too_many_arguments)]
    pub fn configure_emergency_recovery(
        &self,
        current_master_password: String,
        owner_display_name: String,
        threshold: u8,
        cooldown_hours: u16,
        verification_question: Option<String>,
        guardians: Vec<MobileGuardianInput>,
        transport: Option<Box<dyn MobileBlindPoolTransport>>,
    ) -> Result<Vec<MobileEmergencyInvite>, MobileVaultError> {
        let pw_zero = Zeroizing::new(current_master_password);
        let mut parsed_guardians = Vec::with_capacity(guardians.len());
        for g in guardians {
            let bundle = parse_canonical_contact_card(&g.contact_card_json).map_err(|_| {
                MobileVaultError::InvalidInput {
                    reason: format!("Invalid .coyote-contact JSON for '{}'.", g.label),
                }
            })?;
            parsed_guardians.push(GuardianEnrollmentInput {
                label: g.label,
                public_key_bundle: bundle,
            });
        }

        let (start_epoch, configured) = {
            let mut guard = self.lock_inner()?;
            let (secret_pw, keyfile_factor) =
                verify_human_step_up_on_guard(&mut guard, &self.session_epoch, &pw_zero)?;
            let Some(ref mut active) = guard.unlocked else {
                return Err(MobileVaultError::AuthenticationFailed);
            };
            invalidate_stale_caches_pre_mutation(active);
            let cfg = active.vault.configure_emergency_recovery(
                UnlockFactors {
                    master_password: &secret_pw,
                    keyfile_factor: &keyfile_factor,
                    hardware_provider: None,
                    target_slot_id: None,
                },
                EmergencyPolicySpec {
                    owner_display_name,
                    threshold,
                    cooldown_hours,
                    verification_question,
                    guardians: parsed_guardians,
                },
                current_unix_secs(),
            )?;
            active.status_cache = None;
            refresh_summary_stamps_only(active)?;
            (self.session_epoch.load(AtomicOrdering::SeqCst), cfg)
        };

        if let Some(ref pool_transport) = transport {
            let _ = self.flush_capsules_preemptibly(start_epoch, pool_transport.as_ref())?;
        }

        Ok(configured
            .invites
            .into_iter()
            .map(|(meta, token)| MobileEmergencyInvite {
                guardian_index: meta.guardian_index,
                label: meta.label.clone(),
                fingerprint: meta.fingerprint.clone(),
                invite_token: token,
            })
            .collect())
    }

    /// Disables Trusted Contact Emergency Recovery on this vault after re-verifying the human
    /// Master Password + Device Key, retiring active `0x07` Emergency Capsules (and unlinking +
    /// re-quantizing `<channel_hex>` immediately when `transport` is provided).
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `current_master_password` - Active human Master Password.
    /// * `transport` - Optional [`MobileBlindPoolTransport`] unlinking retired `0x07` objects immediately.
    ///
    /// # Returns
    /// * `Ok(())` once disabled, or `Err(MobileVaultError)`.
    pub fn disable_emergency_recovery(
        &self,
        current_master_password: String,
        transport: Option<Box<dyn MobileBlindPoolTransport>>,
    ) -> Result<(), MobileVaultError> {
        let pw_zero = Zeroizing::new(current_master_password);
        let start_epoch = {
            let mut guard = self.lock_inner()?;
            let (secret_pw, keyfile_factor) =
                verify_human_step_up_on_guard(&mut guard, &self.session_epoch, &pw_zero)?;
            let Some(ref mut active) = guard.unlocked else {
                return Err(MobileVaultError::AuthenticationFailed);
            };
            invalidate_stale_caches_pre_mutation(active);
            let _ = active.vault.disable_emergency_recovery(
                UnlockFactors {
                    master_password: &secret_pw,
                    keyfile_factor: &keyfile_factor,
                    hardware_provider: None,
                    target_slot_id: None,
                },
                current_unix_secs(),
            )?;
            active.status_cache = None;
            refresh_summary_stamps_only(active)?;
            self.session_epoch.load(AtomicOrdering::SeqCst)
        };

        if let Some(ref pool_transport) = transport {
            let _ = self.flush_capsules_preemptibly(start_epoch, pool_transport.as_ref())?;
        }
        Ok(())
    }

    /// Returns the owner's current Trusted Contact Emergency Recovery policy status.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    ///
    /// # Returns
    /// * `Ok(MobileEmergencyStatus)` or `Err(MobileVaultError)`.
    pub fn emergency_recovery_status(&self) -> Result<MobileEmergencyStatus, MobileVaultError> {
        let guard = self.lock_inner()?;
        let Some(ref active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        match active.vault.emergency_policy()? {
            Some(policy) if policy.active => Ok(MobileEmergencyStatus {
                active: true,
                policy_epoch: policy.policy_epoch,
                threshold: policy.threshold,
                total_guardians: u8::try_from(policy.guardians.len()).unwrap_or(0),
                cooldown_hours: policy.cooldown_hours,
                verification_question: policy.verification_question.clone(),
                guardian_labels: policy.guardians.iter().map(|g| g.label.clone()).collect(),
            }),
            _ => Ok(MobileEmergencyStatus {
                active: false,
                policy_epoch: 0,
                threshold: 0,
                total_guardians: 0,
                cooldown_hours: 0,
                verification_question: None,
                guardian_labels: Vec::new(),
            }),
        }
    }

    /// Starts a pre-auth Trusted Contact Emergency Recovery ceremony on a recovering mobile device,
    /// generating a fresh 96-byte hybrid `SK_rec` seed sealed in [`MobileSecureStore`] +
    /// `<state_dir>/emergency-recovery/active.bin` and returning the `CYER1-...` request token +
    /// 4-Word Safety Phrase.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `requester_note` - Optional short context note (`<= 80` chars) displayed to contacts.
    ///
    /// # Returns
    /// * `Ok(MobileEmergencyCeremonyStatus)` carrying `CYER1-...` and SAS words, or `Err(MobileVaultError)`.
    pub fn begin_emergency_recovery(
        &self,
        requester_note: Option<String>,
    ) -> Result<MobileEmergencyCeremonyStatus, MobileVaultError> {
        let sk_rec = LockedHybridSeed::generate()?;
        let pk_rec = derive_public_key_from_seed(&sk_rec);
        let req = EmergencyRecoveryRequest::new(&pk_rec, None, requester_note)?;
        let now_unix = current_unix_secs();
        let expires_at_unix = now_unix
            .checked_add(MOBILE_EMERGENCY_CEREMONY_TTL_SECS)
            .ok_or_else(|| MobileVaultError::InvalidInput {
                reason: "Ceremony expiry timestamp overflow.".to_owned(),
            })?;
        let ceremony = PersistedMobileEmergencyCeremony {
            format_version: 1,
            requester_note: req.requester_note.clone(),
            created_at_unix: now_unix,
            expires_at_unix,
            recovery_seed_base64: Zeroizing::new(STANDARD_NO_PAD.encode(sk_rec.expose())),
            recovery_public_key: Some(RecipientKeyBundle::from_public_key(&pk_rec)),
            discovered: None,
            collected_shares: Vec::new(),
        };

        let guard = self.lock_inner()?;
        save_mobile_emergency_ceremony(&guard.state_dir, guard.store.as_ref(), &ceremony, true)?;
        project_mobile_ceremony_status(Some(&ceremony))
    }

    /// Returns the status of any unexpired Trusted Contact Emergency Recovery ceremony on this device.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    ///
    /// # Returns
    /// * `Ok(MobileEmergencyCeremonyStatus)` (`active = false` if none exists), or `Err(MobileVaultError)`.
    pub fn emergency_recovery_ceremony_status(
        &self,
    ) -> Result<MobileEmergencyCeremonyStatus, MobileVaultError> {
        let guard = self.lock_inner()?;
        let loaded = load_mobile_emergency_ceremony(&guard.state_dir, guard.store.as_ref())?;
        project_mobile_ceremony_status(loaded.as_ref())
    }

    /// Cancels any active Trusted Contact Emergency Recovery ceremony and zero-wipes `active.bin`.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    ///
    /// # Returns
    /// * `Ok(())`.
    pub fn cancel_emergency_recovery(&self) -> Result<(), MobileVaultError> {
        let guard = self.lock_inner()?;
        let _ = wipe_mobile_emergency_ceremony_artifacts(&guard.state_dir, guard.store.as_ref());
        Ok(())
    }

    /// Applies a contact's Step-1 `CYEL1-...` Locator Token to the active mobile recovery ceremony,
    /// decapsulating $K_{\text{loc}}$, scanning `transport` outside the controller lock for the
    /// highest-`policy_epoch` authenticated `0x07` Emergency Capsule, and staging its per-contact
    /// challenge grants.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `transport` - [`MobileBlindPoolTransport`] pointing at the user's Vault Data Folder.
    /// * `locator_token` - Armored `CYEL1-...` Locator Reply from any `1` contact.
    ///
    /// # Returns
    /// * `Ok(MobileEmergencyCeremonyStatus)` with `locator_applied = true`, or `Err(MobileVaultError)`.
    pub fn apply_emergency_locator(
        &self,
        transport: Box<dyn MobileBlindPoolTransport>,
        locator_token: String,
    ) -> Result<MobileEmergencyCeremonyStatus, MobileVaultError> {
        let tok_zero = Zeroizing::new(locator_token);
        let reply = EmergencyLocatorReply::decode_token(tok_zero.trim())?;

        let (expected_req_id, reply_relationship_id, mut locator_key) = {
            let guard = self.lock_inner()?;
            let Some(ceremony) =
                load_mobile_emergency_ceremony(&guard.state_dir, guard.store.as_ref())?
            else {
                return Err(MobileVaultError::InvalidInput {
                    reason: "Begin an emergency recovery ceremony first.".to_owned(),
                });
            };
            let (sk_rec, pk_rec) = mobile_ceremony_keypair(&ceremony)?;
            let req_id = compute_emergency_request_id(&pk_rec);
            let (rel_id, loc_key) = reply.open(&sk_rec, &pk_rec)?;
            (req_id, rel_id, loc_key)
        };

        let found_res =
            find_latest_emergency_capsule_on_transport(transport.as_ref(), &locator_key);
        locator_key.zeroize();
        let (channel_hex, capsule_object_id, body) = found_res?;
        if body.relationship_id != reply_relationship_id {
            return Err(MobileVaultError::AuthenticationFailed);
        }

        let guard = self.lock_inner()?;
        let Some(mut ceremony) =
            load_mobile_emergency_ceremony(&guard.state_dir, guard.store.as_ref())?
        else {
            return Err(MobileVaultError::InvalidInput {
                reason: "Emergency recovery ceremony is no longer active.".to_owned(),
            });
        };
        let pk_after = mobile_ceremony_public_key(&ceremony)?;
        let after_req_id = compute_emergency_request_id(&pk_after);
        if !bool::from(after_req_id.ct_eq(&expected_req_id)) {
            return Err(MobileVaultError::AuthenticationFailed);
        }
        let preserve_shares = ceremony.discovered.as_ref().is_some_and(|prev| {
            prev.capsule_object_id == capsule_object_id
                && prev.capsule_body.policy_epoch == body.policy_epoch
                && prev.capsule_body.relationship_id == body.relationship_id
        });
        ceremony.discovered = Some(DiscoveredMobileEmergencyCapsule {
            channel_hex,
            capsule_object_id,
            capsule_body: body,
        });
        if !preserve_shares {
            ceremony.collected_shares.zeroize();
            ceremony.collected_shares.clear();
        }
        save_mobile_emergency_ceremony(&guard.state_dir, guard.store.as_ref(), &ceremony, false)?;
        project_mobile_ceremony_status(Some(&ceremony))
    }

    /// Convenience wrapper around [`Self::apply_emergency_locator`] accepting a local POSIX
    /// directory path.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `data_dir_path` - Local Vault Data Folder path.
    /// * `locator_token` - Armored `CYEL1-...` Locator Reply.
    ///
    /// # Returns
    /// * `Ok(MobileEmergencyCeremonyStatus)` or `Err(MobileVaultError)`.
    pub fn apply_emergency_locator_directory(
        &self,
        data_dir_path: String,
        locator_token: String,
    ) -> Result<MobileEmergencyCeremonyStatus, MobileVaultError> {
        let transport = DirectoryBlindPoolTransport::new(PathBuf::from(data_dir_path))?;
        self.apply_emergency_locator(Box::new(transport), locator_token)
    }

    /// Issues all per-contact Step-2 `CYEC1-...` Share Challenge Tickets extracted from the
    /// discovered `0x07` Emergency Capsule without exposing `sealed_bootstrap_box`.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    ///
    /// # Returns
    /// * `Ok(Vec<MobileEmergencyChallenge>)` (`1..=total_guardians`), or `Err(MobileVaultError)`.
    pub fn issue_emergency_share_challenges(
        &self,
    ) -> Result<Vec<MobileEmergencyChallenge>, MobileVaultError> {
        let guard = self.lock_inner()?;
        let Some(ceremony) =
            load_mobile_emergency_ceremony(&guard.state_dir, guard.store.as_ref())?
        else {
            return Err(MobileVaultError::InvalidInput {
                reason: "Begin an emergency recovery ceremony first.".to_owned(),
            });
        };
        let Some(ref disc) = ceremony.discovered else {
            return Err(MobileVaultError::InvalidInput {
                reason: "Apply a contact Locator Token (CYEL1) before issuing share challenges."
                    .to_owned(),
            });
        };
        let pk_rec = mobile_ceremony_public_key(&ceremony)?;
        let challenges =
            EmergencyShareChallenge::extract_all_from_capsule(&disc.capsule_body, &pk_rec)?;
        let mut out = Vec::with_capacity(challenges.len());
        for challenge in challenges {
            let received = ceremony
                .collected_shares
                .iter()
                .any(|(idx, _)| *idx == challenge.grant.guardian_index);
            out.push(MobileEmergencyChallenge {
                guardian_index: challenge.grant.guardian_index,
                recipient_fingerprint: hex_lower(&challenge.grant.recipient_fingerprint),
                cooldown_hours: challenge.grant.policy_cooldown_hours,
                challenge_token: challenge.encode_token()?,
                reply_received: received,
            });
        }
        Ok(out)
    }

    /// Collects and authenticates a contact's Step-2 `CYRS1-...` Share Reply into the active mobile
    /// recovery ceremony, deduplicating by `guardian_index` and reporting quorum readiness.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `share_reply_token` - Armored `CYRS1-...` Share Reply from a contact.
    ///
    /// # Returns
    /// * `Ok(MobileEmergencyCeremonyStatus)` with updated `ready_to_complete`, or `Err(MobileVaultError)`.
    pub fn collect_emergency_share(
        &self,
        share_reply_token: String,
    ) -> Result<MobileEmergencyCeremonyStatus, MobileVaultError> {
        let tok_zero = Zeroizing::new(share_reply_token);
        let reply = EmergencyShareReply::decode_token(tok_zero.trim())?;

        let guard = self.lock_inner()?;
        let Some(mut ceremony) =
            load_mobile_emergency_ceremony(&guard.state_dir, guard.store.as_ref())?
        else {
            return Err(MobileVaultError::InvalidInput {
                reason: "Begin an emergency recovery ceremony first.".to_owned(),
            });
        };
        let (sk_rec, pk_rec) = mobile_ceremony_keypair(&ceremony)?;
        let expected_req_id = compute_emergency_request_id(&pk_rec);
        if !bool::from(reply.request_id.ct_eq(&expected_req_id)) {
            return Err(MobileVaultError::AuthenticationFailed);
        }
        let Some(ref disc) = ceremony.discovered else {
            return Err(MobileVaultError::InvalidInput {
                reason: "Apply a contact Locator Token (CYEL1) before collecting share replies."
                    .to_owned(),
            });
        };
        if reply.relationship_id != disc.capsule_body.relationship_id
            || reply.policy_epoch != disc.capsule_body.policy_epoch
            || !disc
                .capsule_body
                .guardian_grants
                .iter()
                .any(|g| g.guardian_index == reply.guardian_index)
        {
            return Err(MobileVaultError::AuthenticationFailed);
        }
        let expected_params = EmergencyCapsuleParams {
            relationship_id: disc.capsule_body.relationship_id,
            policy_epoch: disc.capsule_body.policy_epoch,
            threshold: disc.capsule_body.threshold,
            total_guardians: disc.capsule_body.total_guardians,
            cooldown_hours: disc.capsule_body.cooldown_hours,
            blind_channel_id: disc.capsule_body.blind_channel_id,
            object_bytes: disc.capsule_body.object_bytes,
        };
        let (guardian_index, share_bytes) = reply.open(&expected_params, &sk_rec, &pk_rec)?;
        if let Some(existing) = ceremony
            .collected_shares
            .iter_mut()
            .find(|(idx, _)| *idx == guardian_index)
        {
            existing.1 = *share_bytes;
        } else {
            ceremony
                .collected_shares
                .push((guardian_index, *share_bytes));
            ceremony.collected_shares.sort_by_key(|(idx, _)| *idx);
        }
        save_mobile_emergency_ceremony(&guard.state_dir, guard.store.as_ref(), &ceremony, false)?;
        project_mobile_ceremony_status(Some(&ceremony))
    }

    /// Completes a quorum-satisfied Trusted Contact Emergency Recovery ceremony: reconstructs
    /// $K_{\text{emg}}$ via `GF(256)` Shamir interpolation, unseals `BootstrapPayload`, ingests all
    /// personal, CAS, and Shared Folder frames from `<old_channel>`, executes an immediate
    /// `RotateRecoveryKit` cutover enforcing `recovered_policy_epoch` (`policy_epoch + 1`), uploads
    /// the rotated `0x01` Setup Capsule + `0x03` checkpoint + refreshed `0x07` + Quantum-8 decoys
    /// via `transport`, seals a fresh 512-bit Device Key in [`MobileSecureStore`], and returns the
    /// brand-new `CYQ1` Recovery Kit.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `transport` - [`MobileBlindPoolTransport`] pointing at the user's Vault Data Folder.
    /// * `new_master_password` - Newly chosen Master Password.
    /// * `device_label` - Human-readable mobile device label.
    /// * `enroll_biometric` - Whether to enroll a hardware-biometric AutoFill slot.
    ///
    /// # Returns
    /// * `Ok(MobileVaultCreated)` carrying the rotated `CYQ1` kit and `<new_channel_id>`, or `Err(MobileVaultError)`.
    pub fn complete_emergency_recovery(
        &self,
        transport: Box<dyn MobileBlindPoolTransport>,
        new_master_password: String,
        device_label: String,
        enroll_biometric: bool,
    ) -> Result<MobileVaultCreated, MobileVaultError> {
        let pw_zero = Zeroizing::new(new_master_password);
        validate_password_input(&pw_zero)?;
        let clean_label = sanitize_label(&device_label, "Recovered Mobile Device");

        let (vaults_dir, use_testing_kdf, old_channel_hex, capsule_object_id, capsule_body, shares) = {
            let guard = self.lock_inner()?;
            let Some(ceremony) =
                load_mobile_emergency_ceremony(&guard.state_dir, guard.store.as_ref())?
            else {
                return Err(MobileVaultError::InvalidInput {
                    reason: "No active emergency recovery ceremony on this device.".to_owned(),
                });
            };
            let Some(ref disc) = ceremony.discovered else {
                return Err(MobileVaultError::InvalidInput {
                    reason: "Apply a contact Locator Token (CYEL1) first.".to_owned(),
                });
            };
            if ceremony.collected_shares.len() < usize::from(disc.capsule_body.threshold) {
                return Err(MobileVaultError::InvalidInput {
                    reason: "Insufficient Trusted Contact recovery shares collected for quorum."
                        .to_owned(),
                });
            }
            let dir = guard
                .vault_path
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| guard.state_dir.join("vaults"));
            (
                dir,
                guard.use_testing_kdf,
                disc.channel_hex.clone(),
                disc.capsule_object_id,
                disc.capsule_body.clone(),
                Zeroizing::new(ceremony.collected_shares.clone()),
            )
        };
        create_private_dir(&vaults_dir)?;

        let k_emg = shamir_combine_key(shares.as_slice(), capsule_body.threshold)?;
        let bootstrap_payload = unseal_emergency_bootstrap(&capsule_body, &k_emg)?;
        drop(k_emg);

        let old_ids = list_bounded_channel_ids(transport.as_ref(), &old_channel_hex)?;
        if old_ids.binary_search(&capsule_object_id).is_err() {
            return Err(MobileVaultError::AuthenticationFailed);
        }

        let device_key_material = generate_keyfile_bytes()?;
        let staged_trimmed = Zeroizing::new(device_key_material.trim_ascii().to_owned());
        let staged_canonical = Zeroizing::new(format!("{}\n", staged_trimmed.as_str()));
        let staged_factor = derive_keyfile_slices_factor(&[staged_canonical.as_bytes()])?;
        let kdf_params = make_human_kdf(use_testing_kdf)?;
        let cutover_profile = if use_testing_kdf {
            BootstrapKdfProfile::Testing
        } else {
            BootstrapKdfProfile::Production
        };
        let secret_new_pw = SecretString::from(pw_zero.as_str().to_owned());
        let staging_path = vaults_dir.join(format!(".recovery-{}.vault", Uuid::new_v4()));

        let qr_bundle = {
            let mut staged_vault = Vault::create_from_emergency_bootstrap(
                &staging_path,
                pw_zero.as_bytes(),
                &bootstrap_payload,
                BootstrapOptions {
                    kdf_params,
                    keyfile_factor: &staged_factor,
                    profile: cutover_profile,
                },
            )?;

            let cutover_step = (|| -> Result<
                coyote_vault_core::recovery_qr::RecoveryQrBundle,
                MobileVaultError,
            > {
                ingest_old_channel_for_emergency_cutover(&mut staged_vault, transport.as_ref())?;
                let _ = staged_vault.clear_unmaterialized_pending_files_for_emergency_cutover()?;
                let _ = capsule_body.policy_epoch.checked_add(1).ok_or_else(|| {
                    MobileVaultError::InvalidInput {
                        reason: "Emergency policy epoch overflow.".to_owned(),
                    }
                })?;
                let slot_id = staged_vault.unlocked_via_slot_id();
                let prepared = staged_vault.prepare_recovery_kit_rotation_for_cutover(
                    UnlockFactors {
                        master_password: &secret_new_pw,
                        keyfile_factor: &staged_factor,
                        hardware_provider: None,
                        target_slot_id: Some(slot_id),
                    },
                    cutover_profile,
                    Some((capsule_body.relationship_id, capsule_body.policy_epoch)),
                )?;
                let minted_chaff =
                    publish_emergency_cutover_channel(transport.as_ref(), &prepared)?;
                Ok(staged_vault.commit_recovery_kit_rotation(prepared, &minted_chaff)?)
            })();

            match cutover_step {
                Ok(qr) => qr,
                Err(err) => {
                    drop(staged_vault);
                    remove_sqlite_and_sidecars(&staging_path);
                    return Err(err);
                }
            }
        };
        remove_sidecars_only(&staging_path);
        drop(staged_factor);

        let mut guard = self.lock_inner()?;
        self.bump_session_epoch();
        guard.unlocked = None;
        guard.guardian_claim_timers.clear();
        let _ = wipe_authenticated_slot_stamp(guard.store.as_ref());
        let _ =
            clear_mobile_distress_pin(&guard.state_dir, guard.store.as_ref(), &guard.vault_path);
        wipe_biometric_directory(&guard.state_dir, guard.store.as_ref());
        remove_sqlite_and_sidecars(&guard.vault_path);

        if let Err(err) = fs::rename(&staging_path, &guard.vault_path) {
            remove_sqlite_and_sidecars(&staging_path);
            return Err(MobileVaultError::Storage {
                reason: err.to_string(),
            });
        }

        let keyfile_factor = match seal_device_key_material(
            guard.store.as_ref(),
            PRIMARY_DEVICE_KEY_ACCOUNT,
            device_key_material.as_str(),
        ) {
            Ok(f) => f,
            Err(err) => {
                let _ = guard.store.delete_secret(
                    MOBILE_SLOT_KEY_SERVICE.to_owned(),
                    PRIMARY_DEVICE_KEY_ACCOUNT.to_owned(),
                );
                let _ = wipe_authenticated_slot_stamp(guard.store.as_ref());
                remove_sqlite_and_sidecars(&guard.vault_path);
                return Err(err);
            }
        };

        let mut vault = Vault::open_with_factors(
            &guard.vault_path,
            UnlockFactors {
                master_password: &secret_new_pw,
                keyfile_factor: &keyfile_factor,
                hardware_provider: None,
                target_slot_id: None,
            },
        )
        .map_err(|err| {
            let _ = guard.store.delete_secret(
                MOBILE_SLOT_KEY_SERVICE.to_owned(),
                PRIMARY_DEVICE_KEY_ACCOUNT.to_owned(),
            );
            let _ = wipe_authenticated_slot_stamp(guard.store.as_ref());
            remove_sqlite_and_sidecars(&guard.vault_path);
            MobileVaultError::from(err)
        })?;

        let mut bio_ok = false;
        if enroll_biometric {
            bio_ok = enroll_biometric_internal(
                &mut vault,
                &guard.state_dir,
                guard.store.as_ref(),
                &secret_new_pw,
                &keyfile_factor,
                &clean_label,
            )
            .is_ok();
        }

        sync_or_wipe_authenticated_slot_stamp(guard.store.as_ref(), &vault);
        let channel_id = vault.sync_channel_id_hex()?;
        let fp = vault.public_key().short_fingerprint();
        vault.set_defer_wal_checkpoint(true);

        let _ = wipe_mobile_emergency_ceremony_artifacts(&guard.state_dir, guard.store.as_ref());
        let _ = clear_harvest_lock_flag(&guard.state_dir);
        wipe_velocity_window(&guard.state_dir, guard.store.as_ref(), false);
        guard.in_process_velocity_instants.clear();
        guard.locked_by_harvest_guard = false;
        guard.unlocked = Some(new_unlocked_state(vault, false));

        Ok(MobileVaultCreated {
            blind_channel_id: channel_id,
            recovery_compact_code: qr_bundle.compact_code.clone(),
            recovery_grouped_code: qr_bundle.grouped_code.clone(),
            recovery_qr_size: u32::try_from(qr_bundle.qr_size).unwrap_or(41),
            recovery_qr_modules: qr_bundle.qr_modules.clone(),
            public_key_fingerprint: fp,
            biometric_enrolled: bio_ok,
        })
    }

    /// Convenience wrapper around [`Self::complete_emergency_recovery`] accepting a local POSIX
    /// directory path.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `data_dir_path` - Local Vault Data Folder path.
    /// * `new_master_password` - Newly chosen Master Password.
    /// * `device_label` - Human-readable mobile device label.
    /// * `enroll_biometric` - Whether to enroll biometric AutoFill.
    ///
    /// # Returns
    /// * `Ok(MobileVaultCreated)` or `Err(MobileVaultError)`.
    pub fn complete_emergency_recovery_directory(
        &self,
        data_dir_path: String,
        new_master_password: String,
        device_label: String,
        enroll_biometric: bool,
    ) -> Result<MobileVaultCreated, MobileVaultError> {
        let transport = DirectoryBlindPoolTransport::new(PathBuf::from(data_dir_path))?;
        self.complete_emergency_recovery(
            Box::new(transport),
            new_master_password,
            device_label,
            enroll_biometric,
        )
    }

    /// Accepts a `CYGI1-...` Trusted Contact Pass into this mobile vault.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `invite_token` - Armored `CYGI1-...` invite token.
    ///
    /// # Returns
    /// * `Ok(MobileGuardianPassView)` or `Err(MobileVaultError)`.
    pub fn accept_guardian_invite(
        &self,
        invite_token: String,
    ) -> Result<MobileGuardianPassView, MobileVaultError> {
        let tok_zero = Zeroizing::new(invite_token);
        let mut guard = self.lock_inner()?;
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        invalidate_stale_caches_pre_mutation(active);
        let (pass_id, meta) = active
            .vault
            .accept_guardian_invite(tok_zero.trim(), current_unix_secs())?;
        refresh_summary_stamps_only(active)?;
        Ok(guardian_pass_to_mobile(pass_id, &meta))
    }

    /// Lists all Trusted Contact Passes (`GuardianPass`) stored in this mobile vault.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    ///
    /// # Returns
    /// * `Ok(Vec<MobileGuardianPassView>)` or `Err(MobileVaultError)`.
    pub fn list_guardian_passes(&self) -> Result<Vec<MobileGuardianPassView>, MobileVaultError> {
        let guard = self.lock_inner()?;
        let Some(ref active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        let passes = active.vault.list_guardian_passes()?;
        Ok(passes
            .into_iter()
            .map(|(id, meta)| guardian_pass_to_mobile(id, &meta))
            .collect())
    }

    /// Permanently deletes Trusted Contact Pass `pass_id` from this mobile vault.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `pass_id` - Contact Pass UUID string.
    ///
    /// # Returns
    /// * `Ok(())` once deleted, or `Err(MobileVaultError)`.
    pub fn delete_guardian_pass(&self, pass_id: String) -> Result<(), MobileVaultError> {
        let pid = parse_uuid(&pass_id)?;
        let mut guard = self.lock_inner()?;
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        invalidate_stale_caches_pre_mutation(active);
        active
            .vault
            .delete_guardian_pass(&pid, current_unix_secs())?;
        active.vault.flush_deferred_wal_checkpoint();
        refresh_summary_stamps_only(active)?;
        guard.guardian_claim_timers.retain(|(id, _), _| *id != pid);
        Ok(())
    }

    /// Cancels any active waiting-period claim on Contact Pass `pass_id`.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `pass_id` - Contact Pass UUID string.
    ///
    /// # Returns
    /// * `Ok(())` once cleared, or `Err(MobileVaultError)`.
    pub fn cancel_guardian_claim(&self, pass_id: String) -> Result<(), MobileVaultError> {
        let pid = parse_uuid(&pass_id)?;
        let mut guard = self.lock_inner()?;
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        invalidate_stale_caches_pre_mutation(active);
        let _ = active
            .vault
            .update_guardian_pass_claim(&pid, None, current_unix_secs())?;
        refresh_summary_stamps_only(active)?;
        guard.guardian_claim_timers.retain(|(id, _), _| *id != pid);
        Ok(())
    }

    /// Inspects an incoming `CYER1-...` Emergency Recovery Request and computes its 4-Word Safety
    /// Phrase for live voice/video verification.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `request_token` - Armored `CYER1-...` token from the recovering vault owner.
    ///
    /// # Returns
    /// * `Ok(MobileEmergencyRequestInspection)` or `Err(MobileVaultError)`.
    pub fn inspect_emergency_request(
        &self,
        request_token: String,
    ) -> Result<MobileEmergencyRequestInspection, MobileVaultError> {
        let tok_zero = Zeroizing::new(request_token);
        let (req, pk) = EmergencyRecoveryRequest::decode_token(tok_zero.trim())?;
        let words = req.sas_words(&pk);
        Ok(MobileEmergencyRequestInspection {
            requester_note: req.requester_note.clone(),
            sas_phrase: words.join(" - "),
            recovery_fingerprint: pk.short_fingerprint(),
        })
    }

    /// Starts the mandatory waiting timer (or exports the `CYEL1-...` Step-1 Locator Token once
    /// both wall-clock and monotonic waiting periods have elapsed) after re-verifying the contact's
    /// Master Password + Device Key.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `pass_id` - Contact Pass UUID string.
    /// * `request_token` - Armored `CYER1-...` request token.
    /// * `current_master_password` - Contact's Master Password.
    ///
    /// # Returns
    /// * `Ok(Option<String>)` containing `Some("CYEL1-...")` when `now >= unlock_at_unix` and the
    ///   in-session monotonic anchor elapsed, or `None` when the waiting timer is still counting down.
    pub fn start_or_approve_guardian_locator(
        &self,
        pass_id: String,
        request_token: String,
        current_master_password: String,
    ) -> Result<Option<String>, MobileVaultError> {
        let pid = parse_uuid(&pass_id)?;
        let req_zero = Zeroizing::new(request_token);
        let pw_zero = Zeroizing::new(current_master_password);
        let (req, recovery_pk) = EmergencyRecoveryRequest::decode_token(req_zero.trim())?;
        let req_id = compute_emergency_request_id(&recovery_pk);
        let req_key = request_anchor_key(&req_id);
        let now_unix = current_unix_secs();

        let mut guard = self.lock_inner()?;
        let _ = verify_human_step_up_on_guard(&mut guard, &self.session_epoch, &pw_zero)?;
        let existing_anchor = guard.guardian_claim_timers.get(&(pid, req_key)).copied();

        let (next_anchor, token_opt) = {
            let Some(ref mut active) = guard.unlocked else {
                return Err(MobileVaultError::AuthenticationFailed);
            };
            if recovery_pk == *active.vault.public_key() {
                return Err(MobileVaultError::InvalidInput {
                    reason: "Recovery request public key cannot match the guardian vault identity."
                        .to_owned(),
                });
            }
            let (pass, causal_floor) = active.vault.get_guardian_pass_with_floor(&pid)?;
            if req
                .relationship_id
                .is_some_and(|rid| rid != pass.relationship_id)
            {
                return Err(MobileVaultError::AuthenticationFailed);
            }
            if now_unix.saturating_add(GUARDIAN_CLOCK_ROLLBACK_TOLERANCE_SECS) < causal_floor {
                return Err(MobileVaultError::InvalidInput {
                    reason: "Device clock moved backward during waiting period.".to_owned(),
                });
            }

            let cooldown_secs = i64::from(pass.cooldown_hours).saturating_mul(3600);
            let (claim, anchor_to_set, ready) = match pass.active_claim {
                Some(ref existing) if bool::from(existing.request_id.ct_eq(&req_id)) => {
                    if now_unix.saturating_add(GUARDIAN_CLOCK_ROLLBACK_TOLERANCE_SECS)
                        < existing.last_observed_unix
                    {
                        return Err(MobileVaultError::InvalidInput {
                            reason: "Device clock moved backward during waiting period.".to_owned(),
                        });
                    }
                    let required_unlock = existing
                        .started_at_unix
                        .checked_add(cooldown_secs)
                        .ok_or_else(|| MobileVaultError::InvalidInput {
                            reason: "Waiting timer timestamp overflow.".to_owned(),
                        })?
                        .max(existing.unlocks_at_unix);

                    let (bounded_now, anchor_pair, is_mono_ready) = evaluate_monotonic_claim_window(
                        now_unix,
                        existing.started_at_unix,
                        existing.last_observed_unix,
                        causal_floor,
                        required_unlock,
                        existing_anchor,
                    );
                    let mut refreshed = existing.clone();
                    if bounded_now > refreshed.last_observed_unix {
                        invalidate_stale_caches_pre_mutation(active);
                        refreshed.last_observed_unix = bounded_now;
                        let _ = active.vault.update_guardian_pass_claim(
                            &pid,
                            Some(refreshed.clone()),
                            bounded_now,
                        )?;
                        refresh_summary_stamps_only(active)?;
                    }
                    (refreshed, anchor_pair, is_mono_ready)
                }
                _ => {
                    invalidate_stale_caches_pre_mutation(active);
                    let effective_start = now_unix.max(causal_floor);
                    let unlock_at =
                        effective_start.checked_add(cooldown_secs).ok_or_else(|| {
                            MobileVaultError::InvalidInput {
                                reason: "Waiting timer timestamp overflow.".to_owned(),
                            }
                        })?;
                    let sas_words = req.sas_words(&recovery_pk).map(str::to_owned);
                    let new_claim = PendingGuardianClaim {
                        request_id: req_id,
                        recovery_public_key: req.recovery_public_key.clone(),
                        sas_words,
                        requester_note: req.requester_note.clone(),
                        started_at_unix: effective_start,
                        last_observed_unix: effective_start,
                        unlocks_at_unix: unlock_at,
                    };
                    let _ = active.vault.update_guardian_pass_claim(
                        &pid,
                        Some(new_claim.clone()),
                        effective_start,
                    )?;
                    refresh_summary_stamps_only(active)?;
                    let anchor_pair = (effective_start, Instant::now());
                    let is_ready = cooldown_secs == 0 && now_unix >= unlock_at;
                    (new_claim, anchor_pair, is_ready)
                }
            };

            let maybe_token = if ready && now_unix >= claim.unlocks_at_unix {
                let claim_pk = claim
                    .recovery_public_key
                    .to_public_key()
                    .map_err(|_| MobileVaultError::AuthenticationFailed)?;
                Some(active.vault.seal_guardian_locator_reply(&pid, &claim_pk)?)
            } else {
                None
            };
            (anchor_to_set, maybe_token)
        };

        guard
            .guardian_claim_timers
            .insert((pid, req_key), next_anchor);
        Ok(token_opt)
    }

    /// Approves a Step-2 `CYEC1-...` Contact Challenge Ticket and returns the `CYRS1-...` Share
    /// Reply once `effective_cooldown_hours = max(pass, grant)` has elapsed against both
    /// `claim.started_at_unix` and the monotonic `Instant` anchor, seamlessly auto-starting `0h`
    /// claims when `request_token` (`CYER1-...`) is provided and `effective_cooldown_hours == 0`.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `pass_id` - Contact Pass UUID string.
    /// * `challenge_token` - Armored `CYEC1-...` challenge token.
    /// * `current_master_password` - Contact's Master Password.
    /// * `request_token` - Optional `CYER1-...` request token auto-starting instant `0h` claims.
    ///
    /// # Returns
    /// * `Ok(String)` containing the `CYRS1-...` share reply token, or `Err(MobileVaultError)`.
    pub fn approve_guardian_share(
        &self,
        pass_id: String,
        challenge_token: String,
        current_master_password: String,
        request_token: Option<String>,
    ) -> Result<String, MobileVaultError> {
        let pid = parse_uuid(&pass_id)?;
        let chal_zero = Zeroizing::new(challenge_token);
        let pw_zero = Zeroizing::new(current_master_password);
        let req_opt_zero = request_token.map(Zeroizing::new);
        let now_unix = current_unix_secs();

        let (challenge, params, recovery_pk) =
            EmergencyShareChallenge::decode_token(chal_zero.trim())?;
        let expected_req_id = compute_emergency_request_id(&recovery_pk);
        let req_key = request_anchor_key(&expected_req_id);

        let mut guard = self.lock_inner()?;
        let _ = verify_human_step_up_on_guard(&mut guard, &self.session_epoch, &pw_zero)?;
        let existing_anchor = guard.guardian_claim_timers.get(&(pid, req_key)).copied();

        let (reply_token, next_anchor) = {
            let Some(ref mut active) = guard.unlocked else {
                return Err(MobileVaultError::AuthenticationFailed);
            };
            if recovery_pk == *active.vault.public_key() {
                return Err(MobileVaultError::InvalidInput {
                    reason: "Recovery request public key cannot match the guardian vault identity."
                        .to_owned(),
                });
            }

            let (pass, causal_floor) = active.vault.get_guardian_pass_with_floor(&pid)?;
            if challenge.relationship_id != pass.relationship_id
                || challenge.grant.guardian_index != pass.guardian_index
            {
                return Err(MobileVaultError::AuthenticationFailed);
            }
            if now_unix.saturating_add(GUARDIAN_CLOCK_ROLLBACK_TOLERANCE_SECS) < causal_floor {
                return Err(MobileVaultError::InvalidInput {
                    reason: "Device clock moved backward during waiting period.".to_owned(),
                });
            }
            let effective_cooldown_hours = pass
                .cooldown_hours
                .max(challenge.grant.policy_cooldown_hours);

            let mut claim = match pass.active_claim.clone() {
                Some(existing) if bool::from(existing.request_id.ct_eq(&expected_req_id)) => {
                    existing
                }
                _ if effective_cooldown_hours == 0 => {
                    let Some(ref raw_req) = req_opt_zero else {
                        return Err(MobileVaultError::InvalidInput {
                            reason:
                                "Start and complete the recovery waiting period before approving a share."
                                    .to_owned(),
                        });
                    };
                    let trimmed_req = raw_req.trim();
                    if trimmed_req.is_empty() {
                        return Err(MobileVaultError::InvalidInput {
                            reason:
                                "Start and complete the recovery waiting period before approving a share."
                                    .to_owned(),
                        });
                    }
                    let (req, req_pk) = EmergencyRecoveryRequest::decode_token(trimmed_req)?;
                    if req_pk != recovery_pk
                        || req
                            .relationship_id
                            .is_some_and(|rid| rid != pass.relationship_id)
                    {
                        return Err(MobileVaultError::AuthenticationFailed);
                    }
                    let effective_start = now_unix.max(causal_floor);
                    let sas_words = req.sas_words(&recovery_pk).map(str::to_owned);
                    let auto_claim = PendingGuardianClaim {
                        request_id: expected_req_id,
                        recovery_public_key: req.recovery_public_key.clone(),
                        sas_words,
                        requester_note: req.requester_note.clone(),
                        started_at_unix: effective_start,
                        last_observed_unix: effective_start,
                        unlocks_at_unix: effective_start,
                    };
                    invalidate_stale_caches_pre_mutation(active);
                    let _ = active.vault.update_guardian_pass_claim(
                        &pid,
                        Some(auto_claim.clone()),
                        effective_start,
                    )?;
                    refresh_summary_stamps_only(active)?;
                    auto_claim
                }
                _ => {
                    return Err(MobileVaultError::InvalidInput {
                        reason:
                            "Start and complete the recovery waiting period before approving a share."
                                .to_owned(),
                    });
                }
            };

            let claim_pk = claim
                .recovery_public_key
                .to_public_key()
                .map_err(|_| MobileVaultError::AuthenticationFailed)?;
            if !bool::from(claim.request_id.ct_eq(&expected_req_id)) || claim_pk != recovery_pk {
                return Err(MobileVaultError::AuthenticationFailed);
            }
            if now_unix.saturating_add(GUARDIAN_CLOCK_ROLLBACK_TOLERANCE_SECS)
                < claim.last_observed_unix
            {
                return Err(MobileVaultError::InvalidInput {
                    reason: "Device clock moved backward during waiting period.".to_owned(),
                });
            }

            let effective_unlock_at = claim
                .started_at_unix
                .checked_add(i64::from(effective_cooldown_hours).saturating_mul(3600))
                .ok_or_else(|| MobileVaultError::InvalidInput {
                    reason: "Waiting timer timestamp overflow.".to_owned(),
                })?
                .max(claim.unlocks_at_unix);

            let (bounded_now, anchor_pair, mono_ready) = evaluate_monotonic_claim_window(
                now_unix,
                claim.started_at_unix,
                claim.last_observed_unix,
                causal_floor,
                effective_unlock_at,
                existing_anchor,
            );
            if now_unix < effective_unlock_at || !mono_ready {
                guard
                    .guardian_claim_timers
                    .insert((pid, req_key), anchor_pair);
                return Err(MobileVaultError::InvalidInput {
                    reason: "Mandatory waiting period has not elapsed yet.".to_owned(),
                });
            }
            if bounded_now > claim.last_observed_unix {
                invalidate_stale_caches_pre_mutation(active);
                claim.last_observed_unix = bounded_now;
                let _ = active
                    .vault
                    .update_guardian_pass_claim(&pid, Some(claim), bounded_now)?;
                refresh_summary_stamps_only(active)?;
            }

            let token = active
                .vault
                .approve_guardian_share_challenge(&pid, &challenge, &params, &claim_pk)?;
            (token, anchor_pair)
        };

        guard
            .guardian_claim_timers
            .insert((pid, req_key), next_anchor);
        Ok(reply_token)
    }
}

impl CoyoteMobileVault {
    /// Rust-only test constructor enabling OWASP-floor `19 MiB` Argon2id parameters on human slots
    /// so integration tests run deterministically without exposing weakened KDF costs over `UniFFI`.
    ///
    /// # Arguments
    /// * `state_dir` - Private app/group directory.
    /// * `store` - Platform [`MobileSecureStore`] callback bridge.
    ///
    /// # Returns
    /// * `Ok(Arc<CoyoteMobileVault>)` or `Err(MobileVaultError)`.
    pub fn new_for_testing(
        state_dir: String,
        store: Box<dyn MobileSecureStore>,
    ) -> Result<Arc<Self>, MobileVaultError> {
        Self::build_internal(PathBuf::from(state_dir), Arc::from(store), true)
    }

    /// Internal builder shared by [`Self::new`] and [`Self::new_for_testing`].
    ///
    /// # Arguments
    /// * `state_dir` - Root private directory.
    /// * `store` - Platform [`MobileSecureStore`].
    /// * `use_testing_kdf` - Whether to use `19 MiB` test Argon2id parameters on human slots.
    ///
    /// # Returns
    /// * `Ok(Arc<Self>)` or `Err(MobileVaultError)`.
    fn build_internal(
        state_dir: PathBuf,
        store: Arc<dyn MobileSecureStore>,
        use_testing_kdf: bool,
    ) -> Result<Arc<Self>, MobileVaultError> {
        create_private_dir(&state_dir)?;
        let vaults_dir = state_dir.join("vaults");
        create_private_dir(&vaults_dir)?;
        let vault_path = vaults_dir.join("primary.vault");
        let harvest_locked = has_harvest_lock_flag(&state_dir);
        Ok(Arc::new(Self {
            session_epoch: AtomicU64::new(1),
            sync_mutex: Mutex::new(()),
            inner: Mutex::new(MobileControllerInner {
                state_dir,
                vault_path,
                store,
                providers: ProviderRegistry::open_source_defaults(),
                use_testing_kdf,
                locked_by_harvest_guard: harvest_locked,
                in_process_velocity_instants: VecDeque::new(),
                verify_distress_attempts: VecDeque::new(),
                guardian_claim_timers: HashMap::new(),
                unlocked: None,
            }),
        }))
    }

    /// Atomically increments `session_epoch` to preempt any concurrent cloud/SAF operation.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    ///
    /// # Returns
    /// * `()`.
    fn bump_session_epoch(&self) {
        let _ = self.session_epoch.fetch_add(1, AtomicOrdering::SeqCst);
    }

    /// Verifies that `self.session_epoch` still equals `expected_epoch`.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `expected_epoch` - Snapshot epoch captured at the start of an operation.
    ///
    /// # Returns
    /// * `Ok(())` when unchanged, or `Err(MobileVaultError::AuthenticationFailed)` if locked/rotated.
    fn ensure_session_epoch(&self, expected_epoch: u64) -> Result<(), MobileVaultError> {
        if self.session_epoch.load(AtomicOrdering::SeqCst) == expected_epoch {
            Ok(())
        } else {
            Err(MobileVaultError::AuthenticationFailed)
        }
    }

    /// Executes a short local [`Vault`] step while holding `self.inner` strictly for that step and
    /// verifying `self.session_epoch == expected_epoch`.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `expected_epoch` - Expected `session_epoch`.
    /// * `step` - Mutable [`Vault`] closure.
    ///
    /// # Returns
    /// * `Ok(())` or `Err(MobileVaultError)`.
    fn with_epoch_bound_vault(
        &self,
        expected_epoch: u64,
        step: &mut dyn FnMut(&mut Vault) -> Result<(), MobileVaultError>,
    ) -> Result<(), MobileVaultError> {
        self.ensure_session_epoch(expected_epoch)?;
        let mut guard = self.lock_inner()?;
        self.ensure_session_epoch(expected_epoch)?;
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        let res = step(&mut active.vault);
        invalidate_stale_caches_pre_mutation(active);
        res
    }

    /// Flushes pending `0x01`/`0x07` capsules, unlinks retired `0x07` capsules, and quantizes
    /// `<channel_hex>` outside `self.inner` while bound to `start_epoch`.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `start_epoch` - Expected `session_epoch`.
    /// * `transport` - Active [`MobileBlindPoolTransport`].
    ///
    /// # Returns
    /// * `Ok(MobileSyncReport)` or `Err(MobileVaultError)`.
    fn flush_capsules_preemptibly(
        &self,
        start_epoch: u64,
        transport: &dyn MobileBlindPoolTransport,
    ) -> Result<MobileSyncReport, MobileVaultError> {
        let _sync_guard = self
            .sync_mutex
            .lock()
            .map_err(|_| MobileVaultError::AuthenticationFailed)?;
        let check_preempted = || self.ensure_session_epoch(start_epoch);
        let mut with_vault = |step: &mut dyn FnMut(&mut Vault) -> Result<(), MobileVaultError>| {
            self.with_epoch_bound_vault(start_epoch, step)
        };
        flush_capsules_and_quantize_preemptible(&mut with_vault, &check_preempted, transport)
    }

    /// Locks the internal controller mutex without panicking.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    ///
    /// # Returns
    /// * `Ok(MutexGuard<'_, MobileControllerInner>)` or `Err(MobileVaultError::AuthenticationFailed)`.
    fn lock_inner(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, MobileControllerInner>, MobileVaultError> {
        self.inner
            .lock()
            .map_err(|_| MobileVaultError::AuthenticationFailed)
    }
}

/// Constructs a clean [`UnlockedMobileState`] with lazy `summary_index: None`.
///
/// # Arguments
/// * `vault` - Authenticated unlocked [`Vault`].
/// * `_unlocked_via_biometric_fast` - Whether unlocked via `< 20 MB` biometric AutoFill mode.
///
/// # Returns
/// * Fresh [`UnlockedMobileState`].
fn new_unlocked_state(vault: Vault, _unlocked_via_biometric_fast: bool) -> UnlockedMobileState {
    UnlockedMobileState {
        vault,
        summary_index: None,
        autofill_origin_cache: None,
        status_cache: None,
        distress_configured_cache: None,
    }
}

/// Seals `vault`'s primary human slot integrity stamp into `store`, immediately wiping any stale
/// `PRIMARY_SLOT_STAMP_ACCOUNT` entry if `store_secret` fails so pre-rotation stamps never
/// misclassify an intact vault as shredded.
///
/// # Arguments
/// * `store` - Platform [`MobileSecureStore`].
/// * `vault` - Authenticated unlocked [`Vault`].
///
/// # Returns
/// * `()`.
fn sync_or_wipe_authenticated_slot_stamp(store: &dyn MobileSecureStore, vault: &Vault) {
    if seal_authenticated_slot_stamp(store, vault).is_err() {
        let _ = wipe_authenticated_slot_stamp(store);
    }
}

/// Clears `status_cache` and `autofill_origin_cache` and evicts `summary_index` whenever its
/// `(items_mutation_epoch, sqlite_data_version)` stamp no longer matches `active.vault` so local
/// mutations or preemptible sync steps never re-stamp a stale summary index as fresh.
///
/// # Arguments
/// * `active` - Mutable [`UnlockedMobileState`].
///
/// # Returns
/// * `()`.
fn invalidate_stale_caches_pre_mutation(active: &mut UnlockedMobileState) {
    active.status_cache = None;
    active.autofill_origin_cache = None;
    if let Some(ref idx) = active.summary_index
        && !idx.is_fresh(&active.vault).unwrap_or(false)
    {
        active.summary_index = None;
    }
}

/// Wipes all local `primary.vault`, Keychain/Keystore, biometric, Distress, Velocity Guard, and
/// recovery ceremony artifacts after the caller has verified authentication or Distress shredding.
///
/// # Arguments
/// * `guard` - Mutable guard over [`MobileControllerInner`].
///
/// # Returns
/// * `()`.
fn wipe_all_local_vault_artifacts(guard: &mut MobileControllerInner) {
    guard.unlocked = None;
    guard.locked_by_harvest_guard = false;
    guard.in_process_velocity_instants.clear();
    guard.verify_distress_attempts.clear();
    guard.guardian_claim_timers.clear();
    let _ = clear_mobile_distress_pin(&guard.state_dir, guard.store.as_ref(), &guard.vault_path);
    wipe_biometric_directory(&guard.state_dir, guard.store.as_ref());
    let _ = wipe_mobile_emergency_ceremony_artifacts(&guard.state_dir, guard.store.as_ref());
    wipe_velocity_window(&guard.state_dir, guard.store.as_ref(), true);
    let _ = clear_harvest_lock_flag(&guard.state_dir);
    let _ = wipe_authenticated_slot_stamp(guard.store.as_ref());
    let _ = guard.store.delete_secret(
        MOBILE_SLOT_KEY_SERVICE.to_owned(),
        PRIMARY_DEVICE_KEY_ACCOUNT.to_owned(),
    );
    remove_sqlite_and_sidecars(&guard.vault_path);
}

/// Rolls back objects written into `<prepared.new_channel_id_hex>` if `lock()` preempted `rotate_recovery_kit`.
///
/// # Arguments
/// * `transport` - Active [`MobileBlindPoolTransport`].
/// * `prepared` - Staged [`coyote_vault_core::storage::PreparedRecoveryKitRotation`].
/// * `minted_chaff` - Decoy chaff IDs minted during `publish_emergency_cutover_channel`.
///
/// # Returns
/// * `()`.
fn rollback_published_rotation_channel(
    transport: &dyn MobileBlindPoolTransport,
    prepared: &coyote_vault_core::storage::PreparedRecoveryKitRotation,
    minted_chaff: &[[u8; 16]],
) {
    let ch = &prepared.new_channel_id_hex;
    let _ = transport.delete_channel_object(ch.clone(), hex_lower(&prepared.capsule.id));
    for blob in &prepared.checkpoint.blobs {
        let _ = transport.delete_channel_object(ch.clone(), hex_lower(&blob.frame.id));
    }
    for frame in &prepared.checkpoint.frames {
        let _ = transport.delete_channel_object(ch.clone(), hex_lower(&frame.id));
    }
    if let Some(ref emg) = prepared.emergency_capsule {
        let _ = transport.delete_channel_object(ch.clone(), hex_lower(&emg.id));
    }
    for chaff_id in minted_chaff {
        let _ = transport.delete_channel_object(ch.clone(), hex_lower(chaff_id));
    }
}

/// Screens `candidate_pw` against any enrolled Emergency Distress PIN. On match, bumps
/// `session_epoch`, drops `guard.unlocked = None`, clears `guard.locked_by_harvest_guard = false`,
/// and clears `guard.guardian_claim_timers` **before** invoking [`execute_verified_mobile_distress`]
/// so zero open SQLite WAL connections block two-stage header shredding.
///
/// # Arguments
/// * `guard` - Mutable mutex guard over [`MobileControllerInner`].
/// * `session_epoch` - Atomic session epoch bumped on Distress execution.
/// * `candidate_pw` - Candidate password or PIN string.
///
/// # Returns
/// * `Ok(())` if `candidate_pw` did not match an enrolled Distress PIN, or
///   `Err(MobileVaultError::AuthenticationFailed)` after executing verified Distress destruction.
fn screen_distress_quiescing_guard(
    guard: &mut MobileControllerInner,
    session_epoch: &AtomicU64,
    candidate_pw: &str,
) -> Result<(), MobileVaultError> {
    if let Some(locator) = verify_mobile_distress_candidate(
        &guard.state_dir,
        guard.store.as_ref(),
        &guard.vault_path,
        candidate_pw,
    )? {
        let _ = session_epoch.fetch_add(1, AtomicOrdering::SeqCst);
        guard.unlocked = None;
        guard.locked_by_harvest_guard = false;
        guard.in_process_velocity_instants.clear();
        guard.guardian_claim_timers.clear();
        let state_dir = guard.state_dir.clone();
        let vault_path = guard.vault_path.clone();
        let store = Arc::clone(&guard.store);
        return Err(execute_verified_mobile_distress(
            &state_dir,
            store.as_ref(),
            &vault_path,
            &locator,
        ));
    }
    Ok(())
}

/// Re-verifies non-biometric human Step-Up credentials (`Master Password + 512-bit Device Key`)
/// on an active unlocked session after pre-screening `candidate_pw` for an enrolled Distress PIN.
///
/// # Arguments
/// * `guard` - Mutable mutex guard over [`MobileControllerInner`].
/// * `session_epoch` - Atomic session epoch bumped if Distress executes.
/// * `candidate_pw` - Submitted human Master Password.
///
/// # Returns
/// * `Ok((SecretString, LockedKey))` verified human unlock credentials, or `Err(MobileVaultError)`.
fn verify_human_step_up_on_guard(
    guard: &mut MobileControllerInner,
    session_epoch: &AtomicU64,
    candidate_pw: &str,
) -> Result<(SecretString, LockedKey), MobileVaultError> {
    if guard.unlocked.is_none() {
        return Err(MobileVaultError::AuthenticationFailed);
    }
    screen_distress_quiescing_guard(guard, session_epoch, candidate_pw)?;
    if candidate_pw.is_empty() || candidate_pw.len() > MAX_MOBILE_PASSWORD_BYTES {
        return Err(MobileVaultError::AuthenticationFailed);
    }
    let store = Arc::clone(&guard.store);
    let keyfile_factor = load_device_key_factor(store.as_ref(), PRIMARY_DEVICE_KEY_ACCOUNT)?;
    let secret_pw = SecretString::from(candidate_pw.to_owned());
    let Some(ref active) = guard.unlocked else {
        return Err(MobileVaultError::AuthenticationFailed);
    };
    active
        .vault
        .verify_slot(UnlockFactors {
            master_password: &secret_pw,
            keyfile_factor: &keyfile_factor,
            hardware_provider: None,
            target_slot_id: None,
        })
        .map_err(|_| MobileVaultError::AuthenticationFailed)?;
    Ok((secret_pw, keyfile_factor))
}

/// Parses and validates a canonical `.coyote-contact` [`RecipientKeyBundle`] JSON string.
///
/// # Arguments
/// * `contact_card_json` - Serialized `.coyote-contact` JSON string.
///
/// # Returns
/// * `Ok(RecipientKeyBundle)` after validating its hybrid `X25519 + ML-KEM-1024` public key, or
///   `Err(MobileVaultError::InvalidInput)`.
fn parse_canonical_contact_card(
    contact_card_json: &str,
) -> Result<RecipientKeyBundle, MobileVaultError> {
    let bundle: RecipientKeyBundle =
        serde_json::from_str(contact_card_json.trim()).map_err(|_| {
            MobileVaultError::InvalidInput {
                reason: "Invalid .coyote-contact RecipientKeyBundle JSON.".to_owned(),
            }
        })?;
    let _ = bundle.to_public_key()?;
    Ok(bundle)
}

/// Enrolls a `19 MiB` RFC 9106 Argon2id split-secret biometric slot on `vault`, revoking any prior
/// biometric `vault_key_slots` entries before wiping `<state_dir>/biometrics/`.
///
/// # Arguments
/// * `vault` - Mutable unlocked [`Vault`].
/// * `state_dir` - Private mobile container directory.
/// * `store` - Platform [`MobileSecureStore`].
/// * `current_pw` - Verified human Master Password.
/// * `current_keyfile` - Verified human 512-bit Device Key factor.
/// * `label` - Device label for the biometric slot.
///
/// # Returns
/// * `Ok(())` or `Err(MobileVaultError)`.
fn enroll_biometric_internal(
    vault: &mut Vault,
    state_dir: &Path,
    store: &dyn MobileSecureStore,
    current_pw: &SecretString,
    current_keyfile: &LockedKey,
    label: &str,
) -> Result<(), MobileVaultError> {
    let mut os_secret_bytes = Zeroizing::new([0u8; 32]);
    getrandom::fill(os_secret_bytes.as_mut_slice()).map_err(|_| VaultError::Rng)?;
    let os_half_b64 = Zeroizing::new(STANDARD_NO_PAD.encode(os_secret_bytes.as_slice()));
    let os_secret_str = SecretString::from(os_half_b64.as_str().to_owned());

    let file_half_material = generate_keyfile_bytes()?;
    let file_factor = derive_keyfile_slices_factor(&[file_half_material.as_bytes()])?;
    let bio_kdf = KdfParams::with_costs(BIOMETRIC_AUTOFILL_M_COST_KIB, 1, 1)?;

    for prior_slot_id in enrolled_biometric_slot_ids(state_dir) {
        let _ = vault.revoke_slot(
            UnlockFactors {
                master_password: current_pw,
                keyfile_factor: current_keyfile,
                hardware_provider: None,
                target_slot_id: None,
            },
            &prior_slot_id,
        );
    }
    wipe_biometric_directory(state_dir, store);

    let slot_id = vault.add_slot(
        UnlockFactors {
            master_password: current_pw,
            keyfile_factor: current_keyfile,
            hardware_provider: None,
            target_slot_id: None,
        },
        NewSlotEnrollment {
            label: format!("biometric:{label}"),
            master_password: &os_secret_str,
            keyfile_factor: &file_factor,
            yubikey: None,
            kdf_params: bio_kdf,
        },
    )?;

    if let Err(err) = persist_biometric_split_halves(
        state_dir,
        store,
        slot_id,
        os_half_b64.as_str(),
        file_half_material.as_str(),
    ) {
        let _ = vault.revoke_slot(
            UnlockFactors {
                master_password: current_pw,
                keyfile_factor: current_keyfile,
                hardware_provider: None,
                target_slot_id: None,
            },
            &slot_id,
        );
        return Err(err);
    }
    Ok(())
}

/// Enforces the cross-process `10` distinct secret-bearing targets in `10s` Anti-Harvesting
/// Velocity Guard **before** decrypting target `#10`, persisting `<state_dir>/velocity-window.bin`
/// across AutoFill `lock()` boundaries and recording encrypted [`HarvestIncident`] forensics in
/// `SlotsManifest` immediately prior to cold-lock.
///
/// # Arguments
/// * `inner` - Mutable [`MobileControllerInner`].
/// * `session_epoch` - Atomic session epoch bumped on cold-lock.
/// * `target_id` - Item or standalone file UUID about to have its secret decrypted.
/// * `is_file` - `true` for standalone encrypted files; `false` for items (or item-attached files).
/// * `access_kind` - [`SecretAccessKind`] classification for forensic reporting.
///
/// # Returns
/// * `Ok(())` when within velocity limits, or `Err(MobileVaultError::HarvestLocked)` after cold-lock.
fn check_and_record_velocity_guard(
    inner: &mut MobileControllerInner,
    session_epoch: &AtomicU64,
    target_id: Uuid,
    is_file: bool,
    access_kind: SecretAccessKind,
) -> Result<(), MobileVaultError> {
    if has_harvest_lock_flag(&inner.state_dir) {
        let _ = session_epoch.fetch_add(1, AtomicOrdering::SeqCst);
        inner.unlocked = None;
        inner.locked_by_harvest_guard = true;
        return Err(MobileVaultError::HarvestLocked);
    }
    if inner.unlocked.is_none() {
        return Err(MobileVaultError::AuthenticationFailed);
    }

    let now_inst = Instant::now();
    while let Some(&(ts, _)) = inner.in_process_velocity_instants.front() {
        if now_inst.saturating_duration_since(ts) > MOBILE_HARVEST_WINDOW {
            inner.in_process_velocity_instants.pop_front();
        } else {
            break;
        }
    }

    let now_ms = current_unix_millis();
    let loaded = match load_velocity_window(&inner.state_dir, inner.store.as_ref()) {
        Ok(entries) => entries,
        Err(MobileVaultError::HarvestLocked) => {
            let _ = session_epoch.fetch_add(1, AtomicOrdering::SeqCst);
            inner.unlocked = None;
            inner.locked_by_harvest_guard = true;
            let _ = persist_harvest_lock_flag(&inner.state_dir);
            return Err(MobileVaultError::HarvestLocked);
        }
        Err(other) => return Err(other),
    };

    let mut active_window: Vec<PersistedVelocityEntry> = Vec::with_capacity(12);
    for entry in loaded {
        let in_process_live = inner
            .in_process_velocity_instants
            .iter()
            .any(|(_, id)| *id == entry.target_id);
        let age_ms = now_ms.saturating_sub(entry.accessed_at_unix_ms);
        let clock_rolled_back = entry.accessed_at_unix_ms > now_ms
            && entry.accessed_at_unix_ms.saturating_sub(now_ms)
                <= MOBILE_VELOCITY_ROLLBACK_CLAMP_MS;
        let wall_live = age_ms <= MOBILE_HARVEST_WINDOW_MS || clock_rolled_back;
        if (in_process_live || wall_live)
            && !active_window
                .iter()
                .any(|existing| existing.target_id == entry.target_id)
        {
            active_window.push(entry);
        }
    }
    for &(_, mono_id) in &inner.in_process_velocity_instants {
        if !active_window.iter().any(|e| e.target_id == mono_id) {
            active_window.push(PersistedVelocityEntry {
                target_id: mono_id,
                is_file: false,
                title: "Item".to_owned(),
                item_type: None,
                access_kind,
                accessed_at_unix_ms: now_ms,
            });
        }
    }

    if active_window.iter().any(|e| e.target_id == target_id) {
        return Ok(());
    }

    let (target_title, target_item_type) = match inner.unlocked {
        Some(ref active) => resolve_non_secret_target_meta(active, target_id, is_file),
        None => (None, None),
    };

    if active_window.len().saturating_add(1) >= MOBILE_HARVEST_MAX_TARGETS {
        let now_unix = current_unix_secs();
        if let Some(ref mut active) = inner.unlocked {
            let exposed_items: Vec<CompromisedItemRef> = active_window
                .iter()
                .map(|e| CompromisedItemRef {
                    id: e.target_id,
                    is_file: e.is_file,
                    title: e.title.clone(),
                    item_type: e.item_type,
                    accessed_at_unix: (e.accessed_at_unix_ms / 1000).max(0),
                    access_kind: e.access_kind,
                    rotated_since_incident: false,
                })
                .collect();
            let incident = HarvestIncident {
                incident_id: Uuid::new_v4(),
                detected_at_unix: now_unix,
                reason: HarvestTriggerReason::SecretBurst,
                window_seconds: 10,
                blocked_target_id: target_id,
                blocked_target_title: target_title,
                exposed_items,
                acknowledged_at_unix: None,
            };
            let _ = active.vault.record_harvest_incident(incident);
            active.vault.flush_deferred_wal_checkpoint();
        }
        let _ = session_epoch.fetch_add(1, AtomicOrdering::SeqCst);
        inner.unlocked = None;
        inner.locked_by_harvest_guard = true;
        inner.in_process_velocity_instants.clear();
        let _ = persist_harvest_lock_flag(&inner.state_dir);
        wipe_velocity_window(&inner.state_dir, inner.store.as_ref(), false);
        return Err(MobileVaultError::HarvestLocked);
    }

    active_window.push(PersistedVelocityEntry {
        target_id,
        is_file,
        title: target_title.unwrap_or_else(|| "Item".to_owned()),
        item_type: target_item_type,
        access_kind,
        accessed_at_unix_ms: now_ms,
    });
    inner
        .in_process_velocity_instants
        .push_back((now_inst, target_id));
    save_velocity_window(&inner.state_dir, inner.store.as_ref(), &active_window)?;
    Ok(())
}

/// Resolves non-secret `(title, item_type)` metadata for Velocity Guard forensic logging without
/// exposing any secret fields.
///
/// # Arguments
/// * `active` - Active [`UnlockedMobileState`].
/// * `target_id` - Target item or standalone file [`Uuid`].
/// * `is_file` - Whether `target_id` is a standalone file.
///
/// # Returns
/// * `(Option<String>, Option<ItemType>)`.
fn resolve_non_secret_target_meta(
    active: &UnlockedMobileState,
    target_id: Uuid,
    is_file: bool,
) -> (Option<String>, Option<ItemType>) {
    if is_file {
        if let Ok(fs_meta) = active.vault.get_file_summary(&target_id) {
            return (Some(fs_meta.filename.clone()), None);
        }
        return (None, None);
    }
    if let Some(ref idx) = active.summary_index
        && let Some(&slot) = idx.index_by_id.get(&target_id)
        && let Some(entry) = idx.entries.get(slot)
    {
        return (
            Some(entry.summary.title.clone()),
            Some(entry.summary.item_type),
        );
    }
    if let Ok(summary) = active.vault.get_item_summary(&target_id) {
        return (Some(summary.title.clone()), Some(summary.item_type));
    }
    (None, None)
}

/// Converts a core [`HarvestIncident`] into [`MobileHarvestIncidentView`].
///
/// # Arguments
/// * `inc` - Borrowed [`HarvestIncident`].
///
/// # Returns
/// * [`MobileHarvestIncidentView`].
fn harvest_incident_to_mobile(inc: &HarvestIncident) -> MobileHarvestIncidentView {
    let exposed_items = inc
        .exposed_items
        .iter()
        .map(|item| MobileCompromisedItemView {
            id: item.id.to_string(),
            is_file: item.is_file,
            title: item.title.clone(),
            item_type: item.item_type.map(MobileItemType::from),
            accessed_at_unix: item.accessed_at_unix,
            access_kind: match item.access_kind {
                SecretAccessKind::ItemReveal => "item_reveal".to_owned(),
                SecretAccessKind::SecretCopy => "secret_copy".to_owned(),
                SecretAccessKind::SecretFieldReveal => "secret_field_reveal".to_owned(),
                SecretAccessKind::TotpCode => "totp_code".to_owned(),
                SecretAccessKind::PasswordHistory => "password_history".to_owned(),
                SecretAccessKind::FileRead => "file_read".to_owned(),
                SecretAccessKind::AutofillFill => "autofill_fill".to_owned(),
            },
            rotated_since_incident: item.rotated_since_incident,
        })
        .collect();
    MobileHarvestIncidentView {
        incident_id: inc.incident_id.to_string(),
        detected_at_unix: inc.detected_at_unix,
        window_seconds: inc.window_seconds,
        blocked_target_id: inc.blocked_target_id.to_string(),
        blocked_target_title: inc.blocked_target_title.clone(),
        exposed_items,
        acknowledged_at_unix: inc.acknowledged_at_unix,
    }
}

/// Evaluates the highest [`AutofillMatchRank`] across `primary_url` and `additional_urls`.
///
/// # Arguments
/// * `primary_url` - Optional primary item URL.
/// * `additional_urls` - Slice of secondary `CustomFieldKind::Url` URLs.
/// * `origin` - Validated [`ParsedAutofillOrigin`].
///
/// # Returns
/// * `Option<AutofillMatchRank>` highest match rank, or `None` if no URL matches `origin`.
fn best_origin_match_rank(
    primary_url: Option<&str>,
    additional_urls: &[String],
    origin: &ParsedAutofillOrigin,
) -> Option<AutofillMatchRank> {
    let mut best: Option<AutofillMatchRank> = None;
    if let Some(url) = primary_url
        && let Some(rank) = match_stored_url_against_origin(url, origin)
    {
        best = Some(rank);
    }
    for extra in additional_urls {
        if let Some(rank) = match_stored_url_against_origin(extra, origin) {
            best = Some(match best {
                Some(prev) => prev.max(rank),
                None => rank,
            });
        }
    }
    best
}

/// Compares two pre-indexed AutoFill candidates with zero heap allocations.
///
/// # Arguments
/// * `ra` - Match rank of `a`.
/// * `a` - First [`IndexedMobileEntry`].
/// * `rb` - Match rank of `b`.
/// * `b` - Second [`IndexedMobileEntry`].
///
/// # Returns
/// * [`Ordering`] placing better-ranked / favorited / newer items first.
fn compare_autofill_indexed(
    ra: AutofillMatchRank,
    a: &IndexedMobileEntry,
    rb: AutofillMatchRank,
    b: &IndexedMobileEntry,
) -> Ordering {
    rb.cmp(&ra)
        .then_with(|| b.summary.favorite.cmp(&a.summary.favorite))
        .then_with(|| b.summary.updated_at_unix.cmp(&a.summary.updated_at_unix))
        .then_with(|| a.title_lower().cmp(b.title_lower()))
        .then_with(|| a.summary.id.cmp(&b.summary.id))
}

/// Compares two cached per-origin AutoFill candidates with zero heap allocations.
///
/// # Arguments
/// * `a` - First [`CachedOriginLoginEntry`].
/// * `b` - Second [`CachedOriginLoginEntry`].
///
/// # Returns
/// * [`Ordering`] placing better-ranked / favorited / newer items first.
fn compare_cached_origin_entries(
    a: &CachedOriginLoginEntry,
    b: &CachedOriginLoginEntry,
) -> Ordering {
    b.base_rank
        .cmp(&a.base_rank)
        .then_with(|| b.favorite.cmp(&a.favorite))
        .then_with(|| b.updated_at_unix.cmp(&a.updated_at_unix))
        .then_with(|| a.title_lower().cmp(b.title_lower()))
        .then_with(|| a.id.cmp(&b.id))
}

/// Converts a [`CachedOriginLoginEntry`] into an FFI [`MobileAutofillCandidate`].
///
/// # Arguments
/// * `entry` - Borrowed [`CachedOriginLoginEntry`].
///
/// # Returns
/// * [`MobileAutofillCandidate`].
fn autofill_candidate_from_cached_entry(entry: &CachedOriginLoginEntry) -> MobileAutofillCandidate {
    MobileAutofillCandidate {
        item_id: entry.id.to_string(),
        title: entry.title.clone(),
        username: entry.username.clone(),
        url: entry.url.clone(),
        has_totp: entry.has_totp,
        favorite: entry.favorite,
        match_rank: match entry.base_rank {
            AutofillMatchRank::ExactOrigin => "exact_origin".to_owned(),
            AutofillMatchRank::Subdomain => "subdomain".to_owned(),
            AutofillMatchRank::RegistrableDomain => "registrable_domain".to_owned(),
        },
    }
}

/// Converts a ranked [`ItemSummary`] into an FFI [`MobileAutofillCandidate`].
///
/// # Arguments
/// * `rank` - [`AutofillMatchRank`].
/// * `s` - Borrowed [`ItemSummary`].
///
/// # Returns
/// * [`MobileAutofillCandidate`].
fn autofill_candidate_from_summary(
    rank: AutofillMatchRank,
    s: &ItemSummary,
) -> MobileAutofillCandidate {
    MobileAutofillCandidate {
        item_id: s.id.to_string(),
        title: s.title.clone(),
        username: s.username.clone(),
        url: s.url.clone(),
        has_totp: s.has_totp,
        favorite: s.favorite,
        match_rank: match rank {
            AutofillMatchRank::ExactOrigin => "exact_origin".to_owned(),
            AutofillMatchRank::Subdomain => "subdomain".to_owned(),
            AutofillMatchRank::RegistrableDomain => "registrable_domain".to_owned(),
        },
    }
}

/// Extracts the 32-byte `SHA-384/256` prefix from a 48-byte emergency request identifier for
/// indexing in `guardian_claim_timers`.
///
/// # Arguments
/// * `request_id` - 48-byte `SHA-384` request ID from [`compute_emergency_request_id`].
///
/// # Returns
/// * 32-byte prefix array (`[u8; 32]`).
fn request_anchor_key(request_id: &[u8; 48]) -> [u8; 32] {
    let mut key = [0u8; 32];
    if let Some(prefix) = request_id.get(..32) {
        key.copy_from_slice(prefix);
    }
    key
}

/// Evaluates an active guardian recovery claim against both the wall-clock `required_unlock_unix`
/// and the in-session monotonic `(anchor_unix, anchor_instant)` tuple so forward wall-clock jumps
/// cannot fast-forward the waiting timer or poison `last_observed_unix`.
///
/// # Arguments
/// * `now_unix` - Current wall-clock UTC Unix seconds.
/// * `started_at_unix` - Claim start Unix timestamp.
/// * `last_observed_unix` - Ratcheted last-observed Unix timestamp.
/// * `causal_floor` - Persisted guardian-pass causal floor.
/// * `required_unlock_unix` - Required wall-clock unlock timestamp (`started_at + effective_cooldown`).
/// * `existing_anchor` - Optional existing in-session `(anchor_unix, Instant)` tuple.
///
/// # Returns
/// * `(bounded_now_unix, updated_anchor, monotonic_ready)`.
fn evaluate_monotonic_claim_window(
    now_unix: i64,
    started_at_unix: i64,
    last_observed_unix: i64,
    causal_floor: i64,
    required_unlock_unix: i64,
    existing_anchor: Option<(i64, Instant)>,
) -> (i64, (i64, Instant), bool) {
    let min_valid_anchor = started_at_unix.max(causal_floor);
    if let Some((anchor_unix, anchor_inst)) = existing_anchor
        && anchor_unix >= min_valid_anchor
    {
        let mono_elapsed = i64::try_from(anchor_inst.elapsed().as_secs()).unwrap_or(0);
        let mono_now = anchor_unix.saturating_add(mono_elapsed);
        let bounded_now = now_unix
            .min(mono_now.saturating_add(GUARDIAN_CLOCK_ROLLBACK_TOLERANCE_SECS))
            .max(last_observed_unix)
            .max(causal_floor);
        let mono_ready = mono_now >= required_unlock_unix && now_unix >= required_unlock_unix;
        (bounded_now, (anchor_unix, anchor_inst), mono_ready)
    } else {
        let fresh_anchor_unix = now_unix.max(last_observed_unix).max(min_valid_anchor);
        let mono_ready =
            fresh_anchor_unix >= required_unlock_unix && now_unix >= required_unlock_unix;
        (
            fresh_anchor_unix,
            (fresh_anchor_unix, Instant::now()),
            mono_ready,
        )
    }
}

/// Seals and persists [`PersistedMobileEmergencyCeremony`] into `<state_dir>/emergency-recovery/active.bin`
/// under a 256-bit key stored in [`MobileSecureStore`].
///
/// # Arguments
/// * `state_dir` - Private mobile container directory.
/// * `store` - Platform [`MobileSecureStore`].
/// * `ceremony` - Ceremony state to encrypt and persist.
/// * `rotate_key` - When `true`, generates and seals a fresh 256-bit ceremony key.
///
/// # Returns
/// * `Ok(())` or `Err(MobileVaultError)`.
fn save_mobile_emergency_ceremony(
    state_dir: &Path,
    store: &dyn MobileSecureStore,
    ceremony: &PersistedMobileEmergencyCeremony,
    rotate_key: bool,
) -> Result<(), MobileVaultError> {
    let sealing_key = if rotate_key {
        let fresh = LockedKey::generate()?;
        let encoded = Zeroizing::new(STANDARD_NO_PAD.encode(fresh.expose()));
        store.store_secret(
            MOBILE_EMERGENCY_CEREMONY_KEY_SERVICE.to_owned(),
            PRIMARY_EMERGENCY_CEREMONY_ACCOUNT.to_owned(),
            encoded.as_str().to_owned(),
            false,
        )?;
        fresh
    } else {
        load_mobile_ceremony_sealing_key(store)?
    };
    let dir = state_dir.join("emergency-recovery");
    create_private_dir(&dir)?;
    let dest = dir.join("active.bin");
    let plaintext =
        Zeroizing::new(serde_json::to_vec(ceremony).map_err(|_| VaultError::Serialization)?);
    let envelope = aead_seal_with_subkey(
        sealing_key.expose(),
        MOBILE_CEREMONY_STATE_SUBKEY,
        plaintext.as_slice(),
        MOBILE_CEREMONY_STATE_AAD,
    )?;
    let wire_bytes =
        Zeroizing::new(serde_json::to_vec(&envelope).map_err(|_| VaultError::Serialization)?);
    write_private_file_atomic(&dest, wire_bytes.as_slice())
}

/// Loads and authenticates any unexpired [`PersistedMobileEmergencyCeremony`] from
/// `<state_dir>/emergency-recovery/active.bin`.
///
/// # Arguments
/// * `state_dir` - Private mobile container directory.
/// * `store` - Platform [`MobileSecureStore`].
///
/// # Returns
/// * `Ok(Some(PersistedMobileEmergencyCeremony))` if active, `Ok(None)` if absent or expired, or
///   `Err(MobileVaultError)`.
fn load_mobile_emergency_ceremony(
    state_dir: &Path,
    store: &dyn MobileSecureStore,
) -> Result<Option<PersistedMobileEmergencyCeremony>, MobileVaultError> {
    let dest = state_dir.join("emergency-recovery").join("active.bin");
    let meta = match fs::symlink_metadata(&dest) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(MobileVaultError::Storage {
                reason: err.to_string(),
            });
        }
    };
    if meta.file_type().is_symlink()
        || !meta.is_file()
        || meta.len() > MAX_MOBILE_CEREMONY_FILE_BYTES
    {
        return Err(MobileVaultError::AuthenticationFailed);
    }
    let raw = Zeroizing::new(fs::read(&dest).map_err(|err| MobileVaultError::Storage {
        reason: err.to_string(),
    })?);
    let envelope: DerivedAeadEnvelope =
        serde_json::from_slice(&raw).map_err(|_| MobileVaultError::AuthenticationFailed)?;
    let sealing_key = load_mobile_ceremony_sealing_key(store)?;
    let plaintext = aead_open_with_subkey(
        sealing_key.expose(),
        MOBILE_CEREMONY_STATE_SUBKEY,
        &envelope,
        MOBILE_CEREMONY_STATE_AAD,
    )?;
    let mut ceremony: PersistedMobileEmergencyCeremony =
        serde_json::from_slice(&plaintext).map_err(|_| MobileVaultError::AuthenticationFailed)?;
    if ceremony.format_version != 1 {
        return Err(MobileVaultError::AuthenticationFailed);
    }
    let now_unix = current_unix_secs();
    if now_unix > ceremony.expires_at_unix
        || now_unix.saturating_add(GUARDIAN_CLOCK_ROLLBACK_TOLERANCE_SECS)
            < ceremony.created_at_unix
    {
        let _ = wipe_mobile_emergency_ceremony_artifacts(state_dir, store);
        return Ok(None);
    }
    if ceremony.recovery_public_key.is_none() {
        let sk = mobile_ceremony_seed(&ceremony)?;
        let pk = derive_public_key_from_seed(&sk);
        ceremony.recovery_public_key = Some(RecipientKeyBundle::from_public_key(&pk));
        let _ = save_mobile_emergency_ceremony(state_dir, store, &ceremony, false);
    }
    Ok(Some(ceremony))
}

/// Loads the 256-bit ceremony sealing key from [`MobileSecureStore`].
///
/// # Arguments
/// * `store` - Platform [`MobileSecureStore`].
///
/// # Returns
/// * `Ok(LockedKey)` or `Err(MobileVaultError::AuthenticationFailed)`.
fn load_mobile_ceremony_sealing_key(
    store: &dyn MobileSecureStore,
) -> Result<LockedKey, MobileVaultError> {
    let raw_b64 = store
        .load_secret(
            MOBILE_EMERGENCY_CEREMONY_KEY_SERVICE.to_owned(),
            PRIMARY_EMERGENCY_CEREMONY_ACCOUNT.to_owned(),
            String::new(),
        )?
        .map(Zeroizing::new)
        .ok_or(MobileVaultError::AuthenticationFailed)?;
    let decoded = Zeroizing::new(
        STANDARD_NO_PAD
            .decode(raw_b64.trim_ascii().as_bytes())
            .map_err(|_| MobileVaultError::AuthenticationFailed)?,
    );
    let mut key_arr = Zeroizing::new(
        <[u8; 32]>::try_from(decoded.as_slice())
            .map_err(|_| MobileVaultError::AuthenticationFailed)?,
    );
    Ok(LockedKey::from_mut_array(&mut key_arr)?)
}

/// Decodes the 96-byte page-locked [`LockedHybridSeed`] from [`PersistedMobileEmergencyCeremony`].
///
/// # Arguments
/// * `ceremony` - Active [`PersistedMobileEmergencyCeremony`].
///
/// # Returns
/// * `Ok(LockedHybridSeed)` or `Err(MobileVaultError::AuthenticationFailed)`.
fn mobile_ceremony_seed(
    ceremony: &PersistedMobileEmergencyCeremony,
) -> Result<LockedHybridSeed, MobileVaultError> {
    let decoded = Zeroizing::new(
        STANDARD_NO_PAD
            .decode(ceremony.recovery_seed_base64.as_bytes())
            .map_err(|_| MobileVaultError::AuthenticationFailed)?,
    );
    let mut seed_arr = Zeroizing::new(
        <[u8; 96]>::try_from(decoded.as_slice())
            .map_err(|_| MobileVaultError::AuthenticationFailed)?,
    );
    Ok(LockedHybridSeed::from_mut_array(&mut seed_arr)?)
}

/// Resolves the [`HybridPublicKey`] for [`PersistedMobileEmergencyCeremony`], reusing the cached
/// [`RecipientKeyBundle`] when present to avoid repeated `ML-KEM-1024` keypair expansion.
///
/// # Arguments
/// * `ceremony` - Active [`PersistedMobileEmergencyCeremony`].
///
/// # Returns
/// * `Ok(HybridPublicKey)` or `Err(MobileVaultError::AuthenticationFailed)`.
fn mobile_ceremony_public_key(
    ceremony: &PersistedMobileEmergencyCeremony,
) -> Result<HybridPublicKey, MobileVaultError> {
    if let Some(ref cached) = ceremony.recovery_public_key {
        return cached
            .to_public_key()
            .map_err(|_| MobileVaultError::AuthenticationFailed);
    }
    let sk = mobile_ceremony_seed(ceremony)?;
    Ok(derive_public_key_from_seed(&sk))
}

/// Resolves `(LockedHybridSeed, HybridPublicKey)` from [`PersistedMobileEmergencyCeremony`],
/// reusing any cached `recovery_public_key` bundle instead of re-expanding `ML-KEM-1024`.
///
/// # Arguments
/// * `ceremony` - Active [`PersistedMobileEmergencyCeremony`].
///
/// # Returns
/// * `Ok((LockedHybridSeed, HybridPublicKey))` or `Err(MobileVaultError::AuthenticationFailed)`.
fn mobile_ceremony_keypair(
    ceremony: &PersistedMobileEmergencyCeremony,
) -> Result<(LockedHybridSeed, HybridPublicKey), MobileVaultError> {
    let sk = mobile_ceremony_seed(ceremony)?;
    let pk = match ceremony.recovery_public_key {
        Some(ref cached) => cached
            .to_public_key()
            .map_err(|_| MobileVaultError::AuthenticationFailed)?,
        None => derive_public_key_from_seed(&sk),
    };
    Ok((sk, pk))
}

/// Projects an optional [`PersistedMobileEmergencyCeremony`] into [`MobileEmergencyCeremonyStatus`].
///
/// # Arguments
/// * `ceremony` - Optional active [`PersistedMobileEmergencyCeremony`].
///
/// # Returns
/// * `Ok(MobileEmergencyCeremonyStatus)` or `Err(MobileVaultError)`.
fn project_mobile_ceremony_status(
    ceremony: Option<&PersistedMobileEmergencyCeremony>,
) -> Result<MobileEmergencyCeremonyStatus, MobileVaultError> {
    let Some(ceremony) = ceremony else {
        return Ok(MobileEmergencyCeremonyStatus {
            active: false,
            requester_note: None,
            request_token: None,
            sas_phrase: None,
            recovery_fingerprint: None,
            locator_applied: false,
            policy_epoch: 0,
            threshold: 0,
            total_guardians: 0,
            cooldown_hours: 0,
            collected_guardian_indices: Vec::new(),
            ready_to_complete: false,
        });
    };
    let pk = mobile_ceremony_public_key(ceremony)?;
    let req = EmergencyRecoveryRequest::new(&pk, None, ceremony.requester_note.clone())?;
    let req_token = req.encode_token()?;
    let sas_phrase = req.sas_words(&pk).join(" - ");
    let collected_indices: Vec<u8> = ceremony
        .collected_shares
        .iter()
        .map(|(idx, _)| *idx)
        .collect();

    if let Some(ref disc) = ceremony.discovered {
        let body = &disc.capsule_body;
        let ready = collected_indices.len() >= usize::from(body.threshold);
        Ok(MobileEmergencyCeremonyStatus {
            active: true,
            requester_note: ceremony.requester_note.clone(),
            request_token: Some(req_token),
            sas_phrase: Some(sas_phrase),
            recovery_fingerprint: Some(pk.short_fingerprint()),
            locator_applied: true,
            policy_epoch: body.policy_epoch,
            threshold: body.threshold,
            total_guardians: body.total_guardians,
            cooldown_hours: body.cooldown_hours,
            collected_guardian_indices: collected_indices,
            ready_to_complete: ready,
        })
    } else {
        Ok(MobileEmergencyCeremonyStatus {
            active: true,
            requester_note: ceremony.requester_note.clone(),
            request_token: Some(req_token),
            sas_phrase: Some(sas_phrase),
            recovery_fingerprint: Some(pk.short_fingerprint()),
            locator_applied: false,
            policy_epoch: 0,
            threshold: 0,
            total_guardians: 0,
            cooldown_hours: 0,
            collected_guardian_indices: collected_indices,
            ready_to_complete: false,
        })
    }
}

/// Validates a newly chosen Master Password (`1..=1024` UTF-8 bytes, non-whitespace).
///
/// # Arguments
/// * `password` - Candidate Master Password string.
///
/// # Returns
/// * `Ok(())` or `Err(MobileVaultError::InvalidInput)`.
fn validate_password_input(password: &str) -> Result<(), MobileVaultError> {
    if password.trim().is_empty() {
        return Err(MobileVaultError::InvalidInput {
            reason: "Master Password cannot be empty.".to_owned(),
        });
    }
    if password.len() > MAX_MOBILE_PASSWORD_BYTES {
        return Err(MobileVaultError::InvalidInput {
            reason: "Master Password must not exceed 1,024 bytes.".to_owned(),
        });
    }
    Ok(())
}

/// Returns `true` when `path` exists as a non-symlink regular file with `len() > 0`.
///
/// # Arguments
/// * `path` - Candidate `.vault` path.
///
/// # Returns
/// * `true` if `path` is a non-empty regular file; `false` otherwise.
fn is_nonempty_regular_file(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .is_ok_and(|meta| !meta.file_type().is_symlink() && meta.is_file() && meta.len() > 0)
}

/// Hydrates or refreshes `active.summary_index` lazily against `(items_mutation_epoch, sqlite_data_version)`.
///
/// # Arguments
/// * `active` - Mutable [`UnlockedMobileState`].
///
/// # Returns
/// * `Ok(&mut MobileSummaryIndex)` or `Err(MobileVaultError)`.
fn ensure_summary_index(
    active: &mut UnlockedMobileState,
) -> Result<&mut MobileSummaryIndex, MobileVaultError> {
    let needs_hydrate = match active.summary_index {
        Some(ref idx) => !idx.is_fresh(&active.vault)?,
        None => true,
    };
    if needs_hydrate {
        active.summary_index = Some(MobileSummaryIndex::hydrate(&active.vault)?);
    }
    active
        .summary_index
        .as_mut()
        .ok_or(MobileVaultError::AuthenticationFailed)
}

/// Updates or inserts a single [`ItemSummary`] inside `active.summary_index` (when already hydrated)
/// in `O(1)` SQLite point read without scanning `100k` items.
///
/// # Arguments
/// * `active` - Mutable [`UnlockedMobileState`].
/// * `item_id` - Updated or newly inserted item UUID.
///
/// # Returns
/// * `Ok(())` or `Err(MobileVaultError)`.
fn upsert_cached_summary(
    active: &mut UnlockedMobileState,
    item_id: &Uuid,
) -> Result<(), MobileVaultError> {
    if active.summary_index.is_some() {
        let fresh = active.vault.get_item_summary(item_id)?;
        let epoch = active.vault.items_mutation_epoch();
        let dv = active.vault.current_sqlite_data_version()?;
        if let Some(ref mut idx) = active.summary_index {
            idx.upsert(fresh, epoch, dv);
        }
    }
    Ok(())
}

/// Removes a deleted item UUID from `active.summary_index` (when already hydrated) in `O(1)`.
///
/// # Arguments
/// * `active` - Mutable [`UnlockedMobileState`].
/// * `item_id` - Deleted item UUID.
///
/// # Returns
/// * `Ok(())` or `Err(MobileVaultError)`.
fn remove_cached_summary(
    active: &mut UnlockedMobileState,
    item_id: &Uuid,
) -> Result<(), MobileVaultError> {
    if active.summary_index.is_some() {
        let epoch = active.vault.items_mutation_epoch();
        let dv = active.vault.current_sqlite_data_version()?;
        if let Some(ref mut idx) = active.summary_index {
            idx.remove(item_id, epoch, dv);
        }
    }
    Ok(())
}

/// Advances `(mutation_epoch, sqlite_data_version)` on an already-hydrated `summary_index` after
/// a non-item mutation (such as creating/renaming a folder or standalone file) so warm `100k`
/// item lists are never unnecessarily invalidated.
///
/// # Arguments
/// * `active` - Mutable [`UnlockedMobileState`].
///
/// # Returns
/// * `Ok(())` or `Err(MobileVaultError)`.
fn refresh_summary_stamps_only(active: &mut UnlockedMobileState) -> Result<(), MobileVaultError> {
    if active.summary_index.is_some() {
        let epoch = active.vault.items_mutation_epoch();
        let dv = active.vault.current_sqlite_data_version()?;
        if let Some(ref mut idx) = active.summary_index {
            idx.mutation_epoch = epoch;
            idx.sqlite_data_version = dv;
        }
    }
    Ok(())
}

/// Strips bare `"https://"` and `"http://"` placeholder strings and surrounding whitespace to `None`.
///
/// # Arguments
/// * `raw` - Optional raw URL string.
///
/// # Returns
/// * Normalized `Option<String>`.
fn normalize_optional_url(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("https://")
        || trimmed.eq_ignore_ascii_case("http://")
    {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

/// Trims an optional single-line text field, mapping empty strings to `None`.
///
/// # Arguments
/// * `raw` - Optional raw single-line string.
///
/// # Returns
/// * Normalized `Option<String>`.
fn normalize_optional_single_line(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

/// Normalizes an optional multiline notes/scope field, mapping whitespace-only strings to `None`.
///
/// # Arguments
/// * `raw` - Optional raw multiline string.
///
/// # Returns
/// * Normalized `Option<String>`.
fn normalize_optional_multiline(raw: Option<&str>) -> Option<String> {
    let s = raw?;
    (!s.trim().is_empty()).then(|| s.to_owned())
}

/// Converts core [`CustomField`] records into FFI [`MobileCustomField`] rows.
///
/// # Arguments
/// * `fields` - Slice of core [`CustomField`] records.
///
/// # Returns
/// * `Vec<MobileCustomField>`.
fn custom_fields_to_mobile(fields: &[CustomField]) -> Vec<MobileCustomField> {
    fields
        .iter()
        .map(|cf| MobileCustomField {
            label: cf.label.clone(),
            kind: match cf.kind {
                CustomFieldKind::Text => "text".to_owned(),
                CustomFieldKind::Hidden => "hidden".to_owned(),
                CustomFieldKind::Url => "url".to_owned(),
                CustomFieldKind::ItemLink => "item_link".to_owned(),
            },
            value: cf.value.clone(),
        })
        .collect()
}

/// Parses and sanitizes FFI [`MobileCustomField`] rows into core [`CustomField`] records,
/// stripping bare `"https://"` / `"http://"` placeholder URLs on `CustomFieldKind::Url` entries.
///
/// # Arguments
/// * `fields` - Submitted [`MobileCustomField`] slice.
///
/// # Returns
/// * `Ok(Vec<CustomField>)` or `Err(MobileVaultError::InvalidInput)`.
fn parse_mobile_custom_fields(
    fields: &[MobileCustomField],
) -> Result<Vec<CustomField>, MobileVaultError> {
    let mut out = Vec::with_capacity(fields.len());
    for cf in fields {
        let label = cf.label.trim();
        if label.is_empty() {
            continue;
        }
        let kind = match cf.kind.trim().to_ascii_lowercase().as_str() {
            "" | "text" => CustomFieldKind::Text,
            "hidden" | "secret" | "password" => CustomFieldKind::Hidden,
            "url" => CustomFieldKind::Url,
            "item_link" => CustomFieldKind::ItemLink,
            other => {
                return Err(MobileVaultError::InvalidInput {
                    reason: format!("Unsupported custom field kind '{other}'."),
                });
            }
        };
        let value = match kind {
            CustomFieldKind::Url => {
                let Some(clean_url) = normalize_optional_url(Some(&cf.value)) else {
                    continue;
                };
                clean_url
            }
            CustomFieldKind::ItemLink => parse_uuid(&cf.value)?.to_string(),
            CustomFieldKind::Text | CustomFieldKind::Hidden => cf.value.trim().to_owned(),
        };
        out.push(CustomField {
            label: label.to_owned(),
            kind,
            value,
        });
    }
    Ok(out)
}

/// Builds category-appropriate [`ItemDetails`] from a [`MobileItemInput`].
///
/// # Arguments
/// * `input` - Borrowed [`MobileItemInput`].
///
/// # Returns
/// * `Ok(Option<ItemDetails>)` or `Err(MobileVaultError::InvalidInput)`.
fn build_item_details_from_input(
    input: &MobileItemInput,
) -> Result<Option<ItemDetails>, MobileVaultError> {
    match input.item_type {
        MobileItemType::Login | MobileItemType::SecureNote => Ok(None),
        MobileItemType::PaymentCard => {
            let c = input.card.clone().unwrap_or_default();
            if let Some(m) = c.expiry_month
                && !(1..=12).contains(&m)
            {
                return Err(MobileVaultError::InvalidInput {
                    reason: "Card expiry month must be between 1 and 12.".to_owned(),
                });
            }
            if let Some(y) = c.expiry_year
                && !(2000..=2200).contains(&y)
            {
                return Err(MobileVaultError::InvalidInput {
                    reason: "Card expiry year must be a 4-digit year between 2000 and 2200."
                        .to_owned(),
                });
            }
            Ok(Some(ItemDetails::PaymentCard(CardDetails {
                cardholder_name: c.cardholder_name.trim().to_owned(),
                brand: normalize_optional_single_line(c.brand.as_deref()),
                card_number: c.card_number.trim().to_owned(),
                expiry_month: c.expiry_month,
                expiry_year: c.expiry_year,
                cvv: normalize_optional_single_line(c.cvv.as_deref()),
                pin: normalize_optional_single_line(c.pin.as_deref()),
                billing_zip: normalize_optional_single_line(c.billing_zip.as_deref()),
            })))
        }
        MobileItemType::Identity => {
            let id = input.identity.clone().unwrap_or_default();
            Ok(Some(ItemDetails::Identity(IdentityDetails {
                full_name: id.full_name.trim().to_owned(),
                email: normalize_optional_single_line(id.email.as_deref()),
                phone: normalize_optional_single_line(id.phone.as_deref()),
                company: normalize_optional_single_line(id.company.as_deref()),
                address_line1: normalize_optional_single_line(id.address_line1.as_deref()),
                address_line2: normalize_optional_single_line(id.address_line2.as_deref()),
                city: normalize_optional_single_line(id.city.as_deref()),
                state_or_region: normalize_optional_single_line(id.state_or_region.as_deref()),
                postal_code: normalize_optional_single_line(id.postal_code.as_deref()),
                country: normalize_optional_single_line(id.country.as_deref()),
                id_number: normalize_optional_single_line(id.id_number.as_deref()),
            })))
        }
        MobileItemType::SshKey => {
            let ssh = input.ssh_key.clone().unwrap_or_default();
            Ok(Some(ItemDetails::SshKey(SshKeyDetails {
                public_key: ssh.public_key.trim().to_owned(),
                private_key: ssh.private_key.clone(),
                fingerprint: normalize_optional_single_line(ssh.fingerprint.as_deref()),
                key_type: normalize_optional_single_line(ssh.key_type.as_deref()),
            })))
        }
        MobileItemType::ApiCredential => {
            let api = input.api_credential.clone().unwrap_or_default();
            Ok(Some(ItemDetails::ApiCredential(ApiCredentialDetails {
                access_key_id: api.access_key_id.trim().to_owned(),
                scope: normalize_optional_multiline(api.scope.as_deref()),
                expires_at_unix: api.expires_at_unix,
            })))
        }
    }
}

/// Converts a decrypted [`VaultRecord`] into [`MobileItemDetail`].
///
/// # Arguments
/// * `item_id` - Item [`Uuid`].
/// * `record` - Decrypted [`VaultRecord`].
/// * `attachment_count` - Active file attachment count.
///
/// # Returns
/// * [`MobileItemDetail`].
fn record_to_mobile_detail(
    item_id: Uuid,
    record: &VaultRecord,
    attachment_count: u32,
) -> MobileItemDetail {
    let (card, identity, ssh_key, api_credential) = match &record.details {
        Some(ItemDetails::PaymentCard(c)) => (
            Some(MobileCardDetails {
                cardholder_name: c.cardholder_name.clone(),
                brand: c.brand.clone(),
                card_number: c.card_number.clone(),
                expiry_month: c.expiry_month,
                expiry_year: c.expiry_year,
                cvv: c.cvv.clone(),
                pin: c.pin.clone(),
                billing_zip: c.billing_zip.clone(),
            }),
            None,
            None,
            None,
        ),
        Some(ItemDetails::Identity(id)) => (
            None,
            Some(MobileIdentityDetails {
                full_name: id.full_name.clone(),
                email: id.email.clone(),
                phone: id.phone.clone(),
                company: id.company.clone(),
                address_line1: id.address_line1.clone(),
                address_line2: id.address_line2.clone(),
                city: id.city.clone(),
                state_or_region: id.state_or_region.clone(),
                postal_code: id.postal_code.clone(),
                country: id.country.clone(),
                id_number: id.id_number.clone(),
            }),
            None,
            None,
        ),
        Some(ItemDetails::SshKey(s)) => (
            None,
            None,
            Some(MobileSshKeyDetails {
                public_key: s.public_key.clone(),
                private_key: s.private_key.clone(),
                fingerprint: s.fingerprint.clone(),
                key_type: s.key_type.clone(),
            }),
            None,
        ),
        Some(ItemDetails::ApiCredential(a)) => (
            None,
            None,
            None,
            Some(MobileApiCredentialDetails {
                access_key_id: a.access_key_id.clone(),
                scope: a.scope.clone(),
                expires_at_unix: a.expires_at_unix,
            }),
        ),
        None => (None, None, None, None),
    };

    MobileItemDetail {
        item_id: item_id.to_string(),
        revision: record.revision,
        item_type: MobileItemType::from(record.item_type),
        title: record.title.clone(),
        username: record.username.clone(),
        password: record.password.clone(),
        url: record.url.clone(),
        notes: record.notes.clone(),
        has_totp: record.totp.is_some(),
        favorite: record.favorite,
        personal_folder_id: record.personal_folder_id.map(|u| u.to_string()),
        folder_id: record.folder_id.map(|u| u.to_string()),
        attachment_count,
        tags: record.tags.clone(),
        custom_fields: custom_fields_to_mobile(&record.custom_fields),
        card,
        identity,
        ssh_key,
        api_credential,
        updated_at_unix: record.updated_at_unix,
        trashed_at_unix: record.trashed_at_unix,
    }
}

/// Converts a core [`FileSummary`] into [`MobileFileSummary`].
///
/// # Arguments
/// * `f` - Core [`FileSummary`].
///
/// # Returns
/// * [`MobileFileSummary`].
fn file_summary_to_mobile(f: FileSummary) -> MobileFileSummary {
    MobileFileSummary {
        file_id: f.id.to_string(),
        filename: f.filename.clone(),
        mime_type: f.mime_type.clone(),
        byte_len: f.byte_len,
        attached_to_item_id: f.parent_id.map(|u| u.to_string()),
        folder_id: f.folder_id.map(|u| u.to_string()),
        updated_at_unix: f.updated_at_unix,
        trashed_at_unix: f.trashed_at_unix,
    }
}

/// Converts a core [`ItemSummary`] into an FFI [`MobileItemSummary`].
///
/// # Arguments
/// * `s` - Borrowed [`ItemSummary`].
///
/// # Returns
/// * [`MobileItemSummary`].
fn summary_to_mobile(s: &ItemSummary) -> MobileItemSummary {
    MobileItemSummary {
        item_id: s.id.to_string(),
        revision: s.revision,
        title: s.title.clone(),
        username: s.username.clone(),
        subtitle: s.subtitle.clone(),
        url: s.url.clone(),
        additional_urls: s.additional_urls.clone(),
        item_type: MobileItemType::from(s.item_type),
        favorite: s.favorite,
        has_password: s.has_password,
        has_totp: s.has_totp,
        personal_folder_id: s.personal_folder_id.map(|u| u.to_string()),
        folder_id: s.folder_id.map(|u| u.to_string()),
        attachment_count: u32::try_from(s.attachment_count).unwrap_or(u32::MAX),
        tags: s.tags.clone(),
        updated_at_unix: s.updated_at_unix,
        trashed_at_unix: s.trashed_at_unix,
    }
}

/// Projects a [`coyote_vault_core::emergency::GuardianPassMeta`] into [`MobileGuardianPassView`].
///
/// # Arguments
/// * `pass_id` - Guardian Pass UUID.
/// * `meta` - Core [`coyote_vault_core::emergency::GuardianPassMeta`].
///
/// # Returns
/// * [`MobileGuardianPassView`].
fn guardian_pass_to_mobile(
    pass_id: Uuid,
    meta: &coyote_vault_core::emergency::GuardianPassMeta,
) -> MobileGuardianPassView {
    MobileGuardianPassView {
        pass_id: pass_id.to_string(),
        owner_display_name: meta.owner_display_name.clone(),
        guardian_index: meta.guardian_index,
        threshold: meta.threshold,
        total_guardians: meta.total_guardians,
        cooldown_hours: meta.cooldown_hours,
        verification_question: meta.verification_question.clone(),
        active_claim_unlock_at_unix: meta.active_claim.as_ref().map(|c| c.unlocks_at_unix),
        active_claim_sas_phrase: meta.active_claim.as_ref().map(|c| c.sas_words.join(" - ")),
        active_claim_requester_note: meta
            .active_claim
            .as_ref()
            .and_then(|c| c.requester_note.clone()),
    }
}

/// Selects production (`256 MiB`) or test-floor (`19 MiB`) Argon2id parameters for human slots.
///
/// # Arguments
/// * `testing` - Whether test-floor costs were requested.
///
/// # Returns
/// * `Ok(KdfParams)` or `Err(MobileVaultError)`.
fn make_human_kdf(testing: bool) -> Result<KdfParams, MobileVaultError> {
    if testing {
        Ok(KdfParams::new_for_testing()?)
    } else {
        Ok(KdfParams::new_default()?)
    }
}

/// Sanitizes a human-readable slot/device label (`1..=64` printable chars).
///
/// # Arguments
/// * `raw` - Raw label string.
/// * `fallback` - Default label if `raw` trims to empty.
///
/// # Returns
/// * Sanitized `String`.
fn sanitize_label(raw: &str, fallback: &str) -> String {
    let filtered: String = raw
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(64)
        .collect();
    if filtered.is_empty() {
        fallback.to_owned()
    } else {
        filtered
    }
}

/// Parses a hyphenated UUID string into [`Uuid`].
///
/// # Arguments
/// * `raw` - Candidate UUID string.
///
/// # Returns
/// * `Ok(Uuid)` or `Err(MobileVaultError::InvalidInput)`.
fn parse_uuid(raw: &str) -> Result<Uuid, MobileVaultError> {
    Uuid::try_parse(raw.trim()).map_err(|_| MobileVaultError::InvalidInput {
        reason: "Invalid UUID identifier.".to_owned(),
    })
}

/// Parses an optional non-empty UUID string into `Option<Uuid>`.
///
/// # Arguments
/// * `raw` - Optional candidate UUID string.
///
/// # Returns
/// * `Ok(Option<Uuid>)` or `Err(MobileVaultError::InvalidInput)`.
fn parse_optional_uuid(raw: Option<&str>) -> Result<Option<Uuid>, MobileVaultError> {
    match raw {
        Some(s) if !s.trim().is_empty() => Ok(Some(parse_uuid(s)?)),
        _ => Ok(None),
    }
}

/// Removes `.vault-wal` and `.vault-shm` sidecars after a SQLite handle has closed.
///
/// # Arguments
/// * `vault_path` - Primary `.vault` file path.
///
/// # Returns
/// * `()`.
fn remove_sidecars_only(vault_path: &Path) {
    let mut wal = vault_path.as_os_str().to_os_string();
    wal.push("-wal");
    let _ = fs::remove_file(PathBuf::from(wal));
    let mut shm = vault_path.as_os_str().to_os_string();
    shm.push("-shm");
    let _ = fs::remove_file(PathBuf::from(shm));
}

/// Removes `.vault`, `.vault-wal`, and `.vault-shm` files when re-initializing a quiescent path.
///
/// # Arguments
/// * `vault_path` - Primary `.vault` file path.
///
/// # Returns
/// * `()`.
fn remove_sqlite_and_sidecars(vault_path: &Path) {
    let _ = zero_wipe_and_unlink(vault_path);
    remove_sidecars_only(vault_path);
}

/// Returns current UTC Unix timestamp in seconds.
///
/// # Arguments
/// * None.
///
/// # Returns
/// * Current Unix timestamp (`i64`).
fn current_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(0))
        .unwrap_or(0)
}

/// Returns current UTC Unix timestamp in milliseconds.
///
/// # Arguments
/// * None.
///
/// # Returns
/// * Current Unix timestamp in milliseconds (`i64`).
fn current_unix_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(0))
        .unwrap_or(0)
}
