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
        PRIMARY_EMERGENCY_CEREMONY_ACCOUNT, PersistedVelocityEntry, clear_harvest_lock_flag,
        clear_mobile_distress_pin, create_and_seal_device_key, create_private_dir,
        enroll_mobile_distress_pin, enrolled_biometric_slot_ids, execute_verified_mobile_distress,
        has_enrolled_biometric_slot, has_enrolled_distress_pin, has_harvest_lock_flag,
        insert_passkey_rp_tags_incremental, is_local_vault_shredded_or_unopenable,
        load_biometric_split_halves, load_device_key_factor, load_velocity_window,
        lookup_passkey_rp_tag, persist_biometric_split_halves, persist_harvest_lock_flag,
        profile_device_key_account, profile_passkey_rp_tags_path, profile_vault_path,
        save_velocity_window, seal_authenticated_slot_stamp, seal_device_key_material,
        verify_mobile_distress_candidate, wipe_authenticated_slot_stamp, wipe_biometric_directory,
        wipe_biometric_directory_verified, wipe_mobile_emergency_ceremony_artifacts,
        wipe_passkey_rp_tag_index, wipe_velocity_window, write_passkey_rp_tag_index,
        write_private_file_atomic, zero_wipe_and_unlink,
    },
    mobile_sync::{
        DirectoryBlindPoolTransport, PasskeyRpSyncDelta, autofill_quick_sync_preemptible,
        find_bootstrap_capsule_frame, find_latest_emergency_capsule_on_transport,
        flush_capsules_and_quantize_preemptible, ingest_old_channel_for_emergency_cutover,
        list_bounded_channel_ids, publish_emergency_cutover_channel,
        publish_shared_revocation_bundle_preemptible, sync_vault_with_transport,
        sync_vault_with_transport_preemptible,
    },
    models::{
        MobileAliasKind, MobileApiCredentialDetails, MobileAutofillCandidate,
        MobileAutofillCredential, MobileBlindPoolTransport, MobileCardDetails,
        MobileCompromisedItemView, MobileCoyoteDropCreated, MobileCoyoteDropOpened,
        MobileCoyoteDropTtl, MobileCreatedPasskey, MobileCustomField,
        MobileEmergencyCeremonyStatus, MobileEmergencyChallenge, MobileEmergencyInvite,
        MobileEmergencyRequestInspection, MobileEmergencyStatus, MobileFidoCxfExport,
        MobileFidoCxfImportReport, MobileFileSummary, MobileGuardianInput, MobileGuardianPassView,
        MobileHarvestIncidentView, MobileIdentityDetails, MobileItemDetail, MobileItemInput,
        MobileItemSummary, MobileItemType, MobileLoginDetail, MobileLookoutFinding,
        MobileLookoutReport, MobilePasskeyAssertion, MobilePasskeyCandidate,
        MobilePersonalFolderView, MobileProfileSummary, MobileRecoveryKitView, MobileSecretField,
        MobileSecureStore, MobileSharedFolderMemberView, MobileSharedFolderView,
        MobileSshKeyAlgorithm, MobileSshKeyDetails, MobileSshKeypair, MobileStepUpAuth,
        MobileSyncReport, MobileTotpCode, MobileVaultCreated, MobileVaultError, MobileVaultStatus,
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

mod autofill;
mod emergency;
mod integrations_lookout;
mod items;
mod passkeys;
mod profiles;
mod sharing_files;
mod velocity;

use self::autofill::*;
use self::items::*;
use self::passkeys::*;
use self::profiles::*;
use self::velocity::*;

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
    item_step_up_leases: std::collections::BTreeMap<Uuid, Instant>,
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
        self.item_step_up_leases.clear();
        self.vault.flush_deferred_wal_checkpoint();
    }
}

/// Internal mutex-protected state of [`CoyoteMobileVault`].
struct MobileControllerInner {
    state_dir: PathBuf,
    registry: MobileProfileRegistry,
    active_profile_id: Option<Uuid>,
    vault_path: PathBuf,
    store: Arc<dyn MobileSecureStore>,
    providers: ProviderRegistry,
    use_testing_kdf: bool,
    locked_by_harvest_guard: bool,
    in_process_velocity_instants: HashMap<Uuid, VecDeque<(Instant, Uuid)>>,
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
    /// * `state_dir` - Private app/group directory where per-profile `vaults/<profile_id>.vault` caches reside.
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
        sync_registry_from_disk_if_locked(&mut guard)?;
        if let Some(pid) = guard.active_profile_id
            && has_harvest_lock_flag(&guard.state_dir, pid)
        {
            guard.unlocked = None;
            guard.locked_by_harvest_guard = true;
        }
        let vault_exists =
            guard.active_profile_id.is_some() && is_nonempty_regular_file(&guard.vault_path);
        let locked_by_harvest = guard.locked_by_harvest_guard;
        let bio_enrolled = vault_exists
            && !locked_by_harvest
            && guard
                .active_profile_id
                .is_some_and(|pid| has_enrolled_biometric_slot(&guard.state_dir, pid));

        let state_dir = guard.state_dir.clone();
        let active_pid = guard.active_profile_id;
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
                    let v = active_pid.is_some_and(|pid| {
                        has_enrolled_distress_pin(&state_dir, pid, store.as_ref(), &vault_path)
                    });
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

    /// Lists all locally registered mobile vault profiles from `<state_dir>/profiles.json` in
    /// `O(1)` (`0` SQLite decrypts), refreshing from disk when locked so Main App and AutoFill
    /// Extension stay synchronized.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    ///
    /// # Returns
    /// * `Ok(Vec<MobileProfileSummary>)` or `Err(MobileVaultError)`.
    pub fn list_profiles(&self) -> Result<Vec<MobileProfileSummary>, MobileVaultError> {
        let mut guard = self.lock_inner()?;
        sync_registry_from_disk_if_locked(&mut guard)?;
        let active_id = guard.active_profile_id;
        Ok(guard
            .registry
            .profiles
            .iter()
            .map(|e| profile_entry_to_summary(&guard.state_dir, e, active_id))
            .collect())
    }

    /// Returns the currently active mobile vault profile summary, if any profile is registered.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    ///
    /// # Returns
    /// * `Ok(Option<MobileProfileSummary>)` or `Err(MobileVaultError)`.
    pub fn active_profile(&self) -> Result<Option<MobileProfileSummary>, MobileVaultError> {
        let mut guard = self.lock_inner()?;
        sync_registry_from_disk_if_locked(&mut guard)?;
        let active_id = guard.active_profile_id;
        Ok(active_id.and_then(|pid| {
            guard
                .registry
                .profiles
                .iter()
                .find(|e| e.profile_id == pid)
                .map(|e| profile_entry_to_summary(&guard.state_dir, e, active_id))
        }))
    }

    /// Switches the active mobile profile to `profile_id`, flushing deferred WAL commits on any
    /// previously unlocked vault, bumping `session_epoch`, dropping all cached keys and summaries,
    /// persisting `active_profile_id` to `profiles.json`, and returning the new locked status.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `profile_id` - Registered profile UUID string to activate.
    ///
    /// # Returns
    /// * `Ok(MobileVaultStatus)` for the newly selected profile, or `Err(MobileVaultError)`.
    pub fn switch_profile(
        &self,
        profile_id: String,
    ) -> Result<MobileVaultStatus, MobileVaultError> {
        let pid = parse_uuid(&profile_id)?;
        let mut guard = self.lock_inner()?;
        let mut disk_reg = load_mobile_profile_registry(&guard.state_dir)?;
        let Some(entry) = disk_reg.profiles.iter_mut().find(|e| e.profile_id == pid) else {
            return Err(MobileVaultError::NotFound);
        };
        entry.last_opened_unix = current_unix_secs();
        disk_reg.active_profile_id = Some(pid);
        save_mobile_profile_registry(&guard.state_dir, &disk_reg)?;
        self.bump_session_epoch();
        if let Some(ref active) = guard.unlocked {
            active.vault.flush_deferred_wal_checkpoint();
        }
        guard.unlocked = None;
        guard.guardian_claim_timers.clear();
        guard.registry = disk_reg;
        guard.active_profile_id = Some(pid);
        guard.vault_path = profile_vault_path(&guard.state_dir, pid);
        guard.locked_by_harvest_guard = has_harvest_lock_flag(&guard.state_dir, pid);
        drop(guard);
        self.status()
    }

    /// Renames a locally registered mobile profile in `<state_dir>/profiles.json`.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `profile_id` - Registered profile UUID string.
    /// * `new_display_name` - Validated replacement display name (`1..=64` printable chars).
    ///
    /// # Returns
    /// * `Ok(MobileProfileSummary)` updated entry, or `Err(MobileVaultError)`.
    pub fn rename_profile(
        &self,
        profile_id: String,
        new_display_name: String,
    ) -> Result<MobileProfileSummary, MobileVaultError> {
        let pid = parse_uuid(&profile_id)?;
        let clean = validate_profile_display_name(&new_display_name)?;
        let mut guard = self.lock_inner()?;
        let mut reg = load_mobile_profile_registry(&guard.state_dir)?;
        let Some(entry) = reg.profiles.iter_mut().find(|e| e.profile_id == pid) else {
            return Err(MobileVaultError::NotFound);
        };
        entry.display_name = clean;
        let updated = entry.clone();
        save_mobile_profile_registry(&guard.state_dir, &reg)?;
        guard.registry = reg;
        Ok(profile_entry_to_summary(
            &guard.state_dir,
            &updated,
            guard.active_profile_id,
        ))
    }

    /// Initializes a brand-new encrypted vault, seals its 512-bit Device Key and slot integrity
    /// stamp inside [`MobileSecureStore`], registers it in `profiles.json`, optionally enrolls
    /// biometric AutoFill, publishes the initial `512 KiB` blind pool when `initial_transport` is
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
        self.create_vault_impl(
            master_password,
            device_label,
            enroll_biometric,
            initial_transport,
        )
    }

    /// Creates a new named vault profile (up to `16` total profiles in `profiles.json`), seals a
    /// per-profile 512-bit Device Key in [`MobileSecureStore`], optionally enrolls biometrics and
    /// seeds `initial_transport` outside `self.inner`, and activates the new profile strictly after creation succeeds.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `display_name` - Profile display label (`1..=64` printable chars).
    /// * `master_password` - User's chosen Master Password.
    /// * `device_label` - Human-readable device label.
    /// * `enroll_biometric` - Whether to immediately enroll a biometric split-secret slot.
    /// * `initial_transport` - Optional [`MobileBlindPoolTransport`] to seed the Vault Data Folder.
    ///
    /// # Returns
    /// * `Ok(MobileVaultCreated)` or `Err(MobileVaultError)`.
    pub fn create_vault_profile(
        &self,
        display_name: String,
        master_password: String,
        device_label: String,
        enroll_biometric: bool,
        initial_transport: Option<Box<dyn MobileBlindPoolTransport>>,
    ) -> Result<MobileVaultCreated, MobileVaultError> {
        self.create_vault_profile_impl(
            display_name,
            master_password,
            device_label,
            enroll_biometric,
            initial_transport,
        )
    }

    /// Connects this mobile device to an existing synced Vault Data Folder using the user's
    /// immutable 37-byte `CYQ1` Recovery Kit and current Master Password, staging into a temporary
    /// `.vault` cache first and refusing unauthenticated overwrite when an active local `.vault`
    /// already exists.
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
        self.connect_vault_with_cyq1_impl(
            transport,
            recovery_qr_code,
            master_password,
            enroll_biometric,
        )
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
        self.connect_vault_directory_with_cyq1_impl(
            data_dir_path,
            recovery_qr_code,
            master_password,
            enroll_biometric,
        )
    }

    /// Connects an existing Vault Data Folder using its immutable 37-byte `CYQ1` Recovery Kit +
    /// Master Password and registers it as a new named mobile profile in `<state_dir>/profiles.json`.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `display_name` - Profile display label (`1..=64` printable chars).
    /// * `transport` - Platform [`MobileBlindPoolTransport`] pointing at the Vault Data Folder.
    /// * `recovery_qr_code` - Scanned or pasted `CYQ1` code.
    /// * `master_password` - Current Master Password.
    /// * `enroll_biometric` - Whether to enroll a biometric split-secret slot.
    ///
    /// # Returns
    /// * `Ok(MobileSyncReport)` or `Err(MobileVaultError)`.
    pub fn connect_vault_profile_with_cyq1(
        &self,
        display_name: String,
        transport: Box<dyn MobileBlindPoolTransport>,
        recovery_qr_code: String,
        master_password: String,
        enroll_biometric: bool,
    ) -> Result<MobileSyncReport, MobileVaultError> {
        self.connect_vault_profile_with_cyq1_impl(
            display_name,
            transport,
            recovery_qr_code,
            master_password,
            enroll_biometric,
        )
    }

    /// Removes local profile `profile_id` (and its local `.vault`, `.bio`, and OS keystore keys)
    /// without deleting any remote cloud `data_dir` files. Requires Master Password + Device Key
    /// authentication when the local `.vault` cache is intact, or `confirm_shredded_removal == true`
    /// strictly when the local cache is missing or proven shredded/unopenable.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `profile_id` - Registered profile UUID string to delete locally.
    /// * `master_password` - Optional Master Password required for intact profiles.
    /// * `confirm_shredded_removal` - Required `true` when removing a shredded/missing profile.
    ///
    /// # Returns
    /// * `Ok(())` once local artifacts are wiped and removed from `profiles.json`.
    pub fn delete_local_profile(
        &self,
        profile_id: String,
        master_password: Option<String>,
        confirm_shredded_removal: bool,
    ) -> Result<(), MobileVaultError> {
        self.delete_local_profile_impl(profile_id, master_password, confirm_shredded_removal)
    }

    /// Authenticates `current_master_password` + 512-bit Device Key (screening pre-slot for any
    /// enrolled Distress PIN first) and resets the active local mobile profile without touching `data_dir`.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `current_master_password` - Active human Master Password.
    ///
    /// # Returns
    /// * `Ok(())` once local credentials and `.vault` are removed, or `Err(MobileVaultError)`.
    pub fn reset_local_vault(
        &self,
        current_master_password: String,
    ) -> Result<(), MobileVaultError> {
        self.reset_local_vault_impl(current_master_password)
    }

    /// Removes a post-Distress or provably unopenable active `.vault` cache **strictly** when
    /// it exists on disk AND pre-authentication SQLite header/slot inspection +
    /// [`MobileSecureStore`] checks prove its unlock headers, slots, or mandatory Device Key were
    /// shredded/destroyed—failing closed with [`MobileVaultError::AuthenticationFailed`] on every
    /// intact vault.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    ///
    /// # Returns
    /// * `Ok(())` once unbricked, `Err(MobileVaultError::NotFound)` if no active profile exists,
    ///   or `Err(MobileVaultError::AuthenticationFailed)` if the vault is still intact.
    pub fn reset_shredded_local_vault(&self) -> Result<(), MobileVaultError> {
        self.reset_shredded_local_vault_impl()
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
        self.unlock_with_password_impl(master_password)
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
        self.enroll_biometric_autofill_impl(current_master_password, device_label)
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
        self.revoke_biometric_autofill_impl(current_master_password)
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
        self.unlock_with_biometric_fast_impl(prompt)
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
        self.set_distress_pin_impl(current_master_password, distress_pin)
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
        self.verify_distress_pin_impl(candidate_pin)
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
        self.clear_distress_pin_impl(current_master_password)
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
        self.rotate_master_password_impl(current_master_password, new_master_password, transport)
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
        self.export_recovery_kit_impl(current_master_password)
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
        self.rotate_recovery_kit_impl(current_master_password, transport)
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
        self.list_harvest_incidents_impl()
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
        self.acknowledge_harvest_incident_impl(current_master_password)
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
        self.query_items_impl(
            search_query,
            category,
            personal_folder_id,
            folder_id,
            favorites_only,
            include_trashed,
            offset,
            limit,
        )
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
        self.autofill_candidates_for_origin_impl(request_origin, search_query)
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
        self.autofill_fill_credential_impl(request_origin, item_id)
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
        self.get_item_detail_impl(item_id)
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
        self.get_login_detail_impl(item_id)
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
        self.get_item_secret_impl(item_id, field)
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
        self.generate_totp_impl(item_id)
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
    pub fn save_item(&self, input: MobileItemInput) -> Result<String, MobileVaultError> {
        self.save_item_impl(input)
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
        self.save_login_impl(
            item_id,
            title,
            username,
            password,
            url,
            totp_uri,
            preserve_existing_totp,
            notes,
            favorite,
            tags,
        )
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
        self.set_item_trashed_impl(item_id, trashed)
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
        self.delete_item_impl(item_id)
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
        self.empty_trash_impl()
    }

    /// Lists all Personal Folders (`RecordKind::PersonalFolder`) sorted case-insensitively by name.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    ///
    /// # Returns
    /// * `Ok(Vec<MobilePersonalFolderView>)` or `Err(MobileVaultError)`.
    pub fn list_personal_folders(&self) -> Result<Vec<MobilePersonalFolderView>, MobileVaultError> {
        self.list_personal_folders_impl()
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
        self.create_personal_folder_impl(name)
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
        self.rename_personal_folder_impl(folder_id, new_name)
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
        self.delete_personal_folder_impl(folder_id)
    }

    /// Lists all post-quantum Shared Folders (`RecordKind::SharedFolder`) enrolled in this vault.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    ///
    /// # Returns
    /// * `Ok(Vec<MobileSharedFolderView>)` or `Err(MobileVaultError)`.
    pub fn list_shared_folders(&self) -> Result<Vec<MobileSharedFolderView>, MobileVaultError> {
        self.list_shared_folders_impl()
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
        self.list_shared_folder_members_impl(folder_id)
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
        self.create_shared_folder_impl(folder_name)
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
        self.invite_shared_folder_member_json_impl(folder_id, member_label, contact_card_json)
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
        self.accept_shared_folder_invite_json_impl(invite_json)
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
        self.revoke_shared_folder_member_impl(
            current_master_password,
            folder_id,
            member_fingerprint,
            transport,
        )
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
        self.assign_item_to_shared_folder_impl(current_master_password, item_id, folder_id)
    }

    /// Clones a shared-folder item (`item_id`) and any attached files into a fresh personal item
    /// UUID (`folder_id = None`) and tombstones the original shared UUID (`delete_item`) so peers
    /// converge cleanly over CRDT sync, gated behind human Step-Up authentication.
    ///
    /// Atomically moves a shared-folder item and its active attachments out to personal scope
    /// (`folder_id = None`, preserving `require_step_up`), tombstoning the shared UUIDs. Per
    /// `ADR-006`, no password is required unless `existing.require_step_up == true` (in which case
    /// an active `60s` Step-Up lease is required).
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `item_id` - Shared item UUID string to unshare.
    ///
    /// # Returns
    /// * `Ok(String)` newly minted personal item UUID string, or `Err(MobileVaultError)`.
    pub fn unshare_item_to_personal(&self, item_id: String) -> Result<String, MobileVaultError> {
        self.unshare_item_to_personal_impl(item_id)
    }

    /// Atomically moves a shared-folder file out to standalone personal scope (`folder_id = None`,
    /// `parent_id = None`) while tombstoning the original shared file UUID.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `file_id` - Shared file UUID string to unshare.
    ///
    /// # Returns
    /// * `Ok(String)` newly minted standalone personal file UUID string, or `Err(MobileVaultError)`.
    pub fn unshare_file_to_personal(&self, file_id: String) -> Result<String, MobileVaultError> {
        self.unshare_file_to_personal_impl(file_id)
    }

    /// Authorizes a `60s` monotonic Step-Up lease for `item_id` using the human Master Password,
    /// screening pre-slot Distress PIN candidates before verifying the slot.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `item_id` - Protected item UUID string.
    /// * `master_password` - Active human Master Password.
    ///
    /// # Returns
    /// * `Ok(())` once the `60s` lease is installed, or `Err(MobileVaultError)`.
    pub fn authorize_item_step_up_with_password(
        &self,
        item_id: String,
        master_password: String,
    ) -> Result<(), MobileVaultError> {
        self.authorize_item_step_up_with_password_impl(item_id, master_password)
    }

    /// Authorizes a `60s` monotonic Step-Up lease for `item_id` after verifying device biometric
    /// split-secret slot material cryptographically against the open vault's DEK.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `item_id` - Protected item UUID string.
    ///
    /// # Returns
    /// * `Ok(())` once the `60s` lease is installed, or `Err(MobileVaultError)`.
    pub fn authorize_item_step_up_with_biometric(
        &self,
        item_id: String,
    ) -> Result<(), MobileVaultError> {
        self.authorize_item_step_up_with_biometric_impl(item_id)
    }

    /// Seals a vault item into a hybrid `X25519 + ML-KEM-1024` `CYDP1-` Coyote Drop token for a
    /// recipient Contact Card, enforcing `require_step_up` and Velocity Guard accounting.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `item_id` - Source vault item UUID string.
    /// * `recipient_contact_json` - Recipient `.coyote-contact` JSON string.
    /// * `ttl` - Chosen [`MobileCoyoteDropTtl`].
    /// * `sender_note` - Optional short sender note (`<= 512` chars).
    ///
    /// # Returns
    /// * `Ok(MobileCoyoteDropCreated)` or `Err(MobileVaultError)`.
    pub fn create_coyote_drop_for_contact(
        &self,
        item_id: String,
        recipient_contact_json: String,
        ttl: MobileCoyoteDropTtl,
        sender_note: Option<String>,
    ) -> Result<MobileCoyoteDropCreated, MobileVaultError> {
        self.create_coyote_drop_for_contact_impl(item_id, recipient_contact_json, ttl, sender_note)
    }

    /// Seals a vault item into a passphrase-protected `CYDP1-` Coyote Drop token using a freshly
    /// generated 5-word EFF diceware passphrase, enforcing `require_step_up` and Velocity Guard.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `item_id` - Source vault item UUID string.
    /// * `ttl` - Chosen [`MobileCoyoteDropTtl`].
    /// * `sender_note` - Optional short sender note (`<= 512` chars).
    ///
    /// # Returns
    /// * `Ok(MobileCoyoteDropCreated)` with armored token + generated passphrase, or `Err(MobileVaultError)`.
    pub fn create_coyote_drop_with_passphrase(
        &self,
        item_id: String,
        ttl: MobileCoyoteDropTtl,
        sender_note: Option<String>,
    ) -> Result<MobileCoyoteDropCreated, MobileVaultError> {
        self.create_coyote_drop_with_passphrase_impl(item_id, ttl, sender_note)
    }

    /// Decrypts a `CYDP1-` Coyote Drop token. Passphrase-mode drops decrypt even while locked;
    /// PQC Contact Card drops require an unlocked vault.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `token` - Armored `CYDP1-...` string.
    /// * `passphrase` - Optional passphrase required for `mode = 2` drops.
    ///
    /// # Returns
    /// * `Ok(MobileCoyoteDropOpened)` or `Err(MobileVaultError)`.
    pub fn open_coyote_drop(
        &self,
        token: String,
        passphrase: Option<String>,
    ) -> Result<MobileCoyoteDropOpened, MobileVaultError> {
        self.open_coyote_drop_impl(token, passphrase)
    }

    /// Saves a decrypted [`MobileCoyoteDropOpened`] payload into the active unlocked personal
    /// vault, preserving all category details, TOTP secrets, notes, and non-link custom fields
    /// while updating `MobileSummaryIndex` in `O(1)`.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `opened` - Decrypted [`MobileCoyoteDropOpened`] snapshot to import.
    ///
    /// # Returns
    /// * `Ok(String)` newly created item UUID string, or `Err(MobileVaultError)`.
    pub fn save_opened_coyote_drop(
        &self,
        opened: MobileCoyoteDropOpened,
    ) -> Result<String, MobileVaultError> {
        self.save_opened_coyote_drop_impl(opened)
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
        self.list_files_impl(attached_to_item_id, include_trashed)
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
        self.add_file_bytes_impl(filename, mime_type, bytes, attached_to_item_id, folder_id)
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
        self.get_file_bytes_impl(file_id)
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
        self.delete_file_impl(file_id)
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
        self.run_lookout_audit_impl(current_master_password)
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
        self.generate_password_impl(length, uppercase, digits, symbols)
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
        self.generate_password_full_impl(length, lowercase, uppercase, digits, symbols)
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
        self.generate_passphrase_impl(words, capitalize, include_number)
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
        self.generate_passphrase_full_impl(words, separator, capitalize, include_number)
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
        self.generate_ssh_keypair_impl(algorithm, comment)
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
        self.configure_simplelogin_impl(api_key, custom_base_url)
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
        self.create_simplelogin_alias_impl(note)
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
        self.create_simplelogin_alias_with_kind_impl(kind, note)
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
        self.sync_with_transport_impl(transport)
    }

    /// Jetsam-safe AutoFill Extension delta sync: reads strictly `64`-byte outer locator prefixes,
    /// pulls and merges at most `max_new_shards.clamp(1, 16)` unseen personal `0x02` shards, and
    /// skips `0x04` attachment blobs and outbound pushes so AutoFill stays `< 20 MB` RAM.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `transport` - Active [`MobileBlindPoolTransport`].
    /// * `max_new_shards` - Maximum personal delta shards to pull (`1..=16`).
    ///
    /// # Returns
    /// * `Ok(MobileSyncReport)` or `Err(MobileVaultError)`.
    pub fn autofill_quick_sync(
        &self,
        transport: Box<dyn MobileBlindPoolTransport>,
        max_new_shards: u32,
    ) -> Result<MobileSyncReport, MobileVaultError> {
        self.autofill_quick_sync_impl(transport, max_new_shards)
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
        self.sync_directory_impl(data_dir_path)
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
        self.export_contact_card_json_impl()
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
        self.configure_emergency_recovery_impl(
            current_master_password,
            owner_display_name,
            threshold,
            cooldown_hours,
            verification_question,
            guardians,
            transport,
        )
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
        self.disable_emergency_recovery_impl(current_master_password, transport)
    }

    /// Returns the owner's current Trusted Contact Emergency Recovery policy status.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    ///
    /// # Returns
    /// * `Ok(MobileEmergencyStatus)` or `Err(MobileVaultError)`.
    pub fn emergency_recovery_status(&self) -> Result<MobileEmergencyStatus, MobileVaultError> {
        self.emergency_recovery_status_impl()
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
        self.begin_emergency_recovery_impl(requester_note)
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
        self.emergency_recovery_ceremony_status_impl()
    }

    /// Cancels any active Trusted Contact Emergency Recovery ceremony and zero-wipes `active.bin`.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    ///
    /// # Returns
    /// * `Ok(())`.
    pub fn cancel_emergency_recovery(&self) -> Result<(), MobileVaultError> {
        self.cancel_emergency_recovery_impl()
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
        self.apply_emergency_locator_impl(transport, locator_token)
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
        self.apply_emergency_locator_directory_impl(data_dir_path, locator_token)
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
        self.issue_emergency_share_challenges_impl()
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
        self.collect_emergency_share_impl(share_reply_token)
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
        self.complete_emergency_recovery_impl(
            transport,
            new_master_password,
            device_label,
            enroll_biometric,
        )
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
        self.complete_emergency_recovery_directory_impl(
            data_dir_path,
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
        self.accept_guardian_invite_impl(invite_token)
    }

    /// Lists all Trusted Contact Passes (`GuardianPass`) stored in this mobile vault.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    ///
    /// # Returns
    /// * `Ok(Vec<MobileGuardianPassView>)` or `Err(MobileVaultError)`.
    pub fn list_guardian_passes(&self) -> Result<Vec<MobileGuardianPassView>, MobileVaultError> {
        self.list_guardian_passes_impl()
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
        self.delete_guardian_pass_impl(pass_id)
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
        self.cancel_guardian_claim_impl(pass_id)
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
        self.inspect_emergency_request_impl(request_token)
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
        self.start_or_approve_guardian_locator_impl(pass_id, request_token, current_master_password)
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
        self.approve_guardian_share_impl(
            pass_id,
            challenge_token,
            current_master_password,
            request_token,
        )
    }

    /// Checks in `O(|unique_rps|)` (`0` SQLite decrypts when locked!) whether the active mobile
    /// profile may hold an active WebAuthn passkey for `(request_origin, rp_id)`.
    ///
    /// When locked, queries `<state_dir>/passkey-rp-tags-<profile_id>.bin` via constant-time
    /// `HMAC-SHA256` tag matching under the profile's OS Keystore RP key so Android Credential
    /// Manager only displays an `AuthenticationAction` when a passkey for that RP actually exists.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `request_origin` - Verified caller web origin (e.g. `https://app.example.com`).
    /// * `rp_id` - Optional Relying Party ID override (defaults to origin host).
    ///
    /// # Returns
    /// * `true` if a passkey for the validated RP may exist in the active profile; `false` otherwise.
    pub fn may_have_passkey_for_rp(&self, request_origin: String, rp_id: Option<String>) -> bool {
        self.may_have_passkey_for_rp_impl(request_origin, rp_id)
    }

    /// Lists all active (non-trashed) WebAuthn passkey identity descriptors in the unlocked mobile
    /// vault (`0` SQLite decrypts when warm, or Jetsam-safe `< 20 MB` streaming when cold) for
    /// populating OS inline credential stores such as iOS `ASCredentialIdentityStore`.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    ///
    /// # Returns
    /// * `Ok(Vec<MobilePasskeyCandidate>)` of all active passkeys, or `Err(MobileVaultError)`.
    pub fn list_passkey_identities(&self) -> Result<Vec<MobilePasskeyCandidate>, MobileVaultError> {
        self.list_passkey_identities_impl()
    }

    /// Lists non-secret WebAuthn passkey assertion candidates matching `request_origin` and
    /// `rp_id` in `0` SQLite decrypts.
    ///
    /// # Arguments
    /// * `request_origin` - Verified web origin (e.g. `https://app.example.com`).
    /// * `rp_id` - Optional Relying Party ID override (defaults to origin host).
    /// * `allow_credential_ids` - Optional WebAuthn `allowCredentials` filter list.
    ///
    /// # Returns
    /// Matching [`MobilePasskeyCandidate`] entries, or `Err(MobileVaultError)`.
    pub fn passkey_candidates_for_rp(
        &self,
        request_origin: String,
        rp_id: Option<String>,
        allow_credential_ids: Vec<String>,
    ) -> Result<Vec<MobilePasskeyCandidate>, MobileVaultError> {
        self.passkey_candidates_for_rp_impl(request_origin, rp_id, allow_credential_ids)
    }

    /// Creates and stores a synced WebAuthn passkey bound to `request_origin`, rejecting
    /// duplicate `exclude_credential_ids`, bare public suffixes, and IP literals.
    ///
    /// # Arguments
    /// * `request_origin` - Verified web origin.
    /// * `rp_id` - Requested Relying Party ID.
    /// * `rp_name` - Relying Party display name.
    /// * `user_handle_b64url` - Base64URL WebAuthn `user.id` handle.
    /// * `user_name` - Account username / email.
    /// * `user_display_name` - Friendly display name.
    /// * `challenge_b64url` - Base64URL WebAuthn ceremony challenge.
    /// * `algorithm` - `"es256"` or `"eddsa"`.
    /// * `exclude_credential_ids` - Existing credential IDs to reject if already enrolled.
    ///
    /// # Returns
    /// [`MobileCreatedPasskey`] containing controller-built `clientDataJSON` and attestation.
    #[allow(clippy::too_many_arguments)]
    pub fn create_passkey_credential(
        &self,
        request_origin: String,
        rp_id: String,
        rp_name: String,
        user_handle_b64url: String,
        user_name: String,
        user_display_name: String,
        challenge_b64url: String,
        algorithm: String,
        exclude_credential_ids: Vec<String>,
    ) -> Result<MobileCreatedPasskey, MobileVaultError> {
        self.create_passkey_credential_impl(
            request_origin,
            rp_id,
            rp_name,
            user_handle_b64url,
            user_name,
            user_display_name,
            challenge_b64url,
            algorithm,
            exclude_credential_ids,
        )
    }

    /// Creates and stores a synced WebAuthn passkey bound directly to an OS-supplied 32-byte
    /// `client_data_hash` (for iOS 17+ `ASPasskeyCredentialRequest.clientDataHash`).
    ///
    /// # Arguments
    /// * `request_origin` - Verified web origin.
    /// * `rp_id` - Requested Relying Party ID.
    /// * `rp_name` - Relying Party display name.
    /// * `user_handle_b64url` - Base64URL WebAuthn `user.id` handle.
    /// * `user_name` - Account username / email.
    /// * `user_display_name` - Friendly display name.
    /// * `client_data_hash` - Exact 32-byte `SHA-256(clientDataJSON)` digest from the OS.
    /// * `algorithm` - `"es256"` or `"eddsa"`.
    /// * `exclude_credential_ids` - Existing credential IDs to reject if already enrolled.
    ///
    /// # Returns
    /// [`MobileCreatedPasskey`] with `client_data_json_b64url` encoding `client_data_hash`.
    #[allow(clippy::too_many_arguments)]
    pub fn create_passkey_with_client_data_hash(
        &self,
        request_origin: String,
        rp_id: String,
        rp_name: String,
        user_handle_b64url: String,
        user_name: String,
        user_display_name: String,
        client_data_hash: Vec<u8>,
        algorithm: String,
        exclude_credential_ids: Vec<String>,
    ) -> Result<MobileCreatedPasskey, MobileVaultError> {
        self.create_passkey_with_client_data_hash_impl(
            request_origin,
            rp_id,
            rp_name,
            user_handle_b64url,
            user_name,
            user_display_name,
            client_data_hash,
            algorithm,
            exclude_credential_ids,
        )
    }

    /// Resolves the existing non-trashed `Login` item UUID matching `(rp_id, user_handle_b64url)`
    /// so mobile Step-Up prompts target the exact protected passkey account rather than guessing
    /// by username.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault controller.
    /// * `request_origin` - Verified caller web origin.
    /// * `rp_id` - Relying Party ID.
    /// * `user_handle_b64url` - Base64URL WebAuthn `user.id` handle.
    ///
    /// # Returns
    /// `Ok(Some(item_id))` when a matching passkey exists, `Ok(None)` otherwise, or `Err(...)`.
    pub fn find_passkey_item_id_for_user_handle(
        &self,
        request_origin: String,
        rp_id: String,
        user_handle_b64url: String,
    ) -> Result<Option<String>, MobileVaultError> {
        self.find_passkey_item_id_for_user_handle_impl(request_origin, rp_id, user_handle_b64url)
    }

    /// Signs a WebAuthn assertion using the passkey stored on `item_id`, enforcing
    /// `verify_rp_id_for_origin`, `require_step_up` 60s lease, and the cross-process `10-in-10s`
    /// `PasskeySign` Velocity Guard (validated before charging the guard).
    ///
    /// # Arguments
    /// * `item_id` - Target login item UUID string.
    /// * `request_origin` - Verified caller web origin.
    /// * `rp_id` - Requested Relying Party ID.
    /// * `challenge_b64url` - Base64URL WebAuthn challenge.
    ///
    /// # Returns
    /// [`MobilePasskeyAssertion`] or `Err(MobileVaultError)`.
    pub fn assert_passkey_credential(
        &self,
        item_id: String,
        request_origin: String,
        rp_id: String,
        challenge_b64url: String,
    ) -> Result<MobilePasskeyAssertion, MobileVaultError> {
        self.assert_passkey_credential_impl(item_id, request_origin, rp_id, challenge_b64url)
    }

    /// Signs a WebAuthn assertion directly over `authenticatorData || client_data_hash` for OS
    /// APIs supplying a 32-byte `SHA-256(clientDataJSON)` (such as iOS 17+ `ASPasskeyCredentialRequest`).
    ///
    /// # Arguments
    /// * `item_id` - Target login item UUID string.
    /// * `request_origin` - Verified caller web origin.
    /// * `rp_id` - Requested Relying Party ID.
    /// * `client_data_hash` - Exact 32-byte `SHA-256(clientDataJSON)` digest.
    ///
    /// # Returns
    /// [`MobilePasskeyAssertion`] with `client_data_json_b64url` encoding `client_data_hash`.
    pub fn assert_passkey_with_client_data_hash(
        &self,
        item_id: String,
        request_origin: String,
        rp_id: String,
        client_data_hash: Vec<u8>,
    ) -> Result<MobilePasskeyAssertion, MobileVaultError> {
        self.assert_passkey_with_client_data_hash_impl(
            item_id,
            request_origin,
            rp_id,
            client_data_hash,
        )
    }
    /// Exports passkey credentials in FIDO Alliance `CXF` v1.0 format—either encrypted as a
    /// `CYCXF1\x01` Argon2id + XChaCha20-Poly1305 `.coyote-cxf` container when `passphrase` is
    /// provided or as unencrypted `.cxf` UTF-8 JSON when `passphrase` is `None`/empty—after
    /// verifying [`MobileStepUpAuth`] and releasing `self.inner` before biometric/KDF work.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `step_up` - Human Master Password or cryptographic Biometric Step-Up proof.
    /// * `passphrase` - Optional `>= 12`-char export passphrase (`Some` -> `.coyote-cxf`, `None` -> `.cxf`).
    /// * `include_trashed` - Whether trashed passkey items should be included.
    /// * `now_unix` - Current Unix timestamp in seconds.
    ///
    /// # Returns
    /// * `Ok(MobileFidoCxfExport)` carrying serialized bytes, encryption posture, suggested
    ///   filename, and exported passkey count, or `Err(MobileVaultError)`.
    pub fn export_fido_cxf(
        &self,
        step_up: MobileStepUpAuth,
        passphrase: Option<String>,
        include_trashed: bool,
        now_unix: i64,
    ) -> Result<MobileFidoCxfExport, MobileVaultError> {
        self.export_fido_cxf_impl(step_up, passphrase, include_trashed, now_unix)
    }

    /// Imports passkeys from a FIDO Alliance `CXF` v1.0 `.cxf` JSON or encrypted `.coyote-cxf`
    /// payload, running Argon2id decryption and PKCS#8 DER validation outside `self.inner`, then
    /// committing deduplicated passkeys under `(profile_id, session_epoch)` binding.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault handle.
    /// * `payload` - Raw `.cxf` or `.coyote-cxf` file bytes (`<= MAX_ENCRYPTED_CXF_BYTES`).
    /// * `passphrase` - Optional passphrase required when `payload` starts with `CYCXF1\x01`.
    /// * `dry_run` - When `true`, validates and computes counts without writing to SQLite.
    /// * `now_unix` - Current Unix timestamp in seconds stamped on imported passkey records.
    ///
    /// # Returns
    /// * `Ok(MobileFidoCxfImportReport)` or `Err(MobileVaultError)`.
    pub fn import_fido_cxf(
        &self,
        payload: Vec<u8>,
        passphrase: Option<String>,
        dry_run: bool,
        now_unix: i64,
    ) -> Result<MobileFidoCxfImportReport, MobileVaultError> {
        self.import_fido_cxf_impl(payload, passphrase, dry_run, now_unix)
    }
}

/// Canonicalizes a web autofill origin via `vault-core`'s UTS #46 IDNA2008 parser, strictly
/// accepting `https://` and loopback `http://` web origins and rejecting `android://` package URIs
/// so iOS and Android browser `webDomain` checks share one canonical implementation.
///
/// # Arguments
/// * `raw_origin` - Raw web URL or origin string (e.g. `https://münchen.de/login`).
///
/// # Returns
/// * `Some(canonical_origin)` (e.g. `https://xn--mnchen-3ya.de`) when valid, or `None`.
#[uniffi::export]
pub fn canonicalize_autofill_origin(raw_origin: String) -> Option<String> {
    match ParsedAutofillOrigin::parse(&raw_origin) {
        Ok(origin @ ParsedAutofillOrigin::Web { .. }) => Some(origin.canonical_origin()),
        _ => None,
    }
}
