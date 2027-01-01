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
        is_local_vault_shredded_or_unopenable, load_biometric_split_halves, load_device_key_factor,
        load_velocity_window, persist_biometric_split_halves, persist_harvest_lock_flag,
        profile_device_key_account, profile_vault_path, save_velocity_window,
        seal_authenticated_slot_stamp, seal_device_key_material, verify_mobile_distress_candidate,
        wipe_authenticated_slot_stamp, wipe_biometric_directory, wipe_biometric_directory_verified,
        wipe_mobile_emergency_ceremony_artifacts, wipe_velocity_window, write_private_file_atomic,
        zero_wipe_and_unlink,
    },
    mobile_sync::{
        DirectoryBlindPoolTransport, autofill_quick_sync_preemptible, find_bootstrap_capsule_frame,
        find_latest_emergency_capsule_on_transport, flush_capsules_and_quantize_preemptible,
        ingest_old_channel_for_emergency_cutover, list_bounded_channel_ids,
        publish_emergency_cutover_channel, publish_shared_revocation_bundle_preemptible,
        sync_vault_with_transport, sync_vault_with_transport_preemptible,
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
mod items;
mod profiles;
mod velocity;

use self::autofill::*;
use self::emergency::*;
use self::items::*;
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
        let mut guard = self.lock_inner()?;
        sync_registry_from_disk_if_locked(&mut guard)?;
        if let Some(dead_pid) = guard.active_profile_id
            && !is_nonempty_regular_file(&guard.vault_path)
        {
            let _ = wipe_all_local_vault_artifacts(&mut guard, dead_pid);
        }
        let has_existing_active =
            guard.active_profile_id.is_some() && is_nonempty_regular_file(&guard.vault_path);
        drop(guard);
        if has_existing_active {
            return Err(MobileVaultError::InvalidInput {
                reason: "A local vault cache already exists in this container.".to_owned(),
            });
        }
        self.create_vault_profile(
            DEFAULT_MOBILE_PROFILE_NAME.to_owned(),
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
        let clean_name = validate_profile_display_name(&display_name)?;
        let pw_zero = Zeroizing::new(master_password);
        validate_password_input(&pw_zero)?;
        let clean_label = sanitize_label(&device_label, "Mobile Device");

        let (state_dir, use_testing_kdf, store) = {
            let mut guard = self.lock_inner()?;
            sync_registry_from_disk_if_locked(&mut guard)?;
            let disk_reg = load_mobile_profile_registry(&guard.state_dir)?;
            if disk_reg.profiles.len() >= MAX_MOBILE_PROFILES {
                return Err(MobileVaultError::InvalidInput {
                    reason: "Maximum of 16 local vault profiles reached.".to_owned(),
                });
            }
            (
                guard.state_dir.clone(),
                guard.use_testing_kdf,
                Arc::clone(&guard.store),
            )
        };
        let profile_id = Uuid::new_v4();
        let target_vault_path = profile_vault_path(&state_dir, profile_id);
        let dk_account = profile_device_key_account(profile_id);
        if let Some(parent) = target_vault_path.parent() {
            create_private_dir(parent)?;
        }

        let keyfile_factor = create_and_seal_device_key(store.as_ref(), &dk_account)?;
        let kdf_params = make_human_kdf(use_testing_kdf)?;
        let secret_pw = SecretString::from(pw_zero.as_str().to_owned());

        let mut vault = match Vault::init_with_enrollment(
            &target_vault_path,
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
                let _ = store.delete_secret(MOBILE_SLOT_KEY_SERVICE.to_owned(), dk_account);
                remove_sqlite_and_sidecars(&target_vault_path);
                return Err(err.into());
            }
        };

        let mut bio_ok = false;
        if enroll_biometric {
            bio_ok = enroll_biometric_internal(
                &mut vault,
                &state_dir,
                profile_id,
                store.as_ref(),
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
            sync_or_wipe_authenticated_slot_stamp(store.as_ref(), profile_id, &vault);
            let seed = vault.recovery_seed()?;
            let qr = seal_recovery_seed(&seed)?;
            let channel_id = vault.sync_channel_id_hex()?;
            Ok((seed, qr, channel_id))
        })();
        let (_seed, qr, channel_id) = match post_create_result {
            Ok(tuple) => tuple,
            Err(err) => {
                drop(vault);
                wipe_biometric_directory(&state_dir, profile_id, store.as_ref());
                let _ = store.delete_secret(MOBILE_SLOT_KEY_SERVICE.to_owned(), dk_account);
                let _ = wipe_authenticated_slot_stamp(store.as_ref(), profile_id);
                remove_sqlite_and_sidecars(&target_vault_path);
                return Err(err);
            }
        };
        let fp = vault.public_key().short_fingerprint();
        vault.set_defer_wal_checkpoint(true);

        let mut guard = self.lock_inner()?;
        let mut updated_reg = load_mobile_profile_registry(&guard.state_dir)?;
        if updated_reg.profiles.len() >= MAX_MOBILE_PROFILES {
            drop(vault);
            wipe_biometric_directory(&state_dir, profile_id, store.as_ref());
            let _ = store.delete_secret(MOBILE_SLOT_KEY_SERVICE.to_owned(), dk_account);
            let _ = wipe_authenticated_slot_stamp(store.as_ref(), profile_id);
            remove_sqlite_and_sidecars(&target_vault_path);
            return Err(MobileVaultError::InvalidInput {
                reason: "Maximum of 16 local vault profiles reached.".to_owned(),
            });
        }
        updated_reg.profiles.push(MobileProfileEntry {
            profile_id,
            display_name: clean_name,
            blind_channel_id: Some(channel_id.clone()),
            last_opened_unix: current_unix_secs(),
        });
        updated_reg.active_profile_id = Some(profile_id);
        if let Err(err) = save_mobile_profile_registry(&guard.state_dir, &updated_reg) {
            drop(vault);
            wipe_biometric_directory(&state_dir, profile_id, store.as_ref());
            let _ = store.delete_secret(MOBILE_SLOT_KEY_SERVICE.to_owned(), dk_account);
            let _ = wipe_authenticated_slot_stamp(store.as_ref(), profile_id);
            remove_sqlite_and_sidecars(&target_vault_path);
            return Err(err);
        }

        self.bump_session_epoch();
        if let Some(ref prev) = guard.unlocked {
            prev.vault.flush_deferred_wal_checkpoint();
        }
        let _ = clear_harvest_lock_flag(&guard.state_dir, profile_id);
        wipe_velocity_window(&guard.state_dir, profile_id, guard.store.as_ref(), false);
        guard.registry = updated_reg;
        guard.active_profile_id = Some(profile_id);
        guard.vault_path = target_vault_path;
        guard.in_process_velocity_instants.remove(&profile_id);
        guard.guardian_claim_timers.clear();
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
        let mut guard = self.lock_inner()?;
        sync_registry_from_disk_if_locked(&mut guard)?;
        if let Some(dead_pid) = guard.active_profile_id
            && !is_nonempty_regular_file(&guard.vault_path)
        {
            let _ = wipe_all_local_vault_artifacts(&mut guard, dead_pid);
        }
        let has_existing_active =
            guard.active_profile_id.is_some() && is_nonempty_regular_file(&guard.vault_path);
        drop(guard);
        if has_existing_active {
            return Err(MobileVaultError::InvalidInput {
                reason: "A local vault already exists on this device. Reset the existing vault after authenticating before pairing another folder.".to_owned(),
            });
        }
        self.connect_vault_profile_with_cyq1(
            DEFAULT_MOBILE_PROFILE_NAME.to_owned(),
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
        let transport = DirectoryBlindPoolTransport::new(PathBuf::from(data_dir_path))?;
        self.connect_vault_with_cyq1(
            Box::new(transport),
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
        let clean_name = validate_profile_display_name(&display_name)?;
        let qr_zero = Zeroizing::new(recovery_qr_code);
        let pw_zero = Zeroizing::new(master_password);
        if pw_zero.is_empty() || pw_zero.len() > MAX_MOBILE_PASSWORD_BYTES {
            return Err(MobileVaultError::AuthenticationFailed);
        }

        let (vaults_dir, use_testing_kdf) = {
            let mut guard = self.lock_inner()?;
            sync_registry_from_disk_if_locked(&mut guard)?;
            if guard.registry.profiles.len() >= MAX_MOBILE_PROFILES {
                return Err(MobileVaultError::InvalidInput {
                    reason: "Maximum of 16 local vault profiles reached.".to_owned(),
                });
            }
            let dir = guard.state_dir.join("vaults");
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
        sync_registry_from_disk_if_locked(&mut guard)?;
        let mut updated_reg = load_mobile_profile_registry(&guard.state_dir)?;
        if updated_reg.profiles.len() >= MAX_MOBILE_PROFILES {
            remove_sqlite_and_sidecars(&staging_path);
            return Err(MobileVaultError::InvalidInput {
                reason: "Maximum of 16 local vault profiles reached.".to_owned(),
            });
        }
        let profile_id = Uuid::new_v4();
        let target_vault_path = profile_vault_path(&guard.state_dir, profile_id);
        let dk_account = profile_device_key_account(profile_id);
        if let Some(parent) = target_vault_path.parent() {
            create_private_dir(parent)?;
        }

        if let Err(err) = fs::rename(&staging_path, &target_vault_path) {
            remove_sqlite_and_sidecars(&staging_path);
            return Err(MobileVaultError::Storage {
                reason: err.to_string(),
            });
        }

        let keyfile_factor = match seal_device_key_material(
            guard.store.as_ref(),
            &dk_account,
            device_key_material.as_str(),
        ) {
            Ok(f) => f,
            Err(err) => {
                remove_sqlite_and_sidecars(&target_vault_path);
                return Err(err);
            }
        };

        let secret_pw = SecretString::from(pw_zero.as_str().to_owned());
        let mut vault = Vault::open_with_factors(
            &target_vault_path,
            UnlockFactors {
                master_password: &secret_pw,
                keyfile_factor: &keyfile_factor,
                hardware_provider: None,
                target_slot_id: None,
            },
        )
        .map_err(|err| {
            remove_sqlite_and_sidecars(&target_vault_path);
            let _ = guard
                .store
                .delete_secret(MOBILE_SLOT_KEY_SERVICE.to_owned(), dk_account.clone());
            MobileVaultError::from(err)
        })?;

        if enroll_biometric {
            let _ = enroll_biometric_internal(
                &mut vault,
                &guard.state_dir,
                profile_id,
                guard.store.as_ref(),
                &secret_pw,
                &keyfile_factor,
                "Mobile Biometrics",
            );
        }

        sync_or_wipe_authenticated_slot_stamp(guard.store.as_ref(), profile_id, &vault);
        let channel_id = vault.sync_channel_id_hex().ok();
        vault.set_defer_wal_checkpoint(true);

        updated_reg.profiles.push(MobileProfileEntry {
            profile_id,
            display_name: clean_name,
            blind_channel_id: channel_id,
            last_opened_unix: current_unix_secs(),
        });
        updated_reg.active_profile_id = Some(profile_id);
        if let Err(err) = save_mobile_profile_registry(&guard.state_dir, &updated_reg) {
            drop(vault);
            wipe_biometric_directory(&guard.state_dir, profile_id, guard.store.as_ref());
            let _ = guard
                .store
                .delete_secret(MOBILE_SLOT_KEY_SERVICE.to_owned(), dk_account);
            let _ = wipe_authenticated_slot_stamp(guard.store.as_ref(), profile_id);
            remove_sqlite_and_sidecars(&target_vault_path);
            return Err(err);
        }

        self.bump_session_epoch();
        if let Some(ref prev) = guard.unlocked {
            prev.vault.flush_deferred_wal_checkpoint();
        }
        let _ = clear_harvest_lock_flag(&guard.state_dir, profile_id);
        wipe_velocity_window(&guard.state_dir, profile_id, guard.store.as_ref(), false);
        guard.registry = updated_reg;
        guard.active_profile_id = Some(profile_id);
        guard.vault_path = target_vault_path;
        guard.in_process_velocity_instants.remove(&profile_id);
        guard.guardian_claim_timers.clear();
        guard.locked_by_harvest_guard = false;
        guard.unlocked = Some(new_unlocked_state(vault, false));
        Ok(report)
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
        let pid = parse_uuid(&profile_id)?;
        let mut guard = self.lock_inner()?;
        sync_registry_from_disk_if_locked(&mut guard)?;
        if !guard.registry.profiles.iter().any(|e| e.profile_id == pid) {
            return Err(MobileVaultError::NotFound);
        }
        let target_vault_path = profile_vault_path(&guard.state_dir, pid);
        let exists = is_nonempty_regular_file(&target_vault_path);
        if !exists {
            if !confirm_shredded_removal {
                return Err(MobileVaultError::InvalidInput {
                    reason: "Confirm removal to delete a missing local profile.".to_owned(),
                });
            }
            if guard.active_profile_id == Some(pid) {
                self.bump_session_epoch();
                if let Some(ref prev) = guard.unlocked {
                    prev.vault.flush_deferred_wal_checkpoint();
                }
            }
            wipe_all_local_vault_artifacts(&mut guard, pid)?;
            return Ok(());
        }
        let shredded = is_local_vault_shredded_or_unopenable(
            &guard.state_dir,
            pid,
            guard.store.as_ref(),
            &target_vault_path,
        )?;
        if shredded {
            if !confirm_shredded_removal {
                return Err(MobileVaultError::InvalidInput {
                    reason: "Confirm removal to clear a shredded local profile.".to_owned(),
                });
            }
            if guard.active_profile_id == Some(pid) {
                self.bump_session_epoch();
                if let Some(ref prev) = guard.unlocked {
                    prev.vault.flush_deferred_wal_checkpoint();
                }
            }
            wipe_all_local_vault_artifacts(&mut guard, pid)?;
            return Ok(());
        }
        let pw_zero =
            Zeroizing::new(master_password.ok_or(MobileVaultError::AuthenticationFailed)?);
        if let Some(locator) = verify_mobile_distress_candidate(
            &guard.state_dir,
            pid,
            guard.store.as_ref(),
            &target_vault_path,
            &pw_zero,
        )? {
            if guard.active_profile_id == Some(pid) {
                self.bump_session_epoch();
                guard.unlocked = None;
                guard.locked_by_harvest_guard = false;
                guard.guardian_claim_timers.clear();
            }
            guard.in_process_velocity_instants.remove(&pid);
            let state_dir = guard.state_dir.clone();
            let store = Arc::clone(&guard.store);
            return Err(execute_verified_mobile_distress(
                &state_dir,
                pid,
                store.as_ref(),
                &target_vault_path,
                &locator,
            ));
        }
        if pw_zero.is_empty() || pw_zero.len() > MAX_MOBILE_PASSWORD_BYTES {
            return Err(MobileVaultError::AuthenticationFailed);
        }
        let keyfile_factor =
            load_device_key_factor(guard.store.as_ref(), &profile_device_key_account(pid))?;
        let secret_pw = SecretString::from(pw_zero.as_str().to_owned());
        if guard.active_profile_id == Some(pid)
            && let Some(ref active) = guard.unlocked
        {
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
                &target_vault_path,
                UnlockFactors {
                    master_password: &secret_pw,
                    keyfile_factor: &keyfile_factor,
                    hardware_provider: None,
                    target_slot_id: None,
                },
            )
            .map_err(|_| MobileVaultError::AuthenticationFailed)?;
        }
        if guard.active_profile_id == Some(pid) {
            self.bump_session_epoch();
            if let Some(ref prev) = guard.unlocked {
                prev.vault.flush_deferred_wal_checkpoint();
            }
        }
        wipe_all_local_vault_artifacts(&mut guard, pid)?;
        Ok(())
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
        let pw_zero = Zeroizing::new(current_master_password);
        let mut guard = self.lock_inner()?;
        sync_registry_from_disk_if_locked(&mut guard)?;
        let Some(pid) = guard.active_profile_id else {
            return Ok(());
        };
        let target_vault_path = profile_vault_path(&guard.state_dir, pid);
        if !is_nonempty_regular_file(&target_vault_path) {
            return Err(MobileVaultError::NotFound);
        }
        screen_distress_quiescing_guard(&mut guard, &self.session_epoch, &pw_zero)?;
        if pw_zero.is_empty() || pw_zero.len() > MAX_MOBILE_PASSWORD_BYTES {
            return Err(MobileVaultError::AuthenticationFailed);
        }
        let keyfile_factor =
            load_device_key_factor(guard.store.as_ref(), &profile_device_key_account(pid))?;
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
                &target_vault_path,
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
        if let Some(ref prev) = guard.unlocked {
            prev.vault.flush_deferred_wal_checkpoint();
        }
        wipe_all_local_vault_artifacts(&mut guard, pid)?;
        Ok(())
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
        let mut guard = self.lock_inner()?;
        if guard.unlocked.is_some() {
            return Err(MobileVaultError::AuthenticationFailed);
        }
        let Some(pid) = guard.active_profile_id else {
            return Err(MobileVaultError::NotFound);
        };
        let exists = fs::symlink_metadata(&guard.vault_path)
            .is_ok_and(|m| m.is_file() && !m.file_type().is_symlink());
        if !exists {
            return Err(MobileVaultError::NotFound);
        }
        let shredded = is_local_vault_shredded_or_unopenable(
            &guard.state_dir,
            pid,
            guard.store.as_ref(),
            &guard.vault_path,
        )?;
        if !shredded {
            return Err(MobileVaultError::AuthenticationFailed);
        }
        self.bump_session_epoch();
        wipe_all_local_vault_artifacts(&mut guard, pid)?;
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
        sync_registry_from_disk_if_locked(&mut guard)?;
        self.bump_session_epoch();
        guard.unlocked = None;
        let Some(profile_id) = guard.active_profile_id else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        if !is_nonempty_regular_file(&guard.vault_path) {
            return Err(MobileVaultError::AuthenticationFailed);
        }

        screen_distress_quiescing_guard(&mut guard, &self.session_epoch, &pw_zero)?;
        if pw_zero.is_empty() || pw_zero.len() > MAX_MOBILE_PASSWORD_BYTES {
            return Err(MobileVaultError::AuthenticationFailed);
        }

        let keyfile_factor = load_device_key_factor(
            guard.store.as_ref(),
            &profile_device_key_account(profile_id),
        )?;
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

        sync_or_wipe_authenticated_slot_stamp(guard.store.as_ref(), profile_id, &vault);
        vault.set_defer_wal_checkpoint(true);
        let _ = clear_harvest_lock_flag(&guard.state_dir, profile_id);
        wipe_velocity_window(&guard.state_dir, profile_id, guard.store.as_ref(), false);
        guard.in_process_velocity_instants.remove(&profile_id);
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

        let Some(profile_id) = guard.active_profile_id else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        let state_dir = guard.state_dir.clone();
        let store = Arc::clone(&guard.store);
        let keyfile_factor =
            load_device_key_factor(store.as_ref(), &profile_device_key_account(profile_id))?;
        let secret_pw = SecretString::from(pw_zero.as_str().to_owned());
        let label = sanitize_label(&device_label, "Mobile Biometrics");
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        invalidate_stale_caches_pre_mutation(active);
        enroll_biometric_internal(
            &mut active.vault,
            &state_dir,
            profile_id,
            store.as_ref(),
            &secret_pw,
            &keyfile_factor,
            &label,
        )?;
        active.vault.flush_deferred_wal_checkpoint();
        sync_or_wipe_authenticated_slot_stamp(store.as_ref(), profile_id, &active.vault);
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
        let Some(profile_id) = guard.active_profile_id else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        let state_dir = guard.state_dir.clone();
        let store = Arc::clone(&guard.store);
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        invalidate_stale_caches_pre_mutation(active);

        let mut slot_ids = enrolled_biometric_slot_ids(&state_dir, profile_id);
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
        sync_or_wipe_authenticated_slot_stamp(store.as_ref(), profile_id, &active.vault);
        if !wipe_biometric_directory_verified(&state_dir, profile_id, store.as_ref()) {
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
        // Release `self.inner` before invoking the blocking OS biometric prompt so lifecycle
        // lock calls (e.g., Android `onStop` -> `vault.lock()`) never deadlock with `BiometricPrompt`.
        let (start_epoch, profile_id, state_dir, vault_path, store) = {
            let mut guard = self.lock_inner()?;
            sync_registry_from_disk_if_locked(&mut guard)?;
            let Some(profile_id) = guard.active_profile_id else {
                return Err(MobileVaultError::AuthenticationFailed);
            };
            if guard.locked_by_harvest_guard || has_harvest_lock_flag(&guard.state_dir, profile_id)
            {
                self.bump_session_epoch();
                guard.unlocked = None;
                guard.locked_by_harvest_guard = true;
                return Err(MobileVaultError::HarvestLocked);
            }
            self.bump_session_epoch();
            let start_epoch = self.session_epoch.load(AtomicOrdering::SeqCst);
            guard.unlocked = None;
            if !is_nonempty_regular_file(&guard.vault_path) {
                return Err(MobileVaultError::AuthenticationFailed);
            }
            (
                start_epoch,
                profile_id,
                guard.state_dir.clone(),
                guard.vault_path.clone(),
                Arc::clone(&guard.store),
            )
        };
        let (slot_id, os_half, file_factor) =
            load_biometric_split_halves(&state_dir, profile_id, store.as_ref(), &prompt)?;
        let vault = Vault::open_with_factors(
            &vault_path,
            UnlockFactors {
                master_password: &os_half,
                keyfile_factor: &file_factor,
                hardware_provider: None,
                target_slot_id: Some(slot_id),
            },
        )
        .map_err(|_| MobileVaultError::AuthenticationFailed)?;

        let mut guard = self.lock_inner()?;
        if self.session_epoch.load(AtomicOrdering::SeqCst) != start_epoch
            || guard.active_profile_id != Some(profile_id)
            || guard.locked_by_harvest_guard
            || has_harvest_lock_flag(&guard.state_dir, profile_id)
        {
            return Err(MobileVaultError::AuthenticationFailed);
        }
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

        let profile_id = guard
            .active_profile_id
            .ok_or(MobileVaultError::AuthenticationFailed)?;
        let state_dir = guard.state_dir.clone();
        let vault_path = guard.vault_path.clone();
        let store = Arc::clone(&guard.store);
        let use_test_kdf = guard.use_testing_kdf;

        let kdf = make_human_kdf(use_test_kdf)?;
        let enroll_res = enroll_mobile_distress_pin(
            &state_dir,
            profile_id,
            store.as_ref(),
            &vault_path,
            cur_zero.as_str(),
            pin_zero.as_str(),
            kdf,
        );
        if let Some(ref mut active) = guard.unlocked {
            active.distress_configured_cache = match enroll_res {
                Ok(()) => Some(true),
                Err(_) => None,
            };
        }
        enroll_res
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

        let profile_id = guard
            .active_profile_id
            .ok_or(MobileVaultError::AuthenticationFailed)?;
        let state_dir = guard.state_dir.clone();
        let vault_path = guard.vault_path.clone();
        let store = Arc::clone(&guard.store);
        let matched = verify_mobile_distress_candidate(
            &state_dir,
            profile_id,
            store.as_ref(),
            &vault_path,
            &pin_zero,
        )?;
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

        let profile_id = guard
            .active_profile_id
            .ok_or(MobileVaultError::AuthenticationFailed)?;
        let state_dir = guard.state_dir.clone();
        let vault_path = guard.vault_path.clone();
        let store = Arc::clone(&guard.store);
        clear_mobile_distress_pin(&state_dir, profile_id, store.as_ref(), &vault_path)?;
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

        let (rotate_pw_profile_id, start_epoch) = {
            let mut guard = self.lock_inner()?;
            let (cur_secret, keyfile_factor) =
                verify_human_step_up_on_guard(&mut guard, &self.session_epoch, &cur_zero)?;
            let profile_id = guard
                .active_profile_id
                .ok_or(MobileVaultError::AuthenticationFailed)?;
            if verify_mobile_distress_candidate(
                &guard.state_dir,
                profile_id,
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
            sync_or_wipe_authenticated_slot_stamp(store.as_ref(), profile_id, &active.vault);
            active.status_cache = None;
            (profile_id, self.session_epoch.load(AtomicOrdering::SeqCst))
        };

        if let Some(ref pool_transport) = transport {
            let _ = self.flush_capsules_preemptibly(
                rotate_pw_profile_id,
                start_epoch,
                pool_transport.as_ref(),
            )?;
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
        let profile_id = guard
            .active_profile_id
            .ok_or(MobileVaultError::AuthenticationFailed)?;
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
        sync_or_wipe_authenticated_slot_stamp(store.as_ref(), profile_id, &active.vault);
        active.status_cache = None;
        let fp = active.vault.public_key().short_fingerprint();
        if let Ok(mut disk_reg) = load_mobile_profile_registry(&guard.state_dir)
            && let Some(entry) = disk_reg
                .profiles
                .iter_mut()
                .find(|e| e.profile_id == profile_id)
        {
            entry.blind_channel_id = Some(new_channel.clone());
            let _ = save_mobile_profile_registry(&guard.state_dir, &disk_reg);
            guard.registry = disk_reg;
        }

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
        if let Some(ref mut active) = guard.unlocked {
            let idx = ensure_summary_index(active)?;
            let Some(entry) = idx
                .index_by_id
                .get(&uuid)
                .and_then(|&pos| idx.entries.get(pos))
            else {
                return Err(MobileVaultError::NotFound);
            };
            let s = &entry.summary;
            if s.item_type != ItemType::Login
                || s.trashed_at_unix.is_some()
                || best_origin_match_rank(s.url.as_deref(), &s.additional_urls, &parsed_origin)
                    .is_none()
            {
                return Err(MobileVaultError::AuthenticationFailed);
            }
            ensure_mobile_item_step_up_lease(active, &uuid)?;
        } else {
            return Err(MobileVaultError::AuthenticationFailed);
        }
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
        if let Some(ref mut active) = guard.unlocked {
            ensure_mobile_item_step_up_lease(active, &uuid)?;
        } else {
            return Err(MobileVaultError::AuthenticationFailed);
        }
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
            require_step_up: detail.require_step_up,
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
        if let Some(ref mut active) = guard.unlocked {
            ensure_mobile_item_step_up_lease(active, &uuid)?;
        } else {
            return Err(MobileVaultError::AuthenticationFailed);
        }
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
        if let Some(ref mut active) = guard.unlocked {
            ensure_mobile_item_step_up_lease(active, &uuid)?;
        } else {
            return Err(MobileVaultError::AuthenticationFailed);
        }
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
        } else if let Some(ref existing) = existing_record
            && existing.require_step_up
            && let Some(ref mut active) = guard.unlocked
            && ensure_mobile_item_step_up_lease(active, &target_id.unwrap_or(Uuid::nil())).is_err()
        {
            if let Some(raw_pw) = input.step_up_master_password.take() {
                let step_pw = Zeroizing::new(raw_pw);
                let _ = verify_human_step_up_on_guard(&mut guard, &self.session_epoch, &step_pw)?;
                if let Some(ref mut active2) = guard.unlocked
                    && let Some(uid) = target_id
                {
                    active2
                        .item_step_up_leases
                        .insert(uid, Instant::now() + Duration::from_secs(60));
                }
            } else {
                input.zeroize();
                return Err(MobileVaultError::StepUpRequired);
            }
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
                require_step_up: false,
                hlc: HlcTimestamp::default(),
                clocks: None,
                shared_folder: None,
                file: None,
                integration_settings: None,
                emergency_policy: None,
                guardian_pass: None,
                passkey: None,
            },
        };

        record.title = clean_title;
        record.username = canonical_username;
        record.password = canonical_password.as_str().to_owned();
        if record.item_type != ItemType::Login {
            record.passkey = None;
        }
        record.require_step_up = input.require_step_up;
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
        let mut existing_step_up = false;
        if let Some(ref raw_id) = item_id
            && !raw_id.trim().is_empty()
        {
            let uid = parse_uuid(raw_id)?;
            let mut guard = self.lock_inner()?;
            let Some(ref mut active) = guard.unlocked else {
                return Err(MobileVaultError::AuthenticationFailed);
            };
            ensure_mobile_item_step_up_lease(active, &uid)?;
            let loaded = active.vault.get_item(&uid)?;
            if loaded.kind != RecordKind::Real || loaded.item_type != ItemType::Login {
                return Err(MobileVaultError::InvalidInput {
                    reason: "save_login can only update Login items.".to_owned(),
                });
            }
            existing_pfid = loaded.personal_folder_id.map(|u| u.to_string());
            existing_sfid = loaded.folder_id.map(|u| u.to_string());
            existing_cfs = custom_fields_to_mobile(&loaded.custom_fields);
            existing_step_up = loaded.require_step_up;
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
            require_step_up: existing_step_up,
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
        if trashed {
            ensure_mobile_item_step_up_lease(active, &uuid)?;
        }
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
        ensure_mobile_item_step_up_lease(active, &uuid)?;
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

        let (revoke_profile_id, start_epoch, bundle) = {
            let mut guard = self.lock_inner()?;
            let _ = verify_human_step_up_on_guard(&mut guard, &self.session_epoch, &cur_zero)?;
            let profile_id = guard
                .active_profile_id
                .ok_or(MobileVaultError::AuthenticationFailed)?;
            let Some(ref mut active) = guard.unlocked else {
                return Err(MobileVaultError::AuthenticationFailed);
            };
            invalidate_stale_caches_pre_mutation(active);
            let b = active
                .vault
                .revoke_folder_member(&fid, &member_fingerprint)?;
            active.vault.flush_deferred_wal_checkpoint();
            refresh_summary_stamps_only(active)?;
            (
                profile_id,
                self.session_epoch.load(AtomicOrdering::SeqCst),
                b,
            )
        };

        if let Some(ref pool_transport) = transport {
            let check_preempted = || self.ensure_session_epoch(start_epoch);
            let mut with_vault =
                |step: &mut dyn FnMut(&mut Vault) -> Result<(), MobileVaultError>| {
                    self.with_epoch_bound_vault(revoke_profile_id, start_epoch, step)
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
            let iid = parse_uuid(&item_id)?;
            let needs_step_up = {
                let mut guard = self.lock_inner()?;
                let Some(ref mut active) = guard.unlocked else {
                    return Err(MobileVaultError::AuthenticationFailed);
                };
                ensure_mobile_item_step_up_lease(active, &iid).is_err()
            };
            if needs_step_up {
                self.authorize_item_step_up_with_password(
                    item_id.clone(),
                    current_master_password,
                )?;
            }
            let _ = self.unshare_item_to_personal(item_id)?;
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
        let iid = parse_uuid(&item_id)?;
        let mut guard = self.lock_inner()?;
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        ensure_mobile_item_step_up_lease(active, &iid)?;
        invalidate_stale_caches_pre_mutation(active);
        let now_unix = current_unix_secs();
        let new_id = active.vault.unshare_item(&iid, now_unix)?;
        active.vault.flush_deferred_wal_checkpoint();
        remove_cached_summary(active, &iid)?;
        upsert_cached_summary(active, &new_id)?;
        Ok(new_id.to_string())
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
        let fid = parse_uuid(&file_id)?;
        let mut guard = self.lock_inner()?;
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        let old_parent_id = active.vault.get_file_summary(&fid)?.parent_id;
        if let Some(pid) = old_parent_id {
            ensure_mobile_item_step_up_lease(active, &pid)?;
        }
        invalidate_stale_caches_pre_mutation(active);
        let now_unix = current_unix_secs();
        let new_id = active.vault.unshare_file(&fid, now_unix)?;
        active.vault.flush_deferred_wal_checkpoint();
        if let Some(pid) = old_parent_id {
            upsert_cached_summary(active, &pid)?;
        } else {
            refresh_summary_stamps_only(active)?;
        }
        Ok(new_id.to_string())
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
        let iid = parse_uuid(&item_id)?;
        let pw_zero = Zeroizing::new(master_password);
        let mut guard = self.lock_inner()?;
        let _ = verify_human_step_up_on_guard(&mut guard, &self.session_epoch, &pw_zero)?;
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        let now = Instant::now();
        active.item_step_up_leases.retain(|_, expiry| now < *expiry);
        active
            .item_step_up_leases
            .insert(iid, now + Duration::from_secs(60));
        Ok(())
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
        let iid = parse_uuid(&item_id)?;
        let (start_epoch, profile_id, state_dir, store, enrolled_ids) = {
            let guard = self.lock_inner()?;
            let Some(pid) = guard.active_profile_id else {
                return Err(MobileVaultError::AuthenticationFailed);
            };
            if guard.locked_by_harvest_guard
                || has_harvest_lock_flag(&guard.state_dir, pid)
                || guard.unlocked.is_none()
            {
                return Err(MobileVaultError::AuthenticationFailed);
            }
            let enrolled_ids = enrolled_biometric_slot_ids(&guard.state_dir, pid);
            if enrolled_ids.is_empty() {
                return Err(MobileVaultError::AuthenticationFailed);
            }
            (
                self.session_epoch.load(AtomicOrdering::SeqCst),
                pid,
                guard.state_dir.clone(),
                Arc::clone(&guard.store),
                enrolled_ids,
            )
        };
        let (loaded_slot_id, pw, keyfile_factor) = load_biometric_split_halves(
            &state_dir,
            profile_id,
            store.as_ref(),
            "Authorize Step-Up access for a protected Coyote Vault item",
        )?;
        if !enrolled_ids.contains(&loaded_slot_id) {
            return Err(MobileVaultError::AuthenticationFailed);
        }
        let mut guard = self.lock_inner()?;
        self.ensure_session_epoch(start_epoch)?;
        if guard.active_profile_id != Some(profile_id)
            || guard.locked_by_harvest_guard
            || has_harvest_lock_flag(&guard.state_dir, profile_id)
        {
            return Err(MobileVaultError::AuthenticationFailed);
        }
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        active
            .vault
            .verify_slot(UnlockFactors {
                master_password: &pw,
                keyfile_factor: &keyfile_factor,
                hardware_provider: None,
                target_slot_id: Some(loaded_slot_id),
            })
            .map_err(|_| MobileVaultError::AuthenticationFailed)?;
        let now = Instant::now();
        active.item_step_up_leases.retain(|_, expiry| now < *expiry);
        active
            .item_step_up_leases
            .insert(iid, now + Duration::from_secs(60));
        Ok(())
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
        let iid = parse_uuid(&item_id)?;
        let bundle = parse_canonical_contact_card(&recipient_contact_json)?;
        let core_ttl = match ttl {
            MobileCoyoteDropTtl::OneHour => coyote_vault_core::drop_share::CoyoteDropTtl::OneHour,
            MobileCoyoteDropTtl::TwentyFourHours => {
                coyote_vault_core::drop_share::CoyoteDropTtl::TwentyFourHours
            }
            MobileCoyoteDropTtl::SevenDays => {
                coyote_vault_core::drop_share::CoyoteDropTtl::SevenDays
            }
            MobileCoyoteDropTtl::ThirtyDays => {
                coyote_vault_core::drop_share::CoyoteDropTtl::ThirtyDays
            }
        };
        let mut guard = self.lock_inner()?;
        if let Some(ref mut active) = guard.unlocked {
            ensure_mobile_item_step_up_lease(active, &iid)?;
        } else {
            return Err(MobileVaultError::AuthenticationFailed);
        }
        check_and_record_velocity_guard(
            &mut guard,
            &self.session_epoch,
            iid,
            false,
            SecretAccessKind::DropShare,
        )?;
        let Some(ref active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        let record = active.vault.get_item(&iid)?;
        let now_unix = current_unix_secs();
        let payload = coyote_vault_core::drop_share::CoyoteDropPayload::from_record(
            &record,
            sender_note,
            now_unix,
            core_ttl,
        )?;
        let token = coyote_vault_core::drop_share::seal_coyote_drop_pqc(&payload, &bundle)?;
        Ok(MobileCoyoteDropCreated {
            token,
            passphrase: None,
            expires_at_unix: payload.expires_at_unix,
        })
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
        let iid = parse_uuid(&item_id)?;
        let core_ttl = match ttl {
            MobileCoyoteDropTtl::OneHour => coyote_vault_core::drop_share::CoyoteDropTtl::OneHour,
            MobileCoyoteDropTtl::TwentyFourHours => {
                coyote_vault_core::drop_share::CoyoteDropTtl::TwentyFourHours
            }
            MobileCoyoteDropTtl::SevenDays => {
                coyote_vault_core::drop_share::CoyoteDropTtl::SevenDays
            }
            MobileCoyoteDropTtl::ThirtyDays => {
                coyote_vault_core::drop_share::CoyoteDropTtl::ThirtyDays
            }
        };
        let mut guard = self.lock_inner()?;
        if let Some(ref mut active) = guard.unlocked {
            ensure_mobile_item_step_up_lease(active, &iid)?;
        } else {
            return Err(MobileVaultError::AuthenticationFailed);
        }
        check_and_record_velocity_guard(
            &mut guard,
            &self.session_epoch,
            iid,
            false,
            SecretAccessKind::DropShare,
        )?;
        let Some(ref active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        let record = active.vault.get_item(&iid)?;
        let now_unix = current_unix_secs();
        let payload = coyote_vault_core::drop_share::CoyoteDropPayload::from_record(
            &record,
            sender_note,
            now_unix,
            core_ttl,
        )?;
        let phrase = coyote_vault_core::drop_share::generate_coyote_drop_passphrase()?;
        let kdf = coyote_vault_core::drop_share::default_drop_kdf_params()?;
        let token =
            coyote_vault_core::drop_share::seal_coyote_drop_passphrase(&payload, &phrase, &kdf)?;
        Ok(MobileCoyoteDropCreated {
            token,
            passphrase: Some(phrase.as_str().to_owned()),
            expires_at_unix: payload.expires_at_unix,
        })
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
        let token_zero = Zeroizing::new(token);
        let phrase_zero = passphrase.map(Zeroizing::new);
        let env = coyote_vault_core::drop_share::decode_coyote_drop_armor(&token_zero)?;
        let now_unix = current_unix_secs();
        let payload = match env.mode {
            coyote_vault_core::drop_share::COYOTE_DROP_MODE_PASSPHRASE => {
                let phrase = phrase_zero
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| MobileVaultError::InvalidInput {
                        reason: "Passphrase is required to open this Coyote Drop.".to_owned(),
                    })?;
                coyote_vault_core::drop_share::open_coyote_drop_passphrase(
                    &token_zero,
                    phrase,
                    now_unix,
                )?
            }
            coyote_vault_core::drop_share::COYOTE_DROP_MODE_PQC => {
                let guard = self.lock_inner()?;
                let Some(ref active) = guard.unlocked else {
                    return Err(MobileVaultError::AuthenticationFailed);
                };
                active.vault.open_coyote_drop_pqc(&token_zero, now_unix)?
            }
            _ => return Err(MobileVaultError::AuthenticationFailed),
        };
        Ok(MobileCoyoteDropOpened {
            item_type: MobileItemType::from(payload.item_type),
            title: payload.title.clone(),
            username: payload.username.clone(),
            password: payload.password.clone(),
            totp: payload.totp.clone(),
            url: payload.url.clone(),
            notes: payload.notes.clone(),
            sender_note: payload.sender_note.clone(),
            created_at_unix: payload.created_at_unix,
            expires_at_unix: payload.expires_at_unix,
        })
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
        if let Some(pid) = parent_uuid {
            ensure_mobile_item_step_up_lease(active, &pid)?;
        }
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
            let Some(ref mut active) = guard.unlocked else {
                return Err(MobileVaultError::AuthenticationFailed);
            };
            let meta = active.vault.get_file_summary(&fid)?;
            match meta.parent_id {
                Some(pid) => {
                    ensure_mobile_item_step_up_lease(active, &pid)?;
                    (pid, false)
                }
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
        let parent_id = active.vault.get_file_summary(&fid)?.parent_id;
        if let Some(pid) = parent_id {
            ensure_mobile_item_step_up_lease(active, &pid)?;
        }
        invalidate_stale_caches_pre_mutation(active);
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
        let (profile_id, start_epoch) = {
            let guard = self.lock_inner()?;
            let pid = guard
                .active_profile_id
                .ok_or(MobileVaultError::AuthenticationFailed)?;
            if guard.unlocked.is_none() {
                return Err(MobileVaultError::AuthenticationFailed);
            }
            (pid, self.session_epoch.load(AtomicOrdering::SeqCst))
        };

        let check_preempted = || self.ensure_session_epoch(start_epoch);
        let mut with_vault = |step: &mut dyn FnMut(&mut Vault) -> Result<(), MobileVaultError>| {
            self.with_epoch_bound_vault(profile_id, start_epoch, step)
        };
        let report = sync_vault_with_transport_preemptible(
            &mut with_vault,
            &check_preempted,
            transport.as_ref(),
        )?;

        let mut guard = self.lock_inner()?;
        if self.session_epoch.load(AtomicOrdering::SeqCst) != start_epoch
            || guard.active_profile_id != Some(profile_id)
        {
            return Err(MobileVaultError::AuthenticationFailed);
        }
        if let Some(ref mut active) = guard.unlocked {
            invalidate_stale_caches_pre_mutation(active);
        }
        Ok(report)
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
        let _sync_guard = self
            .sync_mutex
            .lock()
            .map_err(|_| MobileVaultError::AuthenticationFailed)?;
        let (profile_id, start_epoch) = {
            let guard = self.lock_inner()?;
            let pid = guard
                .active_profile_id
                .ok_or(MobileVaultError::AuthenticationFailed)?;
            if guard.unlocked.is_none() {
                return Err(MobileVaultError::AuthenticationFailed);
            }
            (pid, self.session_epoch.load(AtomicOrdering::SeqCst))
        };
        let check_preempted = || self.ensure_session_epoch(start_epoch);
        let mut with_vault = |step: &mut dyn FnMut(&mut Vault) -> Result<(), MobileVaultError>| {
            self.with_epoch_bound_vault(profile_id, start_epoch, step)
        };
        let report = autofill_quick_sync_preemptible(
            &mut with_vault,
            &check_preempted,
            transport.as_ref(),
            usize::try_from(max_new_shards).unwrap_or(16).clamp(1, 16),
        )?;
        let mut guard = self.lock_inner()?;
        if self.session_epoch.load(AtomicOrdering::SeqCst) != start_epoch
            || guard.active_profile_id != Some(profile_id)
        {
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

        let (emg_profile_id, start_epoch, configured) = {
            let mut guard = self.lock_inner()?;
            let (secret_pw, keyfile_factor) =
                verify_human_step_up_on_guard(&mut guard, &self.session_epoch, &pw_zero)?;
            let profile_id = guard
                .active_profile_id
                .ok_or(MobileVaultError::AuthenticationFailed)?;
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
            (
                profile_id,
                self.session_epoch.load(AtomicOrdering::SeqCst),
                cfg,
            )
        };

        if let Some(ref pool_transport) = transport {
            let _ = self.flush_capsules_preemptibly(
                emg_profile_id,
                start_epoch,
                pool_transport.as_ref(),
            )?;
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
        let (disable_profile_id, start_epoch) = {
            let mut guard = self.lock_inner()?;
            let (secret_pw, keyfile_factor) =
                verify_human_step_up_on_guard(&mut guard, &self.session_epoch, &pw_zero)?;
            let profile_id = guard
                .active_profile_id
                .ok_or(MobileVaultError::AuthenticationFailed)?;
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
            (profile_id, self.session_epoch.load(AtomicOrdering::SeqCst))
        };

        if let Some(ref pool_transport) = transport {
            let _ = self.flush_capsules_preemptibly(
                disable_profile_id,
                start_epoch,
                pool_transport.as_ref(),
            )?;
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
            let mut guard = self.lock_inner()?;
            sync_registry_from_disk_if_locked(&mut guard)?;
            let disk_reg = load_mobile_profile_registry(&guard.state_dir)?;
            let replacing_is_shredded_or_missing = guard.active_profile_id.is_some_and(|old_pid| {
                let old_path = profile_vault_path(&guard.state_dir, old_pid);
                !is_nonempty_regular_file(&old_path)
                    || is_local_vault_shredded_or_unopenable(
                        &guard.state_dir,
                        old_pid,
                        guard.store.as_ref(),
                        &old_path,
                    )
                    .unwrap_or(false)
            });
            if !replacing_is_shredded_or_missing && disk_reg.profiles.len() >= MAX_MOBILE_PROFILES {
                return Err(MobileVaultError::InvalidInput {
                    reason: "Maximum of 16 local vault profiles reached.".to_owned(),
                });
            }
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
            let dir = guard.state_dir.join("vaults");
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

        let (qr_bundle, rollback_channel, rollback_ids) = {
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
                (
                    coyote_vault_core::recovery_qr::RecoveryQrBundle,
                    String,
                    Vec<[u8; 16]>,
                ),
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
                let rollback_channel = prepared.new_channel_id_hex.clone();
                let mut rollback_ids = Vec::with_capacity(
                    1 + prepared.checkpoint.blobs.len()
                        + prepared.checkpoint.frames.len()
                        + usize::from(prepared.emergency_capsule.is_some())
                        + minted_chaff.len(),
                );
                rollback_ids.push(prepared.capsule.id);
                for blob in &prepared.checkpoint.blobs {
                    rollback_ids.push(blob.frame.id);
                }
                for frame in &prepared.checkpoint.frames {
                    rollback_ids.push(frame.id);
                }
                if let Some(ref emg) = prepared.emergency_capsule {
                    rollback_ids.push(emg.id);
                }
                rollback_ids.extend_from_slice(&minted_chaff);
                let qr = staged_vault.commit_recovery_kit_rotation(prepared, &minted_chaff)?;
                Ok((qr, rollback_channel, rollback_ids))
            })();

            match cutover_step {
                Ok(tuple) => tuple,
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
        sync_registry_from_disk_if_locked(&mut guard)?;
        let mut updated_reg = load_mobile_profile_registry(&guard.state_dir)?;
        let replacing_id = guard.active_profile_id;
        let replacing_is_shredded_or_missing = replacing_id.is_some_and(|old_pid| {
            let old_path = profile_vault_path(&guard.state_dir, old_pid);
            !is_nonempty_regular_file(&old_path)
                || is_local_vault_shredded_or_unopenable(
                    &guard.state_dir,
                    old_pid,
                    guard.store.as_ref(),
                    &old_path,
                )
                .unwrap_or(false)
        });
        let profile_id = if let Some(old_pid) = replacing_id
            && replacing_is_shredded_or_missing
        {
            old_pid
        } else {
            if updated_reg.profiles.len() >= MAX_MOBILE_PROFILES {
                for obj_id in &rollback_ids {
                    let _ = transport
                        .delete_channel_object(rollback_channel.clone(), hex_lower(obj_id));
                }
                remove_sqlite_and_sidecars(&staging_path);
                return Err(MobileVaultError::InvalidInput {
                    reason: "Maximum of 16 local vault profiles reached.".to_owned(),
                });
            }
            Uuid::new_v4()
        };
        let target_vault_path = profile_vault_path(&guard.state_dir, profile_id);
        let dk_account = profile_device_key_account(profile_id);
        if let Some(parent) = target_vault_path.parent() {
            create_private_dir(parent)?;
        }

        if let Err(err) = fs::rename(&staging_path, &target_vault_path) {
            for obj_id in &rollback_ids {
                let _ =
                    transport.delete_channel_object(rollback_channel.clone(), hex_lower(obj_id));
            }
            remove_sqlite_and_sidecars(&staging_path);
            return Err(MobileVaultError::Storage {
                reason: err.to_string(),
            });
        }

        self.bump_session_epoch();
        if let Some(ref prev) = guard.unlocked {
            prev.vault.flush_deferred_wal_checkpoint();
        }
        guard.unlocked = None;
        guard.guardian_claim_timers.clear();
        let _ = wipe_authenticated_slot_stamp(guard.store.as_ref(), profile_id);
        let _ = clear_mobile_distress_pin(
            &guard.state_dir,
            profile_id,
            guard.store.as_ref(),
            &target_vault_path,
        );
        wipe_biometric_directory(&guard.state_dir, profile_id, guard.store.as_ref());

        let keyfile_factor = match seal_device_key_material(
            guard.store.as_ref(),
            &dk_account,
            device_key_material.as_str(),
        ) {
            Ok(f) => f,
            Err(err) => {
                for obj_id in &rollback_ids {
                    let _ = transport
                        .delete_channel_object(rollback_channel.clone(), hex_lower(obj_id));
                }
                let _ = guard
                    .store
                    .delete_secret(MOBILE_SLOT_KEY_SERVICE.to_owned(), dk_account);
                let _ = wipe_authenticated_slot_stamp(guard.store.as_ref(), profile_id);
                remove_sqlite_and_sidecars(&target_vault_path);
                return Err(err);
            }
        };

        let mut vault = Vault::open_with_factors(
            &target_vault_path,
            UnlockFactors {
                master_password: &secret_new_pw,
                keyfile_factor: &keyfile_factor,
                hardware_provider: None,
                target_slot_id: None,
            },
        )
        .map_err(|err| {
            for obj_id in &rollback_ids {
                let _ =
                    transport.delete_channel_object(rollback_channel.clone(), hex_lower(obj_id));
            }
            let _ = guard
                .store
                .delete_secret(MOBILE_SLOT_KEY_SERVICE.to_owned(), dk_account.clone());
            let _ = wipe_authenticated_slot_stamp(guard.store.as_ref(), profile_id);
            remove_sqlite_and_sidecars(&target_vault_path);
            MobileVaultError::from(err)
        })?;

        let mut bio_ok = false;
        if enroll_biometric {
            bio_ok = enroll_biometric_internal(
                &mut vault,
                &guard.state_dir,
                profile_id,
                guard.store.as_ref(),
                &secret_new_pw,
                &keyfile_factor,
                &clean_label,
            )
            .is_ok();
        }

        sync_or_wipe_authenticated_slot_stamp(guard.store.as_ref(), profile_id, &vault);
        let channel_id = vault.sync_channel_id_hex()?;
        let fp = vault.public_key().short_fingerprint();
        vault.set_defer_wal_checkpoint(true);

        if let Some(entry) = updated_reg
            .profiles
            .iter_mut()
            .find(|e| e.profile_id == profile_id)
        {
            entry.blind_channel_id = Some(channel_id.clone());
            entry.last_opened_unix = current_unix_secs();
        } else {
            updated_reg.profiles.push(MobileProfileEntry {
                profile_id,
                display_name: DEFAULT_MOBILE_PROFILE_NAME.to_owned(),
                blind_channel_id: Some(channel_id.clone()),
                last_opened_unix: current_unix_secs(),
            });
        }
        updated_reg.active_profile_id = Some(profile_id);
        if let Err(err) = save_mobile_profile_registry(&guard.state_dir, &updated_reg) {
            for obj_id in &rollback_ids {
                let _ =
                    transport.delete_channel_object(rollback_channel.clone(), hex_lower(obj_id));
            }
            drop(vault);
            wipe_biometric_directory(&guard.state_dir, profile_id, guard.store.as_ref());
            let _ = guard
                .store
                .delete_secret(MOBILE_SLOT_KEY_SERVICE.to_owned(), dk_account);
            let _ = wipe_authenticated_slot_stamp(guard.store.as_ref(), profile_id);
            remove_sqlite_and_sidecars(&target_vault_path);
            return Err(err);
        }

        let _ = wipe_mobile_emergency_ceremony_artifacts(&guard.state_dir, guard.store.as_ref());
        let _ = clear_harvest_lock_flag(&guard.state_dir, profile_id);
        wipe_velocity_window(&guard.state_dir, profile_id, guard.store.as_ref(), false);
        guard.registry = updated_reg;
        guard.active_profile_id = Some(profile_id);
        guard.vault_path = target_vault_path;
        guard.in_process_velocity_instants.remove(&profile_id);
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
        let parsed_origin = ParsedAutofillOrigin::parse(&request_origin)?;
        let raw_rp = match rp_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(v) => v,
            None => parsed_origin
                .web_host()
                .ok_or(MobileVaultError::InvalidInput {
                    reason: "Passkeys require a verified HTTPS or localhost web origin.".to_owned(),
                })?,
        };
        let effective_rp =
            coyote_vault_core::passkey::verify_rp_id_for_origin(raw_rp, &parsed_origin)?;

        let mut guard = self.lock_inner()?;
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        let idx = ensure_summary_index(active)?;
        let mut out = Vec::new();
        for entry in &idx.entries {
            let s = &entry.summary;
            if s.trashed_at_unix.is_some() || s.item_type != ItemType::Login || !s.has_passkey {
                continue;
            }
            let (Some(cred_rp), Some(cred_id)) = (
                s.passkey_rp_id.as_deref(),
                s.passkey_credential_id_b64url.as_deref(),
            ) else {
                continue;
            };
            if cred_rp != effective_rp {
                continue;
            }
            if !allow_credential_ids.is_empty()
                && !allow_credential_ids
                    .iter()
                    .any(|allowed| allowed == cred_id)
            {
                continue;
            }
            out.push(MobilePasskeyCandidate {
                item_id: s.id.to_string(),
                title: s.title.clone(),
                username: s.username.clone(),
                rp_id: cred_rp.to_owned(),
                credential_id_b64url: cred_id.to_owned(),
                user_name: s.passkey_user_name.clone().unwrap_or_default(),
                require_step_up: s.require_step_up,
            });
            if out.len() >= MAX_AUTOFILL_CANDIDATES {
                break;
            }
        }
        Ok(out)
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
        let parsed_origin = ParsedAutofillOrigin::parse(&request_origin)?;
        let alg = match algorithm.trim().to_ascii_lowercase().as_str() {
            "es256" => coyote_vault_core::passkey::PasskeyAlgorithm::Es256,
            "eddsa" => coyote_vault_core::passkey::PasskeyAlgorithm::EdDsa,
            _ => {
                return Err(MobileVaultError::InvalidInput {
                    reason: "Unsupported passkey algorithm (expected es256 or eddsa).".to_owned(),
                });
            }
        };
        let now_unix = current_unix_secs();
        let created = coyote_vault_core::passkey::create_passkey_credential(
            &rp_id,
            &rp_name,
            &user_handle_b64url,
            &user_name,
            &user_display_name,
            &challenge_b64url,
            &parsed_origin,
            alg,
            now_unix,
        )?;
        self.persist_created_passkey(
            created,
            &parsed_origin.canonical_origin(),
            &rp_name,
            &user_name,
            &exclude_credential_ids,
            now_unix,
            None,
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
        let parsed_origin = ParsedAutofillOrigin::parse(&request_origin)?;
        let alg = match algorithm.trim().to_ascii_lowercase().as_str() {
            "es256" => coyote_vault_core::passkey::PasskeyAlgorithm::Es256,
            "eddsa" => coyote_vault_core::passkey::PasskeyAlgorithm::EdDsa,
            _ => {
                return Err(MobileVaultError::InvalidInput {
                    reason: "Unsupported passkey algorithm (expected es256 or eddsa).".to_owned(),
                });
            }
        };
        let now_unix = current_unix_secs();
        let created = coyote_vault_core::passkey::create_passkey_with_client_data_hash(
            &rp_id,
            &rp_name,
            &user_handle_b64url,
            &user_name,
            &user_display_name,
            &client_data_hash,
            &parsed_origin,
            alg,
            now_unix,
        )?;
        self.persist_created_passkey(
            created,
            &parsed_origin.canonical_origin(),
            &rp_name,
            &user_name,
            &exclude_credential_ids,
            now_unix,
            Some(&client_data_hash),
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
        let parsed_origin = ParsedAutofillOrigin::parse(&request_origin)?;
        let effective_rp =
            coyote_vault_core::passkey::verify_rp_id_for_origin(&rp_id, &parsed_origin)?;
        let mut guard = self.lock_inner()?;
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        let idx = ensure_summary_index(active)?;
        let rp_item_ids: Vec<Uuid> = idx
            .entries
            .iter()
            .filter_map(|entry| {
                let s = &entry.summary;
                (s.trashed_at_unix.is_none()
                    && s.item_type == ItemType::Login
                    && s.has_passkey
                    && s.passkey_rp_id.as_deref() == Some(effective_rp.as_str()))
                .then_some(s.id)
            })
            .collect();
        for id in rp_item_ids {
            let rec = match active.vault.get_item(&id) {
                Ok(rec) => rec,
                Err(VaultError::ItemNotFound(_)) => continue,
                Err(err) => return Err(err.into()),
            };
            if rec.item_type == ItemType::Login
                && rec.trashed_at_unix.is_none()
                && let Some(ref pk) = rec.passkey
                && pk.rp_id == effective_rp
                && pk.user_handle_b64url == user_handle_b64url
            {
                return Ok(Some(id.to_string()));
            }
        }
        Ok(None)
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
        let parsed_id = Uuid::parse_str(item_id.trim()).map_err(|_| MobileVaultError::NotFound)?;
        let parsed_origin = ParsedAutofillOrigin::parse(&request_origin)?;
        let effective_rp =
            coyote_vault_core::passkey::verify_rp_id_for_origin(&rp_id, &parsed_origin)?;
        let _ = coyote_vault_core::passkey::decode_b64url_bounded(
            &challenge_b64url,
            coyote_vault_core::passkey::MIN_PASSKEY_CHALLENGE_BYTES,
            coyote_vault_core::passkey::MAX_PASSKEY_CHALLENGE_BYTES,
        )?;

        let mut guard = self.lock_inner()?;
        if let Some(ref mut active) = guard.unlocked {
            let idx = ensure_summary_index(active)?;
            let Some(entry) = idx
                .index_by_id
                .get(&parsed_id)
                .and_then(|&pos| idx.entries.get(pos))
            else {
                return Err(MobileVaultError::NotFound);
            };
            let s = &entry.summary;
            if s.item_type != ItemType::Login || s.trashed_at_unix.is_some() {
                return Err(MobileVaultError::AuthenticationFailed);
            }
            if !s.has_passkey {
                return Err(MobileVaultError::NotFound);
            }
            if s.passkey_rp_id.as_deref() != Some(effective_rp.as_str()) {
                return Err(MobileVaultError::AuthenticationFailed);
            }
            ensure_mobile_item_step_up_lease(active, &parsed_id)?;
        } else {
            return Err(MobileVaultError::AuthenticationFailed);
        }
        check_and_record_velocity_guard(
            &mut guard,
            &self.session_epoch,
            parsed_id,
            false,
            SecretAccessKind::PasskeySign,
        )?;
        let Some(ref active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        let record = active.vault.get_item(&parsed_id)?;
        if record.item_type != ItemType::Login || record.trashed_at_unix.is_some() {
            return Err(MobileVaultError::AuthenticationFailed);
        }
        let Some(ref pk) = record.passkey else {
            return Err(MobileVaultError::NotFound);
        };
        let assertion = coyote_vault_core::passkey::sign_passkey_assertion(
            pk,
            &effective_rp,
            &challenge_b64url,
            &parsed_origin,
        )?;
        let b64 = |bytes: &[u8]| {
            base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, bytes)
        };
        Ok(MobilePasskeyAssertion {
            credential_id_b64url: assertion.credential_id_b64url,
            user_handle_b64url: assertion.user_handle_b64url,
            authenticator_data_b64url: b64(&assertion.authenticator_data),
            client_data_json_b64url: b64(&assertion.client_data_json),
            signature_b64url: b64(&assertion.signature),
        })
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
        if client_data_hash.len() != 32 {
            return Err(MobileVaultError::InvalidInput {
                reason: "client_data_hash must be exactly 32 bytes.".to_owned(),
            });
        }
        let parsed_id = Uuid::parse_str(item_id.trim()).map_err(|_| MobileVaultError::NotFound)?;
        let parsed_origin = ParsedAutofillOrigin::parse(&request_origin)?;
        let effective_rp =
            coyote_vault_core::passkey::verify_rp_id_for_origin(&rp_id, &parsed_origin)?;

        let mut guard = self.lock_inner()?;
        if let Some(ref mut active) = guard.unlocked {
            let idx = ensure_summary_index(active)?;
            let Some(entry) = idx
                .index_by_id
                .get(&parsed_id)
                .and_then(|&pos| idx.entries.get(pos))
            else {
                return Err(MobileVaultError::NotFound);
            };
            let s = &entry.summary;
            if s.item_type != ItemType::Login || s.trashed_at_unix.is_some() {
                return Err(MobileVaultError::AuthenticationFailed);
            }
            if !s.has_passkey {
                return Err(MobileVaultError::NotFound);
            }
            if s.passkey_rp_id.as_deref() != Some(effective_rp.as_str()) {
                return Err(MobileVaultError::AuthenticationFailed);
            }
            ensure_mobile_item_step_up_lease(active, &parsed_id)?;
        } else {
            return Err(MobileVaultError::AuthenticationFailed);
        }
        check_and_record_velocity_guard(
            &mut guard,
            &self.session_epoch,
            parsed_id,
            false,
            SecretAccessKind::PasskeySign,
        )?;
        let Some(ref active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        let record = active.vault.get_item(&parsed_id)?;
        if record.item_type != ItemType::Login || record.trashed_at_unix.is_some() {
            return Err(MobileVaultError::AuthenticationFailed);
        }
        let Some(ref pk) = record.passkey else {
            return Err(MobileVaultError::NotFound);
        };
        let assertion = coyote_vault_core::passkey::sign_passkey_assertion_with_client_data_hash(
            pk,
            &effective_rp,
            &client_data_hash,
        )?;
        let b64 = |bytes: &[u8]| {
            base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, bytes)
        };
        Ok(MobilePasskeyAssertion {
            credential_id_b64url: assertion.credential_id_b64url,
            user_handle_b64url: assertion.user_handle_b64url,
            authenticator_data_b64url: b64(&assertion.authenticator_data),
            client_data_json_b64url: b64(&client_data_hash),
            signature_b64url: b64(&assertion.signature),
        })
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
        let phrase_zero = passphrase.map(Zeroizing::new).filter(|pw| !pw.is_empty());

        let (start_epoch, profile_id, use_testing_kdf, json_bytes, exported_items) = match step_up {
            MobileStepUpAuth::Biometric => {
                let (bio_epoch, profile_id, state_dir, store, enrolled_ids) = {
                    let guard = self.lock_inner()?;
                    let Some(pid) = guard.active_profile_id else {
                        return Err(MobileVaultError::AuthenticationFailed);
                    };
                    if guard.locked_by_harvest_guard
                        || has_harvest_lock_flag(&guard.state_dir, pid)
                        || guard.unlocked.is_none()
                    {
                        return Err(MobileVaultError::AuthenticationFailed);
                    }
                    let enrolled_ids = enrolled_biometric_slot_ids(&guard.state_dir, pid);
                    if enrolled_ids.is_empty() {
                        return Err(MobileVaultError::AuthenticationFailed);
                    }
                    (
                        self.session_epoch.load(AtomicOrdering::SeqCst),
                        pid,
                        guard.state_dir.clone(),
                        Arc::clone(&guard.store),
                        enrolled_ids,
                    )
                };
                let (loaded_slot_id, pw, keyfile_factor) = load_biometric_split_halves(
                    &state_dir,
                    profile_id,
                    store.as_ref(),
                    "Authorize FIDO CXF passkey export",
                )?;
                if !enrolled_ids.contains(&loaded_slot_id) {
                    return Err(MobileVaultError::AuthenticationFailed);
                }
                let mut guard = self.lock_inner()?;
                self.ensure_session_epoch(bio_epoch)?;
                if guard.active_profile_id != Some(profile_id)
                    || guard.locked_by_harvest_guard
                    || has_harvest_lock_flag(&guard.state_dir, profile_id)
                {
                    return Err(MobileVaultError::AuthenticationFailed);
                }
                let use_testing_kdf = guard.use_testing_kdf;
                let Some(ref mut active) = guard.unlocked else {
                    return Err(MobileVaultError::AuthenticationFailed);
                };
                active
                    .vault
                    .verify_slot(UnlockFactors {
                        master_password: &pw,
                        keyfile_factor: &keyfile_factor,
                        hardware_provider: None,
                        target_slot_id: Some(loaded_slot_id),
                    })
                    .map_err(|_| MobileVaultError::AuthenticationFailed)?;
                let passkey_ids = collect_mobile_passkey_ids(active, include_trashed)?;
                let mut records = Vec::with_capacity(passkey_ids.len());
                for chunk in passkey_ids.chunks(1024) {
                    for (id, rec) in active.vault.get_items_batch(chunk)? {
                        if rec.passkey.is_some()
                            && (include_trashed || rec.trashed_at_unix.is_none())
                        {
                            records.push((id, rec));
                        }
                    }
                }
                let (json_bytes, count) = coyote_vault_core::cxf::export_fido_cxf_json(
                    "coyote-mobile",
                    "Coyote Vault",
                    &records,
                    now_unix,
                )?;
                drop(records);
                (
                    self.session_epoch.load(AtomicOrdering::SeqCst),
                    profile_id,
                    use_testing_kdf,
                    json_bytes,
                    count,
                )
            }
            MobileStepUpAuth::MasterPassword { password } => {
                let pw_zero = Zeroizing::new(password);
                let mut guard = self.lock_inner()?;
                let _ = verify_human_step_up_on_guard(&mut guard, &self.session_epoch, &pw_zero)?;
                let Some(profile_id) = guard.active_profile_id else {
                    return Err(MobileVaultError::AuthenticationFailed);
                };
                let use_testing_kdf = guard.use_testing_kdf;
                let Some(ref active) = guard.unlocked else {
                    return Err(MobileVaultError::AuthenticationFailed);
                };
                let passkey_ids = collect_mobile_passkey_ids(active, include_trashed)?;
                let mut records = Vec::with_capacity(passkey_ids.len());
                for chunk in passkey_ids.chunks(1024) {
                    for (id, rec) in active.vault.get_items_batch(chunk)? {
                        if rec.passkey.is_some()
                            && (include_trashed || rec.trashed_at_unix.is_none())
                        {
                            records.push((id, rec));
                        }
                    }
                }
                let (json_bytes, count) = coyote_vault_core::cxf::export_fido_cxf_json(
                    "coyote-mobile",
                    "Coyote Vault",
                    &records,
                    now_unix,
                )?;
                drop(records);
                (
                    self.session_epoch.load(AtomicOrdering::SeqCst),
                    profile_id,
                    use_testing_kdf,
                    json_bytes,
                    count,
                )
            }
        };

        let (payload_zero, encrypted, suggested_filename) = if let Some(ref pw) = phrase_zero {
            let kdf = if use_testing_kdf {
                KdfParams::new_for_testing()?
            } else {
                KdfParams::with_costs(
                    coyote_vault_core::cxf::CXF_PROD_M_COST_KIB,
                    coyote_vault_core::cxf::CXF_PROD_T_COST,
                    coyote_vault_core::cxf::CXF_PROD_P_COST,
                )?
            };
            let sealed = coyote_vault_core::cxf::seal_encrypted_cxf_with_kdf(
                json_bytes.as_slice(),
                pw.as_str(),
                &kdf,
                now_unix,
            )?;
            drop(json_bytes);
            (sealed, true, "coyote-passkeys.coyote-cxf".to_owned())
        } else {
            (json_bytes, false, "coyote-passkeys.cxf".to_owned())
        };

        {
            let mut guard = self.lock_inner()?;
            self.ensure_session_epoch(start_epoch)?;
            if guard.active_profile_id != Some(profile_id)
                || guard.locked_by_harvest_guard
                || has_harvest_lock_flag(&guard.state_dir, profile_id)
            {
                return Err(MobileVaultError::AuthenticationFailed);
            }
            let Some(ref mut active) = guard.unlocked else {
                return Err(MobileVaultError::AuthenticationFailed);
            };
            active.vault.record_vault_export(now_unix)?;
            active.vault.flush_deferred_wal_checkpoint();
        }

        let exported_u32 = u32::try_from(exported_items).unwrap_or(u32::MAX);
        Ok(MobileFidoCxfExport {
            payload: payload_zero.as_slice().to_vec(),
            encrypted,
            suggested_filename,
            exported_items: exported_u32,
        })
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
        let raw = Zeroizing::new(payload);
        let phrase_zero = passphrase.map(Zeroizing::new).filter(|pw| !pw.is_empty());
        if raw.is_empty() || raw.len() > coyote_vault_core::cxf::MAX_ENCRYPTED_CXF_BYTES {
            return Err(MobileVaultError::InvalidInput {
                reason: "FIDO CXF file is empty or exceeds size limit.".to_owned(),
            });
        }
        let (start_epoch, profile_id, use_testing_kdf) = {
            let guard = self.lock_inner()?;
            let Some(pid) = guard.active_profile_id else {
                return Err(MobileVaultError::AuthenticationFailed);
            };
            if guard.unlocked.is_none()
                || guard.locked_by_harvest_guard
                || has_harvest_lock_flag(&guard.state_dir, pid)
            {
                return Err(MobileVaultError::AuthenticationFailed);
            }
            (
                self.session_epoch.load(AtomicOrdering::SeqCst),
                pid,
                guard.use_testing_kdf,
            )
        };

        let plaintext_json = if coyote_vault_core::cxf::is_encrypted_cxf_payload(raw.as_slice()) {
            let Some(ref pw) = phrase_zero else {
                return Err(MobileVaultError::InvalidInput {
                    reason: "Encrypted FIDO CXF bundle requires an export passphrase.".to_owned(),
                });
            };
            let (min_m, min_t) = if use_testing_kdf {
                (coyote_vault_core::crypto::MIN_TEST_M_COST_KIB, 1)
            } else {
                (
                    coyote_vault_core::cxf::CXF_PROD_M_COST_KIB,
                    coyote_vault_core::cxf::CXF_PROD_T_COST,
                )
            };
            coyote_vault_core::cxf::open_encrypted_cxf_with_min_kdf(
                raw.as_slice(),
                pw.as_str(),
                min_m,
                min_t,
            )
            .map_err(|err| match err {
                VaultError::AuthenticationFailed => MobileVaultError::InvalidInput {
                    reason: "FIDO CXF decryption failed — check the export passphrase.".to_owned(),
                },
                other => MobileVaultError::from(other),
            })?
        } else {
            if phrase_zero.is_some() {
                return Err(MobileVaultError::InvalidInput {
                    reason: "Unencrypted FIDO CXF (.cxf) file does not take a passphrase."
                        .to_owned(),
                });
            }
            if raw.len() > coyote_vault_core::cxf::MAX_CXF_JSON_BYTES {
                return Err(MobileVaultError::InvalidInput {
                    reason: "FIDO CXF JSON exceeds size limit.".to_owned(),
                });
            }
            raw
        };
        let mut parsed =
            coyote_vault_core::cxf::parse_fido_cxf_json(plaintext_json.as_slice(), now_unix)?;
        drop(plaintext_json);

        /// Drop-safe set scrubbing `(rp_id, credential_id)` strings upon exit.
        struct ZeroizeMobilePasskeySet(std::collections::BTreeSet<(String, String)>);
        impl Drop for ZeroizeMobilePasskeySet {
            /// Scrubs all stored passkey identifiers on drop.
            ///
            /// # Arguments
            /// * `&mut self` - Passkey set leaving scope.
            ///
            /// # Returns
            /// * `()`.
            fn drop(&mut self) {
                for (mut rp, mut cid) in std::mem::take(&mut self.0) {
                    rp.zeroize();
                    cid.zeroize();
                }
            }
        }

        let mut guard = self.lock_inner()?;
        self.ensure_session_epoch(start_epoch)?;
        if guard.active_profile_id != Some(profile_id)
            || guard.locked_by_harvest_guard
            || has_harvest_lock_flag(&guard.state_dir, profile_id)
        {
            return Err(MobileVaultError::AuthenticationFailed);
        }
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        let passkey_ids = collect_mobile_passkey_ids(active, false)?;
        let mut seen = ZeroizeMobilePasskeySet(std::collections::BTreeSet::new());
        for chunk in passkey_ids.chunks(1024) {
            for (_, rec) in active.vault.get_items_batch(chunk)? {
                if let Some(ref pk) = rec.passkey {
                    seen.0.insert((
                        pk.rp_id.to_ascii_lowercase(),
                        pk.credential_id_b64url.clone(),
                    ));
                }
            }
        }

        let mut imported_items = 0usize;
        let mut skipped_duplicates = 0usize;
        let mut prepared: Vec<coyote_vault_core::storage::PreparedImportEntry> = Vec::new();
        for rec in std::mem::take(&mut parsed.records) {
            let Some(ref pk) = rec.passkey else {
                continue;
            };
            let key = (
                pk.rp_id.to_ascii_lowercase(),
                pk.credential_id_b64url.clone(),
            );
            if !seen.0.insert(key) {
                skipped_duplicates = skipped_duplicates.saturating_add(1);
                continue;
            }
            imported_items = imported_items.saturating_add(1);
            if !dry_run {
                prepared.push((Uuid::new_v4(), rec, Vec::new()));
            }
        }

        if !dry_run && !prepared.is_empty() {
            invalidate_stale_caches_pre_mutation(active);
            let (_ids, added) = active
                .vault
                .import_prepared_entries_with_folders_and_summaries(&[], &prepared)?;
            active.vault.flush_deferred_wal_checkpoint();
            if active.summary_index.is_some() {
                let epoch = active.vault.items_mutation_epoch();
                let dv = active.vault.current_sqlite_data_version()?;
                if let Some(ref mut idx) = active.summary_index {
                    for summary in added {
                        idx.upsert(summary, epoch, dv);
                    }
                }
            }
        }

        Ok(MobileFidoCxfImportReport {
            imported_items: u32::try_from(imported_items).unwrap_or(u32::MAX),
            skipped_duplicates: u32::try_from(skipped_duplicates).unwrap_or(u32::MAX),
            skipped_non_passkey_items: u32::try_from(parsed.skipped_non_passkey_items)
                .unwrap_or(u32::MAX),
        })
    }
}

impl CoyoteMobileVault {
    /// Persists a freshly generated passkey on an existing `Login` matching strictly on
    /// `user_handle_b64url` or creates a new `Login` record, rejecting `exclude_credential_ids`.
    ///
    /// # Arguments
    /// * `&self` - Mobile vault controller.
    /// * `created` - Validated [`coyote_vault_core::passkey::CreatedPasskeyResult`].
    /// * `canonical_url` - Verified canonical origin URL for new `Login` entries.
    /// * `rp_name` - Relying Party display name.
    /// * `user_name` - Account username / email.
    /// * `exclude_credential_ids` - Existing credential IDs to reject if already enrolled.
    /// * `now_unix` - Current wall-clock Unix timestamp in seconds.
    /// * `override_client_data_hash` - Optional raw 32-byte OS `clientDataHash` to encode in output.
    ///
    /// # Returns
    /// [`MobileCreatedPasskey`] on success, or `Err(MobileVaultError)`.
    #[allow(clippy::too_many_arguments)]
    fn persist_created_passkey(
        &self,
        created: coyote_vault_core::passkey::CreatedPasskeyResult,
        canonical_url: &str,
        rp_name: &str,
        user_name: &str,
        exclude_credential_ids: &[String],
        now_unix: i64,
        override_client_data_hash: Option<&[u8]>,
    ) -> Result<MobileCreatedPasskey, MobileVaultError> {
        let mut guard = self.lock_inner()?;
        let Some(ref mut active) = guard.unlocked else {
            return Err(MobileVaultError::AuthenticationFailed);
        };
        let idx = ensure_summary_index(active)?;
        let mut rp_item_ids: Vec<Uuid> = Vec::new();
        for entry in &idx.entries {
            let s = &entry.summary;
            if s.trashed_at_unix.is_some()
                || s.item_type != ItemType::Login
                || !s.has_passkey
                || s.passkey_rp_id.as_deref() != Some(created.credential.rp_id.as_str())
            {
                continue;
            }
            if let Some(cid) = s.passkey_credential_id_b64url.as_deref()
                && exclude_credential_ids.iter().any(|ex| ex == cid)
            {
                return Err(MobileVaultError::InvalidInput {
                    reason: "A matching passkey already exists in Coyote Vault.".to_owned(),
                });
            }
            rp_item_ids.push(s.id);
        }
        // Match existing passkeys strictly on WebAuthn `user.id` (`user_handle_b64url`).
        let mut matched_existing: Option<(Uuid, bool)> = None;
        for id in rp_item_ids {
            let rec = match active.vault.get_item(&id) {
                Ok(rec) => rec,
                Err(VaultError::ItemNotFound(_)) => continue,
                Err(err) => return Err(err.into()),
            };
            if rec.item_type == ItemType::Login
                && rec.trashed_at_unix.is_none()
                && let Some(ref pk) = rec.passkey
                && pk.rp_id == created.credential.rp_id
                && pk.user_handle_b64url == created.credential.user_handle_b64url
            {
                matched_existing = Some((id, rec.require_step_up));
                break;
            }
        }

        let item_id = if let Some((existing_id, req_step_up)) = matched_existing {
            if req_step_up {
                ensure_mobile_item_step_up_lease(active, &existing_id)?;
            }
            invalidate_stale_caches_pre_mutation(active);
            let mut rec = active.vault.get_item(&existing_id)?;
            if rec.require_step_up {
                ensure_mobile_item_step_up_lease(active, &existing_id)?;
            }
            rec.passkey = Some(created.credential.clone());
            rec.updated_at_unix = now_unix.max(rec.updated_at_unix);
            let _ = active.vault.update_item(&existing_id, &rec)?;
            upsert_cached_summary(active, &existing_id)?;
            existing_id
        } else {
            invalidate_stale_caches_pre_mutation(active);
            let display_title = if !rp_name.trim().is_empty() {
                rp_name.trim().to_owned()
            } else {
                created.credential.rp_id.clone()
            };
            let record = VaultRecord {
                kind: RecordKind::Real,
                revision: 1,
                title: display_title,
                username: user_name.trim().to_owned(),
                password: String::new(),
                item_type: ItemType::Login,
                totp: None,
                details: None,
                custom_fields: Vec::new(),
                password_history: Vec::new(),
                history_cleared_hlc: HlcTimestamp::default(),
                url: Some(canonical_url.to_owned()),
                notes: None,
                updated_at_unix: now_unix,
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
                passkey: Some(created.credential.clone()),
            };
            let new_id = active.vault.add_item(&record)?;
            upsert_cached_summary(active, &new_id)?;
            new_id
        };

        let b64 = |bytes: &[u8]| {
            base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, bytes)
        };
        let client_data_bytes = override_client_data_hash.unwrap_or(&created.client_data_json);
        Ok(MobileCreatedPasskey {
            item_id: item_id.to_string(),
            credential_id_b64url: created.credential.credential_id_b64url.clone(),
            user_handle_b64url: created.credential.user_handle_b64url.clone(),
            client_data_json_b64url: b64(client_data_bytes),
            attestation_object_b64url: b64(&created.attestation_object),
            authenticator_data_b64url: b64(&created.authenticator_data),
            public_key_cose_b64url: b64(&created.public_key_cose),
            algorithm: created.credential.algorithm.as_str().to_owned(),
        })
    }
}

/// Collects UUIDs of passkey-bearing items in `active` using either the already-fresh in-RAM
/// `summary_index` (`0` SQLite decrypts) or Jetsam-safe `visit_summaries_streaming` (`< 2 MB` RAM
/// even on `100,000`-item vaults).
///
/// # Arguments
/// * `active` - Unlocked mobile session state.
/// * `include_trashed` - Whether trashed passkey items should be included.
///
/// # Returns
/// * `Ok(Vec<Uuid>)` of matching passkey item IDs, or `Err(MobileVaultError)`.
fn collect_mobile_passkey_ids(
    active: &UnlockedMobileState,
    include_trashed: bool,
) -> Result<Vec<Uuid>, MobileVaultError> {
    if let Some(ref idx) = active.summary_index
        && idx.is_fresh(&active.vault)?
    {
        return Ok(idx
            .entries
            .iter()
            .filter(|entry| {
                entry.summary.has_passkey
                    && (include_trashed || entry.summary.trashed_at_unix.is_none())
            })
            .map(|entry| entry.summary.id)
            .collect());
    }
    let mut ids = Vec::new();
    active.vault.visit_summaries_streaming(|summary| {
        if summary.has_passkey && (include_trashed || summary.trashed_at_unix.is_none()) {
            ids.push(summary.id);
        }
        Ok(())
    })?;
    Ok(ids)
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
