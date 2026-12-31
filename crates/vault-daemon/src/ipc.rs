// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Authenticated local AEAD IPC transport, multi-vault profile orchestration, step-up and coercion
//! enforcement, and background worker loops for `coyoted`.
//!
//! Architecture, AEAD IPC transport, and background worker invariants:
//! 1. **Capability-Bootstrapped Single-Use AEAD Framing:** `DaemonServer` creates a private `0700`
//!    `runtime_dir`, binds a `0600` Unix domain socket (or loopback TCP listener with `TCP_NODELAY`
//!    on Windows), and writes a `0600` `coyoted.auth` bootstrap file containing a page-locked
//!    256-bit `ipc_key`. Every accepted connection (`<= 16` concurrent clients) receives a fresh
//!    128-bit `connection_id`, coalesces length-prefixed frames (`<= 4 MiB` requests, `<= 128 MiB`
//!    responses) into single `Zeroizing<Vec<u8>>` writes, and seals/opens JSON payloads under
//!    `HKDF-SHA384` + single-use `AES-256-GCM` subkeys binding `FORMAT_VERSION`, `connection_id`,
//!    and monotonic per-connection `sequence` numbers into Associated Data.
//! 2. **Zero-Idle-CPU Background Worker Loops:** Four daemon threads plus on-demand breach jobs
//!    coordinate around condition variables without busy-polling:
//!    - `coyoted-ipc`: Accepts local clients and dispatches connection handlers (`serve_connection`).
//!    - `coyoted-idle-probe`: Samples OS user-idle time and screen-lock state outside the `Session`
//!      mutex so IPC requests never stall on platform idle queries.
//!    - `coyoted-autolock`: Enforces inactivity, maximum-lifetime, and screen-lock session locks,
//!      persists overdue Master Password re-verification flags, and self-locks + exits cleanly if
//!      unseated by a newer daemon's `coyoted.auth` capability.
//!    - `coyoted-autosync`: Acquires `sync_lock` before `session`, debounces outbound local deltas
//!      (`1.5s` quiet / `5s` max coalesce), watches settled `512 KiB` peer objects via
//!      `ObservedPeers`, runs 4-step write-first compaction and decoy chaff churn above randomized
//!      delta thresholds, retries acknowledged `CYQ1` channel purges, and flushes deferred SQLite
//!      WAL checkpoints using non-activity-touching helpers that never extend idle auto-lock.
//!    - `coyoted-breach-audit`: Runs cancellable HIBP / offline raw-dump checks tied to the active
//!      unlocked profile.
//! 3. **Disjoint Vault Data Folders, Permanent 512-Bit `.key`, Velocity Guard & Distress Stealth:**
//!    `data_dir`, `state_dir`, and `runtime_dir` remain strictly disjoint; private `.vault` caches
//!    reside only under `state_dir/vaults/` while `<data_dir>/<blind_channel_id>/` holds a uniform
//!    `512 KiB` (`Quantum: 8`, `>= 3` decoys) blind pool. Every human and YubiKey slot permanently
//!    requires a 64-byte `.key` Device Key outside `data_dir`. Pre-authentication Emergency Distress
//!    PIN checks destroy local keychain, biometric, and `.key` credentials and unconditionally shred
//!    local SQLite cache unlock headers without touching `<data_dir>`, equalizing Argon2id work on
//!    failed human password attempts, while Velocity Guard and non-soft-capsule `StepUpAuth` protect
//!    unlocked sessions.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, AtomicUsize, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[cfg(windows)]
use std::net::{TcpListener, TcpStream};
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};

use crate::sync_transport::{
    BlindSyncPool, ObservedPeerState, ObservedPeers, PoolMaintenance, is_invalid_peer_bundle_error,
};
use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use coyote_vault_core::{
    VaultError,
    crypto::{DerivedAeadEnvelope, KdfParams, aead_open_with_subkey, aead_seal_with_subkey},
    envelope::{
        ApiCredentialDetails, CardDetails, CustomField, CustomFieldKind, IdentityDetails,
        ItemDetails, ItemType, RecordKind, SshKeyDetails, VaultRecord, card_last4,
    },
    files::{
        FileMetadataPatch, MAX_FILE_BYTES, NewFileInput, validate_filename, validate_mime_type,
    },
    hardware::{HardwareKeyProvider, YubiKeyConfig, YubiKeyOtpSlot},
    keyfile::{
        MAX_KEYFILE_BYTES, derive_keyfile_slices_factor, derive_keyfiles_factor,
        generate_keyfile_bytes,
    },
    memory::LockedKey,
    pqc::RecipientKeyBundle,
    recovery_qr::{inspect_recovery_qr, open_recovery_qr, seal_recovery_seed},
    sharing::FolderInviteEnvelope,
    storage::{
        FORMAT_VERSION, KeySlotSummary, NewSlotEnrollment, OwnedSlotEnrollment, UnlockFactors,
        Vault, validate_folder_name, validate_slot_label,
    },
    sync::{
        BootstrapKdfProfile, CloudSyncFrame, CloudSyncMergeReport, HlcTimestamp,
        MAX_APPLIED_OP_IDS, SYNC_CHURN_CHAFF_COUNT, SyncMergeReport, derive_sync_root_key,
        new_chaff_object_with_bytes, open_cas_blob,
    },
};
use coyote_vault_integrations::ProviderRegistry;
use secrecy::SecretString;
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    biometrics::{
        BiometricProvider, SystemBiometricProvider, biometric_file, create_private_directory,
        enroll_biometric_presence_prompt, enrolled_biometric_slot_ids,
        unlock_with_biometric_slot_for_session, validate_biometric_device_label,
        zero_wipe_and_remove_file,
    },
    distress::{self, DistressRuntime},
    hardware::{HardwareProviderFactory, SystemHardwareProviderFactory},
    integrations::{
        BreachAuditCoordinator, PreparedBreachJob, build_updated_settings_and_prefs,
        collect_forbidden_raw_dump_roots, execute_create_custom_alias, execute_create_random_alias,
        execute_fetch_alias_options, load_host_preferences, map_integration_error,
        prepare_breach_items, run_breach_job_checks, save_host_preferences,
    },
    keychain::{
        KeychainProvider, SimulatedKeychainProvider, SystemKeychainProvider, keychain_directory,
        load_slot_locked_key,
    },
    profiles::{
        VaultProfileEntry, VaultProfileRegistry, default_profile_cache_path,
        default_profile_key_path, derive_default_display_name, keys_directory, path_overlaps_root,
        paths_equal, profiles_file_path, reject_key_path_inside_data_dirs,
        resolve_connect_data_dir, resolve_with_existing_ancestor, validate_data_dir_isolation,
        validate_profile_display_name, vaults_directory,
    },
    protocol::{
        ApiCredentialDetailsView, AuthBootstrapFile, CardDetailsView, CustomFieldView,
        DaemonErrorKind, DaemonRequest, DaemonResponse, ExportFormat, FactorCredentials,
        FileSummaryView, IdentityDetailsView, ItemDetailsInput, ItemDetailsView, ItemSummaryView,
        ItemView, KeySlotView, MAX_ACTIVITY_WATCH_TIMEOUT_MS, PasswordHistoryEntryView,
        RecoveryQrExportView, RecoveryQrInspectionView, SecretAccessKind, SensitiveString,
        SessionState, SharedFolderView, SshKeyDetailsView, StepUpAuth, SyncReportView,
        VaultInspectionView, VaultProfileView,
    },
    session::{
        AntiHarvestPolicy, DEFAULT_SCREEN_LOCK_PROBE_GRACE, IdleProbeCache, MonitoredAccessError,
        Session, VaultActivityNotifier,
    },
};

/// Maximum serialized AEAD response frame size (`128 MiB`) accepted over local IPC.
pub const MAX_IPC_FRAME_BYTES: usize = 128 * 1024 * 1024;
/// Maximum serialized AEAD request frame size (`4 MiB`) accepted by `coyoted` before allocation.
pub const MAX_REQUEST_FRAME_BYTES: usize = 4 * 1024 * 1024;
/// Maximum number of simultaneous local IPC client connections served concurrently by `coyoted`.
pub const MAX_CONCURRENT_IPC_CLIENTS: usize = 32;
/// Pre-authentication deadline (`1,000 ms`) within which a newly accepted IPC socket must deliver
/// its AEAD-authenticated `sequence = 0` request frame.
const PRE_AUTH_FIRST_FRAME_TIMEOUT: Duration = Duration::from_millis(1000);
/// Idle keep-alive timeout (`5s`) enforced when at least half (`16`) of `MAX_CONCURRENT_IPC_CLIENTS`
/// connection slots are occupied.
const CONGESTED_IDLE_FRAME_TIMEOUT: Duration = Duration::from_secs(5);
/// Normal idle keep-alive timeout (`60s`) when fewer than `16` concurrent IPC clients are active.
const NORMAL_IDLE_FRAME_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_INPUT_FILE_BYTES: u64 = 128 * 1024 * 1024;
const MAX_MASTER_PASSWORD_BYTES: usize = 1024 * 1024;
const REQUEST_SUBKEY: &[u8] = b"coyote:v1:cnsa2:daemon-ipc-req-subkey";
const RESPONSE_SUBKEY: &[u8] = b"coyote:v1:cnsa2:daemon-ipc-resp-subkey";
const REQUEST_AAD: &[u8] = b"coyote:v1:cnsa2:daemon-ipc-aad:req:";
const RESPONSE_AAD: &[u8] = b"coyote:v1:cnsa2:daemon-ipc-aad:resp:";
const FIDO2_RP_ID: &str = "coyote.local";
/// Optional enrolled YubiKey configuration paired with its hardware provider instance.
type HardwareEnrollment = Option<(YubiKeyConfig, Arc<dyn HardwareKeyProvider>)>;

/// Runtime configuration, directory roots, timeout policies, KDF parameters, helper binary
/// overrides, and integration providers used to launch a `DaemonServer`.
pub struct ServerConfig {
    /// Private `0700` directory holding `coyoted.auth` and the Unix IPC socket.
    pub runtime_dir: PathBuf,
    /// Private `0700` state directory holding `profiles.json`, `vaults/`, `keys/`, `biometrics/`, and `distress/`.
    pub state_dir: PathBuf,
    /// Inactivity duration after which an unlocked session automatically locks.
    pub idle_timeout: Duration,
    /// Maximum unlocked wall-clock duration before forcing re-authentication.
    pub max_lifetime: Duration,
    /// Whether idle/soft locks may retain an in-memory `SoftCapsule` when biometrics are enrolled.
    pub allow_soft_biometric: bool,
    /// Whether locking the OS desktop console automatically locks the daemon session (`true` by default).
    pub lock_on_screen_lock: bool,
    /// Sliding-window Velocity Guard thresholds for rapid secret-target access cold-locking.
    pub anti_harvest_policy: AntiHarvestPolicy,
    /// Default Argon2id cost parameters used when enrolling or rotating local slots and exports.
    pub kdf_params: KdfParams,
    /// Optional explicit path override for the verified relay helper executable.
    pub relay_helper_path: Option<PathBuf>,
    /// Optional explicit path override for the isolated `.1pux` / `.kdbx` archive parser worker.
    pub archive_worker_path: Option<PathBuf>,
    /// Minimum filesystem age before unreferenced CAS sync blobs become eligible for compaction GC.
    pub sync_blob_gc_grace: Duration,
    /// Polling/wakeup cadence for the background `coyoted-autosync` blind-pool worker.
    pub auto_sync_interval: Duration,
    /// Sampling cadence for the background `coyoted-idle-probe` OS idle and screen-lock cache.
    pub idle_probe_interval: Duration,
    /// Check cadence for the background `coyoted-autolock` timeout and unseat monitor.
    pub autolock_check_interval: Duration,
    /// Grace window for tolerating transient screen-lock probe staleness before locking.
    pub screen_lock_probe_grace: Duration,
    /// Composition root supplying breach-check and email-alias integration providers.
    pub provider_registry: ProviderRegistry,
}

impl ServerConfig {
    /// Constructs a `ServerConfig` with production Argon2id costs, default session timeouts,
    /// standard background worker intervals, and open-source integration providers.
    ///
    /// # Arguments
    /// * `runtime_dir` - Private directory path where `coyoted.auth` and the IPC endpoint will live.
    /// * `state_dir` - Private directory path where local `.vault` caches, keys, and profile state live.
    ///
    /// # Returns
    /// `Ok(ServerConfig)` initialized with validated default `KdfParams`, or a `VaultError` if
    /// default KDF parameter generation fails.
    pub fn new(runtime_dir: PathBuf, state_dir: PathBuf) -> Result<Self, VaultError> {
        Ok(Self {
            runtime_dir,
            state_dir,
            idle_timeout: Duration::from_secs(crate::DEFAULT_IDLE_TIMEOUT_SECS),
            max_lifetime: Duration::from_secs(crate::DEFAULT_MAX_LIFETIME_SECS),
            allow_soft_biometric: true,
            lock_on_screen_lock: true,
            anti_harvest_policy: AntiHarvestPolicy::default(),
            kdf_params: KdfParams::new_default()?,
            relay_helper_path: None,
            archive_worker_path: None,
            sync_blob_gc_grace: Duration::from_secs(86_400),
            auto_sync_interval: Duration::from_secs(3),
            idle_probe_interval: Duration::from_secs(2),
            autolock_check_interval: Duration::from_secs(1),
            screen_lock_probe_grace: DEFAULT_SCREEN_LOCK_PROBE_GRACE,
            provider_registry: ProviderRegistry::open_source_defaults(),
        })
    }

    /// Overrides the Argon2id memory, iteration, and parallelism costs on this `ServerConfig`
    /// after validating them against Coyote's cryptographic floors.
    ///
    /// # Arguments
    /// * `m_cost_kib` - Argon2id memory cost in KiB.
    /// * `t_cost` - Argon2id time/iteration count.
    /// * `p_cost` - Argon2id lane parallelism degree.
    ///
    /// # Returns
    /// `Ok(())` when the custom costs satisfy `KdfParams::with_costs`, or a `VaultError` if any
    /// parameter falls below minimum bounds.
    pub fn set_kdf_costs(
        &mut self,
        m_cost_kib: u32,
        t_cost: u32,
        p_cost: u32,
    ) -> Result<(), VaultError> {
        self.kdf_params = KdfParams::with_costs(m_cost_kib, t_cost, p_cost)?;
        Ok(())
    }
}

/// Per-profile sync mutex built on `(Mutex<bool>, Condvar)` so pure safe Rust supports owned RAII
/// [`SyncLockGuard`] handles, non-blocking `try_lock`, and bounded-deadline pre-switch acquisition
/// without self-referential lifetimes or cross-profile blocking.
#[derive(Default)]
struct ProfileSyncMutex {
    locked: Mutex<bool>,
    cvar: Condvar,
}

/// Tracks total and per-profile active [`SyncLockGuard`] holders so hard-lock, profile-switch, and
/// Emergency Distress transitions drain only the affected profile(s) under a bounded deadline.
#[derive(Default)]
struct SyncInFlightState {
    total_active: usize,
    per_profile_active: BTreeMap<Uuid, usize>,
}

/// Monotonic waiting-timer anchors `(request_id, anchor_instant, anchor_offset, anchor_unix)` keyed by `pass_id`.
type GuardianClaimTimerMap = BTreeMap<Uuid, ([u8; 48], Instant, i64, i64)>;

/// Baseline pre-authentication `(cache_path, identity_commitment, all_slot_dek_stamps)` tuple for a local `.vault` cache.
type SnapshottedCacheStamps = (
    PathBuf,
    [u8; 48],
    Vec<(Uuid, coyote_vault_core::storage::PreAuthSlotDekStamp)>,
);

/// Resident profile IDs, `data_dir` roots, `.key` paths, and baseline cache stamps stashed across
/// an active external Distress lease (`NeutralizeExternalDistress { active: true }`).
#[derive(Default)]
struct DisplacedDistressTargets {
    profile_ids: Vec<Uuid>,
    data_dirs: Vec<PathBuf>,
    keyfile_paths: Vec<PathBuf>,
    baseline_cache_stamps: Vec<SnapshottedCacheStamps>,
}

/// Shared internal daemon state synchronized across IPC client handlers and background workers.
struct ServerInner {
    /// Isolates foreground and background sync/compaction locks per `profile_id`
    /// (`profile_sync_locks[pid]` -> `session`) so a stalled network share on Profile A never
    /// blocks unlocking, writing, or syncing Profile B.
    profile_sync_locks: Mutex<BTreeMap<Uuid, Arc<ProfileSyncMutex>>>,
    /// Tracks active per-profile sync holders so hard-lock and Emergency Distress transitions can
    /// drain local in-flight sync passes under a bounded deadline without hanging on offline mounts.
    sync_in_flight: (Mutex<SyncInFlightState>, Condvar),
    session: Mutex<Session>,
    /// Condition-variable notifier held outside `session` so long-polling `WatchVaultActivity`
    /// callers never block session access or extend inactivity auto-lock.
    activity_notifier: Arc<VaultActivityNotifier>,
    shutdown: AtomicBool,
    shutdown_signal: (Mutex<bool>, Condvar),
    listener_endpoint: String,
    accept_exited: (Mutex<bool>, Condvar),
    active_clients: AtomicUsize,
    state_dir: PathBuf,
    runtime_dir: PathBuf,
    biometric: Arc<dyn BiometricProvider>,
    hardware_factory: Arc<dyn HardwareProviderFactory>,
    keychain: Arc<dyn KeychainProvider>,
    relay_helper_path: Option<PathBuf>,
    archive_worker_path: Option<PathBuf>,
    kdf_params: KdfParams,
    argon2_evaluations: AtomicUsize,
    idle_probe_exited: (Mutex<bool>, Condvar),
    auto_sync_exited: (Mutex<bool>, Condvar),
    unlocked_idle_timeout_secs: AtomicU64,
    last_sampled_idle_secs: AtomicU64,
    sync_blob_gc_grace: Duration,
    watcher_paused: AtomicBool,
    auto_compact_threshold: AtomicU32,
    outbound_dirty: AtomicBool,
    first_dirty_mutation_ms: AtomicU64,
    last_local_mutation_ms: AtomicU64,
    vault_generation: AtomicU64,
    last_synced_unix: AtomicI64,
    last_sync_error: Mutex<Option<String>>,
    /// Non-fatal integrity/availability warning raised during the current sync pass (for example
    /// skipped unverifiable objects). Promoted into `last_sync_error` when the pass completes so
    /// problems are visible instead of silently swallowed.
    sync_warning: Mutex<Option<&'static str>>,
    /// Sliding-window timestamps bounding unlocked `VerifyDistressPin` checks (`5` per `60s`).
    distress_verify_attempts: Mutex<std::collections::VecDeque<Instant>>,
    /// Serializes sub-millisecond `VaultProfileRegistry` (`profiles.json`) read-modify-write saves
    /// outside `Session` (`profile_registry_lock -> session`) so concurrent forced-password lockouts
    /// are never clobbered.
    profile_registry_lock: Mutex<()>,
    /// Serializes sub-millisecond Distress artifact mutations (`<locator_id>.bin` and `distress_pepper`)
    /// against Stage-2 `execute_verified_distress` self-destruct (never held during Argon2id or inside `Session`).
    distress_artifact_lock: Mutex<()>,
    /// Bounded cache (`<= 64` entries) of `DEK`-authenticated `(kdf_salt, dek_salt, dek_nonce)` stamps
    /// recorded immediately after `RotateMasterPassword` so concurrent slot enrollments can distinguish
    /// legitimate password rotations from post-rotation Stage-1 Distress shredding.
    rotated_slot_stamps: Mutex<
        std::collections::VecDeque<(
            PathBuf,
            Uuid,
            coyote_vault_core::storage::PreAuthSlotDekStamp,
        )>,
    >,
    distress_epoch: AtomicU64,
    distress_wipe_epoch: AtomicU64,
    active_distress_count: AtomicUsize,
    started_at: Instant,
    external_distress_until_ms: AtomicU64,
    distress_displaced_targets: Mutex<DisplacedDistressTargets>,
    known_profile_data_dirs: Mutex<BTreeMap<Uuid, PathBuf>>,
    distress_status_cache: Mutex<Option<(Uuid, u64, bool)>>,
    provider_registry: ProviderRegistry,
    breach_coordinator: Arc<BreachAuditCoordinator>,
    /// Same-daemon monotonic waiting-timer anchors `(request_id, started_instant, clock_offset_at_start)`
    /// keyed by `GuardianPass` UUID (`pass_id`) preventing OS wall-clock forward jumps from bypassing
    /// `24h`/`48h`/`72h` emergency recovery waiting periods.
    guardian_claim_timers: Mutex<GuardianClaimTimerMap>,
    /// Serializes `<state_dir>/emergency-recovery/active.bin` reads and atomic replacements outside `Session`.
    emergency_ceremony_lock: Mutex<()>,
    /// Monotonic epoch incremented whenever `active.bin` is started, canceled, expired, or wiped so
    /// an in-flight `CompleteEmergencyRecovery` aborts cleanly without overwriting a newer ceremony.
    emergency_ceremony_epoch: AtomicU64,
    /// Prevents concurrent `CompleteEmergencyRecovery` invocations from minting duplicate `<new_channel>` pools.
    emergency_ceremony_completing: AtomicBool,
    /// Coordinates OS-Keychain-sealed browser extension pairings, 4-word tickets, and HMAC replay caches.
    browser_bridge: crate::browser_bridge::BrowserBridgeCoordinator,
    /// Daemon-owned 30s auto-clearing concealed OS clipboard coordinator for browser extension copies.
    clipboard: Arc<DaemonClipboardCoordinator>,
    /// Deterministic test-only wall-clock and waiting-timer offset in seconds (`0` in production).
    simulated_clock_offset_secs: AtomicI64,
    /// Deterministic test-only OS wall-clock-only jump in seconds (`0` in production; leaves monotonic timers unchanged).
    simulated_wall_clock_jump_secs: AtomicI64,
}

impl ServerInner {
    /// Advances both `distress_wipe_epoch` and `distress_epoch` strictly when Emergency Distress
    /// executes or an on-disk Stage-1/Stage-2 `SlotsManifest` shred triggers a cold-lock.
    ///
    /// # Arguments
    /// * `&self` - Shared daemon state whose Distress wipe and status epochs are incremented.
    ///
    /// # Returns
    /// `()` after atomically advancing both epoch counters.
    fn bump_distress_wipe_epoch(&self) {
        self.distress_wipe_epoch.fetch_add(1, Ordering::SeqCst);
        self.distress_epoch.fetch_add(1, Ordering::SeqCst);
    }

    /// Arms a lock-free `15s` monotonic external-Distress lease (`external_distress_until_ms`) when
    /// a standalone CLI process initiates cross-process Emergency Distress neutralization, self-expiring
    /// automatically if the CLI process is killed before Step-5 release.
    ///
    /// # Arguments
    /// * `&self` - Shared daemon state owning `started_at` and `external_distress_until_ms`.
    /// * `now` - Monotonic timestamp floor from which the `15s` lease is computed.
    ///
    /// # Returns
    /// `()` after storing the non-zero monotonic lease deadline in milliseconds.
    fn arm_external_distress_lease(&self, now: Instant) {
        let deadline_ms = u64::try_from(
            now.saturating_duration_since(self.started_at)
                .saturating_add(Duration::from_secs(15))
                .as_millis(),
        )
        .unwrap_or(u64::MAX)
        .max(1);
        self.external_distress_until_ms
            .store(deadline_ms, Ordering::SeqCst);
    }

    /// Clears any active external-Distress lease (`external_distress_until_ms = 0`) once a
    /// standalone CLI Distress execution finishes Stage-2 finalization.
    ///
    /// # Arguments
    /// * `&self` - Shared daemon state owning `external_distress_until_ms`.
    ///
    /// # Returns
    /// `()` after clearing the external Distress lease deadline.
    fn clear_external_distress_lease(&self) {
        self.external_distress_until_ms.store(0, Ordering::SeqCst);
    }

    /// Reports whether an unexpired cross-process standalone CLI Distress lease is currently active.
    ///
    /// # Arguments
    /// * `&self` - Shared daemon state owning `started_at` and `external_distress_until_ms`.
    ///
    /// # Returns
    /// `true` while `Instant::now()` precedes the stored lease deadline; `false` otherwise.
    fn has_active_external_distress_lease(&self) -> bool {
        let deadline_ms = self.external_distress_until_ms.load(Ordering::SeqCst);
        if deadline_ms == 0 {
            return false;
        }
        let now_ms = u64::try_from(
            Instant::now()
                .saturating_duration_since(self.started_at)
                .as_millis(),
        )
        .unwrap_or(u64::MAX);
        if now_ms < deadline_ms {
            true
        } else {
            let _ = self.external_distress_until_ms.compare_exchange(
                deadline_ms,
                0,
                Ordering::SeqCst,
                Ordering::SeqCst,
            );
            false
        }
    }

    /// Reports whether either an in-process `execute_matched_distress` call or a cross-process
    /// standalone CLI `NeutralizeExternalDistress` lease is actively executing.
    ///
    /// # Arguments
    /// * `&self` - Shared daemon state inspected for active Distress execution.
    ///
    /// # Returns
    /// `true` when `active_distress_count != 0` or an unexpired external Distress lease is active; `false` otherwise.
    fn has_any_active_distress(&self) -> bool {
        self.active_distress_count.load(Ordering::SeqCst) != 0
            || self.has_active_external_distress_lease()
    }

    /// Reports whether background/foreground sync watching is paused for Emergency Distress (either
    /// via the sticky `watcher_paused` flag, an in-process `execute_matched_distress` call, or an
    /// active external CLI Distress lease).
    ///
    /// # Arguments
    /// * `&self` - Shared daemon state inspected for Distress pause posture.
    ///
    /// # Returns
    /// `true` whenever `watcher_paused` is set or `has_any_active_distress()` holds; `false` otherwise.
    fn is_watcher_paused(&self) -> bool {
        self.watcher_paused.load(Ordering::SeqCst) || self.has_any_active_distress()
    }

    /// Records the canonical `data_dir` associated with a resident `profile_id` inside the bounded
    /// `known_profile_data_dirs` map (`<= 256` entries) so Distress cleanup always protects
    /// resident `data_dir` folders even if `profiles.json` on disk becomes unreadable.
    ///
    /// # Arguments
    /// * `&self` - Shared daemon state owning `known_profile_data_dirs`.
    /// * `profile_id` - Resident vault profile UUID.
    /// * `data_dir` - Canonical Vault Data Folder path for `profile_id`.
    ///
    /// # Returns
    /// `()` after inserting or refreshing `(profile_id, data_dir)`.
    fn record_known_profile_data_dir(&self, profile_id: Uuid, data_dir: &Path) {
        if let Ok(mut map) = self.known_profile_data_dirs.lock() {
            if map.len() >= 256
                && !map.contains_key(&profile_id)
                && let Some(first_key) = map.keys().next().copied()
            {
                map.remove(&first_key);
            }
            map.insert(profile_id, data_dir.to_path_buf());
        }
    }

    /// Looks up a previously recorded resident `data_dir` for `profile_id`.
    ///
    /// # Arguments
    /// * `&self` - Shared daemon state owning `known_profile_data_dirs`.
    /// * `profile_id` - Vault profile UUID to look up.
    ///
    /// # Returns
    /// `Some(PathBuf)` when known in memory, or `None`.
    fn lookup_known_profile_data_dir(&self, profile_id: Uuid) -> Option<PathBuf> {
        self.known_profile_data_dirs
            .lock()
            .ok()
            .and_then(|map| map.get(&profile_id).cloned())
    }

    /// Stashes displaced resident `(profile_id, data_dir, keyfile_paths)` and optional baseline
    /// cache stamps into `distress_displaced_targets` under bounded caps.
    ///
    /// # Arguments
    /// * `&self` - Shared daemon state owning `distress_displaced_targets`.
    /// * `pids` - Displaced profile UUIDs to record.
    /// * `data_dirs` - Displaced Vault Data Folder paths to protect during deferred `.key` wipes.
    /// * `keyfile_paths` - Displaced active `.key` file paths to stash.
    /// * `baseline_stamps` - Pre-shred cache stamps captured when arming an external Distress lease.
    ///
    /// # Returns
    /// `()` after merging unique displaced targets into `distress_displaced_targets`.
    fn stash_displaced_targets(
        &self,
        pids: &[Uuid],
        data_dirs: &[PathBuf],
        keyfile_paths: &[PathBuf],
        baseline_stamps: &[SnapshottedCacheStamps],
    ) {
        if let Ok(mut guard) = self.distress_displaced_targets.lock() {
            for pid in pids {
                if guard.profile_ids.len() >= 64 {
                    break;
                }
                if !guard.profile_ids.contains(pid) {
                    guard.profile_ids.push(*pid);
                }
            }
            for dir in data_dirs {
                if guard.data_dirs.len() >= 64 {
                    break;
                }
                if !guard
                    .data_dirs
                    .iter()
                    .any(|existing| paths_equal(existing, dir))
                {
                    guard.data_dirs.push(dir.clone());
                }
            }
            for path in keyfile_paths {
                if guard.keyfile_paths.len() >= 256 {
                    break;
                }
                if !guard.keyfile_paths.contains(path) {
                    guard.keyfile_paths.push(path.clone());
                }
            }
            for stamp in baseline_stamps {
                if guard.baseline_cache_stamps.len() >= 256 {
                    break;
                }
                if !guard
                    .baseline_cache_stamps
                    .iter()
                    .any(|(existing_path, _, _)| paths_equal(existing_path, &stamp.0))
                {
                    guard.baseline_cache_stamps.push(stamp.clone());
                }
            }
        }
    }

    /// Stashes a displaced resident `(profile_id, keyfile_paths)` pair (along with any known
    /// `data_dir` for `profile_id`) into the bounded leaf `distress_displaced_targets` queue
    /// strictly when an Emergency Distress execution is actively in flight (`has_any_active_distress()`).
    ///
    /// # Arguments
    /// * `&self` - Shared daemon state owning `distress_displaced_targets`.
    /// * `profile_id` - Resident profile UUID about to be overwritten or locked inside `Session`.
    /// * `keyfile_paths` - Active `.key` paths held by that resident session.
    ///
    /// # Returns
    /// `()` after recording displaced targets when Distress is active (no-op on the normal fast path).
    fn stash_displaced_resident_if_distress_active(
        &self,
        profile_id: Uuid,
        keyfile_paths: &[PathBuf],
    ) {
        if !self.has_any_active_distress() {
            return;
        }
        let known_dir = self.lookup_known_profile_data_dir(profile_id);
        let dir_slice: Vec<PathBuf> = known_dir.into_iter().collect();
        if !self.has_any_active_distress() {
            return;
        }
        self.stash_displaced_targets(&[profile_id], &dir_slice, keyfile_paths, &[]);
    }

    /// Drains any displaced profile IDs, `data_dir` paths, and `.key` paths captured during an
    /// active Distress execution into `pids`, `data_dirs`, and `paths`.
    ///
    /// # Arguments
    /// * `&self` - Shared daemon state owning `distress_displaced_targets`.
    /// * `pids` - Destination profile-UUID vector extended with unique displaced profile IDs.
    /// * `data_dirs` - Destination `data_dir` vector extended with unique displaced Vault Data Folders.
    /// * `paths` - Destination keyfile-path vector extended with unique displaced `.key` paths.
    ///
    /// # Returns
    /// `()` after draining `distress_displaced_targets`.
    fn drain_displaced_distress_targets(
        &self,
        pids: &mut Vec<Uuid>,
        data_dirs: &mut Vec<PathBuf>,
        paths: &mut Vec<PathBuf>,
    ) {
        if let Ok(mut guard) = self.distress_displaced_targets.lock() {
            for pid in guard.profile_ids.drain(..) {
                if !pids.contains(&pid) {
                    pids.push(pid);
                }
            }
            for dir in guard.data_dirs.drain(..) {
                if !data_dirs.iter().any(|existing| paths_equal(existing, &dir)) {
                    data_dirs.push(dir);
                }
            }
            for path in guard.keyfile_paths.drain(..) {
                if !paths.contains(&path) {
                    paths.push(path);
                }
            }
            guard.baseline_cache_stamps.clear();
        }
    }

    /// Marks the daemon as shutting down, wakes all condition-variable waiters (`shutdown_signal`
    /// and `WatchVaultActivity` long-pollers), cancels any in-flight breach audit job, and performs
    /// a best-effort local self-connect to unblock `coyoted-ipc`'s blocking `accept()`.
    ///
    /// # Arguments
    /// * `&self` - Shared daemon state receiving the shutdown signal.
    ///
    /// # Returns
    /// `()` after broadcasting shutdown to all background loops, active watchers, and the IPC listener.
    fn signal_shutdown(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Ok(mut stopped) = self.shutdown_signal.0.lock() {
            *stopped = true;
            self.shutdown_signal.1.notify_all();
        }
        if let Ok(locks) = self.profile_sync_locks.lock() {
            for lock in locks.values() {
                lock.cvar.notify_all();
            }
        }
        self.activity_notifier.on_shutdown();
        self.breach_coordinator.request_cancel();
        self.wake_accept_listener();
    }

    /// Looks up or allocates the per-profile [`ProfileSyncMutex`] for `profile_id`, pruning any
    /// idle unreferenced entries when the map exceeds `256` profiles.
    ///
    /// # Arguments
    /// * `&self` - Shared daemon state owning `profile_sync_locks`.
    /// * `profile_id` - Target vault profile UUID.
    ///
    /// # Returns
    /// Cloned `Arc<ProfileSyncMutex>` serializing sync operations for `profile_id`.
    fn profile_sync_mutex(&self, profile_id: Uuid) -> Arc<ProfileSyncMutex> {
        let mut map = self
            .profile_sync_locks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(existing) = map.get(&profile_id) {
            return Arc::clone(existing);
        }
        if map.len() >= 256 {
            map.retain(|_, arc| Arc::strong_count(arc) > 1);
        }
        Arc::clone(
            map.entry(profile_id)
                .or_insert_with(|| Arc::new(ProfileSyncMutex::default())),
        )
    }

    /// Performs a best-effort local connection to `listener_endpoint` to unblock a pending
    /// blocking `Listener::accept()` call during daemon teardown.
    ///
    /// # Arguments
    /// * `&self` - Shared daemon state holding the bound IPC endpoint string.
    ///
    /// # Returns
    /// `()` after attempting the transient local wakeup connection.
    fn wake_accept_listener(&self) {
        wake_blocking_listener(&self.listener_endpoint);
    }

    /// Waits up to `max_wait` for any active [`SyncLockGuard`] holders on `profile_ids` (or all
    /// profiles when `profile_ids` is empty) to finish, returning promptly once matching in-flight
    /// sync passes reach `0` or `max_wait` elapses so offline SMB/NFS `<data_dir>` mounts never
    /// stall coerced Distress or hard-lock replies.
    ///
    /// # Arguments
    /// * `&self` - Shared daemon state owning `sync_in_flight`.
    /// * `profile_ids` - Target profile UUIDs to drain (empty slice drains `total_active`).
    /// * `max_wait` - Maximum wall-clock wait duration before returning without blocking further.
    ///
    /// # Returns
    /// `()` once matching in-flight sync passes have exited or `max_wait` has elapsed.
    fn wait_for_inflight_sync_bounded(&self, profile_ids: &[Uuid], max_wait: Duration) {
        let deadline = Instant::now() + max_wait;
        let (count_lock, cvar) = &self.sync_in_flight;
        let mut state = count_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let has_matching = |st: &SyncInFlightState| -> bool {
            if profile_ids.is_empty() {
                st.total_active > 0
            } else {
                profile_ids
                    .iter()
                    .any(|pid| st.per_profile_active.get(pid).copied().unwrap_or(0) > 0)
            }
        };
        while has_matching(&state) {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            let (next_guard, wait_res) = cvar
                .wait_timeout(state, remaining)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state = next_guard;
            if wait_res.timed_out() {
                break;
            }
        }
    }

    /// Atomically increments `vault_generation` and wakes any `WatchVaultActivity` long-pollers
    /// subscribed to `since_vault_generation`.
    ///
    /// # Arguments
    /// * `&self` - Shared daemon state owning `vault_generation` and `activity_notifier`.
    ///
    /// # Returns
    /// Newly assigned `u64` `vault_generation` value.
    fn bump_vault_generation(&self) -> u64 {
        let next = self
            .vault_generation
            .fetch_add(1, Ordering::SeqCst)
            .saturating_add(1);
        self.activity_notifier.notify_mutation(next);
        next
    }

    /// Blocks the calling background worker thread on `shutdown_signal` for up to `timeout`,
    /// waking immediately if a shutdown is requested.
    ///
    /// # Arguments
    /// * `timeout` - Maximum duration to sleep while waiting for a shutdown notification.
    ///
    /// # Returns
    /// `true` if `coyoted` is shutting down (or the mutex poisoned), or `false` if `timeout`
    /// elapsed normally without a shutdown signal.
    fn wait_shutdown_timeout(&self, timeout: Duration) -> bool {
        if self.shutdown.load(Ordering::SeqCst) {
            return true;
        }
        let Ok(guard) = self.shutdown_signal.0.lock() else {
            return true;
        };
        if *guard || self.shutdown.load(Ordering::SeqCst) {
            return true;
        }
        let Ok((after, _)) = self.shutdown_signal.1.wait_timeout(guard, timeout) else {
            return true;
        };
        *after || self.shutdown.load(Ordering::SeqCst)
    }
}

/// Running `coyoted` AEAD IPC server owning the listener, page-locked `ipc_key`, and background
/// accept, auto-lock, idle-probe, and blind-pool auto-sync worker threads.
pub struct DaemonServer {
    inner: Arc<ServerInner>,
    runtime_dir: PathBuf,
    ipc_key: Arc<LockedKey>,
    cleaned_up: AtomicBool,
    accept_thread: Option<JoinHandle<()>>,
    timer_thread: Option<JoinHandle<()>>,
    idle_probe_thread: Option<JoinHandle<()>>,
    auto_sync_thread: Option<JoinHandle<()>>,
}

impl DaemonServer {
    /// Starts a `DaemonServer` with a custom `BiometricProvider`, a `SimulatedKeychainProvider`,
    /// the real `SystemHardwareProviderFactory`, and a `SimulatedIdleProvider`.
    ///
    /// # Arguments
    /// * `config` - Validated `ServerConfig` specifying directories, timeouts, and KDF parameters.
    /// * `biometric` - Platform or simulated `BiometricProvider` implementation.
    ///
    /// # Returns
    /// `Ok(DaemonServer)` with `coyoted.auth` published and worker threads running, or a
    /// `VaultError` if directory permissions, stale-endpoint checks, binding, or thread spawn fail.
    pub fn start(
        config: ServerConfig,
        biometric: Arc<dyn BiometricProvider>,
    ) -> Result<Self, VaultError> {
        Self::start_with_all_providers(
            config,
            biometric,
            Arc::new(SimulatedKeychainProvider::new()),
            Arc::new(SystemHardwareProviderFactory),
        )
    }

    /// Starts a `DaemonServer` with explicit biometric and hardware-key providers paired with
    /// simulated keychain and idle providers.
    ///
    /// # Arguments
    /// * `config` - Validated `ServerConfig` for the daemon instance.
    /// * `biometric` - `BiometricProvider` used for split-secret enrollment, unlock, and step-up.
    /// * `hardware_factory` - `HardwareProviderFactory` used to talk to YubiKey OTP / FIDO2 tokens.
    ///
    /// # Returns
    /// `Ok(DaemonServer)` once the IPC endpoint and worker loops are live, or a `VaultError` on startup failure.
    pub fn start_with_providers(
        config: ServerConfig,
        biometric: Arc<dyn BiometricProvider>,
        hardware_factory: Arc<dyn HardwareProviderFactory>,
    ) -> Result<Self, VaultError> {
        Self::start_with_all_providers(
            config,
            biometric,
            Arc::new(SimulatedKeychainProvider::new()),
            hardware_factory,
        )
    }

    /// Starts a `DaemonServer` with explicit biometric, keychain, and hardware-key providers and
    /// a `SimulatedIdleProvider`.
    ///
    /// # Arguments
    /// * `config` - Validated `ServerConfig` for the daemon instance.
    /// * `biometric` - `BiometricProvider` implementation.
    /// * `keychain` - `KeychainProvider` implementation for Device Keys, Distress peppers, and relay tokens.
    /// * `hardware_factory` - `HardwareProviderFactory` implementation.
    ///
    /// # Returns
    /// `Ok(DaemonServer)` ready to accept authenticated IPC clients, or a `VaultError` on failure.
    pub fn start_with_all_providers(
        config: ServerConfig,
        biometric: Arc<dyn BiometricProvider>,
        keychain: Arc<dyn KeychainProvider>,
        hardware_factory: Arc<dyn HardwareProviderFactory>,
    ) -> Result<Self, VaultError> {
        Self::start_with_idle_provider(
            config,
            biometric,
            keychain,
            hardware_factory,
            Arc::new(crate::session::SimulatedIdleProvider::new()),
        )
    }

    /// Starts a `DaemonServer` with explicit biometric, keychain, hardware, and OS idle providers:
    /// prepares `0700` `runtime_dir` and `state_dir`, clears stale endpoints, binds the listener,
    /// mints a page-locked 256-bit `ipc_key` in `coyoted.auth`, and spawns `coyoted-idle-probe`,
    /// `coyoted-ipc`, `coyoted-autolock`, and `coyoted-autosync`.
    ///
    /// # Arguments
    /// * `config` - Validated `ServerConfig` controlling paths, timeouts, KDF costs, and sync intervals.
    /// * `biometric` - `BiometricProvider` implementation.
    /// * `keychain` - `KeychainProvider` implementation.
    /// * `hardware_factory` - `HardwareProviderFactory` implementation.
    /// * `idle_provider` - `SystemIdleProvider` sampled asynchronously by `coyoted-idle-probe`.
    ///
    /// # Returns
    /// `Ok(DaemonServer)` with all background worker loops active, or a `VaultError` if another
    /// live `coyoted` already owns `runtime_dir` or resource initialization fails.
    pub fn start_with_idle_provider(
        config: ServerConfig,
        biometric: Arc<dyn BiometricProvider>,
        keychain: Arc<dyn KeychainProvider>,
        hardware_factory: Arc<dyn HardwareProviderFactory>,
        idle_provider: Arc<dyn crate::session::SystemIdleProvider>,
    ) -> Result<Self, VaultError> {
        create_private_directory(&config.runtime_dir)?;
        create_private_directory(&config.state_dir)?;
        prepare_stale_endpoint(&config.runtime_dir)?;
        let listener = Listener::bind(&config.runtime_dir)?;
        let endpoint = listener.endpoint();
        let ipc_key = Arc::new(LockedKey::generate()?);
        let auth = AuthBootstrapFile {
            version: FORMAT_VERSION,
            pid: std::process::id(),
            endpoint: endpoint.clone(),
            ipc_key_base64: STANDARD_NO_PAD.encode(ipc_key.expose()),
        };
        write_new_private_file(
            &auth_file_path(&config.runtime_dir),
            Zeroizing::new(serde_json::to_vec(&auth).map_err(|_| VaultError::Serialization)?)
                .as_slice(),
        )?;
        let runtime_dir = config.runtime_dir.clone();
        let idle_timeout = config.idle_timeout;
        let idle_probe_interval = config.idle_probe_interval;
        let autolock_check_interval = config.autolock_check_interval;
        let auto_sync_interval = config.auto_sync_interval;
        let (inner, idle_probe_cache) = build_server_inner(
            config,
            endpoint,
            biometric,
            keychain,
            hardware_factory,
            &idle_provider,
        )?;
        let probe_inner = Arc::clone(&inner);
        let probe_cache = Arc::clone(&idle_probe_cache);
        let probe_interval = if !idle_timeout.is_zero() {
            idle_probe_interval.min(idle_timeout / 4)
        } else {
            idle_probe_interval
        }
        .max(Duration::from_millis(10));
        let idle_probe_thread = thread::Builder::new()
            .name("coyoted-idle-probe".into())
            .spawn(move || {
                let mut unlocked_tick = 0u64;
                while !probe_inner.shutdown.load(Ordering::SeqCst) {
                    if !probe_inner.activity_notifier.is_unlocked() {
                        unlocked_tick = 0;
                        probe_inner
                            .last_sampled_idle_secs
                            .store(0, Ordering::SeqCst);
                        if probe_inner
                            .activity_notifier
                            .wait_until_unlocked_or_shutdown(Duration::from_secs(3600))
                        {
                            break;
                        }
                        continue;
                    }
                    let timeout_secs = probe_inner
                        .unlocked_idle_timeout_secs
                        .load(Ordering::SeqCst);
                    let prev_idle_secs = probe_inner.last_sampled_idle_secs.load(Ordering::SeqCst);
                    let should_sample_idle = probe_interval < Duration::from_secs(1)
                        || (timeout_secs > 0
                            && (unlocked_tick.is_multiple_of(3)
                                || timeout_secs.saturating_sub(prev_idle_secs) <= 15));
                    let idle = if should_sample_idle {
                        let sample = idle_provider.system_idle_duration();
                        if let Some(dur) = sample {
                            probe_inner
                                .last_sampled_idle_secs
                                .store(dur.as_secs(), Ordering::SeqCst);
                        }
                        sample
                    } else {
                        None
                    };
                    let screen = idle_provider.screen_lock_state();
                    unlocked_tick = unlocked_tick.wrapping_add(1);
                    if !probe_inner.shutdown.load(Ordering::SeqCst)
                        && probe_inner.activity_notifier.is_unlocked()
                    {
                        probe_cache.record_sample(Instant::now(), idle, screen);
                    }
                    if probe_inner.wait_shutdown_timeout(probe_interval) {
                        break;
                    }
                }
                if let Ok(mut done) = probe_inner.idle_probe_exited.0.lock() {
                    *done = true;
                    probe_inner.idle_probe_exited.1.notify_all();
                }
            })
            .map_err(VaultError::Io)?;
        let accept_inner = Arc::clone(&inner);
        let accept_key = Arc::clone(&ipc_key);
        let accept_thread = thread::Builder::new()
            .name("coyoted-ipc".into())
            .spawn(move || accept_loop(listener, accept_inner, accept_key))
            .map_err(VaultError::Io)?;
        let timer_inner = Arc::clone(&inner);
        let timer_key = Arc::clone(&ipc_key);
        let autolock_interval = autolock_check_interval.max(Duration::from_millis(20));
        let timer_thread = thread::Builder::new()
            .name("coyoted-autolock".into())
            .spawn(move || {
                loop {
                    if !timer_inner.activity_notifier.is_unlocked()
                        && autolock_interval >= Duration::from_secs(1)
                    {
                        if timer_inner
                            .activity_notifier
                            .wait_until_unlocked_or_shutdown(Duration::from_secs(10))
                        {
                            break;
                        }
                    } else if timer_inner.wait_shutdown_timeout(autolock_interval) {
                        break;
                    }
                    if timer_inner.shutdown.load(Ordering::SeqCst) {
                        break;
                    }
                    if is_unseated_by_newer_daemon(&timer_inner.runtime_dir, &timer_key) {
                        if let Ok(mut session) = timer_inner.session.lock() {
                            session.lock(true, Instant::now());
                        }
                        timer_inner.signal_shutdown();
                        return;
                    }
                    let pending_forced = if let Ok(mut session) = timer_inner.session.lock() {
                        session.enforce_timeouts(Instant::now());
                        session.take_pending_forced_password_profiles()
                    } else {
                        Vec::new()
                    };
                    if !pending_forced.is_empty() {
                        persist_forced_password_profiles(&timer_inner, &pending_forced);
                    }
                }
            })
            .map_err(VaultError::Io)?;
        let auto_sync_inner = Arc::clone(&inner);
        let auto_sync_interval = auto_sync_interval.max(Duration::from_millis(50));
        let auto_sync_thread = thread::Builder::new()
            .name("coyoted-autosync".into())
            .spawn(move || auto_sync_loop(auto_sync_inner, auto_sync_interval))
            .map_err(VaultError::Io)?;
        Ok(Self {
            inner,
            runtime_dir,
            ipc_key,
            cleaned_up: AtomicBool::new(false),
            accept_thread: Some(accept_thread),
            timer_thread: Some(timer_thread),
            idle_probe_thread: Some(idle_probe_thread),
            auto_sync_thread: Some(auto_sync_thread),
        })
    }

    /// Starts a production `DaemonServer` wired to the host operating system's biometric,
    /// keychain/DPAPI/Secret Service, YubiKey hardware, and idle/screen-lock providers.
    ///
    /// # Arguments
    /// * `config` - Validated `ServerConfig` for the production daemon.
    /// * `state_dir` - Private state directory shared with `SystemBiometricProvider` and `SystemKeychainProvider`.
    ///
    /// # Returns
    /// `Ok(DaemonServer)` running with native OS providers, or a `VaultError` if startup fails.
    pub fn start_system(config: ServerConfig, state_dir: PathBuf) -> Result<Self, VaultError> {
        Self::start_with_idle_provider(
            config,
            Arc::new(SystemBiometricProvider::new(state_dir.clone())),
            Arc::new(SystemKeychainProvider::new(state_dir)),
            Arc::new(SystemHardwareProviderFactory),
            Arc::new(crate::session::OsSystemIdleProvider::new()),
        )
    }

    /// Reports whether this `DaemonServer` has received a shutdown signal.
    ///
    /// # Arguments
    /// * `&self` - Running or stopped `DaemonServer` handle.
    ///
    /// # Returns
    /// `true` once shutdown has been signaled, or `false` while still serving requests.
    pub fn is_shutdown(&self) -> bool {
        self.inner.shutdown.load(Ordering::SeqCst)
    }

    /// Returns the cumulative count of Argon2id KDF evaluations executed across all IPC requests
    /// processed by this daemon instance.
    ///
    /// # Arguments
    /// * `&self` - `DaemonServer` handle to inspect.
    ///
    /// # Returns
    /// Total number of Argon2id derivations recorded so far as a `usize`.
    pub fn argon2_evaluations(&self) -> usize {
        self.inner.argon2_evaluations.load(Ordering::SeqCst)
    }

    /// Blocks the caller on an internal condition variable (`0%` idle CPU) until `coyoted`
    /// receives a shutdown signal via IPC `Shutdown`, OS signal handler, or unseating detection.
    ///
    /// # Arguments
    /// * `&self` - `DaemonServer` handle to wait on.
    ///
    /// # Returns
    /// `()` once the shutdown flag transitions to `true` (or immediately if already shut down).
    pub fn wait_for_shutdown(&self) {
        if self.is_shutdown() {
            return;
        }
        let Ok(mut guard) = self.inner.shutdown_signal.0.lock() else {
            return;
        };
        while !*guard && !self.inner.shutdown.load(Ordering::SeqCst) {
            let Ok(next) = self.inner.shutdown_signal.1.wait(guard) else {
                return;
            };
            guard = next;
        }
    }

    /// Asynchronously signals all daemon worker loops and long-polling watchers to begin shutting
    /// down without waiting for worker threads to join.
    ///
    /// # Arguments
    /// * `&self` - `DaemonServer` handle to signal.
    ///
    /// # Returns
    /// `()` after broadcasting the shutdown flag and condition-variable notification.
    pub fn request_shutdown(&self) {
        self.inner.signal_shutdown();
    }

    /// Sets a deterministic wall-clock and waiting-timer offset (in seconds) for integration tests
    /// exercising `24h`/`48h`/`72h` Trusted Contact waiting timers and backward clock-skew guards.
    ///
    /// # Arguments
    /// * `&self` - `DaemonServer` handle whose simulated clock offset is updated.
    /// * `offset_secs` - Positive or negative offset in seconds added to `current_unix_seconds()`.
    ///
    /// # Returns
    /// `()` after storing `offset_secs` atomically.
    pub fn set_simulated_clock_offset_for_testing(&self, offset_secs: i64) {
        self.inner
            .simulated_clock_offset_secs
            .store(offset_secs, Ordering::SeqCst);
    }

    /// Sets a deterministic wall-clock-only jump (in seconds) without advancing monotonic
    /// waiting-timer progress so integration tests can verify monotonic timer resistance against
    /// post-restart OS system-clock jumps.
    ///
    /// # Arguments
    /// * `&self` - `DaemonServer` handle whose simulated wall-clock jump is updated.
    /// * `wall_jump_secs` - Positive or negative wall-clock-only offset in seconds.
    ///
    /// # Returns
    /// `()` after storing `wall_jump_secs` atomically.
    #[doc(hidden)]
    pub fn set_simulated_wall_clock_jump_for_testing(&self, wall_jump_secs: i64) {
        self.inner
            .simulated_wall_clock_jump_secs
            .store(wall_jump_secs, Ordering::SeqCst);
    }

    /// Snapshots all registered profile cache stamps via [`snapshot_registry_cache_stamps`],
    /// executes `mutate`, and evaluates [`any_snapshotted_cache_shredded`] for integration tests.
    ///
    /// # Arguments
    /// * `&self` - `DaemonServer` handle owning `state_dir`.
    /// * `mutate` - Closure executing a slot mutation or simulated cache shred between snapshot and check.
    ///
    /// # Returns
    /// `true` if [`any_snapshotted_cache_shredded`] detected a Stage-1/Stage-2 shred; `false` otherwise.
    #[doc(hidden)]
    pub fn check_snapshotted_cache_shred_across_for_testing(&self, mutate: impl FnOnce()) -> bool {
        let stamps = snapshot_registry_cache_stamps(&self.inner.state_dir);
        mutate();
        any_snapshotted_cache_shredded(&self.inner, &stamps, None)
    }

    /// Toggles `watcher_paused` in integration tests to verify non-destructive status handling
    /// during transient pause windows without triggering Distress artifact destruction.
    ///
    /// # Arguments
    /// * `&self` - `DaemonServer` handle.
    /// * `paused` - Whether background watcher state should report paused.
    ///
    /// # Returns
    /// `()` after storing `paused` atomically.
    pub fn set_watcher_paused_for_testing(&self, paused: bool) {
        self.inner.watcher_paused.store(paused, Ordering::SeqCst);
    }

    /// Installs an in-memory simulated clipboard sink on this daemon instance so integration tests
    /// can verify concealed browser secret copies and lock/timeout scrubbing without touching the
    /// host workstation's system pasteboard.
    ///
    /// # Arguments
    /// * `&self` - `DaemonServer` handle whose concealed clipboard coordinator receives the sink.
    ///
    /// # Returns
    /// Shared `Arc<Mutex<Option<SensitiveString>>>` capturing the current active clipboard value.
    pub fn install_simulated_clipboard_for_testing(&self) -> Arc<Mutex<Option<SensitiveString>>> {
        self.inner.clipboard.install_test_sink()
    }

    /// Overrides the daemon's concealed clipboard auto-clear countdown in milliseconds for fast
    /// deterministic integration tests.
    ///
    /// # Arguments
    /// * `&self` - `DaemonServer` handle.
    /// * `delay_ms` - Auto-clear duration in milliseconds (`>= 10`).
    ///
    /// # Returns
    /// `()` after storing `delay_ms` and waking any active clipboard timer thread.
    pub fn set_clipboard_clear_delay_ms_for_testing(&self, delay_ms: u64) {
        self.inner
            .clipboard
            .set_clear_delay_ms_for_testing(delay_ms);
    }

    /// Cold-locks the in-memory `Session` (zeroizing all vault keys and soft capsules), cancels
    /// breach workers, joins background threads, and zero-wipes `coyoted.auth` (plus Unix socket)
    /// if still owned by this server's `ipc_key`.
    ///
    /// # Arguments
    /// * `&mut self` - Mutable `DaemonServer` instance to stop and clean up idempotently.
    ///
    /// # Returns
    /// `()` after cold-locking session memory, joining workers, and removing owned runtime files.
    pub fn stop(&mut self) {
        self.inner.shutdown.store(true, Ordering::SeqCst);
        self.inner.clipboard.shutdown();
        self.inner
            .browser_bridge
            .flush_dirty_cache(&self.inner.state_dir, self.inner.keychain.as_ref());
        let pending_forced = {
            let mut session = self
                .inner
                .session
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            session.lock(true, Instant::now());
            session.take_pending_forced_password_profiles()
        };
        self.inner.signal_shutdown();
        if !pending_forced.is_empty() {
            persist_forced_password_profiles(&self.inner, &pending_forced);
        }
        self.inner
            .wait_for_inflight_sync_bounded(&[], Duration::from_millis(500));
        self.inner.breach_coordinator.stop_and_join();
        if let Some(thread) = self.accept_thread.take() {
            for _ in 0..40 {
                if thread.is_finished() {
                    break;
                }
                self.inner.wake_accept_listener();
                let exited = self
                    .inner
                    .accept_exited
                    .0
                    .lock()
                    .ok()
                    .and_then(|guard| {
                        if *guard {
                            Some(true)
                        } else {
                            self.inner
                                .accept_exited
                                .1
                                .wait_timeout(guard, Duration::from_millis(25))
                                .ok()
                                .map(|(after, _)| *after)
                        }
                    })
                    .unwrap_or(false);
                if exited || thread.is_finished() {
                    break;
                }
            }
            if thread.is_finished() {
                let _ = thread.join();
            }
        }
        if let Some(thread) = self.timer_thread.take() {
            let _ = thread.join();
        }
        if let Some(thread) = self.auto_sync_thread.take() {
            let exited = self
                .inner
                .auto_sync_exited
                .0
                .lock()
                .ok()
                .and_then(|guard| {
                    if *guard {
                        Some(true)
                    } else {
                        self.inner
                            .auto_sync_exited
                            .1
                            .wait_timeout(guard, Duration::from_millis(120))
                            .ok()
                            .map(|(after, _)| *after)
                    }
                })
                .unwrap_or(false);
            if exited || thread.is_finished() {
                let _ = thread.join();
            }
        }
        if let Some(thread) = self.idle_probe_thread.take() {
            let exited = self
                .inner
                .idle_probe_exited
                .0
                .lock()
                .ok()
                .and_then(|guard| {
                    if *guard {
                        Some(true)
                    } else {
                        self.inner
                            .idle_probe_exited
                            .1
                            .wait_timeout(guard, Duration::from_millis(120))
                            .ok()
                            .map(|(after, _)| *after)
                    }
                })
                .unwrap_or(false);
            if exited || thread.is_finished() {
                let _ = thread.join();
            }
        }
        if !self.cleaned_up.swap(true, Ordering::SeqCst) {
            cleanup_endpoint_if_owned(&self.runtime_dir, &self.ipc_key);
        }
    }
}

/// Constructs and wires [`ServerInner`] (including `displaced_resident_hook` and non-blocking
/// `on_lock_hook`) for [`DaemonServer::start_with_idle_provider`] and in-process unit tests.
///
/// # Arguments
/// * `config` - Validated [`ServerConfig`] consumed into [`ServerInner`].
/// * `endpoint` - Bound IPC endpoint descriptor string.
/// * `biometric` - [`BiometricProvider`] implementation.
/// * `keychain` - [`KeychainProvider`] implementation.
/// * `hardware_factory` - [`HardwareProviderFactory`] implementation.
/// * `idle_provider` - Shared [`crate::session::SystemIdleProvider`] notified on session lock.
///
/// # Returns
/// * `Ok((Arc<ServerInner>, Arc<IdleProbeCache>))` ready to process requests, or `Err(VaultError)`.
fn build_server_inner(
    config: ServerConfig,
    endpoint: String,
    biometric: Arc<dyn BiometricProvider>,
    keychain: Arc<dyn KeychainProvider>,
    hardware_factory: Arc<dyn HardwareProviderFactory>,
    idle_provider: &Arc<dyn crate::session::SystemIdleProvider>,
) -> Result<(Arc<ServerInner>, Arc<IdleProbeCache>), VaultError> {
    let auto_compact_threshold = random_auto_compact_threshold()?;
    let activity_notifier = Arc::new(VaultActivityNotifier::new());
    let idle_probe_cache = Arc::new(IdleProbeCache::new());
    let mut session = Session::with_all_providers(
        config.state_dir.clone(),
        Arc::clone(&biometric),
        config.idle_timeout,
        config.max_lifetime,
        config.allow_soft_biometric,
        Arc::clone(&hardware_factory),
        Arc::clone(&keychain),
    );
    session.set_anti_harvest_policy(config.anti_harvest_policy);
    session.set_idle_provider(Arc::clone(idle_provider));
    session.set_idle_probe_cache(
        Arc::clone(&idle_probe_cache),
        config.screen_lock_probe_grace,
    );
    session.set_activity_notifier(Arc::clone(&activity_notifier));
    session.set_lock_on_screen_lock(config.lock_on_screen_lock, Instant::now());
    let inner = Arc::new(ServerInner {
        profile_sync_locks: Mutex::new(BTreeMap::new()),
        sync_in_flight: (Mutex::new(SyncInFlightState::default()), Condvar::new()),
        session: Mutex::new(session),
        activity_notifier,
        shutdown: AtomicBool::new(false),
        shutdown_signal: (Mutex::new(false), Condvar::new()),
        listener_endpoint: endpoint,
        accept_exited: (Mutex::new(false), Condvar::new()),
        active_clients: AtomicUsize::new(0),
        state_dir: config.state_dir,
        runtime_dir: config.runtime_dir,
        biometric,
        hardware_factory,
        keychain,
        relay_helper_path: config.relay_helper_path,
        archive_worker_path: config.archive_worker_path,
        kdf_params: config.kdf_params,
        argon2_evaluations: AtomicUsize::new(0),
        idle_probe_exited: (Mutex::new(false), Condvar::new()),
        auto_sync_exited: (Mutex::new(false), Condvar::new()),
        unlocked_idle_timeout_secs: AtomicU64::new(if config.idle_timeout.is_zero() {
            0
        } else {
            config.idle_timeout.as_secs().max(1)
        }),
        last_sampled_idle_secs: AtomicU64::new(0),
        sync_blob_gc_grace: config.sync_blob_gc_grace,
        watcher_paused: AtomicBool::new(false),
        auto_compact_threshold: AtomicU32::new(auto_compact_threshold),
        outbound_dirty: AtomicBool::new(false),
        first_dirty_mutation_ms: AtomicU64::new(0),
        last_local_mutation_ms: AtomicU64::new(0),
        vault_generation: AtomicU64::new(0),
        last_synced_unix: AtomicI64::new(0),
        last_sync_error: Mutex::new(None),
        sync_warning: Mutex::new(None),
        distress_verify_attempts: Mutex::new(std::collections::VecDeque::new()),
        profile_registry_lock: Mutex::new(()),
        distress_artifact_lock: Mutex::new(()),
        rotated_slot_stamps: Mutex::new(std::collections::VecDeque::new()),
        distress_epoch: AtomicU64::new(1),
        distress_wipe_epoch: AtomicU64::new(1),
        active_distress_count: AtomicUsize::new(0),
        started_at: Instant::now(),
        external_distress_until_ms: AtomicU64::new(0),
        distress_displaced_targets: Mutex::new(DisplacedDistressTargets::default()),
        known_profile_data_dirs: Mutex::new(BTreeMap::new()),
        distress_status_cache: Mutex::new(None),
        provider_registry: config.provider_registry,
        breach_coordinator: Arc::new(BreachAuditCoordinator::new()),
        guardian_claim_timers: Mutex::new(BTreeMap::new()),
        emergency_ceremony_lock: Mutex::new(()),
        emergency_ceremony_epoch: AtomicU64::new(1),
        emergency_ceremony_completing: AtomicBool::new(false),
        browser_bridge: crate::browser_bridge::BrowserBridgeCoordinator::new(),
        clipboard: DaemonClipboardCoordinator::new(),
        simulated_clock_offset_secs: AtomicI64::new(0),
        simulated_wall_clock_jump_secs: AtomicI64::new(0),
    });
    {
        let displaced_inner = Arc::downgrade(&inner);
        if let Ok(mut session_guard) = inner.session.lock() {
            session_guard.set_displaced_resident_hook(Arc::new(move |pid, paths| {
                if let Some(live_inner) = displaced_inner.upgrade() {
                    live_inner.stash_displaced_resident_if_distress_active(pid, paths);
                }
            }));
        }
    }
    let cancel_breach = Arc::clone(&inner.breach_coordinator);
    let lock_idle_provider = Arc::clone(idle_provider);
    let lock_inner = Arc::downgrade(&inner);
    inner.activity_notifier.set_on_lock_hook(Arc::new(move || {
        cancel_breach.request_cancel();
        lock_idle_provider.on_session_locked();
        if let Some(live_inner) = lock_inner.upgrade() {
            live_inner.browser_bridge.clear_pending_ticket();
            live_inner.clipboard.request_scrub_nonblocking();
            live_inner.last_sampled_idle_secs.store(0, Ordering::SeqCst);
            live_inner.outbound_dirty.store(false, Ordering::SeqCst);
            live_inner
                .first_dirty_mutation_ms
                .store(0, Ordering::SeqCst);
            if let Ok(mut slot) = live_inner.last_sync_error.lock() {
                *slot = None;
            }
            if let Ok(mut warning) = live_inner.sync_warning.lock() {
                *warning = None;
            }
        }
    }));
    Ok((inner, idle_probe_cache))
}

impl Drop for DaemonServer {
    /// Ensures `DaemonServer::stop` runs automatically on drop so keys are cold-locked and owned
    /// runtime capability files are wiped.
    ///
    /// # Arguments
    /// * `&mut self` - `DaemonServer` being dropped.
    ///
    /// # Returns
    /// `()` after completing idempotent server shutdown.
    fn drop(&mut self) {
        self.stop();
    }
}

/// Platform-abstracted bidirectional byte stream (`UnixStream` on Unix, loopback `TcpStream` on
/// Windows) supporting configurable read and write deadlines.
trait IoStream: Read + Write + Send {
    /// Configures both read and write socket timeouts on the underlying IPC transport stream.
    ///
    /// # Arguments
    /// * `timeout` - Maximum blocking duration permitted for individual read or write syscalls.
    ///
    /// # Returns
    /// `Ok(())` when both timeouts are applied, or a `VaultError` if the OS socket call fails.
    fn set_timeouts(&self, timeout: Duration) -> Result<(), VaultError>;
}

#[cfg(unix)]
impl IoStream for UnixStream {
    /// Sets both read and write timeouts on a Unix domain stream socket.
    ///
    /// # Arguments
    /// * `timeout` - Read and write timeout `Duration`.
    ///
    /// # Returns
    /// `Ok(())` on success, or a `VaultError::Io` if `UnixStream` timeout configuration fails.
    fn set_timeouts(&self, timeout: Duration) -> Result<(), VaultError> {
        self.set_read_timeout(Some(timeout))?;
        self.set_write_timeout(Some(timeout))?;
        Ok(())
    }
}

#[cfg(windows)]
impl IoStream for TcpStream {
    /// Sets both read and write timeouts on a Windows loopback `TcpStream`.
    ///
    /// # Arguments
    /// * `timeout` - Read and write timeout `Duration`.
    ///
    /// # Returns
    /// `Ok(())` on success, or a `VaultError::Io` if `TcpStream` timeout configuration fails.
    fn set_timeouts(&self, timeout: Duration) -> Result<(), VaultError> {
        self.set_read_timeout(Some(timeout))?;
        self.set_write_timeout(Some(timeout))?;
        Ok(())
    }
}

/// Cross-platform blocking local IPC listener (`UnixListener` on Unix, loopback `TcpListener` on Windows).
enum Listener {
    #[cfg(unix)]
    Unix(UnixListener, String),
    #[cfg(windows)]
    Tcp(TcpListener),
}

impl Listener {
    /// Binds a blocking local IPC listener (`0600` `coyoted.sock` inside verified `0700`
    /// `runtime_dir` on Unix, or `127.0.0.1:0` ephemeral loopback TCP port on Windows).
    ///
    /// # Arguments
    /// * `runtime_dir` - Private runtime directory where the Unix domain socket is created.
    ///
    /// # Returns
    /// `Ok(Listener)` configured in blocking mode, or a `VaultError` if directory permissions
    /// are insecure or socket binding fails.
    fn bind(runtime_dir: &Path) -> Result<Self, VaultError> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_meta = fs::symlink_metadata(runtime_dir)?;
            if dir_meta.file_type().is_symlink()
                || !dir_meta.is_dir()
                || dir_meta.permissions().mode() & 0o077 != 0
            {
                return Err(VaultError::Crypto(
                    "runtime directory must be a private 0700 directory",
                ));
            }
            let sock = socket_path(runtime_dir);
            let listener = UnixListener::bind(&sock)?;
            fs::set_permissions(&sock, fs::Permissions::from_mode(0o600))?;
            listener.set_nonblocking(false)?;
            Ok(Self::Unix(listener, endpoint_string(runtime_dir)))
        }
        #[cfg(windows)]
        {
            let _ = runtime_dir;
            let listener = TcpListener::bind("127.0.0.1:0")?;
            listener.set_nonblocking(false)?;
            Ok(Self::Tcp(listener))
        }
    }

    /// Returns the bound endpoint address string recorded in `coyoted.auth` (socket filesystem
    /// path on Unix or `127.0.0.1:<port>` on Windows).
    ///
    /// # Arguments
    /// * `&self` - Bound `Listener` instance.
    ///
    /// # Returns
    /// A `String` identifying the local IPC endpoint for `DaemonClient` connections.
    fn endpoint(&self) -> String {
        match self {
            #[cfg(unix)]
            Self::Unix(_, endpoint) => endpoint.clone(),
            #[cfg(windows)]
            Self::Tcp(listener) => listener
                .local_addr()
                .map(|address| address.to_string())
                .unwrap_or_default(),
        }
    }

    /// Accepts a pending incoming client stream in blocking mode with a `1,000 ms` initial
    /// pre-authentication handshake timeout, and on Windows enforces loopback peer IP plus
    /// `set_nodelay(true)`.
    ///
    /// # Arguments
    /// * `&self` - Blocking `Listener` awaiting an incoming connection.
    ///
    /// # Returns
    /// `Ok(Box<dyn IoStream>)` for an accepted local peer, `Err(VaultError::AuthenticationFailed)`
    /// for a non-loopback peer, or `Err(VaultError::Io)` on socket failure.
    fn accept(&self) -> Result<Box<dyn IoStream>, VaultError> {
        match self {
            #[cfg(unix)]
            Self::Unix(listener, _) => {
                let (stream, _) = listener.accept()?;
                stream.set_nonblocking(false)?;
                stream.set_timeouts(PRE_AUTH_FIRST_FRAME_TIMEOUT)?;
                Ok(Box::new(stream))
            }
            #[cfg(windows)]
            Self::Tcp(listener) => {
                let (stream, peer) = listener.accept()?;
                if !peer.ip().is_loopback() {
                    return Err(VaultError::AuthenticationFailed);
                }
                stream.set_nonblocking(false)?;
                stream.set_nodelay(true)?;
                stream.set_timeouts(PRE_AUTH_FIRST_FRAME_TIMEOUT)?;
                Ok(Box::new(stream))
            }
        }
    }
}

/// Performs a best-effort local connection to `endpoint` after `ServerInner::shutdown` is set so
/// `coyoted-ipc` unblocks immediately from a blocking `listener.accept()` call.
///
/// # Arguments
/// * `endpoint` - Bound Unix domain socket path or `127.0.0.1:<port>` loopback TCP address.
///
/// # Returns
/// `()` after attempting the transient local wakeup connection.
fn wake_blocking_listener(endpoint: &str) {
    if endpoint.is_empty() {
        return;
    }
    #[cfg(unix)]
    {
        let _ = UnixStream::connect(endpoint);
    }
    #[cfg(windows)]
    {
        if let Ok(addr) = endpoint.parse::<std::net::SocketAddr>() {
            let _ = TcpStream::connect_timeout(&addr, Duration::from_millis(50));
        }
    }
}

/// Blocks on `listener.accept()` until shutdown, enforcing `MAX_CONCURRENT_IPC_CLIENTS` (`32`) and
/// spawning a dedicated `coyoted-client` thread running `serve_connection` for each accepted stream.
///
/// # Arguments
/// * `listener` - Bound blocking local IPC `Listener`.
/// * `inner` - Shared `ServerInner` state and active-client counter.
/// * `ipc_key` - Page-locked 256-bit master IPC key shared with `coyoted.auth`.
///
/// # Returns
/// `()` once `inner.shutdown` becomes `true`.
fn accept_loop(listener: Listener, inner: Arc<ServerInner>, ipc_key: Arc<LockedKey>) {
    while !inner.shutdown.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok(stream) => {
                if inner.shutdown.load(Ordering::SeqCst) {
                    break;
                }
                let reserved = inner.active_clients.fetch_add(1, Ordering::SeqCst);
                if reserved >= MAX_CONCURRENT_IPC_CLIENTS {
                    inner.active_clients.fetch_sub(1, Ordering::SeqCst);
                    drop(stream);
                    thread::sleep(Duration::from_millis(5));
                    continue;
                }
                let connection_inner = Arc::clone(&inner);
                let connection_key = Arc::clone(&ipc_key);
                if thread::Builder::new()
                    .name("coyoted-client".into())
                    .spawn(move || serve_connection(stream, connection_inner, connection_key))
                    .is_err()
                {
                    inner.active_clients.fetch_sub(1, Ordering::SeqCst);
                }
            }
            Err(_) => {
                if inner.shutdown.load(Ordering::SeqCst) {
                    break;
                }
                thread::sleep(Duration::from_millis(50));
            }
        }
    }
    if let Ok(mut done) = inner.accept_exited.0.lock() {
        *done = true;
        inner.accept_exited.1.notify_all();
    }
}

/// RAII guard that decrements `ServerInner::active_clients` when a client connection thread exits.
struct ClientSlotGuard<'a>(&'a AtomicUsize);

impl Drop for ClientSlotGuard<'_> {
    /// Atomically releases one active-client slot when a connection terminates.
    ///
    /// # Arguments
    /// * `&mut self` - `ClientSlotGuard` being dropped at connection exit.
    ///
    /// # Returns
    /// `()` after decrementing the active-client counter.
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Serves a single IPC client stream: writes a fresh 128-bit `connection_id`, reads bounded
/// request envelopes (`<= 4 MiB`), authenticates strictly monotonic `sequence` numbers under
/// derived `AES-256-GCM` subkeys, dispatches `process_request`, and writes sealed responses.
///
/// # Arguments
/// * `stream` - Accepted bidirectional IPC client stream.
/// * `inner` - Shared `ServerInner` state.
/// * `ipc_key` - Page-locked 256-bit IPC root key used for per-frame `HKDF-SHA384` derivation.
///
/// # Returns
/// `()` when the client disconnects cleanly, times out, fails AEAD verification, or requests `Shutdown`.
fn serve_connection(
    mut stream: Box<dyn IoStream>,
    inner: Arc<ServerInner>,
    ipc_key: Arc<LockedKey>,
) {
    let _client_slot = ClientSlotGuard(&inner.active_clients);
    let Ok(connection_id) = random_uuid() else {
        return;
    };
    if stream.write_all(connection_id.as_bytes()).is_err() {
        return;
    }
    let mut expected_sequence = 0u64;
    loop {
        let envelope = if expected_sequence == 0 {
            read_frame_bounded(
                &mut stream,
                MAX_REQUEST_FRAME_BYTES,
                Some(PRE_AUTH_FIRST_FRAME_TIMEOUT),
            )
        } else {
            let idle_timeout = if inner.active_clients.load(Ordering::SeqCst) >= 16 {
                CONGESTED_IDLE_FRAME_TIMEOUT
            } else {
                NORMAL_IDLE_FRAME_TIMEOUT
            };
            read_frame_after_idle(
                &mut stream,
                MAX_REQUEST_FRAME_BYTES,
                idle_timeout,
                Duration::from_secs(5),
            )
        };
        let envelope = match envelope {
            Ok(Some(frame)) => frame,
            Ok(None) | Err(_) => return,
        };
        let Ok(request) = receive_request(&ipc_key, &connection_id, expected_sequence, &envelope)
        else {
            return;
        };
        if stream.set_timeouts(Duration::from_secs(300)).is_err() {
            return;
        }
        let shutdown = matches!(request, DaemonRequest::Shutdown);
        let response = match process_request(&inner, request) {
            Ok(response) => response,
            Err(RequestError::HarvestLocked) => {
                inner.bump_vault_generation();
                DaemonResponse::Error {
                    kind: DaemonErrorKind::HarvestLocked,
                    message:
                        "rapid automated secret access blocked; vault cold-locked for protection"
                            .to_owned(),
                }
            }
            Err(RequestError::StepUpRequired(message)) => DaemonResponse::Error {
                kind: DaemonErrorKind::StepUpRequired,
                message: message.to_owned(),
            },
            Err(RequestError::Vault(error)) => error_response(error),
        };
        if shutdown {
            inner.signal_shutdown();
        }
        if send_response(
            &mut stream,
            &ipc_key,
            &connection_id,
            expected_sequence,
            &response,
        )
        .is_err()
        {
            return;
        }
        let Some(next) = expected_sequence.checked_add(1) else {
            return;
        };
        expected_sequence = next;
        if inner.shutdown.load(Ordering::SeqCst) {
            return;
        }
    }
}

/// Decrypts and authenticates a `DerivedAeadEnvelope` using a single-use `REQUEST_SUBKEY` and
/// Associated Data binding `FORMAT_VERSION`, `connection_id`, and `sequence`, then deserializes
/// the `DaemonRequest` JSON payload.
///
/// # Arguments
/// * `key` - Page-locked 256-bit IPC root key.
/// * `connection_id` - Per-connection 128-bit UUID established during handshake.
/// * `sequence` - Expected zero-based monotonic request sequence number on this connection.
/// * `envelope` - Received AEAD salt, nonce, and ciphertext envelope.
///
/// # Returns
/// `Ok(DaemonRequest)` when AEAD authentication and JSON deserialization succeed, or
/// `Err(VaultError::AuthenticationFailed)` on any tamper, sequence mismatch, or malformed payload.
fn receive_request(
    key: &LockedKey,
    connection_id: &Uuid,
    sequence: u64,
    envelope: &DerivedAeadEnvelope,
) -> Result<DaemonRequest, VaultError> {
    let plaintext = aead_open_with_subkey(
        key.expose(),
        REQUEST_SUBKEY,
        envelope,
        &frame_aad(REQUEST_AAD, connection_id, sequence),
    )?;
    serde_json::from_slice(&plaintext).map_err(|_| VaultError::AuthenticationFailed)
}

/// Serializes `response` into a `Zeroizing<Vec<u8>>` buffer, seals it with a single-use
/// `RESPONSE_SUBKEY` binding `connection_id` and `sequence` in Associated Data, and writes the
/// coalesced length-prefixed frame to `stream`.
///
/// # Arguments
/// * `stream` - Client IPC stream receiving the encrypted response frame.
/// * `key` - Page-locked 256-bit IPC root key.
/// * `connection_id` - Per-connection 128-bit UUID.
/// * `sequence` - Monotonic sequence number matching the corresponding request.
/// * `response` - `DaemonResponse` payload to serialize and encrypt.
///
/// # Returns
/// `Ok(())` once the encrypted frame is written and flushed, or a `VaultError` on serialization,
/// size-cap, crypto, or socket I/O failure.
fn send_response(
    stream: &mut Box<dyn IoStream>,
    key: &LockedKey,
    connection_id: &Uuid,
    sequence: u64,
    response: &DaemonResponse,
) -> Result<(), VaultError> {
    let serialized =
        Zeroizing::new(serde_json::to_vec(response).map_err(|_| VaultError::Serialization)?);
    let envelope = aead_seal_with_subkey(
        key.expose(),
        RESPONSE_SUBKEY,
        &serialized,
        &frame_aad(RESPONSE_AAD, connection_id, sequence),
    )?;
    write_frame(stream, &envelope)
}

/// Error returned by `DaemonClient::request_detailed` and `IpcChannel::read_response_detailed`,
/// distinguishing local transport/crypto errors from structured `DaemonResponse::Error` replies.
#[derive(Debug, thiserror::Error)]
pub enum DaemonClientError {
    /// Local filesystem, capability, transport, or AEAD framing failure.
    #[error(transparent)]
    Vault(#[from] VaultError),
    /// Authenticated error response returned explicitly by `coyoted`.
    #[error("{message}")]
    Remote {
        /// Categorized daemon error code (`Authentication`, `HarvestLocked`, `StepUpRequired`, etc.).
        kind: DaemonErrorKind,
        /// Sanitized non-secret diagnostic message from `coyoted`.
        message: String,
    },
}

impl DaemonClientError {
    /// Extracts the structured `DaemonErrorKind` when this error originated from a remote
    /// `DaemonResponse::Error` reply.
    ///
    /// # Arguments
    /// * `&self` - `DaemonClientError` to inspect.
    ///
    /// # Returns
    /// `Some(DaemonErrorKind)` for `DaemonClientError::Remote`, or `None` for local `Vault` errors.
    pub fn kind(&self) -> Option<DaemonErrorKind> {
        match self {
            Self::Vault(_) => None,
            Self::Remote { kind, .. } => Some(*kind),
        }
    }
}

/// Authenticated local IPC client that loads `coyoted.auth` into a page-locked `LockedKey` and
/// opens sequence-authenticated `IpcChannel` streams to `coyoted`.
pub struct DaemonClient {
    runtime_dir: PathBuf,
    endpoint: String,
    ipc_key: Arc<LockedKey>,
}

impl DaemonClient {
    /// Reads and validates `coyoted.auth` from `runtime_dir`, decoding its 256-bit `ipc_key` into
    /// a zeroizing buffer and pinning it in a page-isolated `LockedKey`.
    ///
    /// # Arguments
    /// * `runtime_dir` - Private runtime directory containing `coyoted.auth` and the IPC endpoint.
    ///
    /// # Returns
    /// `Ok(DaemonClient)` ready to open authenticated IPC channels, or a `VaultError` if
    /// `coyoted.auth` is missing, a symlink, world/group-accessible on Unix, or malformed.
    pub fn connect(runtime_dir: &Path) -> Result<Self, VaultError> {
        let auth = read_auth(runtime_dir)?;
        let decoded = Zeroizing::new(
            STANDARD_NO_PAD
                .decode(auth.ipc_key_base64.as_bytes())
                .map_err(|_| VaultError::AuthenticationFailed)?,
        );
        let mut key = Zeroizing::new(
            <[u8; 32]>::try_from(decoded.as_slice())
                .map_err(|_| VaultError::AuthenticationFailed)?,
        );
        Ok(Self {
            runtime_dir: runtime_dir.to_path_buf(),
            endpoint: auth.endpoint.clone(),
            ipc_key: Arc::new(LockedKey::from_mut_array(&mut key)?),
        })
    }

    /// Creates a `DaemonClient` using the endpoint advertised in `coyoted.auth` paired with an
    /// explicitly supplied `LockedKey` (used in key-mismatch and capability rotation tests).
    ///
    /// # Arguments
    /// * `runtime_dir` - Private runtime directory containing `coyoted.auth`.
    /// * `key` - Explicit 256-bit `LockedKey` to copy into the client instance.
    ///
    /// # Returns
    /// `Ok(DaemonClient)` configured with `key`, or a `VaultError` if `coyoted.auth` cannot be read
    /// or `LockedKey` allocation fails.
    pub fn connect_with_key(runtime_dir: &Path, key: &LockedKey) -> Result<Self, VaultError> {
        let auth = read_auth(runtime_dir)?;
        let mut copied = Zeroizing::new(*key.expose());
        Ok(Self {
            runtime_dir: runtime_dir.to_path_buf(),
            endpoint: auth.endpoint.clone(),
            ipc_key: Arc::new(LockedKey::from_mut_array(&mut copied)?),
        })
    }

    /// Checks in constant time whether this client's endpoint and `ipc_key` still match the
    /// current `coyoted.auth` capability file on disk.
    ///
    /// # Arguments
    /// * `&self` - `DaemonClient` whose cached capability is compared against `runtime_dir`.
    ///
    /// # Returns
    /// `true` if `coyoted.auth` exists, passes validation, and matches both `endpoint` and
    /// `ipc_key`, or `false` if `coyoted` restarted or stopped.
    pub fn has_current_capability(&self) -> bool {
        let Ok(auth) = read_auth(&self.runtime_dir) else {
            return false;
        };
        if auth.endpoint != self.endpoint {
            return false;
        }
        let expected = Zeroizing::new(STANDARD_NO_PAD.encode(self.ipc_key.expose()));
        bool::from(auth.ipc_key_base64.as_bytes().ct_eq(expected.as_bytes()))
    }

    /// Opens a fresh `IpcChannel`, sends a single `DaemonRequest` at sequence `0`, and collapses
    /// any remote `DaemonClientError` into a `VaultError`.
    ///
    /// # Arguments
    /// * `request` - `DaemonRequest` command to send to `coyoted`.
    ///
    /// # Returns
    /// `Ok(DaemonResponse)` for non-error replies, or a mapped `VaultError` on transport, AEAD, or
    /// remote daemon error.
    pub fn request(&self, request: &DaemonRequest) -> Result<DaemonResponse, VaultError> {
        self.request_detailed(request)
            .map_err(client_error_to_vault)
    }

    /// Opens a fresh `IpcChannel`, sends `request` at sequence `0`, and returns the authenticated
    /// `DaemonResponse` while preserving structured `DaemonClientError::Remote` kinds.
    ///
    /// # Arguments
    /// * `request` - `DaemonRequest` command to execute over IPC.
    ///
    /// # Returns
    /// `Ok(DaemonResponse)` on success, or `Err(DaemonClientError)` on local transport/crypto
    /// failure or remote `DaemonResponse::Error`.
    pub fn request_detailed(
        &self,
        request: &DaemonRequest,
    ) -> Result<DaemonResponse, DaemonClientError> {
        let mut channel = self.open_channel()?;
        channel.send_request(0, request)?;
        channel.read_response_detailed(0)
    }

    /// Connects a new `IpcChannel` to `coyoted` using the default `5s` handshake timeout and
    /// `300s` per-operation I/O timeout.
    ///
    /// # Arguments
    /// * `&self` - `DaemonClient` holding the endpoint and `ipc_key`.
    ///
    /// # Returns
    /// `Ok(IpcChannel)` after reading the server's 16-byte `connection_id`, or a `VaultError` if
    /// connection or handshake fails.
    pub fn open_channel(&self) -> Result<IpcChannel, VaultError> {
        self.open_channel_with_timeout(Duration::from_secs(5), Duration::from_secs(300))
    }

    /// Connects a new `IpcChannel` to `coyoted`, reads the 16-byte `connection_id` within
    /// `handshake_timeout`, and configures subsequent socket operations with `io_timeout`.
    ///
    /// # Arguments
    /// * `handshake_timeout` - Deadline for connecting and reading the 16-byte `connection_id`.
    /// * `io_timeout` - Read/write socket timeout applied after the handshake succeeds.
    ///
    /// # Returns
    /// `Ok(IpcChannel)` bound to the server-assigned `connection_id`, or a `VaultError` on timeout,
    /// EOF, or socket failure.
    pub fn open_channel_with_timeout(
        &self,
        handshake_timeout: Duration,
        io_timeout: Duration,
    ) -> Result<IpcChannel, VaultError> {
        let mut stream = connect_endpoint(&self.runtime_dir, &self.endpoint, handshake_timeout)?;
        let mut id = [0u8; 16];
        if !read_exact_with_deadline(
            &mut stream,
            &mut id,
            Some(Instant::now() + handshake_timeout),
            false,
        )? {
            return Err(VaultError::AuthenticationFailed);
        }
        stream.set_timeouts(io_timeout)?;
        let connection_id = Uuid::from_bytes(id);
        Ok(IpcChannel {
            stream,
            connection_id,
            ipc_key: Arc::clone(&self.ipc_key),
        })
    }

    /// Connects to `runtime_dir` and performs a bounded AEAD `DaemonRequest::Ping` round-trip to
    /// verify that `coyoted` is alive and holds the matching `ipc_key`.
    ///
    /// # Arguments
    /// * `runtime_dir` - Runtime directory containing `coyoted.auth` and the IPC endpoint.
    /// * `timeout` - Maximum duration allowed for connection, handshake, and `Pong` reply.
    ///
    /// # Returns
    /// `Ok((DaemonClient, String, u32))` containing the connected client, daemon package version,
    /// and `protocol_revision`, or a `VaultError` if unreachable, timed out, or unauthenticated.
    pub fn probe_liveness(
        runtime_dir: &Path,
        timeout: Duration,
    ) -> Result<(Self, String, u32), VaultError> {
        let client = Self::connect(runtime_dir)?;
        let mut channel = client.open_channel_with_timeout(timeout, timeout)?;
        channel.send_request(0, &DaemonRequest::Ping)?;
        let envelope = read_frame_bounded(&mut channel.stream, MAX_IPC_FRAME_BYTES, Some(timeout))?
            .ok_or(VaultError::AuthenticationFailed)?;
        let plaintext = aead_open_with_subkey(
            channel.ipc_key.expose(),
            RESPONSE_SUBKEY,
            &envelope,
            &frame_aad(RESPONSE_AAD, &channel.connection_id, 0),
        )?;
        let response: DaemonResponse =
            serde_json::from_slice(&plaintext).map_err(|_| VaultError::AuthenticationFailed)?;
        if let DaemonResponse::Pong {
            ref daemon_version,
            protocol_revision,
        } = response
        {
            Ok((client, daemon_version.clone(), protocol_revision))
        } else {
            Err(VaultError::AuthenticationFailed)
        }
    }

    /// Connects to `runtime_dir` and executes a bounded AEAD `DaemonRequest::Status` query to
    /// inspect `coyoted` liveness and current `DaemonStatus` in one round-trip.
    ///
    /// # Arguments
    /// * `runtime_dir` - Runtime directory containing `coyoted.auth` and the IPC endpoint.
    /// * `timeout` - Maximum duration allowed for handshake and status response.
    ///
    /// # Returns
    /// `Ok((DaemonClient, DaemonStatus))` on a valid authenticated `Status` reply, or a
    /// `VaultError` if `coyoted` is offline, timed out, or fails AEAD verification.
    pub fn probe_status(
        runtime_dir: &Path,
        timeout: Duration,
    ) -> Result<(Self, crate::protocol::DaemonStatus), VaultError> {
        let client = Self::connect(runtime_dir)?;
        let mut channel = client.open_channel_with_timeout(timeout, timeout)?;
        channel.send_request(0, &DaemonRequest::Status)?;
        let envelope = read_frame_bounded(&mut channel.stream, MAX_IPC_FRAME_BYTES, Some(timeout))?
            .ok_or(VaultError::AuthenticationFailed)?;
        let plaintext = aead_open_with_subkey(
            channel.ipc_key.expose(),
            RESPONSE_SUBKEY,
            &envelope,
            &frame_aad(RESPONSE_AAD, &channel.connection_id, 0),
        )?;
        let response: DaemonResponse =
            serde_json::from_slice(&plaintext).map_err(|_| VaultError::AuthenticationFailed)?;
        if let DaemonResponse::Status { ref status } = response {
            Ok((client, status.clone()))
        } else {
            Err(VaultError::AuthenticationFailed)
        }
    }
}

/// Established per-connection IPC channel pairing a live `IoStream` with its server-assigned
/// 128-bit `connection_id` and shared 256-bit `LockedKey`.
pub struct IpcChannel {
    stream: Box<dyn IoStream>,
    connection_id: Uuid,
    ipc_key: Arc<LockedKey>,
}

impl IpcChannel {
    /// Serializes `request` and seals it into a `DerivedAeadEnvelope` under a single-use
    /// `REQUEST_SUBKEY` with Associated Data binding `connection_id` and `sequence`.
    ///
    /// # Arguments
    /// * `sequence` - Zero-based monotonic sequence number for this request frame.
    /// * `request` - `DaemonRequest` payload to encrypt.
    ///
    /// # Returns
    /// `Ok(DerivedAeadEnvelope)` ready for transmission, or a `VaultError` on JSON serialization
    /// or CSPRNG/AEAD failure.
    pub fn request_envelope(
        &self,
        sequence: u64,
        request: &DaemonRequest,
    ) -> Result<DerivedAeadEnvelope, VaultError> {
        let serialized =
            Zeroizing::new(serde_json::to_vec(request).map_err(|_| VaultError::Serialization)?);
        aead_seal_with_subkey(
            self.ipc_key.expose(),
            REQUEST_SUBKEY,
            &serialized,
            &frame_aad(REQUEST_AAD, &self.connection_id, sequence),
        )
    }

    /// Encrypts `request` at `sequence` and writes the coalesced length-prefixed AEAD frame to
    /// the underlying IPC stream.
    ///
    /// # Arguments
    /// * `sequence` - Monotonic request sequence number on this channel.
    /// * `request` - `DaemonRequest` to transmit.
    ///
    /// # Returns
    /// `Ok(())` once the frame is written and flushed, or a `VaultError` on framing or I/O failure.
    pub fn send_request(
        &mut self,
        sequence: u64,
        request: &DaemonRequest,
    ) -> Result<(), VaultError> {
        let envelope = self.request_envelope(sequence, request)?;
        self.send_envelope(&envelope)
    }

    /// Reads and authenticates the response frame for `sequence`, converting any structured remote
    /// daemon error into a `VaultError`.
    ///
    /// # Arguments
    /// * `sequence` - Expected sequence number matching the previously sent request.
    ///
    /// # Returns
    /// `Ok(DaemonResponse)` when the reply succeeds, or a `VaultError` on transport, AEAD, or
    /// remote daemon error.
    pub fn read_response(&mut self, sequence: u64) -> Result<DaemonResponse, VaultError> {
        self.read_response_detailed(sequence)
            .map_err(client_error_to_vault)
    }

    /// Reads, decrypts, and authenticates the response frame for `sequence`, returning
    /// `Err(DaemonClientError::Remote { .. })` when `coyoted` replied with `DaemonResponse::Error`.
    ///
    /// # Arguments
    /// * `sequence` - Expected monotonic sequence number bound into response Associated Data.
    ///
    /// # Returns
    /// `Ok(DaemonResponse)` for non-error variants, or `Err(DaemonClientError)` on local framing /
    /// AEAD failure or remote daemon error.
    pub fn read_response_detailed(
        &mut self,
        sequence: u64,
    ) -> Result<DaemonResponse, DaemonClientError> {
        let envelope = self.read_envelope()?;
        let plaintext = aead_open_with_subkey(
            self.ipc_key.expose(),
            RESPONSE_SUBKEY,
            &envelope,
            &frame_aad(RESPONSE_AAD, &self.connection_id, sequence),
        )?;
        let response: DaemonResponse =
            serde_json::from_slice(&plaintext).map_err(|_| VaultError::AuthenticationFailed)?;
        if let DaemonResponse::Error { kind, ref message } = response {
            return Err(DaemonClientError::Remote {
                kind,
                message: message.clone(),
            });
        }
        Ok(response)
    }

    /// Writes a pre-sealed `DerivedAeadEnvelope` as a length-prefixed frame to the channel stream.
    ///
    /// # Arguments
    /// * `envelope` - Sealed AEAD envelope to transmit.
    ///
    /// # Returns
    /// `Ok(())` after writing and flushing the frame, or a `VaultError` if size bounds or I/O fail.
    pub fn send_envelope(&mut self, envelope: &DerivedAeadEnvelope) -> Result<(), VaultError> {
        write_frame(&mut self.stream, envelope)
    }

    /// Reads the next length-prefixed `DerivedAeadEnvelope` (up to `MAX_IPC_FRAME_BYTES`) from the
    /// channel stream, treating clean EOF as `VaultError::AuthenticationFailed`.
    ///
    /// # Arguments
    /// * `&mut self` - Mutable `IpcChannel` to read from.
    ///
    /// # Returns
    /// `Ok(DerivedAeadEnvelope)` when a complete frame is received, or a `VaultError` on EOF,
    /// oversized length prefix, malformed JSON, or I/O timeout.
    pub fn read_envelope(&mut self) -> Result<DerivedAeadEnvelope, VaultError> {
        read_frame(&mut self.stream)?.ok_or(VaultError::AuthenticationFailed)
    }
}

/// Builds the domain-separated AEAD Associated Data buffer
/// `prefix || FORMAT_VERSION_LE32 || connection_id_16 || sequence_le64` for an IPC frame.
///
/// # Arguments
/// * `prefix` - Direction-specific `coyote:v1:cnsa2:daemon-ipc-aad:*` domain tag.
/// * `connection_id` - Per-connection 128-bit UUID preventing cross-connection replay.
/// * `sequence` - Zero-based 64-bit monotonic frame counter preventing intra-connection replay or reordering.
///
/// # Returns
/// A `Vec<u8>` Associated Data slice bound into `AES-256-GCM` sealing and opening.
fn frame_aad(prefix: &[u8], connection_id: &Uuid, sequence: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(prefix.len() + 4 + 16 + 8);
    aad.extend_from_slice(prefix);
    aad.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    aad.extend_from_slice(connection_id.as_bytes());
    aad.extend_from_slice(&sequence.to_le_bytes());
    aad
}

/// Serializes `envelope`, enforces `MAX_IPC_FRAME_BYTES` (`128 MiB`), coalesces the 4-byte
/// little-endian length prefix and JSON payload into a single `Zeroizing<Vec<u8>>` buffer, and
/// writes and flushes it to `stream`.
///
/// # Arguments
/// * `stream` - Destination IPC stream (`UnixStream` or loopback `TcpStream`).
/// * `envelope` - Encrypted `DerivedAeadEnvelope` to frame and send.
///
/// # Returns
/// `Ok(())` when the frame is written and flushed, or a `VaultError` if serialization fails, the
/// payload exceeds `128 MiB`, or socket writing fails.
fn write_frame(
    stream: &mut Box<dyn IoStream>,
    envelope: &DerivedAeadEnvelope,
) -> Result<(), VaultError> {
    let serialized =
        Zeroizing::new(serde_json::to_vec(envelope).map_err(|_| VaultError::Serialization)?);
    if serialized.len() > MAX_IPC_FRAME_BYTES {
        return Err(VaultError::Serialization);
    }
    let length = u32::try_from(serialized.len()).map_err(|_| VaultError::Serialization)?;
    let mut frame = Zeroizing::new(Vec::with_capacity(serialized.len() + 4));
    frame.extend_from_slice(&length.to_le_bytes());
    frame.extend_from_slice(&serialized);
    stream.write_all(&frame)?;
    stream.flush()?;
    Ok(())
}

/// Reads a single length-prefixed `DerivedAeadEnvelope` up to `MAX_IPC_FRAME_BYTES` (`128 MiB`)
/// using `stream`'s currently configured socket timeouts.
///
/// # Arguments
/// * `stream` - Source IPC stream to read from.
///
/// # Returns
/// `Ok(Some(DerivedAeadEnvelope))` when a frame arrives, `Ok(None)` on clean EOF before the first
/// prefix byte, or a `VaultError` on oversized/zero length, truncated payload, or malformed JSON.
fn read_frame(stream: &mut Box<dyn IoStream>) -> Result<Option<DerivedAeadEnvelope>, VaultError> {
    read_frame_bounded(stream, MAX_IPC_FRAME_BYTES, None)
}

/// Fills `buffer` completely from `stream` while enforcing an optional wall-clock `deadline`,
/// distinguishing clean idle disconnect before the first length-prefix byte from mid-frame truncation.
///
/// # Arguments
/// * `stream` - Source IPC stream whose read timeout is tightened dynamically toward `deadline`.
/// * `buffer` - Destination byte slice that must be filled completely.
/// * `deadline` - Optional wall-clock `Instant` after which `TimedOut` is returned.
/// * `initial_prefix` - When `true`, clean EOF or connection reset at offset `0` returns `Ok(false)`.
///
/// # Returns
/// `Ok(true)` when `buffer` is filled, `Ok(false)` on clean disconnect before any prefix byte when
/// `initial_prefix` is `true`, or a `VaultError` on mid-frame EOF, deadline expiry, or I/O error.
fn read_exact_with_deadline(
    stream: &mut Box<dyn IoStream>,
    buffer: &mut [u8],
    deadline: Option<Instant>,
    initial_prefix: bool,
) -> Result<bool, VaultError> {
    let mut offset = 0usize;
    while offset < buffer.len() {
        if let Some(limit) = deadline {
            let now = Instant::now();
            if now >= limit {
                return Err(VaultError::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "IPC frame read exceeded deadline",
                )));
            }
            let remaining = limit.saturating_duration_since(now);
            let _ = stream.set_timeouts(remaining.max(Duration::from_millis(20)));
        }
        let Some(target) = buffer.get_mut(offset..) else {
            return Err(VaultError::AuthenticationFailed);
        };
        match stream.read(target) {
            Ok(0) => {
                if initial_prefix && offset == 0 {
                    return Ok(false);
                }
                return Err(VaultError::AuthenticationFailed);
            }
            Ok(read_count) => {
                offset = offset.saturating_add(read_count);
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error)
                if initial_prefix
                    && offset == 0
                    && matches!(
                        error.kind(),
                        std::io::ErrorKind::UnexpectedEof
                            | std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::ConnectionAborted
                    ) =>
            {
                return Ok(false);
            }
            Err(error) => return Err(VaultError::Io(error)),
        }
    }
    Ok(true)
}

/// Reads a 4-byte little-endian length prefix, validates `1..=max_bytes` **before** allocating a
/// `Zeroizing<Vec<u8>>` payload buffer, and deserializes a `DerivedAeadEnvelope` within `total_timeout`.
///
/// # Arguments
/// * `stream` - Source IPC stream.
/// * `max_bytes` - Maximum allowed frame byte length (`4 MiB` for requests, `128 MiB` for responses).
/// * `total_timeout` - Optional wall-clock timeout covering both length prefix and JSON body.
///
/// # Returns
/// `Ok(Some(DerivedAeadEnvelope))` on a valid frame, `Ok(None)` on clean idle EOF, or a
/// `VaultError` if the length cap is violated, the stream truncates, or JSON parsing fails.
fn read_frame_bounded(
    stream: &mut Box<dyn IoStream>,
    max_bytes: usize,
    total_timeout: Option<Duration>,
) -> Result<Option<DerivedAeadEnvelope>, VaultError> {
    let deadline = total_timeout.map(|timeout| Instant::now() + timeout);
    let mut length = [0u8; 4];
    if !read_exact_with_deadline(stream, &mut length, deadline, true)? {
        return Ok(None);
    }
    let length = u32::from_le_bytes(length) as usize;
    if length == 0 || length > max_bytes {
        return Err(VaultError::AuthenticationFailed);
    }
    let mut serialized = Zeroizing::new(vec![0u8; length]);
    if !read_exact_with_deadline(stream, &mut serialized, deadline, false)? {
        return Err(VaultError::AuthenticationFailed);
    }
    serde_json::from_slice(&serialized)
        .map(Some)
        .map_err(|_| VaultError::AuthenticationFailed)
}

/// Waits up to `idle_timeout` for the first byte of a subsequent request on a persistent
/// `IpcChannel`, then enforces `frame_timeout` and `max_bytes` for the remainder of the frame.
///
/// # Arguments
/// * `stream` - Persistent client IPC stream awaiting its next request (`sequence >= 1`).
/// * `max_bytes` - Maximum permitted serialized envelope size (`MAX_REQUEST_FRAME_BYTES`).
/// * `idle_timeout` - Maximum idle wait between consecutive requests on an open connection.
/// * `frame_timeout` - Tight deadline applied once the first prefix byte arrives to prevent slow-loris stalls.
///
/// # Returns
/// `Ok(Some(DerivedAeadEnvelope))` when a complete frame is read, `Ok(None)` on clean client close,
/// or a `VaultError` on timeout, length-cap violation, truncation, or invalid JSON.
fn read_frame_after_idle(
    stream: &mut Box<dyn IoStream>,
    max_bytes: usize,
    idle_timeout: Duration,
    frame_timeout: Duration,
) -> Result<Option<DerivedAeadEnvelope>, VaultError> {
    stream.set_timeouts(idle_timeout)?;
    let mut length = [0u8; 4];
    let Some(first) = length.get_mut(..1) else {
        return Err(VaultError::AuthenticationFailed);
    };
    if !read_exact_with_deadline(stream, first, Some(Instant::now() + idle_timeout), true)? {
        return Ok(None);
    }
    let deadline = Some(Instant::now() + frame_timeout);
    let Some(remaining) = length.get_mut(1..) else {
        return Err(VaultError::AuthenticationFailed);
    };
    if !read_exact_with_deadline(stream, remaining, deadline, false)? {
        return Err(VaultError::AuthenticationFailed);
    }
    let length = u32::from_le_bytes(length) as usize;
    if length == 0 || length > max_bytes {
        return Err(VaultError::AuthenticationFailed);
    }
    let mut serialized = Zeroizing::new(vec![0u8; length]);
    if !read_exact_with_deadline(stream, &mut serialized, deadline, false)? {
        return Err(VaultError::AuthenticationFailed);
    }
    serde_json::from_slice(&serialized)
        .map(Some)
        .map_err(|_| VaultError::AuthenticationFailed)
}

/// Returns the filesystem path to the `coyoted.auth` bootstrap capability file inside `runtime_dir`.
///
/// # Arguments
/// * `runtime_dir` - Daemon runtime directory path.
///
/// # Returns
/// `PathBuf` pointing to `<runtime_dir>/coyoted.auth`.
pub fn auth_file_path(runtime_dir: &Path) -> PathBuf {
    runtime_dir.join("coyoted.auth")
}

/// Returns the filesystem path to the `coyoted.sock` Unix domain socket inside `runtime_dir`.
///
/// # Arguments
/// * `runtime_dir` - Daemon runtime directory path.
///
/// # Returns
/// `PathBuf` pointing to `<runtime_dir>/coyoted.sock`.
pub fn socket_path(runtime_dir: &Path) -> PathBuf {
    runtime_dir.join("coyoted.sock")
}

/// Returns the expected canonical Unix socket endpoint string (`<runtime_dir>/coyoted.sock`) for
/// validating `AuthBootstrapFile` on Unix targets.
///
/// # Arguments
/// * `runtime_dir` - Daemon runtime directory path.
///
/// # Returns
/// Display `String` of `socket_path(runtime_dir)`.
#[cfg(unix)]
pub fn endpoint_string(runtime_dir: &Path) -> String {
    socket_path(runtime_dir).display().to_string()
}

/// Returns the runtime directory display string used for `AuthBootstrapFile` identification on
/// Windows targets (where the actual loopback TCP `127.0.0.1:<port>` lives in `auth.endpoint`).
///
/// # Arguments
/// * `runtime_dir` - Daemon runtime directory path.
///
/// # Returns
/// Display `String` of `runtime_dir`.
#[cfg(windows)]
pub fn endpoint_string(runtime_dir: &Path) -> String {
    runtime_dir.display().to_string()
}

/// Reads and validates `coyoted.auth` from `runtime_dir`, rejecting symlinks, oversized/empty
/// files, and permissive Unix file modes (`mode & 0o077 != 0`) before deserializing into zeroized memory.
///
/// # Arguments
/// * `runtime_dir` - Private runtime directory expected to hold `coyoted.auth`.
///
/// # Returns
/// `Ok(AuthBootstrapFile)` after passing structural and endpoint validation, or
/// `Err(VaultError::AuthenticationFailed)` if missing, insecure, or malformed.
fn read_auth(runtime_dir: &Path) -> Result<AuthBootstrapFile, VaultError> {
    let path = auth_file_path(runtime_dir);
    let metadata = fs::symlink_metadata(&path).map_err(|_| VaultError::AuthenticationFailed)?;
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || metadata.len() == 0
        || metadata.len() > 4096
    {
        return Err(VaultError::AuthenticationFailed);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(VaultError::AuthenticationFailed);
        }
    }
    let bytes = Zeroizing::new(fs::read(path)?);
    let auth: AuthBootstrapFile =
        serde_json::from_slice(&bytes).map_err(|_| VaultError::AuthenticationFailed)?;
    auth.validate(runtime_dir)?;
    Ok(auth)
}

/// Connects a client `IoStream` to `endpoint` (`UnixStream` matching `socket_path(runtime_dir)` on
/// Unix, or loopback-verified `TcpStream` with `set_nodelay(true)` on Windows) and applies `handshake_timeout`.
///
/// # Arguments
/// * `runtime_dir` - Runtime directory verified against `endpoint` on Unix.
/// * `endpoint` - Endpoint string read from `AuthBootstrapFile`.
/// * `handshake_timeout` - Initial read/write timeout applied to the newly connected stream.
///
/// # Returns
/// `Ok(Box<dyn IoStream>)` connected to `coyoted`, or a `VaultError` if `endpoint` is invalid,
/// non-loopback, or unreachable.
fn connect_endpoint(
    runtime_dir: &Path,
    endpoint: &str,
    handshake_timeout: Duration,
) -> Result<Box<dyn IoStream>, VaultError> {
    #[cfg(unix)]
    {
        if endpoint != endpoint_string(runtime_dir) {
            return Err(VaultError::AuthenticationFailed);
        }
        let stream = UnixStream::connect(socket_path(runtime_dir))?;
        stream.set_read_timeout(Some(handshake_timeout))?;
        stream.set_write_timeout(Some(handshake_timeout))?;
        Ok(Box::new(stream))
    }
    #[cfg(windows)]
    {
        let _ = runtime_dir;
        let address: std::net::SocketAddr = endpoint
            .parse()
            .map_err(|_| VaultError::AuthenticationFailed)?;
        if !address.ip().is_loopback() {
            return Err(VaultError::AuthenticationFailed);
        }
        let stream = TcpStream::connect_timeout(&address, handshake_timeout)?;
        stream.set_nodelay(true)?;
        stream.set_read_timeout(Some(handshake_timeout))?;
        stream.set_write_timeout(Some(handshake_timeout))?;
        Ok(Box::new(stream))
    }
}

/// Verifies before binding that no live `coyoted` already serves `runtime_dir`, then removes any
/// stale `coyoted.sock` and zero-wipes any leftover `coyoted.auth` file from a crashed predecessor.
///
/// # Arguments
/// * `runtime_dir` - Private runtime directory being prepared for a new `DaemonServer`.
///
/// # Returns
/// `Ok(())` when `runtime_dir` is clear of stale endpoints, or a `VaultError` if another live
/// `coyoted` instance responds or stale-file cleanup fails.
fn prepare_stale_endpoint(runtime_dir: &Path) -> Result<(), VaultError> {
    #[cfg(unix)]
    if socket_path(runtime_dir).symlink_metadata().is_ok() {
        if UnixStream::connect(socket_path(runtime_dir)).is_ok() {
            return Err(VaultError::Crypto("coyoted is already running"));
        }
        fs::remove_file(socket_path(runtime_dir))?;
    }
    #[cfg(windows)]
    if auth_file_path(runtime_dir).symlink_metadata().is_ok()
        && DaemonClient::probe_status(runtime_dir, Duration::from_secs(8)).is_ok()
    {
        return Err(VaultError::Crypto("coyoted is already running"));
    }
    if auth_file_path(runtime_dir).symlink_metadata().is_ok() {
        zero_wipe_and_remove_file(&auth_file_path(runtime_dir))?;
    }
    Ok(())
}

/// Checks in constant time whether `coyoted.auth` in `runtime_dir` now contains a different
/// `ipc_key` than `ipc_key`, indicating that a newer daemon instance has taken ownership.
///
/// # Arguments
/// * `runtime_dir` - Runtime directory holding `coyoted.auth`.
/// * `ipc_key` - This `DaemonServer` instance's own page-locked 256-bit IPC key.
///
/// # Returns
/// `true` if a valid `coyoted.auth` exists with a different `ipc_key`, or `false` otherwise.
fn is_unseated_by_newer_daemon(runtime_dir: &Path, ipc_key: &LockedKey) -> bool {
    let Ok(auth) = read_auth(runtime_dir) else {
        return false;
    };
    let expected = Zeroizing::new(STANDARD_NO_PAD.encode(ipc_key.expose()));
    !bool::from(auth.ipc_key_base64.as_bytes().ct_eq(expected.as_bytes()))
}

/// Zero-wipes and removes `coyoted.auth` (and unlinks `coyoted.sock` on Unix) during server
/// shutdown **only** if `coyoted.auth` still matches this server's `ipc_key` in constant time.
///
/// # Arguments
/// * `runtime_dir` - Runtime directory containing the endpoint artifacts.
/// * `ipc_key` - This `DaemonServer` instance's own `LockedKey`.
///
/// # Returns
/// `()` after conditionally scrubbing owned endpoint artifacts.
fn cleanup_endpoint_if_owned(runtime_dir: &Path, ipc_key: &LockedKey) {
    let Ok(auth) = read_auth(runtime_dir) else {
        return;
    };
    let expected = Zeroizing::new(STANDARD_NO_PAD.encode(ipc_key.expose()));
    if !bool::from(auth.ipc_key_base64.as_bytes().ct_eq(expected.as_bytes())) {
        return;
    }
    let _ = zero_wipe_and_remove_file(&auth_file_path(runtime_dir));
    #[cfg(unix)]
    let _ = fs::remove_file(socket_path(runtime_dir));
}

/// Resolves the platform-default private Coyote state directory (`%LOCALAPPDATA%\Coyote` on
/// Windows or `$HOME/.coyote` on Unix/macOS).
///
/// # Arguments
/// * None.
///
/// # Returns
/// `Ok(PathBuf)` pointing to the default `state_dir`, or a `VaultError` if the required OS base
/// directory environment variable is unset.
pub fn default_state_dir() -> Result<PathBuf, VaultError> {
    #[cfg(target_os = "windows")]
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .ok_or(VaultError::Crypto(
            "local application data directory is unavailable",
        ))?;
    #[cfg(not(target_os = "windows"))]
    let base = std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or(VaultError::Crypto("home directory is unavailable"))?;
    #[cfg(target_os = "windows")]
    return Ok(base.join("Coyote"));
    #[cfg(not(target_os = "windows"))]
    Ok(base.join(".coyote"))
}

/// Resolves the platform-default private `coyoted` runtime directory (`$XDG_RUNTIME_DIR/coyote`
/// when non-empty on Unix, or `<default_state_dir>/runtime` otherwise).
///
/// # Arguments
/// * None.
///
/// # Returns
/// `Ok(PathBuf)` pointing to the default `runtime_dir`, or a `VaultError` if `default_state_dir` fails.
pub fn default_runtime_dir() -> Result<PathBuf, VaultError> {
    #[cfg(target_os = "windows")]
    {
        Ok(default_state_dir()?.join("runtime"))
    }
    #[cfg(not(target_os = "windows"))]
    {
        if let Some(base) = std::env::var_os("XDG_RUNTIME_DIR")
            && !base.is_empty()
        {
            return Ok(PathBuf::from(base).join("coyote"));
        }
        Ok(default_state_dir()?.join("runtime"))
    }
}

/// Internal request-execution error distinguishing ordinary `VaultError` failures from
/// Anti-Harvesting Velocity Guard cold-locks and missing/insufficient `StepUpAuth`.
#[cfg_attr(test, derive(Debug))]
enum RequestError {
    Vault(VaultError),
    HarvestLocked,
    StepUpRequired(&'static str),
}

impl From<VaultError> for RequestError {
    /// Wraps a `VaultError` into `RequestError::Vault`.
    ///
    /// # Arguments
    /// * `error` - Underlying `VaultError` raised during request processing.
    ///
    /// # Returns
    /// `RequestError::Vault(error)`.
    fn from(error: VaultError) -> Self {
        Self::Vault(error)
    }
}

impl From<MonitoredAccessError> for RequestError {
    /// Converts a Velocity-Guard `MonitoredAccessError` into either `RequestError::HarvestLocked`
    /// or `RequestError::Vault`.
    ///
    /// # Arguments
    /// * `error` - `MonitoredAccessError` returned by monitored secret-bearing item or file access.
    ///
    /// # Returns
    /// `RequestError::HarvestLocked` when the Velocity Guard tripped, or `RequestError::Vault` otherwise.
    fn from(error: MonitoredAccessError) -> Self {
        match error {
            MonitoredAccessError::Vault(error) => Self::Vault(error),
            MonitoredAccessError::HarvestLocked => Self::HarvestLocked,
        }
    }
}

/// Top-level IPC request dispatcher: short-circuits lock-free `Ping` health checks and records
/// per-thread Argon2id KDF evaluation deltas around `process_request_inner`.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `request` - Authenticated `DaemonRequest` received from a client connection.
///
/// # Returns
/// `Ok(DaemonResponse)` on success, or `Err(RequestError)` when authentication, step-up, Velocity
/// Guard, path validation, or vault execution fails.
fn process_request(
    inner: &Arc<ServerInner>,
    request: DaemonRequest,
) -> Result<DaemonResponse, RequestError> {
    if matches!(&request, DaemonRequest::Ping) {
        return Ok(DaemonResponse::Pong {
            daemon_version: env!("CARGO_PKG_VERSION").to_owned(),
            protocol_revision: crate::protocol::DAEMON_PROTOCOL_REVISION,
        });
    }
    let kdf_before = coyote_vault_core::failpoints::thread_argon2_evaluations();
    let result = process_request_inner(inner, request);
    let kdf_after = coyote_vault_core::failpoints::thread_argon2_evaluations();
    let delta = kdf_after.saturating_sub(kdf_before);
    if delta > 0 {
        inner.argon2_evaluations.fetch_add(delta, Ordering::SeqCst);
    }
    result
}

/// Executes every non-`Ping` `DaemonRequest` against `inner`, enforcing session lock state,
/// Velocity Guard secret-access accounting, `StepUpAuth` gates, archive-worker delegation,
/// summary-index synchronization, and outbound blind-pool dirty tracking.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` daemon context.
/// * `request` - Deserialized `DaemonRequest` variant to execute.
///
/// # Returns
/// `Ok(DaemonResponse)` matching the request variant (updating `vault_generation` and dirty flags
/// on committed mutations), or `Err(RequestError)` on failure.
fn process_request_inner(
    inner: &Arc<ServerInner>,
    request: DaemonRequest,
) -> Result<DaemonResponse, RequestError> {
    let now = Instant::now();
    let local_mutation = request_mutates_vault(&request);
    let local_posture_mutation = matches!(
        &request,
        DaemonRequest::AuditLookout { .. }
            | DaemonRequest::SnoozeLookoutNudge
            | DaemonRequest::AcknowledgeHarvestIncident { .. }
            | DaemonRequest::ExportVaultToPath { .. }
            | DaemonRequest::ReverifyMasterPassword { .. }
            | DaemonRequest::SetMasterPasswordCadence { .. }
            | DaemonRequest::FinalizeRecoveryKitRotation
            | DaemonRequest::CompleteBrowserPairing { .. }
            | DaemonRequest::RevokeBrowserPairing { .. }
            | DaemonRequest::BrowserRevokeSelf { .. }
    );
    let unlocks = matches!(
        &request,
        DaemonRequest::CreateVault { .. }
            | DaemonRequest::ConnectVaultDataFolder { .. }
            | DaemonRequest::CompleteEmergencyRecovery { .. }
            | DaemonRequest::UnlockWithFactors { .. }
            | DaemonRequest::UnlockWithBiometric { .. }
            | DaemonRequest::BrowserUnlockWithBiometric { .. }
    );
    if unlocks {
        inner.distress_epoch.fetch_add(1, Ordering::SeqCst);
    }
    let response: Result<DaemonResponse, RequestError> = (|| match request {
        DaemonRequest::Ping => Ok(DaemonResponse::Pong {
            daemon_version: env!("CARGO_PKG_VERSION").to_owned(),
            protocol_revision: crate::protocol::DAEMON_PROTOCOL_REVISION,
        }),
        DaemonRequest::Status => {
            let now_unix = current_unix_seconds()?;
            let (mut status, unlocked_snapshot, pending_forced) = {
                let mut session = lock_session(inner)?;
                let mut base_status = session.status_without_item_scan(now);
                let snapshot = if base_status.state == SessionState::Unlocked {
                    match session.unlocked_profile_with_epoch_background(now) {
                        Some((_, unlock_epoch)) => {
                            match session.with_vault_background(now, |vault| {
                                Ok((vault.status_posture()?, vault.sync_channel_id_hex()?))
                            }) {
                                Ok((posture, actual_channel)) => {
                                    match session.current_vault_path(now) {
                                        Ok(vault_path) => Some((
                                            unlock_epoch,
                                            posture,
                                            actual_channel,
                                            vault_path,
                                        )),
                                        Err(_) if session.state() != SessionState::Unlocked => {
                                            base_status = session.status_without_item_scan(now);
                                            None
                                        }
                                        Err(error) => return Err(RequestError::Vault(error)),
                                    }
                                }
                                Err(VaultError::AuthenticationFailed)
                                    if session.state() != SessionState::Unlocked =>
                                {
                                    base_status = session.status_without_item_scan(now);
                                    None
                                }
                                Err(error) => return Err(RequestError::Vault(error)),
                            }
                        }
                        None => {
                            base_status = session.status_without_item_scan(now);
                            None
                        }
                    }
                } else {
                    None
                };
                let pending = session.take_pending_forced_password_profiles();
                (base_status, snapshot, pending)
            };
            if !pending_forced.is_empty() {
                persist_forced_password_profiles(inner, &pending_forced);
            }
            status.relay_helper_available = crate::sync_transport::locate_verified_relay_helper(
                inner.relay_helper_path.as_deref(),
            )
            .is_some();
            status.vault_generation = inner.vault_generation.load(Ordering::SeqCst);
            let last_synced = inner.last_synced_unix.load(Ordering::SeqCst);
            status.last_synced_unix = (last_synced != 0).then_some(last_synced);
            if let Some((unlock_epoch, posture, actual_channel, vault_path)) = unlocked_snapshot {
                status.last_sync_error = inner
                    .last_sync_error
                    .lock()
                    .ok()
                    .and_then(|value| value.clone());
                if let Some(pid) = status.active_profile_id {
                    self_heal_profile_channel(inner, pid, unlock_epoch, &actual_channel);
                }
                status.sync_capsule_rekey_pending = posture.sync_capsule_rekey_pending;
                status.pending_recovery_kit_rotation = posture.pending_recovery_rotation;
                status.update_required_bytes = posture.required_upgrade_bytes;
                let security_state = posture.security_state;
                status.item_count = Some(posture.total_real_items);
                status.last_lookout_at_unix = security_state.last_lookout_at_unix;
                status.last_lookout_health_score = security_state.last_lookout_health_score;
                status.last_lookout_issue_count = security_state.last_lookout_issue_count;
                status.lookout_scan_overdue =
                    security_state.is_lookout_overdue(now_unix, posture.active_real_items);
                status.master_password_cadence_secs =
                    Some(security_state.master_password_cadence_secs);
                status.master_password_due_at_unix =
                    Some(security_state.master_password_due_at_unix());
                status.master_password_warning_due =
                    security_state.is_master_password_warning_due(now_unix);
                status.unacknowledged_harvest_incidents = security_state
                    .harvest_incidents
                    .iter()
                    .filter(|incident| incident.acknowledged_at_unix.is_none())
                    .cloned()
                    .collect();
                let current_epoch = inner.distress_epoch.load(Ordering::SeqCst);
                let cached_distress = status.active_profile_id.and_then(|pid| {
                    inner
                        .distress_status_cache
                        .lock()
                        .ok()
                        .and_then(|guard| {
                            (*guard).filter(|(id, ep, _)| *id == pid && *ep == current_epoch)
                        })
                        .map(|(_, _, configured)| configured)
                });
                status.distress_pin_configured = match cached_distress {
                    Some(configured) => configured,
                    None => {
                        let configured = distress::configuration_status(
                            &inner.state_dir,
                            inner.keychain.as_ref(),
                            &vault_path,
                        )?;
                        if let Some(pid) = status.active_profile_id
                            && let Ok(mut guard) = inner.distress_status_cache.lock()
                        {
                            *guard = Some((pid, current_epoch, configured));
                        }
                        configured
                    }
                };
            }
            Ok(DaemonResponse::Status { status })
        }
        DaemonRequest::ListProfiles => Ok(list_profiles(inner, now)?),
        DaemonRequest::InspectProfile { profile_id } => Ok(inspect_profile(inner, profile_id)?),
        DaemonRequest::InspectRecoveryQr { ref qr_code } => {
            let version = inspect_recovery_qr(qr_code.as_str())?;
            Ok(DaemonResponse::RecoveryQrInspection {
                inspection: RecoveryQrInspectionView { version },
            })
        }
        DaemonRequest::GenerateRecoveryQr { ref current } => {
            Ok(generate_recovery_qr(inner, current, now)?)
        }
        DaemonRequest::CreateVault {
            ref display_name,
            ref data_dir,
            ref master_password,
            ref label,
            ref keyfile_path,
            remember_in_keychain,
            enroll_biometric,
        } => Ok(create_vault(
            inner,
            CreateVaultOptions {
                display_name,
                data_dir,
                master_password,
                label,
                keyfile_path: keyfile_path.as_ref(),
                remember_in_keychain,
                enroll_biometric_requested: enroll_biometric,
            },
            now,
        )?),
        DaemonRequest::ConnectVaultDataFolder {
            ref display_name,
            ref data_dir,
            ref recovery_qr_code,
            ref master_password,
            remember_in_keychain,
            ref keyfile_path,
            enroll_biometric,
        } => Ok(connect_vault_data_folder(
            inner,
            ConnectVaultOptions {
                display_name: display_name.as_deref(),
                data_dir,
                recovery_qr_code,
                master_password,
                remember_in_keychain,
                keyfile_path: keyfile_path.as_ref(),
                enroll_biometric_requested: enroll_biometric,
            },
            now,
        )?),
        DaemonRequest::UnlockWithFactors {
            profile_id,
            ref credentials,
            target_slot_id,
        } => Ok(unlock_with_factors(
            inner,
            profile_id,
            credentials,
            target_slot_id,
            now,
        )?),
        DaemonRequest::UnlockWithBiometric {
            profile_id,
            slot_id,
            yubikey_serial,
            ref fido2_pin,
        } => Ok(unlock_with_biometric(
            inner,
            profile_id,
            slot_id,
            yubikey_serial,
            fido2_pin,
            now,
        )?),
        DaemonRequest::Lock { hard } => {
            inner.breach_coordinator.request_cancel();
            let (prior_pid, state) = {
                let mut session = lock_session(inner)?;
                let prior = session.peek_resident_profile_and_keyfiles().0;
                let st = session.lock(hard, now);
                (prior, st)
            };
            inner.clipboard.scrub_active();
            if hard && let Some(pid) = prior_pid {
                inner.wait_for_inflight_sync_bounded(&[pid], Duration::from_millis(500));
            }
            Ok(DaemonResponse::Locked { state })
        }
        DaemonRequest::LockRequireMasterPassword => {
            inner.breach_coordinator.request_cancel();
            let fallback_pid = VaultProfileRegistry::load(&inner.state_dir)
                .ok()
                .and_then(|reg| reg.most_recent().map(|entry| entry.profile_id));
            let (state, locked_pid) =
                lock_session(inner)?.lock_requiring_master_password(fallback_pid, now);
            inner.clipboard.scrub_active();
            if let Some(pid) = locked_pid {
                persist_forced_password_profiles(inner, &[pid]);
                inner.wait_for_inflight_sync_bounded(&[pid], Duration::from_millis(500));
            }
            Ok(DaemonResponse::Locked { state })
        }
        DaemonRequest::ReverifyMasterPassword { ref current } => {
            Ok(reverify_master_password(inner, current, now)?)
        }
        DaemonRequest::SetMasterPasswordCadence {
            cadence_secs,
            ref current,
        } => Ok(set_master_password_cadence(
            inner,
            cadence_secs,
            current.as_ref(),
            now,
        )?),
        DaemonRequest::SetSoftLockPolicy { allow_soft_lock } => {
            lock_session(inner)?.set_soft_lock_policy(allow_soft_lock);
            Ok(DaemonResponse::Ack)
        }
        DaemonRequest::SetSessionTimeouts {
            idle_timeout_secs,
            max_lifetime_secs,
            lock_on_screen_lock,
        } => {
            if (idle_timeout_secs != 0 && !(15..=86_400 * 7).contains(&idle_timeout_secs))
                || (max_lifetime_secs != 0 && !(60..=86_400 * 30).contains(&max_lifetime_secs))
            {
                return Err(VaultError::Crypto("invalid session timeout bounds").into());
            }
            let mut session = lock_session(inner)?;
            session.set_lock_on_screen_lock(lock_on_screen_lock, now);
            session.set_session_timeouts(
                Duration::from_secs(idle_timeout_secs),
                Duration::from_secs(max_lifetime_secs),
                now,
            );
            inner
                .unlocked_idle_timeout_secs
                .store(idle_timeout_secs, Ordering::SeqCst);
            let pending = session.take_pending_forced_password_profiles();
            drop(session);
            if !pending.is_empty() {
                persist_forced_password_profiles(inner, &pending);
            }
            Ok(DaemonResponse::Ack)
        }
        DaemonRequest::SetDistressPin {
            ref current,
            ref distress_pin,
        } => Ok(set_distress_pin(inner, current, distress_pin, now)?),
        DaemonRequest::GetDistressStatus => {
            let (profile, vault_path) = {
                let mut session = lock_session(inner)?;
                let (profile, _) = session.unlocked_profile_with_epoch(now)?;
                let vpath = session.current_vault_path(now)?;
                (profile, vpath)
            };
            let current_epoch = inner.distress_epoch.load(Ordering::SeqCst);
            let cached = inner
                .distress_status_cache
                .lock()
                .ok()
                .and_then(|guard| {
                    (*guard).filter(|(id, ep, _)| *id == profile.profile_id && *ep == current_epoch)
                })
                .map(|(_, _, configured)| configured);
            let configured = match cached {
                Some(val) => val,
                None => {
                    let val = distress::configuration_status(
                        &inner.state_dir,
                        inner.keychain.as_ref(),
                        &vault_path,
                    )?;
                    if let Ok(mut guard) = inner.distress_status_cache.lock() {
                        *guard = Some((profile.profile_id, current_epoch, val));
                    }
                    val
                }
            };
            Ok(DaemonResponse::DistressStatus { configured })
        }
        DaemonRequest::VerifyDistressPin { ref candidate_pin } => {
            Ok(verify_distress_pin(inner, candidate_pin, now)?)
        }
        DaemonRequest::ClearDistressPin { ref current } => {
            Ok(clear_distress_pin(inner, current, now)?)
        }
        DaemonRequest::NeutralizeExternalDistress { active } => {
            Ok(neutralize_external_distress(inner, active, now))
        }
        DaemonRequest::ExportDeviceKeyBackup {
            ref current,
            ref out_path,
        } => Ok(export_device_key_backup(inner, current, out_path, now)?),
        DaemonRequest::Shutdown => {
            inner.shutdown.store(true, Ordering::SeqCst);
            inner.clipboard.shutdown();
            inner
                .browser_bridge
                .flush_dirty_cache(&inner.state_dir, inner.keychain.as_ref());
            inner.breach_coordinator.request_cancel();
            let pending_forced = {
                let mut session = inner
                    .session
                    .lock()
                    .map_err(|_| VaultError::AuthenticationFailed)?;
                session.lock(true, now);
                session.take_pending_forced_password_profiles()
            };
            if !pending_forced.is_empty() {
                persist_forced_password_profiles(inner, &pending_forced);
            }
            inner.signal_shutdown();
            inner.wait_for_inflight_sync_bounded(&[], Duration::from_millis(500));
            Ok(DaemonResponse::Shutdown)
        }
        DaemonRequest::ListItems { folder_id } => {
            let items = lock_session(inner)?
                .with_summary_index(now, |_vault, index| index.list_all_bounded(folder_id))?;
            Ok(DaemonResponse::Items { items })
        }
        DaemonRequest::QueryItems { ref query } => {
            if query.search_query.len() > crate::summary_index::MAX_SEARCH_QUERY_BYTES
                || query.sort_by.len() > crate::summary_index::MAX_SORT_BY_BYTES
            {
                return Err(
                    VaultError::Crypto("item search query exceeds maximum allowed length").into(),
                );
            }
            let page = lock_session(inner)?
                .with_summary_index(now, |_vault, index| Ok(index.query(query)))?;
            Ok(DaemonResponse::QueriedItems {
                page: Box::new(page),
            })
        }
        DaemonRequest::GetItemSummaries { ref ids } => {
            if ids.len() > crate::summary_index::MAX_GET_ITEM_SUMMARIES_IDS {
                return Err(VaultError::Crypto("too many item summary IDs requested").into());
            }
            let items = lock_session(inner)?
                .with_summary_index(now, |_vault, index| Ok(index.get_summaries(ids)))?;
            Ok(DaemonResponse::Items { items })
        }
        DaemonRequest::GetLinkedItems { id } => {
            let links = lock_session(inner)?
                .with_summary_index(now, |_vault, index| index.get_linked_items(&id))?;
            Ok(DaemonResponse::LinkedItems { links })
        }
        DaemonRequest::GetItemSummary { id } => {
            let item = lock_session(inner)?.with_vault(now, |vault| {
                Ok(item_summary_to_view(vault.get_item_summary(&id)?))
            })?;
            Ok(DaemonResponse::ItemSummary {
                item: Box::new(item),
            })
        }
        DaemonRequest::GetItem { id, reveal } => {
            let project_record = |record: VaultRecord| -> Result<ItemView, VaultError> {
                let has_password = if record.item_type == ItemType::SecureNote {
                    record.notes.as_deref().is_some_and(|note| !note.is_empty())
                } else {
                    !record.password.is_empty()
                };
                let notes = if !reveal && record.item_type == ItemType::SecureNote {
                    None
                } else {
                    record.notes.clone()
                };
                Ok(ItemView {
                    id,
                    revision: record.revision,
                    title: record.title.clone(),
                    username: record.username.clone(),
                    item_type: record.item_type,
                    subtitle: record.subtitle(),
                    has_password,
                    password: reveal.then(|| SensitiveString::new(record.password.as_str())),
                    has_totp: record.totp.is_some(),
                    totp: record
                        .totp
                        .as_ref()
                        .filter(|_| reveal)
                        .map(|value| SensitiveString::new(value.as_str())),
                    details: details_view(record.details.as_ref(), reveal),
                    custom_fields: record
                        .custom_fields
                        .iter()
                        .map(|field| CustomFieldView {
                            label: field.label.clone(),
                            kind: field.kind,
                            has_secret: field.kind == CustomFieldKind::Hidden
                                && !field.value.is_empty(),
                            value: (reveal || field.kind != CustomFieldKind::Hidden)
                                .then(|| SensitiveString::new(field.value.as_str())),
                        })
                        .collect(),
                    password_history_count: record.password_history.len(),
                    url: record.url.clone(),
                    notes,
                    updated_at_unix: record.updated_at_unix,
                    folder_id: record.folder_id,
                    favorite: record.favorite,
                    personal_folder_id: record.personal_folder_id,
                    tags: record.tags.clone(),
                    trashed_at_unix: record.trashed_at_unix,
                })
            };
            let item = if reveal {
                let now_unix = current_unix_seconds()?;
                lock_session(inner)?.with_vault_monitored_item(
                    now,
                    now_unix,
                    id,
                    SecretAccessKind::ItemReveal,
                    |_vault, record| project_record(record),
                )?
            } else {
                lock_session(inner)?
                    .with_vault(now, |vault| project_record(vault.get_item(&id)?))?
            };
            Ok(DaemonResponse::Item {
                item: Box::new(item),
            })
        }
        DaemonRequest::AddItem {
            ref title,
            ref username,
            ref password,
            item_type,
            ref totp,
            ref details,
            ref custom_fields,
            ref url,
            ref notes,
            folder_id,
            favorite,
            personal_folder_id,
            ref tags,
        } => {
            let mut record = new_record(
                title.clone(),
                username.clone(),
                SensitiveString::new(password.as_str()),
                url.clone(),
                notes.clone(),
                folder_id,
            )?;
            record.item_type = item_type;
            record.totp = totp
                .as_ref()
                .map(|value| value.as_str().to_owned())
                .filter(|value| !value.is_empty());
            record.details = details_from_input(details.as_ref(), None);
            record.custom_fields = custom_fields_from_input(custom_fields, &[]);
            record.favorite = favorite;
            record.personal_folder_id = personal_folder_id;
            record.tags = tags.clone();
            let mut session = lock_session(inner)?;
            let id = session.with_vault_mut(now, |vault| vault.add_item(&record))?;
            session.sync_summary_index_items(&[id]);
            Ok(DaemonResponse::ItemAdded { id })
        }
        DaemonRequest::UpdateItem {
            id,
            ref title,
            ref username,
            ref password,
            item_type,
            ref totp,
            ref details,
            ref custom_fields,
            ref url,
            ref notes,
            keep_existing_notes,
            folder_id,
            favorite,
            personal_folder_id,
            ref tags,
            ref step_up_auth,
        } => {
            let (profile_id, unlock_epoch, existing_folder) = {
                let mut session = lock_session(inner)?;
                let (profile, epoch) = session
                    .unlocked_profile_with_epoch_background(now)
                    .ok_or(VaultError::AuthenticationFailed)?;
                let existing =
                    session.with_vault_bound(now, profile.profile_id, epoch, true, |vault| {
                        Ok(vault.get_item_summary(&id)?.folder_id)
                    })?;
                (profile.profile_id, epoch, existing)
            };
            if existing_folder.is_none() && folder_id.is_some() {
                let (step_pid, step_epoch) =
                    require_human_step_up_for_shared_boundary(inner, step_up_auth.as_ref(), now)?;
                if step_pid != profile_id || step_epoch != unlock_epoch {
                    return Err(RequestError::Vault(VaultError::AuthenticationFailed));
                }
            }
            let post_now = Instant::now().max(now);
            let mut session = lock_session(inner)?;
            let revision = session.with_vault_mut_bound(
                post_now,
                profile_id,
                unlock_epoch,
                false,
                |vault| {
                    let existing = vault.get_item(&id)?;
                    if existing.trashed_at_unix.is_some() {
                        return Err(VaultError::Crypto("restore item from Trash before editing"));
                    }
                    let password = password
                        .as_ref()
                        .map(|value| value.as_str())
                        .unwrap_or(existing.password.as_str());
                    let effective_notes = if keep_existing_notes {
                        existing.notes.clone()
                    } else {
                        notes.clone()
                    };
                    let mut record = new_record(
                        title.clone(),
                        username.clone(),
                        SensitiveString::new(password),
                        url.clone(),
                        effective_notes,
                        folder_id,
                    )?;
                    record.item_type = item_type;
                    record.totp = match totp.as_ref() {
                        Some(value) if value.as_str().is_empty() => None,
                        Some(value) => Some(value.as_str().to_owned()),
                        None => existing.totp.clone(),
                    };
                    record.details = if matches!(item_type, ItemType::Login | ItemType::SecureNote)
                    {
                        None
                    } else if details.is_none() && existing.item_type != item_type {
                        return Err(VaultError::Crypto(
                            "changing item type to a rich credential requires matching type details",
                        ));
                    } else {
                        let matching_existing = (existing.item_type == item_type)
                            .then_some(existing.details.as_ref())
                            .flatten();
                        details_from_input(details.as_ref(), matching_existing)
                    };
                    record.custom_fields = match custom_fields.as_ref() {
                        Some(fields) => custom_fields_from_input(fields, &existing.custom_fields),
                        None => existing.custom_fields.clone(),
                    };
                    record.favorite = favorite;
                    record.personal_folder_id = personal_folder_id;
                    record.tags = tags.clone();
                    record.trashed_at_unix = existing.trashed_at_unix;
                    vault.update_item(&id, &record)
                },
            )?;
            session.sync_summary_index_items(&[id]);
            Ok(DaemonResponse::ItemUpdated { revision })
        }
        DaemonRequest::DeleteItem { id } => {
            let mut session = lock_session(inner)?;
            session.with_vault_mut(now, |vault| vault.delete_item(&id))?;
            session.sync_summary_index_removed_item(id);
            Ok(DaemonResponse::Ack)
        }
        DaemonRequest::GenerateTotp { id } => {
            let now_unix = current_unix_seconds()?;
            let snapshot = lock_session(inner)?.with_vault_monitored_item(
                now,
                now_unix,
                id,
                SecretAccessKind::TotpCode,
                |_vault, record| {
                    let config =
                        coyote_vault_core::totp::TotpConfig::parse(record.totp.as_deref().ok_or(
                            VaultError::Crypto("item has no TOTP authenticator configured"),
                        )?)?;
                    config.generate_now()
                },
            )?;
            Ok(DaemonResponse::TotpCode {
                code: SensitiveString::new(snapshot.code.as_str()),
                period: snapshot.period,
                seconds_remaining: snapshot.seconds_remaining,
                digits: snapshot.digits,
                algorithm: snapshot.algorithm.as_str().to_owned(),
                issuer: snapshot.issuer.clone(),
            })
        }
        DaemonRequest::GetPasswordHistory { id } => {
            let now_unix = current_unix_seconds()?;
            let entries = lock_session(inner)?.with_vault_monitored_item(
                now,
                now_unix,
                id,
                SecretAccessKind::PasswordHistory,
                |_vault, record| {
                    Ok(record
                        .password_history
                        .iter()
                        .map(|entry| PasswordHistoryEntryView {
                            password: SensitiveString::new(entry.password.as_str()),
                            replaced_at_unix: entry.replaced_at_unix,
                        })
                        .collect())
                },
            )?;
            Ok(DaemonResponse::PasswordHistory { entries })
        }
        DaemonRequest::ClearPasswordHistory { id } => {
            let mut session = lock_session(inner)?;
            let revision =
                session.with_vault_mut(now, |vault| vault.clear_password_history(&id))?;
            session.sync_summary_index_items(&[id]);
            Ok(DaemonResponse::ItemUpdated { revision })
        }
        DaemonRequest::ListFiles {
            folder_id,
            attached_to,
        } => {
            let files = lock_session(inner)?.with_vault(now, |vault| {
                Ok(vault
                    .list_files_filtered(folder_id, attached_to)?
                    .into_iter()
                    .map(file_view)
                    .collect())
            })?;
            Ok(DaemonResponse::Files { files })
        }
        DaemonRequest::GetFileInfo { file_id } => {
            let file = lock_session(inner)?
                .with_vault(now, |vault| vault.get_file_summary(&file_id).map(file_view))?;
            Ok(DaemonResponse::FileInfo { file })
        }
        DaemonRequest::AddFileFromPath {
            ref input_path,
            ref filename,
            ref mime_type,
            ref notes,
            folder_id,
            parent_id,
        } => {
            validate_filename(filename)?;
            validate_mime_type(mime_type)?;
            let (input_path, profile_id, unlock_epoch) = validate_input(inner, input_path, now)?;
            let bytes = read_file_bounded(&input_path, MAX_FILE_BYTES as u64)?;
            let post_now = Instant::now().max(now);
            let mut session = lock_session(inner)?;
            let id = session.with_vault_mut_bound(
                post_now,
                profile_id,
                unlock_epoch,
                false,
                |vault| {
                    let effective_folder_id = if folder_id.is_none()
                        && let Some(parent) = parent_id
                    {
                        vault.get_item_summary(&parent)?.folder_id
                    } else {
                        folder_id
                    };
                    vault.add_file(NewFileInput {
                        filename: filename.clone(),
                        mime_type: mime_type.clone(),
                        notes: notes.clone(),
                        updated_at_unix: current_unix_seconds()?,
                        folder_id: effective_folder_id,
                        parent_id,
                        bytes: &bytes,
                    })
                },
            )?;
            let parents: Vec<Uuid> = parent_id.into_iter().collect();
            session.sync_summary_index_items(&parents);
            Ok(DaemonResponse::FileAdded { id })
        }
        DaemonRequest::SaveFileToPath {
            file_id,
            ref dest_path,
        } => {
            let (dest_path, profile_id, unlock_epoch) = validate_new_output(inner, dest_path, now)?;
            let now_unix = current_unix_seconds()?;
            let bytes = lock_session(inner)?.with_vault_monitored_file_bound(
                Instant::now().max(now),
                now_unix,
                profile_id,
                unlock_epoch,
                file_id,
                SecretAccessKind::FileRead,
                |file| Ok(file.bytes.clone()),
            )?;
            write_new_restricted_user_file(&dest_path, &bytes)?;
            Ok(DaemonResponse::PathWritten { path: dest_path })
        }
        DaemonRequest::GetFileBytes { file_id } => {
            let now_unix = current_unix_seconds()?;
            let (summary, bytes) = lock_session(inner)?.with_vault_monitored_file(
                now,
                now_unix,
                file_id,
                SecretAccessKind::FileRead,
                |file| Ok((file_view(file.summary.clone()), file.bytes.clone())),
            )?;
            Ok(DaemonResponse::FileBytes {
                summary,
                data_base64: SensitiveString::new(STANDARD_NO_PAD.encode(bytes.as_slice())),
            })
        }
        DaemonRequest::UpdateFileMetadata {
            file_id,
            ref filename,
            ref mime_type,
            ref notes,
            folder_id,
            parent_id,
            ref step_up_auth,
        } => {
            validate_filename(filename)?;
            validate_mime_type(mime_type)?;
            let (profile_id, unlock_epoch, existing_folder, effective_folder_id) = {
                let mut session = lock_session(inner)?;
                let (profile, epoch) = session
                    .unlocked_profile_with_epoch_background(now)
                    .ok_or(VaultError::AuthenticationFailed)?;
                let (ef, eff) =
                    session.with_vault_bound(now, profile.profile_id, epoch, true, |vault| {
                        let existing_file = vault.get_file_summary(&file_id)?;
                        let effective = if folder_id.is_none()
                            && let Some(parent) = parent_id
                        {
                            vault.get_item_summary(&parent)?.folder_id
                        } else {
                            folder_id
                        };
                        Ok((existing_file.folder_id, effective))
                    })?;
                (profile.profile_id, epoch, ef, eff)
            };
            if existing_folder.is_none() && effective_folder_id.is_some() {
                let (step_pid, step_epoch) =
                    require_human_step_up_for_shared_boundary(inner, step_up_auth.as_ref(), now)?;
                if step_pid != profile_id || step_epoch != unlock_epoch {
                    return Err(RequestError::Vault(VaultError::AuthenticationFailed));
                }
            }
            let post_now = Instant::now().max(now);
            let mut session = lock_session(inner)?;
            let (revision, committed_previous_parent) = session.with_vault_mut_bound(
                post_now,
                profile_id,
                unlock_epoch,
                false,
                |vault| {
                    let current_file = vault.get_file_summary(&file_id)?;
                    let previous_parent = current_file.parent_id;
                    let resolved_folder_id = if folder_id.is_none()
                        && let Some(parent) = parent_id
                    {
                        vault.get_item_summary(&parent)?.folder_id
                    } else {
                        folder_id
                    };
                    if current_file.folder_id.is_none()
                        && resolved_folder_id.is_some()
                        && !(existing_folder.is_none() && effective_folder_id.is_some())
                    {
                        return Err(VaultError::Crypto(
                            "shared-vault item promotion requires Master Password verification",
                        ));
                    }
                    let rev = vault.update_file_metadata(
                        &file_id,
                        FileMetadataPatch {
                            filename: filename.clone(),
                            mime_type: mime_type.clone(),
                            notes: notes.clone(),
                            updated_at_unix: current_unix_seconds()?,
                            folder_id: resolved_folder_id,
                            parent_id,
                        },
                    )?;
                    Ok((rev, previous_parent))
                },
            )?;
            let mut affected = Vec::new();
            if let Some(prev) = committed_previous_parent {
                affected.push(prev);
            }
            if let Some(curr) = parent_id
                && !affected.contains(&curr)
            {
                affected.push(curr);
            }
            session.sync_summary_index_items(&affected);
            Ok(DaemonResponse::FileUpdated { revision })
        }
        DaemonRequest::ReplaceFileFromPath {
            file_id,
            ref input_path,
            ref filename,
            ref mime_type,
        } => {
            if let Some(filename) = filename.as_deref() {
                validate_filename(filename)?;
            }
            if let Some(mime_type) = mime_type.as_deref() {
                validate_mime_type(mime_type)?;
            }
            let (input_path, profile_id, unlock_epoch) = validate_input(inner, input_path, now)?;
            let bytes = read_file_bounded(&input_path, MAX_FILE_BYTES as u64)?;
            let post_now = Instant::now().max(now);
            let mut session = lock_session(inner)?;
            let (revision, parent_id) = session.with_vault_mut_bound(
                post_now,
                profile_id,
                unlock_epoch,
                false,
                |vault| {
                    let parent = vault.get_file_summary(&file_id)?.parent_id;
                    let rev = vault.replace_file(
                        &file_id,
                        &bytes,
                        filename.clone(),
                        mime_type.clone(),
                        current_unix_seconds()?,
                    )?;
                    Ok((rev, parent))
                },
            )?;
            let parents: Vec<Uuid> = parent_id.into_iter().collect();
            session.sync_summary_index_items(&parents);
            Ok(DaemonResponse::FileUpdated { revision })
        }
        DaemonRequest::DeleteFile { file_id } => {
            let mut session = lock_session(inner)?;
            let parent_id = session.with_vault_mut(now, |vault| {
                let parent = vault
                    .get_file_summary(&file_id)
                    .ok()
                    .and_then(|f| f.parent_id);
                vault.delete_file(&file_id)?;
                Ok(parent)
            })?;
            let parents: Vec<Uuid> = parent_id.into_iter().collect();
            session.sync_summary_index_items(&parents);
            Ok(DaemonResponse::Ack)
        }
        DaemonRequest::ListSlots => {
            let slots = lock_session(inner)?.with_vault(now, |vault| {
                let active = vault.unlocked_via_slot_id();
                Ok(vault
                    .list_slots()?
                    .into_iter()
                    .map(|slot| {
                        let yubikey_factor_label =
                            slot.yubikey_config.as_ref().map(|config| match config {
                                YubiKeyConfig::OtpHmacSha1 { slot: otp_slot, .. } => {
                                    format!("yubikey-otp-slot-{}", otp_slot.number())
                                }
                                YubiKeyConfig::Fido2HmacSecret { .. } => {
                                    "yubikey-fido2-hmac-secret".to_owned()
                                }
                            });
                        KeySlotView {
                            slot_id: slot.slot_id,
                            label: slot.label.clone(),
                            requires_keyfile: slot.requires_keyfile,
                            keychain_backed: inner.keychain.has_slot_key(&slot.slot_id),
                            has_yubikey: slot.yubikey_config.is_some(),
                            yubikey_factor_label,
                            created_at_unix: slot.created_at_unix,
                            active: slot.slot_id == active,
                        }
                    })
                    .collect())
            })?;
            Ok(DaemonResponse::Slots { slots })
        }
        DaemonRequest::AddUnlockSlot {
            ref label,
            ref current,
            ref new_keyfile_path,
            generate_keyfile,
            reuse_current_keyfiles,
            yubikey_slot,
            yubikey_fido2,
            new_yubikey_serial,
            ref new_fido2_pin,
        } => Ok(add_unlock_slot(
            inner,
            label,
            current,
            new_keyfile_path,
            generate_keyfile,
            reuse_current_keyfiles,
            yubikey_slot,
            yubikey_fido2,
            new_yubikey_serial,
            new_fido2_pin,
            now,
        )?),
        DaemonRequest::RotateMasterPassword {
            ref current,
            ref new_password,
        } => Ok(rotate_master_password(inner, current, new_password, now)?),
        DaemonRequest::RevokeSlot {
            slot_id,
            allow_active,
            ref current,
        } => {
            revoke_slot(inner, slot_id, allow_active, current, now, false)?;
            Ok(DaemonResponse::Ack)
        }
        DaemonRequest::RevokeBiometricSlot {
            slot_id,
            allow_active,
            ref current,
        } => {
            revoke_slot(inner, slot_id, allow_active, current, now, true)?;
            Ok(DaemonResponse::Ack)
        }
        DaemonRequest::EnrollBiometricSlot {
            ref device_label,
            ref current,
            yubikey_slot,
            yubikey_fido2,
            new_yubikey_serial,
            ref new_fido2_pin,
        } => Ok(enroll_biometric(
            inner,
            device_label,
            current,
            yubikey_slot,
            yubikey_fido2,
            new_yubikey_serial,
            new_fido2_pin,
            now,
        )?),
        DaemonRequest::ExportPubkey => {
            let public_key = lock_session(inner)?.with_vault(now, |vault| {
                Ok(RecipientKeyBundle::from_public_key(vault.public_key()))
            })?;
            Ok(DaemonResponse::PublicKey { public_key })
        }
        DaemonRequest::ListSharedFolders => {
            let folders = lock_session(inner)?.with_vault(now, |vault| {
                Ok(vault
                    .list_shared_folders()?
                    .into_iter()
                    .map(|folder| SharedFolderView {
                        folder_id: folder.folder_id,
                        name: folder.name.clone(),
                        key_epoch: folder.key_epoch,
                        member_count: folder.member_count,
                        is_owner: folder.is_owner,
                    })
                    .collect())
            })?;
            Ok(DaemonResponse::Folders { folders })
        }
        DaemonRequest::ListFolderMembers { folder_id } => {
            let (name, key_epoch, members) = lock_session(inner)?.with_vault(now, |vault| {
                let record = vault.shared_folder_record(&folder_id)?;
                let meta = record
                    .shared_folder
                    .as_ref()
                    .ok_or(VaultError::AuthenticationFailed)?;
                let members = meta
                    .members
                    .iter()
                    .map(|member| crate::protocol::SharedFolderMemberView {
                        label: member.label.clone(),
                        fingerprint: member.fingerprint.clone(),
                        is_owner: member.fingerprint == meta.owner_fingerprint,
                    })
                    .collect::<Vec<_>>();
                Ok((record.title.clone(), meta.key_epoch, members))
            })?;
            Ok(DaemonResponse::FolderMembers {
                folder_id,
                name,
                key_epoch,
                members,
            })
        }
        DaemonRequest::UnshareFolderItem { id } => {
            let now_unix = current_unix_seconds()?;
            let mut session = lock_session(inner)?;
            let (new_id, attachments) = session.with_vault_mut(now, |vault| {
                let existing = vault.get_item(&id)?;
                if existing.trashed_at_unix.is_some() {
                    return Err(VaultError::Crypto(
                        "restore item from Trash before unsharing",
                    ));
                }
                let Some(shared_fid) = existing.folder_id else {
                    return Err(VaultError::Crypto("item is not in a shared folder"));
                };
                let mut personal_clone = existing;
                if personal_clone.personal_folder_id.is_some() {
                    personal_clone.personal_folder_id =
                        vault.get_item_summary(&id)?.personal_folder_id;
                }
                personal_clone.folder_id = None;
                personal_clone.updated_at_unix = now_unix.max(personal_clone.updated_at_unix);
                let attachments: Vec<_> = vault
                    .list_files_filtered(Some(shared_fid), Some(id))?
                    .into_iter()
                    .filter(|att| att.trashed_at_unix.is_none())
                    .collect();
                let created_id = vault.add_item(&personal_clone)?;
                Ok((created_id, attachments))
            })?;
            session.sync_summary_index_items(&[new_id]);
            for att in &attachments {
                let clone_res = session.with_vault_mut(now, |vault| {
                    let dec = vault.get_file(&att.id)?;
                    vault.add_file(NewFileInput {
                        filename: att.filename.clone(),
                        mime_type: att.mime_type.clone(),
                        notes: att.notes.clone(),
                        updated_at_unix: now_unix,
                        folder_id: None,
                        parent_id: Some(new_id),
                        bytes: &dec.bytes,
                    })
                });
                match clone_res {
                    Ok(_) => session.sync_summary_index_items(&[new_id]),
                    Err(err) => {
                        let _ = session.with_vault_mut(now, |vault| vault.delete_item(&new_id));
                        session.sync_summary_index_removed_item(new_id);
                        return Err(err.into());
                    }
                }
            }
            if let Err(err) = session.with_vault_mut(now, |vault| vault.delete_item(&id)) {
                let _ = session.with_vault_mut(now, |vault| vault.delete_item(&new_id));
                session.sync_summary_index_removed_item(new_id);
                return Err(err.into());
            }
            session.sync_summary_index_removed_item(id);
            Ok(DaemonResponse::ItemAdded { id: new_id })
        }
        DaemonRequest::CreateSharedFolder { ref name } => {
            validate_folder_name(name)?;
            let mut session = lock_session(inner)?;
            let folder_id =
                session.with_vault_mut(now, |vault| vault.create_shared_folder(name))?;
            session.sync_summary_index_folders(None);
            Ok(DaemonResponse::FolderCreated { folder_id })
        }
        DaemonRequest::InviteFolderMemberToPath {
            folder_id,
            ref member_label,
            ref recipient,
            ref out_path,
            ref step_up_auth,
        } => {
            let (profile_id, unlock_epoch) =
                require_human_step_up_for_shared_boundary(inner, step_up_auth.as_ref(), now)?;
            validate_slot_label(member_label)?;
            recipient.to_public_key()?;
            let post_now = Instant::now().max(now);
            let (out_path, validated_profile, validated_epoch) =
                validate_new_output(inner, out_path, post_now)?;
            if validated_profile != profile_id || validated_epoch != unlock_epoch {
                return Err(RequestError::Vault(VaultError::AuthenticationFailed));
            }
            let invite = lock_session(inner)?.with_vault_mut_bound(
                post_now,
                profile_id,
                unlock_epoch,
                false,
                |vault| vault.invite_folder_member(&folder_id, member_label, recipient),
            )?;
            write_json_new(&out_path, &invite)?;
            Ok(DaemonResponse::PathWritten { path: out_path })
        }
        DaemonRequest::AcceptFolderInviteFromPath { ref input_path } => {
            let (input_path, profile_id, unlock_epoch) = validate_input(inner, input_path, now)?;
            let invite: FolderInviteEnvelope = read_json_bounded(&input_path)?;
            let post_now = Instant::now().max(now);
            let mut session = lock_session(inner)?;
            let folder_id = session.with_vault_mut_bound(
                post_now,
                profile_id,
                unlock_epoch,
                false,
                |vault| vault.accept_folder_invite(&invite),
            )?;
            session.sync_summary_index_folders(None);
            Ok(DaemonResponse::FolderAccepted { folder_id })
        }
        DaemonRequest::RevokeFolderMemberToPath {
            folder_id,
            ref member_fingerprint,
            ref out_path,
            ref step_up_auth,
        } => {
            let (profile_id, unlock_epoch) =
                require_human_step_up_for_shared_boundary(inner, step_up_auth.as_ref(), now)?;
            let post_now = Instant::now().max(now);
            let (out_path, validated_profile, validated_epoch) =
                validate_new_output(inner, out_path, post_now)?;
            if validated_profile != profile_id || validated_epoch != unlock_epoch {
                return Err(RequestError::Vault(VaultError::AuthenticationFailed));
            }
            let bundle = lock_session(inner)?.with_vault_mut_bound(
                post_now,
                profile_id,
                unlock_epoch,
                false,
                |vault| vault.revoke_folder_member(&folder_id, member_fingerprint),
            )?;
            write_json_new(&out_path, &bundle)?;
            Ok(DaemonResponse::PathWritten { path: out_path })
        }
        DaemonRequest::SyncDataDirectory {
            folder_id,
            ref shared_dir,
        } => {
            let (target_profile, _) = lock_session(inner)?.unlocked_profile_with_epoch(now)?;
            let _sync_guard = lock_sync_for_profile(inner, target_profile.profile_id)?;
            let sync_now = Instant::now().max(now);
            let (profile, unlock_epoch) =
                lock_session(inner)?.unlocked_profile_with_epoch(sync_now)?;
            if profile.profile_id != target_profile.profile_id {
                return Err(RequestError::Vault(VaultError::AuthenticationFailed));
            }
            let binding = SyncSessionBinding {
                profile_id: profile.profile_id,
                unlock_epoch,
                background: false,
            };
            if let Some(folder_id) = folder_id {
                let target_dir = shared_dir.as_ref().unwrap_or(&profile.data_dir);
                let data_dir = validate_data_dir_isolation(
                    target_dir,
                    &inner.state_dir,
                    &inner.runtime_dir,
                    false,
                )?;
                let is_primary_data_dir = shared_dir.is_none()
                    || crate::profiles::paths_equal(&data_dir, &profile.data_dir);
                let report = sync_shared_pool(
                    inner,
                    &data_dir,
                    folder_id,
                    binding,
                    None,
                    SharedPushMode::FullCheckpoint,
                    is_primary_data_dir,
                )?;
                Ok(DaemonResponse::SyncReport { report })
            } else {
                if shared_dir.is_some() {
                    return Err(RequestError::Vault(VaultError::Crypto(
                        "personal sync always uses the active Vault Data Folder",
                    )));
                }
                let data_dir = validate_data_dir_isolation(
                    &profile.data_dir,
                    &inner.state_dir,
                    &inner.runtime_dir,
                    false,
                )?;
                let mut report = sync_pool(inner, &data_dir, binding, None)?;
                let (folders, pending_shared) = sync_read(inner, now, binding, |vault| {
                    Ok((
                        vault.list_shared_folders()?,
                        vault.pending_shared_folder_pushes()?,
                    ))
                })?;
                let mut pending_by_folder: BTreeMap<
                    Uuid,
                    coyote_vault_core::sync::PendingSharedFolderPush,
                > = pending_shared
                    .into_iter()
                    .map(|entry| (entry.folder_id, entry))
                    .collect();
                for folder in folders {
                    let push_mode = match pending_by_folder.remove(&folder.folder_id) {
                        None => SharedPushMode::None,
                        Some(pending)
                            if pending.full_checkpoint || pending.dirty_record_ids.is_empty() =>
                        {
                            SharedPushMode::FullCheckpoint
                        }
                        Some(pending) => SharedPushMode::Delta(pending.dirty_record_ids),
                    };
                    match sync_shared_pool(
                        inner,
                        &data_dir,
                        folder.folder_id,
                        binding,
                        None,
                        push_mode,
                        true,
                    ) {
                        Ok(shared_report) => {
                            report.inserted =
                                report.inserted.saturating_add(shared_report.inserted);
                            report.merged = report.merged.saturating_add(shared_report.merged);
                            report.unchanged =
                                report.unchanged.saturating_add(shared_report.unchanged);
                            report.skipped_invalid = report
                                .skipped_invalid
                                .saturating_add(shared_report.skipped_invalid);
                        }
                        Err(VaultError::UpdateRequired { .. }) => {}
                        Err(error) => return Err(RequestError::Vault(error)),
                    }
                }
                Ok(DaemonResponse::SyncReport { report })
            }
        }
        DaemonRequest::SetRelayToken { ref token } => {
            lock_session(inner)?.with_vault(now, |_| Ok(()))?;
            crate::sync_transport::store_relay_token(inner.keychain.as_ref(), token.as_str())?;
            Ok(DaemonResponse::Ack)
        }
        DaemonRequest::ClearRelayToken => {
            lock_session(inner)?.with_vault(now, |_| Ok(()))?;
            crate::sync_transport::clear_relay_token(inner.keychain.as_ref())?;
            Ok(DaemonResponse::Ack)
        }
        DaemonRequest::ListPersonalFolders => {
            let folders = lock_session(inner)?.with_vault(now, |vault| {
                Ok(vault
                    .list_personal_folders()?
                    .into_iter()
                    .map(|folder| crate::protocol::PersonalFolderView {
                        folder_id: folder.folder_id,
                        revision: folder.revision,
                        name: folder.name.clone(),
                        updated_at_unix: folder.updated_at_unix,
                    })
                    .collect())
            })?;
            Ok(DaemonResponse::PersonalFolders { folders })
        }
        DaemonRequest::CreatePersonalFolder { ref name } => {
            let mut session = lock_session(inner)?;
            let folder_id =
                session.with_vault_mut(now, |vault| vault.create_personal_folder(name))?;
            session.sync_summary_index_folders(None);
            Ok(DaemonResponse::PersonalFolderCreated { folder_id })
        }
        DaemonRequest::RenamePersonalFolder {
            folder_id,
            ref name,
        } => {
            let mut session = lock_session(inner)?;
            let revision = session
                .with_vault_mut(now, |vault| vault.rename_personal_folder(&folder_id, name))?;
            session.sync_summary_index_folders(None);
            Ok(DaemonResponse::PersonalFolderUpdated { revision })
        }
        DaemonRequest::DeletePersonalFolder { folder_id } => {
            let mut session = lock_session(inner)?;
            let unfiled_ids =
                session.with_vault_mut(now, |vault| vault.delete_personal_folder(&folder_id))?;
            session.sync_summary_index_folders_and_items(Some(folder_id), &unfiled_ids);
            Ok(DaemonResponse::Ack)
        }
        DaemonRequest::GenerateSshKey {
            algorithm,
            ref comment,
        } => {
            lock_session(inner)?.with_vault(now, |_| Ok(()))?;
            let generated =
                coyote_vault_core::ssh::generate_openssh_keypair(algorithm, comment.as_deref())?;
            Ok(DaemonResponse::SshKeyGenerated {
                key_type: generated.key_type,
                public_key: generated.public_key,
                private_key: SensitiveString::new(generated.private_key.as_str()),
                fingerprint: generated.fingerprint,
            })
        }
        DaemonRequest::InspectSshKey {
            ref public_key,
            ref private_key,
        } => {
            lock_session(inner)?.with_vault(now, |_| Ok(()))?;
            let metadata = coyote_vault_core::ssh::inspect_openssh_key(
                public_key.as_deref(),
                private_key.as_ref().map(|value| value.as_str()),
            )?;
            Ok(DaemonResponse::SshKeyInspected {
                key_type: metadata.key_type,
                public_key: metadata.public_key,
                fingerprint: metadata.fingerprint,
            })
        }
        DaemonRequest::AuditLookout { ref auth } => {
            let (profile_id, unlock_epoch) =
                verify_step_up_auth(inner, auth, "run a full Lookout security scan", now)?;
            let now_unix = current_unix_seconds()?;
            let post_now = Instant::now().max(now);
            let mut session = lock_session(inner)?;
            let report = session.with_vault_mut_bound(
                post_now,
                profile_id,
                unlock_epoch,
                false,
                |vault| vault.run_full_lookout_scan(now_unix),
            )?;
            session.mark_lookout_step_up_verified_bound(post_now, profile_id, unlock_epoch)?;
            Ok(DaemonResponse::Lookout { report })
        }
        DaemonRequest::SnoozeLookoutNudge => {
            let now_unix = current_unix_seconds()?;
            lock_session(inner)?.with_vault_mut(now, |vault| {
                vault.snooze_lookout_nudge(now_unix).map(|_| ())
            })?;
            Ok(DaemonResponse::Ack)
        }
        DaemonRequest::AcknowledgeHarvestIncident {
            incident_id,
            ref auth,
        } => {
            let (profile_id, unlock_epoch) =
                require_human_step_up_for_harvest_dismissal(inner, auth, now)?;
            let now_unix = current_unix_seconds()?;
            let post_now = Instant::now().max(now);
            lock_session(inner)?.with_vault_mut_bound(
                post_now,
                profile_id,
                unlock_epoch,
                false,
                |vault| vault.acknowledge_harvest_incident(&incident_id, now_unix),
            )?;
            Ok(DaemonResponse::Ack)
        }
        DaemonRequest::ExportVaultToPath {
            ref auth,
            format,
            ref out_path,
            ref kdbx_password,
            include_trashed,
        } => {
            let (out_path, validated_profile, validated_epoch) =
                validate_export_output(inner, out_path, format, now)?;
            let (profile_id, unlock_epoch) =
                verify_step_up_auth(inner, auth, "export your Coyote vault", now)?;
            if validated_profile != profile_id || validated_epoch != unlock_epoch {
                return Err(RequestError::Vault(VaultError::AuthenticationFailed));
            }
            let now_unix = current_unix_seconds()?;
            let kdf_params = fresh_kdf_params(inner)?;
            let post_now = Instant::now().max(now);
            let mut session = lock_session(inner)?;
            let prehydrated = session.peek_fresh_export_summaries_bound(
                post_now,
                profile_id,
                unlock_epoch,
                include_trashed,
            )?;
            let report = session.with_vault_mut_bound(
                post_now,
                profile_id,
                unlock_epoch,
                false,
                |vault| {
                    crate::export_vault::export_vault_to_path_with_summaries(
                        vault,
                        crate::export_vault::ExportVaultOptions {
                            format,
                            out_path: &out_path,
                            kdbx_password: kdbx_password.as_ref().map(SensitiveString::as_str),
                            kdf_params: &kdf_params,
                            include_trashed,
                            now_unix,
                        },
                        prehydrated,
                    )
                },
            )?;
            Ok(DaemonResponse::VaultExported { report })
        }
        ref secret_req @ (DaemonRequest::CopyItemSecret { id, field }
        | DaemonRequest::RevealItemSecret { id, field }) => {
            let now_unix = current_unix_seconds()?;
            let access_kind = if matches!(secret_req, DaemonRequest::CopyItemSecret { .. }) {
                SecretAccessKind::SecretCopy
            } else {
                SecretAccessKind::SecretFieldReveal
            };
            let value = lock_session(inner)?.with_vault_monitored_item(
                now,
                now_unix,
                id,
                access_kind,
                |_vault, record| {
                    let value = match field {
                        crate::protocol::CopySecretField::PrimarySecret => match record.item_type {
                            ItemType::Login | ItemType::ApiCredential => record.password.clone(),
                            ItemType::SecureNote => record.notes.clone().unwrap_or_default(),
                            ItemType::PaymentCard => match &record.details {
                                Some(ItemDetails::PaymentCard(card)) => card.card_number.clone(),
                                _ => return Err(VaultError::Crypto("item has no card number")),
                            },
                            ItemType::Identity => match &record.details {
                                Some(ItemDetails::Identity(identity)) => {
                                    identity.id_number.clone().unwrap_or_default()
                                }
                                _ => return Err(VaultError::Crypto("item has no identity number")),
                            },
                            ItemType::SshKey => match &record.details {
                                Some(ItemDetails::SshKey(ssh)) => ssh.private_key.clone(),
                                _ => return Err(VaultError::Crypto("item has no private key")),
                            },
                        },
                        crate::protocol::CopySecretField::CardCvv
                        | crate::protocol::CopySecretField::CardPin => match &record.details {
                            Some(ItemDetails::PaymentCard(card)) => {
                                if matches!(field, crate::protocol::CopySecretField::CardCvv) {
                                    card.cvv.clone().unwrap_or_default()
                                } else {
                                    card.pin.clone().unwrap_or_default()
                                }
                            }
                            _ => return Err(VaultError::Crypto("item has no card secret")),
                        },
                        crate::protocol::CopySecretField::CustomField { index } => record
                            .custom_fields
                            .get(index)
                            .ok_or(VaultError::Crypto("custom field not found"))?
                            .value
                            .clone(),
                    };
                    if value.is_empty() {
                        return Err(VaultError::Crypto("requested secret is empty"));
                    }
                    Ok(value)
                },
            )?;
            Ok(DaemonResponse::SecretValue {
                value: SensitiveString::new(value),
            })
        }
        DaemonRequest::TrashItem { id } => {
            let mut session = lock_session(inner)?;
            let (revision, summary) =
                session.with_vault_mut(now, |vault| vault.trash_item_with_summary(&id))?;
            session.sync_summary_index_upserted_summary(summary);
            Ok(DaemonResponse::ItemUpdated { revision })
        }
        DaemonRequest::RestoreItem { id } => {
            let mut session = lock_session(inner)?;
            let (revision, summary) =
                session.with_vault_mut(now, |vault| vault.restore_item_with_summary(&id))?;
            session.sync_summary_index_upserted_summary(summary);
            Ok(DaemonResponse::ItemUpdated { revision })
        }
        DaemonRequest::TrashFile { file_id } => {
            let mut session = lock_session(inner)?;
            let (revision, parent_id) = session.with_vault_mut(now, |vault| {
                let parent = vault
                    .get_file_summary(&file_id)
                    .ok()
                    .and_then(|f| f.parent_id);
                let rev = vault.trash_file(&file_id)?;
                Ok((rev, parent))
            })?;
            let parents: Vec<Uuid> = parent_id.into_iter().collect();
            session.sync_summary_index_items(&parents);
            Ok(DaemonResponse::FileUpdated { revision })
        }
        DaemonRequest::RestoreFile { file_id } => {
            let mut session = lock_session(inner)?;
            let (revision, parent_id) = session.with_vault_mut(now, |vault| {
                let parent = vault
                    .get_file_summary(&file_id)
                    .ok()
                    .and_then(|f| f.parent_id);
                let rev = vault.restore_file(&file_id)?;
                Ok((rev, parent))
            })?;
            let parents: Vec<Uuid> = parent_id.into_iter().collect();
            session.sync_summary_index_items(&parents);
            Ok(DaemonResponse::FileUpdated { revision })
        }
        DaemonRequest::EmptyTrash => {
            let mut session = lock_session(inner)?;
            let purged_entries = session.with_vault_mut(now, Vault::empty_trash_entries)?;
            let purged = purged_entries.len();
            let purged_ids: Vec<Uuid> = purged_entries
                .into_iter()
                .map(|(record_id, _)| record_id)
                .collect();
            session.sync_summary_index_removed_items(&purged_ids);
            Ok(DaemonResponse::TrashEmptied { purged })
        }
        DaemonRequest::SetItemFavorite { id, favorite } => {
            let mut session = lock_session(inner)?;
            let (revision, summary) = session.with_vault_mut(now, |vault| {
                vault.set_item_favorite_with_summary(&id, favorite)
            })?;
            session.sync_summary_index_upserted_summary(summary);
            Ok(DaemonResponse::ItemUpdated { revision })
        }
        DaemonRequest::Import1PuxFromPath {
            ref input_path,
            include_archived,
            include_trashed,
            create_vault_folders,
            dry_run,
        } => {
            let (profile_id, unlock_epoch, mut existing_folders) = {
                let mut session = lock_session(inner)?;
                let (profile, epoch) = session.unlocked_profile_with_epoch(now)?;
                let folders =
                    session.with_vault_bound(now, profile.profile_id, epoch, false, |vault| {
                        Ok(vault
                            .list_personal_folders()?
                            .into_iter()
                            .map(|folder| (folder.folder_id, folder.name.clone()))
                            .collect::<Vec<_>>())
                    })?;
                (profile.profile_id, epoch, ZeroizeFolderList(folders))
            };
            let (input_path, validated_profile, validated_epoch) =
                validate_1pux_input(inner, input_path, now)?;
            if validated_profile != profile_id || validated_epoch != unlock_epoch {
                return Err(RequestError::Vault(VaultError::AuthenticationFailed));
            }
            let failpoint_path = input_path.clone();
            let worker_folders = std::mem::take(&mut existing_folders.0);
            let (created_raw, entries_raw, report) = crate::archive_worker::parse_1pux_in_worker(
                inner.archive_worker_path.as_deref(),
                worker_folders,
                input_path,
                crate::import_1pux::OnePuxImportOptions {
                    include_archived,
                    include_trashed,
                    create_vault_folders,
                    dry_run,
                },
            )?;
            let created_folders = ZeroizeFolderList(created_raw);
            let entries = crate::archive_worker::ZeroizePreparedGuard(entries_raw);
            coyote_vault_core::failpoints::check(
                &failpoint_path,
                coyote_vault_core::failpoints::CoreFailpoint::AfterArchiveWorkerParse,
            )?;
            if !dry_run {
                let post_now = Instant::now().max(now);
                let mut session = lock_session(inner)?;
                let (_imported_ids, summaries) = session.with_vault_mut_bound(
                    post_now,
                    profile_id,
                    unlock_epoch,
                    false,
                    |vault| {
                        vault.import_prepared_entries_with_folders_and_summaries(
                            &created_folders.0,
                            &entries.0,
                        )
                    },
                )?;
                session.sync_summary_index_folders_and_summaries(None, summaries);
            } else {
                let post_now = Instant::now().max(now);
                lock_session(inner)?.with_vault_bound(
                    post_now,
                    profile_id,
                    unlock_epoch,
                    false,
                    |_| Ok(()),
                )?;
            }
            Ok(DaemonResponse::OnePuxImported { report })
        }
        DaemonRequest::ImportKdbxFromPath {
            ref input_path,
            ref kdbx_password,
            ref keyfile_path,
            include_recycle_bin,
            create_group_folders,
            dry_run,
        } => {
            let (profile_id, unlock_epoch, mut existing_folders) = {
                let mut session = lock_session(inner)?;
                let (profile, epoch) = session.unlocked_profile_with_epoch(now)?;
                let folders =
                    session.with_vault_bound(now, profile.profile_id, epoch, false, |vault| {
                        Ok(vault
                            .list_personal_folders()?
                            .into_iter()
                            .map(|folder| (folder.folder_id, folder.name.clone()))
                            .collect::<Vec<_>>())
                    })?;
                (profile.profile_id, epoch, ZeroizeFolderList(folders))
            };
            let (input_path, validated_profile, validated_epoch) =
                validate_kdbx_input(inner, input_path, now)?;
            if validated_profile != profile_id || validated_epoch != unlock_epoch {
                return Err(RequestError::Vault(VaultError::AuthenticationFailed));
            }
            let keyfile_path = if let Some(kf) = keyfile_path.as_deref() {
                let (resolved_kf, kf_profile, kf_epoch) =
                    validate_kdbx_keyfile_input(inner, kf, &input_path, now)?;
                if kf_profile != profile_id || kf_epoch != unlock_epoch {
                    return Err(RequestError::Vault(VaultError::AuthenticationFailed));
                }
                Some(resolved_kf)
            } else {
                None
            };
            let failpoint_path = input_path.clone();
            let worker_folders = std::mem::take(&mut existing_folders.0);
            let (created_raw, entries_raw, report) = crate::archive_worker::parse_kdbx_in_worker(
                inner.archive_worker_path.as_deref(),
                worker_folders,
                input_path,
                kdbx_password.as_ref().map(SensitiveString::as_str),
                keyfile_path,
                crate::import_kdbx::KdbxImportOptions {
                    include_recycle_bin,
                    create_group_folders,
                    dry_run,
                },
            )?;
            let created_folders = ZeroizeFolderList(created_raw);
            let entries = crate::archive_worker::ZeroizePreparedGuard(entries_raw);
            coyote_vault_core::failpoints::check(
                &failpoint_path,
                coyote_vault_core::failpoints::CoreFailpoint::AfterArchiveWorkerParse,
            )?;
            if !dry_run {
                let post_now = Instant::now().max(now);
                let mut session = lock_session(inner)?;
                let (_imported_ids, summaries) = session.with_vault_mut_bound(
                    post_now,
                    profile_id,
                    unlock_epoch,
                    false,
                    |vault| {
                        vault.import_prepared_entries_with_folders_and_summaries(
                            &created_folders.0,
                            &entries.0,
                        )
                    },
                )?;
                session.sync_summary_index_folders_and_summaries(None, summaries);
            } else {
                let post_now = Instant::now().max(now);
                lock_session(inner)?.with_vault_bound(
                    post_now,
                    profile_id,
                    unlock_epoch,
                    false,
                    |_| Ok(()),
                )?;
            }
            Ok(DaemonResponse::KdbxImported { report })
        }
        DaemonRequest::RotateRecoveryKit { ref current } => {
            Ok(rotate_recovery_kit(inner, current, now)?)
        }
        DaemonRequest::RetrievePendingRecoveryKit { ref current } => {
            Ok(retrieve_pending_recovery_kit(inner, current, now)?)
        }
        DaemonRequest::FinalizeRecoveryKitRotation => {
            Ok(finalize_recovery_kit_rotation(inner, now)?)
        }
        DaemonRequest::CompactDataDirectory => Ok(compact_data_directory(inner, now)?),
        DaemonRequest::CompactTombstones { max_age_ms } => {
            let count = lock_session(inner)?
                .with_vault_mut(now, |vault| vault.compact_tombstones(max_age_ms))?;
            Ok(DaemonResponse::Compacted { count })
        }
        DaemonRequest::WatchVaultActivity {
            since_seq,
            since_vault_generation,
            known_unlocked,
            timeout_ms,
        } => {
            let clamped_ms = timeout_ms.min(MAX_ACTIVITY_WATCH_TIMEOUT_MS);
            let activity = inner.activity_notifier.wait_for_change(
                since_seq,
                since_vault_generation,
                known_unlocked,
                Duration::from_millis(clamped_ms),
            );
            Ok(DaemonResponse::VaultActivity { activity })
        }
        DaemonRequest::GetIntegrationCapabilities => {
            let host_prefs = load_host_preferences(&inner.state_dir);
            let capabilities = lock_session(inner)?.with_vault(now, |vault| {
                let settings = vault.integration_settings()?;
                Ok(inner
                    .provider_registry
                    .capabilities(&settings, host_prefs.hibp_raw_dump_path.as_deref()))
            })?;
            Ok(DaemonResponse::IntegrationCapabilities { capabilities })
        }
        DaemonRequest::UpdateIntegrationSettings {
            simplelogin_mode,
            ref simplelogin_api_key,
            clear_simplelogin_key,
            ref simplelogin_base_url,
            ref simplelogin_default_mailbox_ids,
            simplelogin_share_hostname,
            hibp_account_mode,
            ref hibp_api_key,
            clear_hibp_key,
            hibp_rpm_limit,
            ref hibp_raw_dump_path,
            clear_hibp_raw_dump_path,
        } => {
            let mut session = lock_session(inner)?;
            let host_prefs = load_host_preferences(&inner.state_dir);
            let capabilities = session.with_vault_mut(now, |vault| {
                let existing = vault.integration_settings()?;
                let (updated, next_host_prefs) = build_updated_settings_and_prefs(
                    &existing,
                    host_prefs,
                    &inner.state_dir,
                    &inner.runtime_dir,
                    simplelogin_mode,
                    simplelogin_api_key.as_ref(),
                    clear_simplelogin_key,
                    simplelogin_base_url.as_deref(),
                    simplelogin_default_mailbox_ids.clone(),
                    simplelogin_share_hostname,
                    hibp_account_mode,
                    hibp_api_key.as_ref(),
                    clear_hibp_key,
                    hibp_rpm_limit,
                    hibp_raw_dump_path.as_deref(),
                    clear_hibp_raw_dump_path,
                )?;
                let caps = inner
                    .provider_registry
                    .capabilities(&updated, next_host_prefs.hibp_raw_dump_path.as_deref());
                vault.set_integration_settings(updated)?;
                save_host_preferences(&inner.state_dir, &next_host_prefs)?;
                Ok(caps)
            })?;
            Ok(DaemonResponse::IntegrationCapabilities { capabilities })
        }
        DaemonRequest::FetchAliasOptions {
            ref url_or_host,
            ref title,
        } => {
            let settings = lock_session(inner)?.with_vault(now, Vault::integration_settings)?;
            let options = execute_fetch_alias_options(
                &inner.provider_registry,
                &settings,
                url_or_host.as_deref(),
                title.as_deref(),
            )?;
            drop(settings);
            Ok(DaemonResponse::AliasOptions { options })
        }
        DaemonRequest::CreateRandomAlias { kind, ref note } => {
            let settings = lock_session(inner)?.with_vault(now, Vault::integration_settings)?;
            let created = execute_create_random_alias(
                &inner.provider_registry,
                &settings,
                kind,
                note.as_deref(),
            )?;
            drop(settings);
            Ok(DaemonResponse::AliasCreated { created })
        }
        DaemonRequest::CreateCustomAlias {
            ref alias_prefix,
            ref signed_suffix,
            ref mailbox_ids,
            ref note,
            ref name,
        } => {
            let settings = lock_session(inner)?.with_vault(now, Vault::integration_settings)?;
            let created = execute_create_custom_alias(
                &inner.provider_registry,
                &settings,
                alias_prefix.clone(),
                signed_suffix.clone(),
                mailbox_ids.clone(),
                note.clone(),
                name.clone(),
            )?;
            drop(settings);
            Ok(DaemonResponse::AliasCreated { created })
        }
        DaemonRequest::StartBreachAudit {
            ref auth,
            force_refresh,
        } => {
            let (bound_pid, bound_epoch, already_verified) = {
                let mut session = lock_session(inner)?;
                let (profile, epoch) = session
                    .unlocked_profile_with_epoch_background(now)
                    .ok_or(VaultError::AuthenticationFailed)?;
                let verified = session.is_lookout_step_up_verified(now);
                (profile.profile_id, epoch, verified)
            };
            if !already_verified {
                let Some(step_up) = auth.as_ref() else {
                    return Err(RequestError::StepUpRequired(
                        "Step-Up authentication is required before checking data breaches",
                    ));
                };
                let (step_pid, step_epoch) = verify_step_up_auth(
                    inner,
                    step_up,
                    "check vault items against data breaches",
                    now,
                )?;
                if step_pid != bound_pid || step_epoch != bound_epoch {
                    return Err(RequestError::Vault(VaultError::AuthenticationFailed));
                }
                let post_now = Instant::now().max(now);
                lock_session(inner)?.mark_lookout_step_up_verified_bound(
                    post_now,
                    bound_pid,
                    bound_epoch,
                )?;
            } else if let Some(step_up) = auth.as_ref() {
                let (step_pid, step_epoch) = verify_step_up_auth(
                    inner,
                    step_up,
                    "check vault items against data breaches",
                    now,
                )?;
                if step_pid != bound_pid || step_epoch != bound_epoch {
                    return Err(RequestError::Vault(VaultError::AuthenticationFailed));
                }
            } else {
                let post_now = Instant::now().max(now);
                let mut session = lock_session(inner)?;
                let (verified_profile, verified_epoch) =
                    session.unlocked_profile_with_epoch(post_now)?;
                if verified_profile.profile_id != bound_pid || verified_epoch != bound_epoch {
                    return Err(RequestError::Vault(VaultError::AuthenticationFailed));
                }
            }
            Ok(start_breach_audit(
                inner,
                bound_pid,
                bound_epoch,
                force_refresh,
                Instant::now().max(now),
            )?)
        }
        DaemonRequest::GetBreachAuditStatus => Ok(get_breach_audit_status(inner, now)?),
        DaemonRequest::CancelBreachAudit => {
            inner.breach_coordinator.request_cancel();
            Ok(get_breach_audit_status(inner, now)?)
        }
        DaemonRequest::GetEmergencyRecoveryStatus => Ok(get_emergency_recovery_status(inner, now)?),
        DaemonRequest::ExportContactCardToPath { ref out_path } => {
            Ok(export_contact_card_to_path(inner, out_path, now)?)
        }
        DaemonRequest::LoadContactCardFromPath { ref input_path } => {
            Ok(load_contact_card_from_path(inner, input_path, now)?)
        }
        DaemonRequest::ConfigureEmergencyRecovery {
            ref owner_display_name,
            threshold,
            cooldown_hours,
            ref verification_question,
            ref guardians,
            ref invite_out_dir,
            ref current,
        } => Ok(configure_emergency_recovery(
            inner,
            ConfigureEmergencyOptions {
                owner_display_name: owner_display_name.as_deref(),
                threshold,
                cooldown_hours,
                verification_question: verification_question.as_deref(),
                guardians,
                invite_out_dir: invite_out_dir.as_deref(),
                current,
            },
            now,
        )?),
        DaemonRequest::SaveGuardianInviteToPath {
            ref invite_token,
            ref out_path,
        } => Ok(save_guardian_invite_to_path(
            inner,
            invite_token,
            out_path,
            now,
        )?),
        DaemonRequest::DisableEmergencyRecovery { ref current } => {
            Ok(disable_emergency_recovery(inner, current, now)?)
        }
        DaemonRequest::AcceptGuardianInvite { ref invite_token } => {
            Ok(accept_guardian_invite_token(inner, invite_token, now)?)
        }
        DaemonRequest::AcceptGuardianInviteFromPath { ref input_path } => {
            Ok(accept_guardian_invite_from_path(inner, input_path, now)?)
        }
        DaemonRequest::ListGuardianPasses => Ok(list_guardian_passes(inner, now)?),
        DaemonRequest::DeleteGuardianPass { pass_id } => {
            Ok(delete_guardian_pass(inner, pass_id, now)?)
        }
        DaemonRequest::InspectEmergencyRecoveryRequest {
            pass_id,
            ref request_token,
        } => Ok(inspect_emergency_recovery_request(
            inner,
            pass_id,
            request_token,
            now,
        )?),
        DaemonRequest::StartGuardianRecoveryClaim {
            pass_id,
            ref request_token,
            ref current,
        } => Ok(start_guardian_recovery_claim(
            inner,
            pass_id,
            request_token,
            current,
            now,
        )?),
        DaemonRequest::ExportGuardianLocatorToken {
            pass_id,
            ref request_token,
            ref current,
        } => Ok(export_guardian_locator_token(
            inner,
            pass_id,
            request_token,
            current,
            now,
        )?),
        DaemonRequest::ApproveGuardianRecoveryShare {
            pass_id,
            ref challenge_token,
            ref current,
        } => Ok(approve_guardian_recovery_share(
            inner,
            pass_id,
            challenge_token,
            current,
            now,
        )?),
        DaemonRequest::CancelGuardianRecoveryClaim { pass_id } => {
            Ok(cancel_guardian_recovery_claim(inner, pass_id, now)?)
        }
        DaemonRequest::BeginEmergencyRecoveryCeremony {
            ref data_dir,
            ref requester_note,
        } => Ok(begin_emergency_recovery_ceremony(
            inner,
            data_dir,
            requester_note.as_deref(),
        )?),
        DaemonRequest::ResumeEmergencyRecoveryCeremony => {
            Ok(resume_emergency_recovery_ceremony(inner)?)
        }
        DaemonRequest::ApplyEmergencyLocatorToken { ref locator_token } => {
            Ok(apply_emergency_locator_token(inner, locator_token)?)
        }
        DaemonRequest::SubmitEmergencyShareReply { ref reply_token } => {
            Ok(submit_emergency_share_reply(inner, reply_token)?)
        }
        DaemonRequest::CompleteEmergencyRecovery {
            ref display_name,
            ref new_master_password,
            remember_in_keychain,
            ref keyfile_path,
            enroll_biometric,
        } => Ok(complete_emergency_recovery(
            inner,
            CompleteEmergencyOptions {
                display_name: display_name.as_deref(),
                new_master_password,
                remember_in_keychain,
                keyfile_path: keyfile_path.as_ref(),
                enroll_biometric_requested: enroll_biometric,
            },
            now,
        )?),
        DaemonRequest::CancelEmergencyRecoveryCeremony => {
            Ok(cancel_emergency_recovery_ceremony(inner)?)
        }
        DaemonRequest::BeginBrowserPairing { ref label } => {
            Ok(begin_browser_pairing(inner, label, now)?)
        }
        DaemonRequest::ListBrowserPairings => Ok(list_browser_pairings(inner, now)?),
        DaemonRequest::RevokeBrowserPairing { pairing_id } => {
            Ok(revoke_browser_pairing(inner, pairing_id, now)?)
        }
        DaemonRequest::InstallBrowserNativeHost {
            ref chrome_extension_ids,
            ref firefox_extension_ids,
        } => Ok(install_browser_native_host(
            inner,
            chrome_extension_ids,
            firefox_extension_ids,
            now,
        )?),
        DaemonRequest::BrowserBridgeStatus {
            ref extension_origin,
            ref auth,
        } => Ok(browser_bridge_status(
            inner,
            extension_origin,
            auth.as_ref(),
            now,
        )?),
        DaemonRequest::CompleteBrowserPairing {
            ref extension_origin,
            ref pairing_code,
            ref browser_label,
        } => Ok(complete_browser_pairing(
            inner,
            extension_origin,
            pairing_code.as_str(),
            browser_label.as_deref(),
            now,
        )?),
        DaemonRequest::BrowserUnlockWithBiometric {
            ref extension_origin,
            ref auth,
        } => Ok(browser_unlock_with_biometric(
            inner,
            extension_origin,
            auth,
            now,
        )?),
        DaemonRequest::BrowserListAutofillCandidates {
            ref extension_origin,
            ref auth,
            ref tab_origin,
            ref search_query,
        } => Ok(browser_list_autofill_candidates(
            inner,
            extension_origin,
            auth,
            tab_origin,
            search_query.as_deref(),
            now,
        )?),
        DaemonRequest::BrowserFillAutofillCredential {
            ref extension_origin,
            ref auth,
            ref tab_origin,
            item_id,
        } => Ok(browser_fill_autofill_credential(
            inner,
            extension_origin,
            auth,
            tab_origin,
            item_id,
            now,
        )?),
        DaemonRequest::BrowserCopyAutofillSecret {
            ref extension_origin,
            ref auth,
            ref tab_origin,
            item_id,
            copy_field,
        } => Ok(browser_copy_autofill_secret(
            inner,
            extension_origin,
            auth,
            tab_origin,
            item_id,
            copy_field,
            now,
        )?),
        DaemonRequest::BrowserLockVault {
            ref extension_origin,
            ref auth,
        } => Ok(browser_lock_vault(inner, extension_origin, auth, now)?),
        DaemonRequest::BrowserRevokeSelf {
            ref extension_origin,
            ref auth,
        } => Ok(browser_revoke_self(inner, extension_origin, auth)?),
        DaemonRequest::BrowserGenerateSecret {
            ref extension_origin,
            ref auth,
            kind,
        } => Ok(browser_generate_secret(
            inner,
            extension_origin,
            auth,
            kind,
            now,
        )?),
        DaemonRequest::BrowserCreateEmailAlias {
            ref extension_origin,
            ref auth,
            ref tab_origin,
            kind,
        } => Ok(browser_create_email_alias(
            inner,
            extension_origin,
            auth,
            tab_origin,
            kind,
            now,
        )?),
        DaemonRequest::BrowserSaveLogin {
            ref extension_origin,
            ref auth,
            ref tab_origin,
            ref title,
            ref username,
            ref password,
        } => Ok(browser_save_login(
            inner,
            extension_origin,
            auth,
            tab_origin,
            title,
            username,
            password,
            now,
        )?),
    })();
    let (maintenance_warning, pending_forced) = {
        let mut session = inner
            .session
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        (
            session.take_vault_maintenance_warning(),
            session.take_pending_forced_password_profiles(),
        )
    };
    if !pending_forced.is_empty() {
        persist_forced_password_profiles(inner, &pending_forced);
    }
    if let Some(_warning) = maintenance_warning
        && let Ok(mut slot) = inner.last_sync_error.lock()
    {
        *slot = Some(
            "Local cache checkpoint maintenance could not finish right now, though your change was saved."
                .to_owned(),
        );
    }
    if response.is_ok() {
        if (local_mutation || unlocks)
            && let Ok(response) = &response
        {
            note_local_mutation(inner, response);
        } else if local_posture_mutation {
            inner.bump_vault_generation();
        }
        if let Ok(DaemonResponse::SyncReport { report }) = &response {
            note_sync_report(inner, report);
        }
    }
    response
}

/// Synchronizes the active profile's `blind_channel_id` in both epoch-bound in-memory `Session`
/// metadata and `profiles.json` whenever the unlocked `.vault` cache reports a newer committed
/// channel hex ID.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state holding `session` and `state_dir`.
/// * `profile_id` - UUID of the active vault profile to reconcile.
/// * `unlock_epoch` - Monotonic unlock epoch binding the in-memory `Session` update.
/// * `actual_channel` - Authoritative lowercase hex `blind_channel_id` read from the unlocked `Vault`.
///
/// # Returns
/// `()` after best-effort in-memory and `profiles.json` channel metadata reconciliation.
fn self_heal_profile_channel(
    inner: &ServerInner,
    profile_id: Uuid,
    unlock_epoch: u64,
    actual_channel: &str,
) {
    if let Ok(mut session) = inner.session.lock() {
        session.update_active_profile_channel_bound(
            profile_id,
            unlock_epoch,
            actual_channel.to_owned(),
        );
    }
    let _reg_guard = inner
        .profile_registry_lock
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Ok(mut registry) = VaultProfileRegistry::load(&inner.state_dir)
        && registry
            .get(&profile_id)
            .is_some_and(|entry| entry.blind_channel_id != actual_channel)
    {
        registry.update_channel(&profile_id, actual_channel.to_owned());
        let _ = registry.save(&inner.state_dir);
    }
}

/// Reconciles any residual `distress_displaced_targets` once no in-process or external Distress
/// lease remains active: wipes stashed `.key` paths strictly if `baseline_cache_stamps` confirms
/// Stage-1/Stage-2 cache shred evidence on disk, and drops unverified stashed targets otherwise.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
///
/// # Returns
/// `()` after reconciling and clearing residual `distress_displaced_targets`.
fn finalize_expired_displaced_distress_targets(inner: &ServerInner) {
    if inner.has_any_active_distress() {
        return;
    }
    let drained = if let Ok(mut guard) = inner.distress_displaced_targets.lock() {
        if inner.has_any_active_distress() {
            return;
        }
        guard.profile_ids.clear();
        let dirs = std::mem::take(&mut guard.data_dirs);
        let paths = std::mem::take(&mut guard.keyfile_paths);
        let stamps = std::mem::take(&mut guard.baseline_cache_stamps);
        Some((dirs, paths, stamps))
    } else {
        None
    };
    if let Some((dirs, paths, stamps)) = drained
        && !paths.is_empty()
        && !stamps.is_empty()
        && any_snapshotted_cache_shredded(inner, &stamps, None)
    {
        let _artifact_guard = inner
            .distress_artifact_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        wipe_candidates_with_protected_data_dirs(&inner.state_dir, None, &dirs, &paths);
    }
}

/// Wipes candidate `.key` paths via [`distress::wipe_external_shred_keyfile_candidates`] while
/// refusing to touch any path overlapping `primary_data_dir` or any directory in `extra_data_dirs`.
///
/// # Arguments
/// * `state_dir` - Daemon private state directory containing `profiles.json` and `keys/`.
/// * `primary_data_dir` - Optional primary resident `data_dir` passed directly to `wipe_external_shred_keyfile_candidates`.
/// * `extra_data_dirs` - Additional stashed displaced `data_dir` paths protected from `.key` deletion.
/// * `paths` - Candidate `.key` paths to wipe outside all protected Vault Data Folders.
///
/// # Returns
/// `()` after isolated best-effort `.key` wiping.
fn wipe_candidates_with_protected_data_dirs(
    state_dir: &Path,
    primary_data_dir: Option<&Path>,
    extra_data_dirs: &[PathBuf],
    paths: &[PathBuf],
) {
    if paths.is_empty() {
        return;
    }
    let effective_primary =
        primary_data_dir.or_else(|| extra_data_dirs.first().map(PathBuf::as_path));
    let empty_reg = VaultProfileRegistry::default();
    let filtered: Vec<PathBuf> = paths
        .iter()
        .filter(|candidate| {
            !extra_data_dirs.iter().any(|dir| {
                crate::profiles::is_path_inside_any_data_dir(
                    candidate,
                    Some(dir.as_path()),
                    &empty_reg,
                )
            })
        })
        .cloned()
        .collect();
    distress::wipe_external_shred_keyfile_candidates(state_dir, effective_primary, &filtered);
}

/// RAII counter tracking an active `execute_matched_distress` or `neutralize_external_distress`
/// run so concurrent vault bootstrap or unlock operations fail closed instead of clearing
/// `watcher_paused` or dropping displaced resident `.key` paths.
struct ActiveDistressGuard<'a>(&'a ServerInner);

impl Drop for ActiveDistressGuard<'_> {
    /// Decrements `active_distress_count` when `execute_matched_distress` or
    /// `neutralize_external_distress` exits and reconciles residual `distress_displaced_targets`
    /// strictly once neither in-process Distress nor an external CLI Distress lease remains active.
    ///
    /// # Arguments
    /// * `&mut self` - Active Distress execution guard being dropped.
    ///
    /// # Returns
    /// `()` after decrementing the active Distress counter.
    fn drop(&mut self) {
        if self.0.active_distress_count.fetch_sub(1, Ordering::SeqCst) == 1
            && !self.0.has_any_active_distress()
        {
            finalize_expired_displaced_distress_targets(self.0);
        }
    }
}

/// Validates at the start of a vault creation, Vault Data Folder connection, or unlock flow that
/// the daemon is not shutting down or actively executing Emergency Distress, clearing any leftover
/// `watcher_paused` flag strictly when `Session` is `ColdLocked` and `distress_wipe_epoch` is
/// stationary after an earlier completed Distress wipe.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `start_distress_epoch` - `distress_wipe_epoch` value snapshotted at handler entry.
///
/// # Returns
/// `Ok(())` when bootstrap may proceed under `start_distress_epoch`, or
/// `Err(VaultError::AuthenticationFailed)` if Distress is active or raced concurrently.
fn prepare_bootstrap_distress_guard(
    inner: &ServerInner,
    start_distress_epoch: u64,
) -> Result<(), VaultError> {
    if inner.shutdown.load(Ordering::SeqCst) || inner.has_any_active_distress() {
        return Err(VaultError::AuthenticationFailed);
    }
    finalize_expired_displaced_distress_targets(inner);
    if inner.distress_wipe_epoch.load(Ordering::SeqCst) != start_distress_epoch {
        return Err(VaultError::AuthenticationFailed);
    }
    if inner.watcher_paused.load(Ordering::SeqCst) {
        let session = inner
            .session
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if session.state() != SessionState::ColdLocked
            || inner.has_any_active_distress()
            || inner.distress_wipe_epoch.load(Ordering::SeqCst) != start_distress_epoch
        {
            return Err(VaultError::AuthenticationFailed);
        }
        inner.watcher_paused.store(false, Ordering::SeqCst);
        if inner.has_any_active_distress()
            || inner.distress_wipe_epoch.load(Ordering::SeqCst) != start_distress_epoch
        {
            inner.watcher_paused.store(true, Ordering::SeqCst);
            return Err(VaultError::AuthenticationFailed);
        }
    }
    if inner.has_any_active_distress()
        || inner.distress_wipe_epoch.load(Ordering::SeqCst) != start_distress_epoch
        || inner.watcher_paused.load(Ordering::SeqCst)
    {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(())
}

/// Reports whether an Emergency Distress wipe or shred cold-lock occurred since
/// `start_distress_epoch` (`distress_wipe_epoch`) was snapshotted, deliberately excluding normal
/// daemon shutdown so rollback paths never destroy pre-existing `.key` backups on ordinary stop.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `start_distress_epoch` - `distress_wipe_epoch` value snapshotted at handler entry.
///
/// # Returns
/// `true` if `distress_wipe_epoch` changed or `is_watcher_paused()` (`watcher_paused` /
/// `active_distress_count`) was armed; `false` when no concurrent Distress wipe occurred.
fn bootstrap_interrupted_by_distress(inner: &ServerInner, start_distress_epoch: u64) -> bool {
    !(inner.distress_wipe_epoch.load(Ordering::SeqCst) == start_distress_epoch
        && !inner.is_watcher_paused())
}

/// Merges a DEK-authenticated `(slot_id, slot_stamp)` with any entry-time pre-auth all-slot stamps
/// snapshotted for `vault_path` under `commitment` (`0` extra SQLite opens).
///
/// # Arguments
/// * `entry_stamps` - Baseline cache stamps captured at handler entry.
/// * `vault_path` - Target `.vault` SQLite cache path.
/// * `commitment` - Authenticated 48-byte `identity_commitment`.
/// * `slot_id` - Authenticated unlock slot UUID.
/// * `slot_stamp` - Authenticated `(kdf_salt, dek_salt, dek_nonce)` stamp for `slot_id`.
///
/// # Returns
/// Combined `Vec<(Uuid, PreAuthSlotDekStamp)>` covering `slot_id` and any sibling slots present at handler entry.
fn merge_authenticated_slot_stamps(
    entry_stamps: &[SnapshottedCacheStamps],
    vault_path: &Path,
    commitment: &[u8; 48],
    slot_id: Uuid,
    slot_stamp: coyote_vault_core::storage::PreAuthSlotDekStamp,
) -> Vec<(Uuid, coyote_vault_core::storage::PreAuthSlotDekStamp)> {
    let mut out = entry_stamps
        .iter()
        .find(|(path, snap_commit, _)| {
            paths_equal(path, vault_path) && bool::from(snap_commit.ct_eq(commitment))
        })
        .map(|(_, _, slots)| slots.clone())
        .unwrap_or_default();
    if let Some(existing) = out.iter_mut().find(|(sid, _)| *sid == slot_id) {
        existing.1 = slot_stamp;
    } else {
        out.push((slot_id, slot_stamp));
    }
    out
}

/// Checks whether `vault_path`'s pre-authentication `(identity_commitment, all_slot_dek_stamps)`
/// exhibits an on-disk Stage-1 or Stage-2 Distress shred signature (opening/reading stamps fails
/// or returns empty, `identity_commitment` changed, or **zero** currently enrolled slots in
/// `vault_key_slots` match their snapshotted `(slot_id, PreAuthSlotDekStamp)` or a DEK-verified
/// `rotated_slot_stamps` entry), advancing `distress_wipe_epoch` whenever a shred signature is observed.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state holding `rotated_slot_stamps` and `distress_wipe_epoch`.
/// * `vault_path` - Path to the `.vault` SQLite cache file to inspect on disk.
/// * `initial_commitment` - Authenticated or baseline 48-byte `identity_commitment`.
/// * `initial_slot_stamps` - Baseline `(slot_id, PreAuthSlotDekStamp)` slice captured prior to the check.
///
/// # Returns
/// `true` when `vault_path` exists on disk and shows a Stage-1 or Stage-2 Distress shred signature
/// (after calling `inner.bump_distress_wipe_epoch()`); `false` when intact, benignly rotated/revoked, or absent.
fn detect_external_cache_slot_shred(
    inner: &ServerInner,
    vault_path: &Path,
    initial_commitment: &[u8; 48],
    initial_slot_stamps: &[(Uuid, coyote_vault_core::storage::PreAuthSlotDekStamp)],
) -> bool {
    let resolved =
        resolve_with_existing_ancestor(vault_path).unwrap_or_else(|_| vault_path.to_path_buf());
    if !fs::symlink_metadata(&resolved)
        .is_ok_and(|meta| meta.is_file() && !meta.file_type().is_symlink())
    {
        return false;
    }
    if initial_slot_stamps.is_empty() {
        inner.bump_distress_wipe_epoch();
        return true;
    }
    let Ok((current_commitment, current_slots)) =
        Vault::inspect_preauth_all_slot_dek_stamps(&resolved)
    else {
        inner.bump_distress_wipe_epoch();
        return true;
    };
    if current_slots.is_empty() || !bool::from(current_commitment.ct_eq(initial_commitment)) {
        inner.bump_distress_wipe_epoch();
        return true;
    }
    let any_slot_matches = current_slots.iter().any(|(cur_sid, cur_stamp)| {
        let Some((_, snap_stamp)) = initial_slot_stamps
            .iter()
            .find(|(snap_sid, _)| snap_sid == cur_sid)
        else {
            return false;
        };
        let unchanged = bool::from(cur_stamp.0.ct_eq(&snap_stamp.0))
            && bool::from(cur_stamp.1.ct_eq(&snap_stamp.1))
            && bool::from(cur_stamp.2.ct_eq(&snap_stamp.2));
        if unchanged {
            return true;
        }
        !bool::from(cur_stamp.0.ct_eq(&snap_stamp.0))
            && inner.rotated_slot_stamps.lock().is_ok_and(|stamps| {
                stamps.iter().any(|(path, sid, recorded)| {
                    sid == cur_sid
                        && paths_equal(path, &resolved)
                        && bool::from(cur_stamp.0.ct_eq(&recorded.0))
                        && bool::from(cur_stamp.1.ct_eq(&recorded.1))
                        && bool::from(cur_stamp.2.ct_eq(&recorded.2))
                })
            })
    });
    if any_slot_matches {
        false
    } else {
        inner.bump_distress_wipe_epoch();
        true
    }
}

/// Snapshots inline Page-1 `(cache_vault_path, identity_commitment, all_slot_dek_stamps)` baselines
/// across all registered profiles in `state_dir/profiles.json` (`0` overflow-BLOB reads) at handler
/// entry so any uncoordinated external Stage-1/Stage-2 cache shred is detected without misclassifying
/// legitimate lowest-UUID slot revocations.
///
/// # Arguments
/// * `state_dir` - Daemon private state directory containing `profiles.json`.
///
/// # Returns
/// Vector of baseline [`SnapshottedCacheStamps`] tuples for existing caches.
fn snapshot_registry_cache_stamps(state_dir: &Path) -> Vec<SnapshottedCacheStamps> {
    let Ok(registry) = VaultProfileRegistry::load(state_dir) else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(registry.profiles.len());
    for entry in registry.profiles {
        if let Ok((commitment, slot_stamps)) =
            Vault::inspect_preauth_all_slot_dek_stamps(&entry.cache_vault_path)
            && !slot_stamps.is_empty()
        {
            out.push((entry.cache_vault_path, commitment, slot_stamps));
        }
    }
    out
}

/// Snapshots pre-authentication all-slot DEK stamps across `profiles.json` and any `.vault` files
/// inside `vaults_directory(state_dir)` (`<= 256` entries) when arming an external Distress lease.
///
/// # Arguments
/// * `state_dir` - Daemon private state directory containing `profiles.json` and `vaults/`.
///
/// # Returns
/// Deduplicated vector of [`SnapshottedCacheStamps`] across registered and staged `.vault` caches.
fn snapshot_all_local_cache_stamps(state_dir: &Path) -> Vec<SnapshottedCacheStamps> {
    let mut out = snapshot_registry_cache_stamps(state_dir);
    if let Ok(entries) = fs::read_dir(vaults_directory(state_dir)) {
        for entry in entries.flatten() {
            if out.len() >= 256 {
                break;
            }
            let path = entry.path();
            if !path
                .extension()
                .and_then(|ext| ext.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("vault"))
            {
                continue;
            }
            if out
                .iter()
                .any(|(existing, _, _)| paths_equal(existing, &path))
            {
                continue;
            }
            if let Ok((commitment, slot_stamps)) = Vault::inspect_preauth_all_slot_dek_stamps(&path)
                && !slot_stamps.is_empty()
            {
                out.push((path, commitment, slot_stamps));
            }
        }
    }
    out
}

/// Checks whether any entry-time snapshotted profile cache (excluding `skip_path` when supplied)
/// exhibits a Stage-1 or Stage-2 Distress shred signature on disk.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `stamps` - Baseline cache stamps captured at handler entry via [`snapshot_registry_cache_stamps`].
/// * `skip_path` - Optional superseded `.vault` path intentionally unlinked by `connect_vault_data_folder`.
///
/// # Returns
/// `true` if any snapshotted cache shows an on-disk Distress shred signature; `false` otherwise.
fn any_snapshotted_cache_shredded(
    inner: &ServerInner,
    stamps: &[SnapshottedCacheStamps],
    skip_path: Option<&Path>,
) -> bool {
    stamps.iter().any(|(path, commitment, slot_stamps)| {
        skip_path.is_none_or(|skip| !paths_equal(path, skip))
            && detect_external_cache_slot_shred(inner, path, commitment, slot_stamps)
    })
}

/// Handles `DaemonRequest::NeutralizeExternalDistress { active }` from a standalone CLI Distress
/// execution: arms (when `active == true`) or finalizes and releases (when `active == false`) the
/// bounded `15s` external Distress lease, pauses watchers, advances `distress_wipe_epoch`,
/// cold-locks `Session`, stashes resident `(profile_id, data_dir, keyfile_paths)` across Step 1
/// (`active == true`) so unverified leases never wipe external `.key` files prematurely, and
/// zero-wipes stashed `.key` candidates strictly outside resident and registered Vault Data Folders
/// upon Step 5 (`active == false`) or confirmed on-disk Stage-1/Stage-2 cache shred evidence.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `active` - `true` at Step 1 to arm the external Distress lease; `false` at Step 5 to finalize and clear the lease.
/// * `now` - Monotonic timestamp passed to `Session::lock` and lease arming.
///
/// # Returns
/// `DaemonResponse::Locked { state: SessionState::ColdLocked }` once neutralization completes.
fn neutralize_external_distress(inner: &ServerInner, active: bool, now: Instant) -> DaemonResponse {
    inner.active_distress_count.fetch_add(1, Ordering::SeqCst);
    let _active_distress = ActiveDistressGuard(inner);
    let entry_stamps = if active {
        snapshot_all_local_cache_stamps(&inner.state_dir)
    } else {
        Vec::new()
    };
    if active {
        inner.arm_external_distress_lease(now);
    }
    inner.watcher_paused.store(true, Ordering::SeqCst);
    inner.bump_distress_wipe_epoch();
    inner.breach_coordinator.request_cancel();
    inner.clipboard.request_scrub_nonblocking();
    let mut drain_pids = Vec::new();
    let (prior_pid, session_data_dir, mut active_paths, pending_forced) = {
        let mut session = inner
            .session
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        inner.watcher_paused.store(true, Ordering::SeqCst);
        let (prior_pid, paths) = session.peek_resident_profile_and_keyfiles();
        let active_dir = session.active_profile(now).ok().map(|entry| entry.data_dir);
        if let Some(pid) = prior_pid {
            drain_pids.push(pid);
        }
        let _ = session.lock(true, now);
        if let Ok(mut stamps) = inner.rotated_slot_stamps.lock() {
            stamps.clear();
        }
        if let Ok(mut timers) = inner.guardian_claim_timers.lock() {
            timers.clear();
        }
        let pending = session.take_pending_forced_password_profiles();
        (prior_pid, active_dir, paths, pending)
    };
    let prior_data_dir = session_data_dir
        .or_else(|| prior_pid.and_then(|pid| inner.lookup_known_profile_data_dir(pid)))
        .or_else(|| {
            prior_pid.and_then(|pid| {
                VaultProfileRegistry::load(&inner.state_dir)
                    .ok()
                    .and_then(|reg| reg.get(&pid).map(|entry| entry.data_dir.clone()))
            })
        });
    inner.bump_distress_wipe_epoch();
    if !pending_forced.is_empty() {
        persist_forced_password_profiles(inner, &pending_forced);
    }
    let prior_dirs: Vec<PathBuf> = prior_data_dir.iter().cloned().collect();
    if active {
        inner.stash_displaced_targets(&drain_pids, &prior_dirs, &active_paths, &entry_stamps);
        let prior_baselines = inner
            .distress_displaced_targets
            .lock()
            .ok()
            .map(|guard| guard.baseline_cache_stamps.clone())
            .unwrap_or_default();
        let confirmed_on_disk_shred = !prior_baselines.is_empty()
            && any_snapshotted_cache_shredded(inner, &prior_baselines, None);
        if confirmed_on_disk_shred {
            let mut stashed_dirs = prior_dirs;
            let _artifact_guard = inner
                .distress_artifact_lock
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            inner.drain_displaced_distress_targets(
                &mut drain_pids,
                &mut stashed_dirs,
                &mut active_paths,
            );
            wipe_candidates_with_protected_data_dirs(
                &inner.state_dir,
                prior_data_dir.as_deref(),
                &stashed_dirs,
                &active_paths,
            );
            inner.bump_distress_wipe_epoch();
        }
    } else {
        let mut stashed_dirs = prior_dirs;
        {
            let _artifact_guard = inner
                .distress_artifact_lock
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            inner.drain_displaced_distress_targets(
                &mut drain_pids,
                &mut stashed_dirs,
                &mut active_paths,
            );
            wipe_candidates_with_protected_data_dirs(
                &inner.state_dir,
                prior_data_dir.as_deref(),
                &stashed_dirs,
                &active_paths,
            );
            inner.bump_distress_wipe_epoch();
        }
        {
            let _ceremony_guard = inner
                .emergency_ceremony_lock
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            inner
                .emergency_ceremony_epoch
                .fetch_add(1, Ordering::SeqCst);
            distress::wipe_emergency_ceremony_artifacts(&inner.state_dir, inner.keychain.as_ref());
            inner.bump_distress_wipe_epoch();
        }
        inner
            .browser_bridge
            .wipe_on_distress(&inner.state_dir, inner.keychain.as_ref());
        inner.clipboard.request_scrub_nonblocking();
        inner.bump_distress_wipe_epoch();
        inner.clear_external_distress_lease();
        let mut late_dirs = Vec::new();
        let mut late_paths = Vec::new();
        inner.drain_displaced_distress_targets(&mut drain_pids, &mut late_dirs, &mut late_paths);
        if !late_paths.is_empty() {
            let _artifact_guard = inner
                .distress_artifact_lock
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            wipe_candidates_with_protected_data_dirs(
                &inner.state_dir,
                prior_data_dir.as_deref(),
                &late_dirs,
                &late_paths,
            );
        }
    }
    if !drain_pids.is_empty() {
        inner.wait_for_inflight_sync_bounded(&drain_pids, Duration::from_millis(250));
    }
    DaemonResponse::Locked {
        state: SessionState::ColdLocked,
    }
}

/// Unconditionally cold-locks `Session` strictly when `(expected_profile_id, expected_unlock_epoch)`
/// is still the resident session and persists any queued forced-password profile flags when a
/// concurrent Emergency Distress wipe raced after an unlock handler dropped `Session`, returning
/// opaque `VaultError::AuthenticationFailed`.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `expected_profile_id` - Profile UUID adopted by the aborted unlock attempt.
/// * `expected_unlock_epoch` - Monotonic `unlock_epoch` adopted by the aborted unlock attempt.
/// * `floor_now` - Monotonic timestamp floor passed to `Session::lock`.
///
/// # Returns
/// `VaultError::AuthenticationFailed` after ensuring the aborted session epoch is `ColdLocked`.
fn abort_adopted_unlock_on_distress(
    inner: &ServerInner,
    expected_profile_id: Uuid,
    expected_unlock_epoch: u64,
    floor_now: Instant,
) -> VaultError {
    let pending_forced = {
        let mut session = inner
            .session
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if session.current_resident_epoch() == Some((expected_profile_id, expected_unlock_epoch)) {
            let _ = session.lock(true, Instant::now().max(floor_now));
        }
        session.take_pending_forced_password_profiles()
    };
    if !pending_forced.is_empty() {
        persist_forced_password_profiles(inner, &pending_forced);
    }
    VaultError::AuthenticationFailed
}

/// Fails closed with `VaultError::AuthenticationFailed` if a concurrent IPC client triggered
/// Emergency Distress (advancing `distress_wipe_epoch` or arming `watcher_paused`) or initiated
/// daemon shutdown mid-bootstrap.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `start_distress_epoch` - `distress_wipe_epoch` value snapshotted at handler entry.
///
/// # Returns
/// `Ok(())` when `distress_wipe_epoch == start_distress_epoch && !is_watcher_paused() && !shutdown`,
/// or `Err(VaultError::AuthenticationFailed)` otherwise.
fn ensure_bootstrap_distress_intact(
    inner: &ServerInner,
    start_distress_epoch: u64,
) -> Result<(), VaultError> {
    if bootstrap_interrupted_by_distress(inner, start_distress_epoch)
        || inner.shutdown.load(Ordering::SeqCst)
    {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(())
}

/// Executes local Emergency Distress PIN destruction once `verify_distress_candidate` matches:
/// immediately pauses watchers, cold-locks `Session` and advances `distress_wipe_epoch`, destroys local
/// credentials and SQLite cache headers without waiting on a stalled `sync_lock` holder, then
/// drains active sync workers under a bounded `250 ms` deadline via `wait_for_inflight_sync_bounded`
/// before returning opaque `VaultError::AuthenticationFailed`.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state owning `sync_lock`, `session`, and runtime/state roots.
/// * `matched` - Verified [`distress::VerifiedDistressMatch`] returned by `verify_distress_candidate`.
/// * `profile` - Target [`VaultProfileEntry`] whose local cache and credentials are destroyed.
/// * `keyfile_paths` - Explicit `.key` file paths supplied on the coerced request.
/// * `effective_default_key` - Optional default `<state_dir>/keys/<profile_id>.key` fallback path.
/// * `now` - Monotonic timestamp passed to `Session::lock`.
///
/// # Returns
/// Opaque [`VaultError::AuthenticationFailed`] after completing two-stage Distress destruction and
/// bounded background sync draining.
fn execute_matched_distress(
    inner: &ServerInner,
    matched: &distress::VerifiedDistressMatch,
    profile: &VaultProfileEntry,
    keyfile_paths: &[PathBuf],
    effective_default_key: Option<&Path>,
    now: Instant,
) -> VaultError {
    let resolved_shred = resolve_with_existing_ancestor(&profile.cache_vault_path)
        .unwrap_or_else(|_| profile.cache_vault_path.clone());
    inner.active_distress_count.fetch_add(1, Ordering::SeqCst);
    let _active_distress = ActiveDistressGuard(inner);
    inner.watcher_paused.store(true, Ordering::SeqCst);
    inner.bump_distress_wipe_epoch();
    inner.breach_coordinator.request_cancel();
    inner.clipboard.request_scrub_nonblocking();
    let _ = resolved_shred;
    let mut drain_pids = vec![profile.profile_id];
    let mut displaced_dirs = vec![profile.data_dir.clone()];
    let (mut active_paths, pending_forced) = {
        let mut session = inner
            .session
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        inner.watcher_paused.store(true, Ordering::SeqCst);
        let (prior_pid, mut paths) = session.peek_resident_profile_and_keyfiles();
        if let Some(active_dir) = session.active_profile(now).ok().map(|entry| entry.data_dir)
            && !displaced_dirs
                .iter()
                .any(|existing| paths_equal(existing, &active_dir))
        {
            displaced_dirs.push(active_dir);
        }
        if let Some(other) = prior_pid {
            if let Some(known_dir) = inner.lookup_known_profile_data_dir(other)
                && !displaced_dirs
                    .iter()
                    .any(|existing| paths_equal(existing, &known_dir))
            {
                displaced_dirs.push(known_dir);
            }
            if !drain_pids.contains(&other) {
                drain_pids.push(other);
            }
        }
        let _ = session.lock(true, now);
        inner.drain_displaced_distress_targets(&mut drain_pids, &mut displaced_dirs, &mut paths);
        if let Ok(mut stamps) = inner.rotated_slot_stamps.lock() {
            stamps.clear();
        }
        if let Ok(mut timers) = inner.guardian_claim_timers.lock() {
            timers.clear();
        }
        let pending = session.take_pending_forced_password_profiles();
        (paths, pending)
    };
    inner.bump_distress_wipe_epoch();
    if !pending_forced.is_empty() {
        persist_forced_password_profiles(inner, &pending_forced);
    }
    let runtime = DistressRuntime {
        state_dir: &inner.state_dir,
        keychain: inner.keychain.as_ref(),
        biometric: inner.biometric.as_ref(),
        watcher_paused: Some(&inner.watcher_paused),
        external_runtime_dir: None,
    };
    {
        let _artifact_guard = inner
            .distress_artifact_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        inner.drain_displaced_distress_targets(
            &mut drain_pids,
            &mut displaced_dirs,
            &mut active_paths,
        );
        let empty_reg = VaultProfileRegistry::default();
        active_paths.retain(|candidate| {
            !displaced_dirs.iter().any(|dir| {
                crate::profiles::is_path_inside_any_data_dir(
                    candidate,
                    Some(dir.as_path()),
                    &empty_reg,
                )
            })
        });
        let _ = distress::execute_verified_distress(
            &runtime,
            matched,
            active_paths,
            &profile.cache_vault_path,
            Some(profile.data_dir.as_path()),
            Some(profile.profile_id),
            keyfile_paths,
            effective_default_key,
        );
        inner.bump_distress_wipe_epoch();
    }
    {
        let _ceremony_guard = inner
            .emergency_ceremony_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        inner
            .emergency_ceremony_epoch
            .fetch_add(1, Ordering::SeqCst);
        distress::wipe_emergency_ceremony_artifacts(&inner.state_dir, inner.keychain.as_ref());
        inner.bump_distress_wipe_epoch();
    }
    inner
        .browser_bridge
        .wipe_on_distress(&inner.state_dir, inner.keychain.as_ref());
    inner.clipboard.request_scrub_nonblocking();
    inner.bump_distress_wipe_epoch();
    inner.drain_displaced_distress_targets(&mut drain_pids, &mut Vec::new(), &mut Vec::new());
    inner.wait_for_inflight_sync_bounded(&drain_pids, Duration::from_millis(250));
    VaultError::AuthenticationFailed
}

/// Converts a core `ItemSummary` into the IPC wire-protocol `ItemSummaryView` without cloning
/// heap-allocated strings or vectors.
///
/// # Arguments
/// * `summary` - Owned `coyote_vault_core::storage::ItemSummary` read from the vault.
///
/// # Returns
/// An `ItemSummaryView` containing non-secret item listing metadata.
fn item_summary_to_view(mut summary: coyote_vault_core::storage::ItemSummary) -> ItemSummaryView {
    ItemSummaryView {
        id: summary.id,
        revision: summary.revision,
        title: std::mem::take(&mut summary.title),
        username: std::mem::take(&mut summary.username),
        item_type: summary.item_type,
        subtitle: std::mem::take(&mut summary.subtitle),
        has_totp: summary.has_totp,
        has_password: summary.has_password,
        favorite: summary.favorite,
        personal_folder_id: summary.personal_folder_id,
        tags: std::mem::take(&mut summary.tags),
        url: summary.url.take(),
        additional_urls: std::mem::take(&mut summary.additional_urls),
        updated_at_unix: summary.updated_at_unix,
        folder_id: summary.folder_id,
        attachment_count: summary.attachment_count,
        attachment_bytes: summary.attachment_bytes,
        total_size_bytes: summary.total_size_bytes,
        expires_at_unix: summary.expires_at_unix,
        custom_field_labels: std::mem::take(&mut summary.custom_field_labels),
        trashed_at_unix: summary.trashed_at_unix,
        linked_item_ids: std::mem::take(&mut summary.linked_item_ids),
    }
}

/// Projects a `VaultProfileEntry` into a `VaultProfileView`, marking `active` when `entry.profile_id`
/// matches `active_id`.
///
/// # Arguments
/// * `entry` - Registered `VaultProfileEntry` from `profiles.json`.
/// * `active_id` - Optional UUID of the profile currently active in `Session`.
///
/// # Returns
/// A `VaultProfileView` ready for IPC serialization.
fn profile_to_view(entry: &VaultProfileEntry, active_id: Option<Uuid>) -> VaultProfileView {
    VaultProfileView {
        profile_id: entry.profile_id,
        display_name: entry.display_name.clone(),
        data_dir: entry.data_dir.clone(),
        blind_channel_id: entry.blind_channel_id.clone(),
        last_opened_unix: entry.last_opened_unix,
        active: active_id == Some(entry.profile_id),
    }
}

/// Loads `profiles.json` in recency order and returns `DaemonResponse::Profiles` annotated with
/// the currently active session profile.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `now` - Monotonic timestamp used when reading session status.
///
/// # Returns
/// `Ok(DaemonResponse::Profiles)` listing all registered profiles, or a `VaultError` if the
/// registry or session cannot be queried.
fn list_profiles(inner: &Arc<ServerInner>, now: Instant) -> Result<DaemonResponse, VaultError> {
    let registry = VaultProfileRegistry::load(&inner.state_dir)?;
    let active_id = lock_session(inner)?.status(now)?.active_profile_id;
    let profiles = registry
        .ordered()
        .iter()
        .map(|entry| profile_to_view(entry, active_id))
        .collect();
    Ok(DaemonResponse::Profiles { profiles })
}

/// Resolves an explicit `profile_id` (or the most recently opened profile when `None`) from
/// `profiles.json` in `state_dir`.
///
/// # Arguments
/// * `state_dir` - Private daemon state directory containing `profiles.json`.
/// * `profile_id` - Optional requested profile UUID; unknown explicit IDs fail closed with `AuthenticationFailed`.
///
/// # Returns
/// `Ok(Some(VaultProfileEntry))` when found, `Ok(None)` when `profile_id` is `None` and no
/// profiles exist yet, or `Err(VaultError)` on registry error or unknown explicit UUID.
fn resolve_requested_profile(
    state_dir: &Path,
    profile_id: Option<Uuid>,
) -> Result<Option<VaultProfileEntry>, VaultError> {
    let registry = VaultProfileRegistry::load(state_dir)?;
    match profile_id {
        Some(id) => Ok(Some(
            registry
                .get(&id)
                .cloned()
                .ok_or(VaultError::AuthenticationFailed)?,
        )),
        None => Ok(registry.most_recent().cloned()),
    }
}

/// Inspects pre-authentication metadata for `profile_id` (or the most recent profile): checks
/// `data_dir` and `.vault` accessibility, pre-auth SQLite slot masks, OS keychain Device Key
/// enrollment, disk `.key` auto-detection, biometric split-secret enrollment, YubiKey/FIDO2 flags,
/// and periodic Master Password due state.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state providing keychain, biometric, and session handles.
/// * `profile_id` - Optional profile UUID to inspect (`None` inspects the most recent profile).
///
/// # Returns
/// `Ok(DaemonResponse::VaultInspection)` summarizing unlock capabilities without exposing secrets,
/// or a `VaultError` if `profiles.json` or path resolution fails.
fn inspect_profile(
    inner: &Arc<ServerInner>,
    profile_id: Option<Uuid>,
) -> Result<DaemonResponse, VaultError> {
    let registry = VaultProfileRegistry::load(&inner.state_dir)?;
    let selected = match profile_id {
        Some(id) => registry.get(&id).cloned(),
        None => registry.most_recent().cloned(),
    };
    let Some(profile) = selected else {
        return Ok(DaemonResponse::VaultInspection {
            inspection: VaultInspectionView {
                profile_id: None,
                display_name: None,
                data_dir: None,
                data_dir_accessible: true,
                vault_exists: false,
                valid_vault: false,
                biometric_available: inner.biometric.is_available(),
                biometric_backend: inner.biometric.backend_name().to_owned(),
                keychain_available: inner.keychain.is_available(),
                keychain_backend: inner.keychain.backend_name().to_owned(),
                keychain_key_enrolled: false,
                has_human_password_slot: false,
                biometric_enrolled: false,
                biometric_requires_yubikey: false,
                biometric_requires_fido2: false,
                detected_keyfile_path: None,
                password_requires_keyfile: false,
                password_only_yubikey: false,
                has_yubikey_slot: false,
                has_fido2_slot: false,
                master_password_required: false,
            },
        });
    };
    let resolved_vault_path = if profile
        .cache_vault_path
        .parent()
        .is_some_and(|parent| parent.exists())
    {
        resolve_with_existing_ancestor(&profile.cache_vault_path)?
    } else {
        profile.cache_vault_path.clone()
    };
    let vault_exists = resolved_vault_path.is_file();
    let detected_keyfile_path = [
        default_profile_key_path(&inner.state_dir, &profile.profile_id),
        resolved_vault_path.with_extension("key"),
        inner.state_dir.join("coyote.key"),
    ]
    .into_iter()
    .find(|path| {
        !paths_equal(path, &resolved_vault_path)
            && reject_key_path_inside_data_dirs(path, Some(&profile.data_dir), &registry).is_ok()
            && fs::metadata(path).is_ok_and(|metadata| {
                metadata.is_file() && metadata.len() > 0 && metadata.len() <= MAX_KEYFILE_BYTES
            })
    })
    .and_then(|path| fs::canonicalize(&path).ok().or(Some(path)));
    let now_unix = current_unix_seconds().ok();
    let master_password_required = lock_session(inner)
        .ok()
        .is_some_and(|session| session.is_profile_master_password_required(&profile, now_unix));
    let data_dir_accessible = fs::symlink_metadata(&profile.data_dir)
        .is_ok_and(|meta| meta.is_dir() && !meta.file_type().is_symlink());
    let mut inspection = VaultInspectionView {
        profile_id: Some(profile.profile_id),
        display_name: Some(profile.display_name),
        data_dir: Some(profile.data_dir),
        data_dir_accessible,
        vault_exists,
        valid_vault: false,
        biometric_available: inner.biometric.is_available(),
        biometric_backend: inner.biometric.backend_name().to_owned(),
        keychain_available: inner.keychain.is_available(),
        keychain_backend: inner.keychain.backend_name().to_owned(),
        keychain_key_enrolled: false,
        has_human_password_slot: false,
        biometric_enrolled: false,
        biometric_requires_yubikey: false,
        biometric_requires_fido2: false,
        detected_keyfile_path,
        password_requires_keyfile: false,
        password_only_yubikey: false,
        has_yubikey_slot: false,
        has_fido2_slot: false,
        master_password_required,
    };
    if vault_exists && let Ok(slots) = Vault::inspect_preauth_slots(&resolved_vault_path) {
        inspection.valid_vault = true;
        let enrolled = enrolled_biometric_slot_ids(&inner.state_dir);
        let biometric_slots = slots
            .iter()
            .filter(|slot| enrolled.contains(&slot.slot_id))
            .collect::<Vec<_>>();
        inspection.biometric_enrolled = !biometric_slots.is_empty();
        inspection.biometric_requires_yubikey =
            !biometric_slots.is_empty() && biometric_slots.iter().all(|slot| slot.requires_yubikey);
        inspection.biometric_requires_fido2 = !biometric_slots.is_empty()
            && biometric_slots
                .iter()
                .all(|slot| slot.requires_yubikey && slot.is_fido2);
        let non_bio_slots = slots
            .iter()
            .filter(|slot| !enrolled.contains(&slot.slot_id))
            .collect::<Vec<_>>();
        inspection.has_human_password_slot = !non_bio_slots.is_empty();
        inspection.keychain_key_enrolled = inner.keychain.is_available()
            && non_bio_slots
                .iter()
                .any(|slot| slot.requires_keyfile && inner.keychain.has_slot_key(&slot.slot_id));
        inspection.password_requires_keyfile =
            !non_bio_slots.is_empty() && non_bio_slots.iter().all(|slot| slot.requires_keyfile);
        inspection.password_only_yubikey = (!non_bio_slots.is_empty()
            && non_bio_slots.iter().all(|slot| slot.requires_yubikey))
            || (inspection.keychain_key_enrolled
                && non_bio_slots
                    .iter()
                    .filter(|slot| {
                        slot.requires_keyfile && inner.keychain.has_slot_key(&slot.slot_id)
                    })
                    .all(|slot| slot.requires_yubikey));
        inspection.has_yubikey_slot = slots.iter().any(|slot| slot.requires_yubikey);
        inspection.has_fido2_slot = slots.iter().any(|slot| slot.is_fido2);
    }
    Ok(DaemonResponse::VaultInspection { inspection })
}

/// Synchronizes the currently unlocked profile's pending deltas to its Vault Data Folder under
/// that profile's per-profile sync lock before switching to a different profile
/// (`target_profile_id != Some(previous_id)`), returning immediately without touching any sync
/// lock when `Session` is `ColdLocked`/`SoftLocked` or already on `target_profile_id`, and bounding
/// pre-switch lock wait to `1s` so a dead SMB/NFS mount on the outgoing profile never blocks
/// unlocking another profile.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `target_profile_id` - Optional UUID of the incoming profile (`None` flushes any active unlocked profile).
/// * `now` - Monotonic timestamp for session status inspection.
///
/// # Returns
/// `Ok(())` after best-effort pre-switch blind-pool flush (or immediate no-op if locked, unchanged,
/// or outgoing share is stalled), or a `VaultError` if `session` is unavailable during shutdown.
fn flush_profile_before_switch(
    inner: &Arc<ServerInner>,
    target_profile_id: Option<Uuid>,
    now: Instant,
) -> Result<(), VaultError> {
    let previous = lock_session(inner)?.unlocked_profile_with_epoch_background(now);
    let Some((previous, prev_epoch)) = previous else {
        return Ok(());
    };
    if target_profile_id == Some(previous.profile_id) {
        return Ok(());
    }
    let Some(_sync_guard) =
        lock_sync_for_profile_timeout(inner, previous.profile_id, Duration::from_secs(1))
    else {
        if inner.shutdown.load(Ordering::SeqCst) {
            return Err(VaultError::AuthenticationFailed);
        }
        return Ok(());
    };
    if !session_matches_epoch(inner, previous.profile_id, prev_epoch) {
        return Ok(());
    }
    let binding = SyncSessionBinding {
        profile_id: previous.profile_id,
        unlock_epoch: prev_epoch,
        background: false,
    };
    let mut all_flushed = sync_pool(inner, &previous.data_dir, binding, None).is_ok();
    if let Ok(pending_shared) = sync_read(
        inner,
        Instant::now(),
        binding,
        Vault::pending_shared_folder_pushes,
    ) {
        for pending in pending_shared {
            let push_mode = if pending.full_checkpoint || pending.dirty_record_ids.is_empty() {
                SharedPushMode::FullCheckpoint
            } else {
                SharedPushMode::Delta(pending.dirty_record_ids)
            };
            if sync_shared_pool(
                inner,
                &previous.data_dir,
                pending.folder_id,
                binding,
                None,
                push_mode,
                true,
            )
            .is_err()
            {
                all_flushed = false;
            }
        }
    } else {
        all_flushed = false;
    }
    if all_flushed && session_matches_epoch(inner, previous.profile_id, prev_epoch) {
        inner.outbound_dirty.store(false, Ordering::SeqCst);
        inner.first_dirty_mutation_ms.store(0, Ordering::SeqCst);
    }
    Ok(())
}

/// Resets `ServerInner`'s runtime sync, browser-pairing ticket, clipboard, and breach-coordinator
/// posture when adopting an unlocked vault session, scrubbing any stale `outbound_dirty`, debounce,
/// `last_sync_error`, `sync_warning`, `last_synced_unix`, pending browser ticket, or concealed
/// clipboard state carried over from a previous profile on direct `Unlocked(A) -> Unlocked(B)` switches.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `changed_profile` - `true` when transitioning from `ColdLocked` or a different `profile_id`.
/// * `pending_outbound` - Whether the newly adopted vault currently has pending outbound sync or CAS manifests.
/// * `synced_unix` - Optional fresh `last_synced_unix` timestamp to seed for newly initialized/connected vaults.
///
/// # Returns
/// `()` after updating runtime sync flags on `inner`.
fn reset_runtime_sync_posture_on_adopt(
    inner: &ServerInner,
    changed_profile: bool,
    pending_outbound: bool,
    synced_unix: Option<i64>,
) {
    if !inner.has_any_active_distress() {
        inner.watcher_paused.store(false, Ordering::SeqCst);
        inner.browser_bridge.reset_distress_after_clean_unlock();
        if inner.has_any_active_distress() {
            inner.watcher_paused.store(true, Ordering::SeqCst);
            inner.browser_bridge.rearm_distress_wiped();
        }
    }
    inner
        .outbound_dirty
        .store(pending_outbound, Ordering::SeqCst);
    inner.first_dirty_mutation_ms.store(0, Ordering::SeqCst);
    if changed_profile {
        inner.browser_bridge.clear_pending_ticket();
        inner.clipboard.request_scrub_nonblocking();
        inner.breach_coordinator.request_cancel();
        if let Ok(mut slot) = inner.last_sync_error.lock() {
            *slot = None;
        }
        if let Ok(mut warning) = inner.sync_warning.lock() {
            *warning = None;
        }
        inner
            .last_synced_unix
            .store(synced_unix.unwrap_or(0), Ordering::SeqCst);
    } else if let Some(ts) = synced_unix {
        inner.last_synced_unix.store(ts, Ordering::SeqCst);
    }
}

const FAILED_PASSWORD_TARGET_KDFS: usize = 2;

/// Pads failed human Master Password authentication attempts up to `FAILED_PASSWORD_TARGET_KDFS`
/// (`2`) Argon2id derivations so timing does not reveal whether a Distress PIN verifier was enrolled.
///
/// # Arguments
/// * `params` - Daemon Argon2id `KdfParams` used for dummy equalizer derivations.
/// * `candidate` - Candidate Master Password slice (`1..=MAX_MASTER_PASSWORD_BYTES`).
/// * `kdf_before` - Thread-local Argon2id evaluation count captured before the failed attempt began.
///
/// # Returns
/// `()` after executing any needed dummy Argon2id evaluations.
fn equalize_failed_password_kdfs(params: &KdfParams, candidate: &str, kdf_before: usize) {
    if candidate.is_empty() || candidate.len() > MAX_MASTER_PASSWORD_BYTES {
        return;
    }
    while coyote_vault_core::failpoints::thread_argon2_evaluations().saturating_sub(kdf_before)
        < FAILED_PASSWORD_TARGET_KDFS
    {
        if distress::run_dummy_argon2_equalizer(candidate, params).is_err() {
            break;
        }
    }
}

/// Unlocks a vault profile with human + Device Key (+ optional YubiKey) factors: validates `.key`
/// path isolation, evaluates any enrolled Emergency Distress PIN **before** slot KDFs, flushes any
/// previously open profile, opens the `.vault` session, self-heals `profiles.json` channel/schedule
/// metadata, and equalizes Argon2id KDF counts on failure.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `profile_id` - Optional profile UUID (`None` selects the most recently opened profile).
/// * `credentials` - Master Password, `.key` paths, and optional YubiKey/FIDO2 credentials.
/// * `target_slot_id` - Optional explicit unlock slot UUID to target.
/// * `now` - Monotonic timestamp for session lifecycle tracking.
///
/// # Returns
/// `Ok(DaemonResponse::Unlocked)` on valid credentials, or `Err(VaultError)` (always opaque
/// `AuthenticationFailed` on Distress PIN execution or bad credentials).
fn unlock_with_factors(
    inner: &Arc<ServerInner>,
    profile_id: Option<Uuid>,
    credentials: &FactorCredentials,
    target_slot_id: Option<Uuid>,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    let start_distress_epoch = inner.distress_wipe_epoch.load(Ordering::SeqCst);
    let entry_registry_stamps = snapshot_registry_cache_stamps(&inner.state_dir);
    let kdf_before = coyote_vault_core::failpoints::thread_argon2_evaluations();
    let registry = VaultProfileRegistry::load(&inner.state_dir)?;
    let profile = resolve_requested_profile(&inner.state_dir, profile_id)?
        .ok_or(VaultError::AuthenticationFailed)?;
    let candidate_pw = credentials.master_password.as_str();
    validate_master_password(&credentials.master_password)?;
    for key_path in &credentials.keyfile_paths {
        reject_key_path_inside_data_dirs(key_path, Some(&profile.data_dir), &registry)?;
    }
    if let Some(default_path) = credentials.default_keyfile_path.as_deref() {
        reject_key_path_inside_data_dirs(default_path, Some(&profile.data_dir), &registry)?;
    }
    let attempt = (|| -> Result<DaemonResponse, VaultError> {
        let effective_default_key = credentials.default_keyfile_path.clone().or_else(|| {
            let candidate = default_profile_key_path(&inner.state_dir, &profile.profile_id);
            candidate.symlink_metadata().is_ok().then_some(candidate)
        });
        let effective_default_key_for_wipe = effective_default_key.clone();
        let wipe_unlock_keyfiles = |data_dir: &Path| {
            let mut candidates = credentials.keyfile_paths.clone();
            if let Some(ref def) = effective_default_key_for_wipe {
                candidates.push(def.clone());
            }
            distress::wipe_external_shred_keyfile_candidates(
                &inner.state_dir,
                Some(data_dir),
                &candidates,
            );
        };
        if let Some(matched) = distress::verify_distress_candidate(
            &inner.state_dir,
            inner.keychain.as_ref(),
            &profile.cache_vault_path,
            candidate_pw,
        )? {
            return Err(execute_matched_distress(
                inner,
                &matched,
                &profile,
                &credentials.keyfile_paths,
                effective_default_key.as_deref(),
                now,
            ));
        }
        prepare_bootstrap_distress_guard(inner, start_distress_epoch)?;
        flush_profile_before_switch(inner, Some(profile.profile_id), now)?;
        let password = SecretString::from(candidate_pw.to_owned());
        let fido2_pin = credentials
            .fido2_pin
            .as_ref()
            .map(|pin| SensitiveString::new(pin.as_str()));
        let (
            slot_id,
            item_count,
            used_keychain,
            refreshed_profile,
            unlocked_epoch,
            actual_channel,
            has_pending_outbound,
            initial_commitment,
            initial_slot_stamp,
        ) = {
            let _sync_guard = lock_sync_for_profile_timeout(
                inner,
                profile.profile_id,
                Duration::from_millis(500),
            );
            let mut session = lock_session(inner)?;
            ensure_bootstrap_distress_intact(inner, start_distress_epoch)?;
            let prev_pid = session.peek_resident_profile_and_keyfiles().0;
            let (slot_id, item_count, used_keychain) = session.unlock_with_factors(
                profile.clone(),
                password,
                credentials.keyfile_paths.clone(),
                effective_default_key,
                credentials.use_yubikey,
                credentials.yubikey_serial,
                fido2_pin,
                target_slot_id,
                now,
            )?;
            inner.record_known_profile_data_dir(profile.profile_id, &profile.data_dir);
            if bootstrap_interrupted_by_distress(inner, start_distress_epoch) {
                let _ = session.lock(true, Instant::now().max(now));
                let pending = session.take_pending_forced_password_profiles();
                drop(session);
                if !pending.is_empty() {
                    persist_forced_password_profiles(inner, &pending);
                }
                wipe_unlock_keyfiles(&profile.data_dir);
                return Err(VaultError::AuthenticationFailed);
            }
            let (refreshed, epoch) = session
                .unlocked_profile_with_epoch_background(now)
                .ok_or(VaultError::AuthenticationFailed)?;
            let (channel, pending_outbound, commitment, slot_stamp) = match session
                .with_vault_background(now, |vault| {
                    let (commitment, slot_stamp) =
                        vault.fast_authenticated_slot_dek_stamp(&slot_id)?;
                    let state = vault.sync_state()?;
                    let channel = state.channel.blind_channel_id_hex()?;
                    let pending_outbound = vault.has_pending_outbound_sync()?
                        || !state.pending_file_manifests.is_empty();
                    Ok((channel, pending_outbound, commitment, slot_stamp))
                }) {
                Ok(meta) => meta,
                Err(err) => {
                    let post_now = Instant::now().max(now);
                    let (did_lock, _) = cold_lock_if_cache_manifest_shredded(
                        &mut session,
                        refreshed.profile_id,
                        epoch,
                        post_now,
                    );
                    let _ = session.lock(true, post_now);
                    let pending = session.take_pending_forced_password_profiles();
                    drop(session);
                    if did_lock {
                        inner.bump_distress_wipe_epoch();
                        wipe_unlock_keyfiles(&refreshed.data_dir);
                    }
                    if !pending.is_empty() {
                        persist_forced_password_profiles(inner, &pending);
                    }
                    return Err(err);
                }
            };
            reset_runtime_sync_posture_on_adopt(
                inner,
                prev_pid != Some(profile.profile_id),
                pending_outbound,
                None,
            );
            session.update_active_profile_channel_bound(
                refreshed.profile_id,
                epoch,
                channel.clone(),
            );
            (
                slot_id,
                item_count,
                used_keychain,
                refreshed,
                epoch,
                channel,
                pending_outbound,
                commitment,
                slot_stamp,
            )
        };
        let _ = has_pending_outbound;
        let initial_slot_stamps = merge_authenticated_slot_stamps(
            &entry_registry_stamps,
            &refreshed_profile.cache_vault_path,
            &initial_commitment,
            slot_id,
            initial_slot_stamp,
        );
        let mut updated_profile = refreshed_profile;
        updated_profile.blind_channel_id = actual_channel.clone();
        {
            let _reg_guard = inner
                .profile_registry_lock
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let (still_bound, forced_now) = {
                let mut session = inner
                    .session
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let check_now = Instant::now().max(now);
                let bound = !inner.shutdown.load(Ordering::SeqCst)
                    && !bootstrap_interrupted_by_distress(inner, start_distress_epoch)
                    && session.matches_unlocked_epoch(
                        check_now,
                        updated_profile.profile_id,
                        unlocked_epoch,
                    );
                let forced = session.is_profile_forced_master_password(updated_profile.profile_id);
                (bound, forced)
            };
            let external_shred =
                detect_external_cache_slot_shred(
                    inner,
                    &updated_profile.cache_vault_path,
                    &initial_commitment,
                    &initial_slot_stamps,
                ) || any_snapshotted_cache_shredded(inner, &entry_registry_stamps, None);
            let distress_now =
                external_shred || bootstrap_interrupted_by_distress(inner, start_distress_epoch);
            if (!distress_now || forced_now)
                && let Ok(mut reg) = VaultProfileRegistry::load(&inner.state_dir)
            {
                if !distress_now {
                    let fresh_due = updated_profile.master_password_due_at_unix.or_else(|| {
                        reg.get(&updated_profile.profile_id)
                            .and_then(|entry| entry.master_password_due_at_unix)
                    });
                    let force_unlock = if forced_now {
                        true
                    } else if still_bound {
                        false
                    } else {
                        reg.get(&updated_profile.profile_id)
                            .is_some_and(|entry| entry.force_master_password_unlock)
                    };
                    if let Ok(now_unix) = current_unix_seconds() {
                        reg.touch_opened(&updated_profile.profile_id, now_unix);
                    }
                    reg.update_channel(&updated_profile.profile_id, actual_channel);
                    reg.set_master_password_schedule(
                        &updated_profile.profile_id,
                        fresh_due,
                        force_unlock,
                    );
                } else if forced_now {
                    reg.set_master_password_schedule(&updated_profile.profile_id, None, true);
                }
                if let Some(saved) = reg.get(&updated_profile.profile_id) {
                    updated_profile = saved.clone();
                }
                let _ = reg.save(&inner.state_dir);
            }
        }
        if bootstrap_interrupted_by_distress(inner, start_distress_epoch)
            || detect_external_cache_slot_shred(
                inner,
                &updated_profile.cache_vault_path,
                &initial_commitment,
                &initial_slot_stamps,
            )
            || any_snapshotted_cache_shredded(inner, &entry_registry_stamps, None)
        {
            wipe_unlock_keyfiles(&updated_profile.data_dir);
            return Err(abort_adopted_unlock_on_distress(
                inner,
                updated_profile.profile_id,
                unlocked_epoch,
                now,
            ));
        }
        Ok(DaemonResponse::Unlocked {
            profile: profile_to_view(&updated_profile, Some(updated_profile.profile_id)),
            slot_id,
            item_count,
            state: SessionState::Unlocked,
            used_keychain,
        })
    })();
    if attempt.is_err() {
        equalize_failed_password_kdfs(&inner.kdf_params, candidate_pw, kdf_before);
    }
    attempt
}

/// Unlocks or resumes a vault profile via biometrics—running interactive Touch ID / Windows Hello /
/// Secret Service and YubiKey prompts **outside** the `Session` mutex—either resuming an active
/// `SoftCapsule` or performing cold cryptographic split-secret unlock on an enrolled biometric slot.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `profile_id` - Optional profile UUID (`None` selects the most recent profile).
/// * `slot_id` - Optional explicit biometric slot UUID.
/// * `yubikey_serial` - Optional YubiKey serial number override for hardware-bound biometric slots.
/// * `fido2_pin` - Optional FIDO2 PIN for FIDO2 `hmac-secret`-bound biometric slots.
/// * `now` - Monotonic timestamp for timeout enforcement and session transition.
///
/// # Returns
/// `Ok(DaemonResponse::Unlocked)` once the session is unlocked and profile metadata is updated, or
/// a `VaultError` if Master Password unlock is required, biometric verification fails, or slot unwrap fails.
fn unlock_with_biometric(
    inner: &Arc<ServerInner>,
    profile_id: Option<Uuid>,
    slot_id: Option<Uuid>,
    yubikey_serial: Option<u32>,
    fido2_pin: &Option<SensitiveString>,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    let start_distress_epoch = inner.distress_wipe_epoch.load(Ordering::SeqCst);
    let entry_registry_stamps = snapshot_registry_cache_stamps(&inner.state_dir);
    prepare_bootstrap_distress_guard(inner, start_distress_epoch)?;
    let profile = resolve_requested_profile(&inner.state_dir, profile_id)?
        .ok_or(VaultError::AuthenticationFailed)?;
    flush_profile_before_switch(inner, Some(profile.profile_id), now)?;
    let resume_slot = {
        let mut session = lock_session(inner)?;
        let res = session.prepare_soft_lock_resume(&profile.profile_id, slot_id, now);
        let pending = session.take_pending_forced_password_profiles();
        drop(session);
        if !pending.is_empty() {
            persist_forced_password_profiles(inner, &pending);
        }
        res?
    };

    let (
        unlocked_slot,
        item_count,
        unlocked_epoch,
        actual_channel,
        initial_commitment,
        initial_slot_stamp,
    ) = if let Some(expected_slot) = resume_slot {
        // Interactive Touch ID / Windows Hello prompt runs OUTSIDE `Session`'s mutex.
        let presence_outcome = inner.biometric.verify_presence("unlock your vault");
        let _sync_guard =
            lock_sync_for_profile_timeout(inner, profile.profile_id, Duration::from_millis(500));
        let mut session = lock_session(inner)?;
        if let Err(err) = ensure_bootstrap_distress_intact(inner, start_distress_epoch) {
            let pending = session.take_pending_forced_password_profiles();
            drop(session);
            if !pending.is_empty() {
                persist_forced_password_profiles(inner, &pending);
            }
            return Err(err);
        }
        let prev_pid = session.peek_resident_profile_and_keyfiles().0;
        let post_now = Instant::now().max(now);
        let outcome = session.finish_soft_lock_resume(
            &profile.profile_id,
            expected_slot,
            presence_outcome,
            yubikey_serial,
            fido2_pin
                .as_ref()
                .map(|pin| SensitiveString::new(pin.as_str())),
            post_now,
        );
        let (unlocked_slot, item_count) = match outcome {
            Ok(pair) => {
                inner.record_known_profile_data_dir(profile.profile_id, &profile.data_dir);
                pair
            }
            Err(err) => {
                let pending = session.take_pending_forced_password_profiles();
                drop(session);
                if !pending.is_empty() {
                    persist_forced_password_profiles(inner, &pending);
                }
                return Err(err);
            }
        };
        if bootstrap_interrupted_by_distress(inner, start_distress_epoch) {
            let _ = session.lock(true, post_now);
            let pending = session.take_pending_forced_password_profiles();
            drop(session);
            if !pending.is_empty() {
                persist_forced_password_profiles(inner, &pending);
            }
            return Err(VaultError::AuthenticationFailed);
        }
        let (_, epoch) = session
            .unlocked_profile_with_epoch_background(post_now)
            .ok_or(VaultError::AuthenticationFailed)?;
        let (channel, pending_outbound, commitment, slot_stamp) = match session
            .with_vault_background(post_now, |vault| {
                let (commitment, slot_stamp) =
                    vault.fast_authenticated_slot_dek_stamp(&unlocked_slot)?;
                let state = vault.sync_state()?;
                let channel = state.channel.blind_channel_id_hex()?;
                let pending_outbound =
                    vault.has_pending_outbound_sync()? || !state.pending_file_manifests.is_empty();
                Ok((channel, pending_outbound, commitment, slot_stamp))
            }) {
            Ok(meta) => meta,
            Err(err) => {
                let (did_lock, _) = cold_lock_if_cache_manifest_shredded(
                    &mut session,
                    profile.profile_id,
                    epoch,
                    post_now,
                );
                let _ = session.lock(true, post_now);
                let pending = session.take_pending_forced_password_profiles();
                drop(session);
                if did_lock {
                    inner.bump_distress_wipe_epoch();
                }
                if !pending.is_empty() {
                    persist_forced_password_profiles(inner, &pending);
                }
                return Err(err);
            }
        };
        reset_runtime_sync_posture_on_adopt(
            inner,
            prev_pid != Some(profile.profile_id),
            pending_outbound,
            None,
        );
        let pending = session.take_pending_forced_password_profiles();
        drop(session);
        if !pending.is_empty() {
            persist_forced_password_profiles(inner, &pending);
        }
        (
            unlocked_slot,
            item_count,
            epoch,
            channel,
            commitment,
            slot_stamp,
        )
    } else {
        let vault_path = {
            let mut session = lock_session(inner)?;
            let res = session.prepare_cold_biometric_unlock(&profile, now);
            let pending = session.take_pending_forced_password_profiles();
            drop(session);
            if !pending.is_empty() {
                persist_forced_password_profiles(inner, &pending);
            }
            res?
        };
        let pin = fido2_pin
            .as_ref()
            .map(|pin| Zeroizing::new(pin.as_str().to_owned()));
        let provider = inner.hardware_factory.create(yubikey_serial, pin);
        // Interactive OS biometric + hardware-key unwrap runs OUTSIDE `Session`'s mutex.
        let opened = unlock_with_biometric_slot_for_session(
            &vault_path,
            &inner.state_dir,
            inner.biometric.as_ref(),
            slot_id,
            Some(provider.as_ref()),
        );
        let _sync_guard =
            lock_sync_for_profile_timeout(inner, profile.profile_id, Duration::from_millis(500));
        let mut session = lock_session(inner)?;
        if let Err(err) = ensure_bootstrap_distress_intact(inner, start_distress_epoch) {
            let pending = session.take_pending_forced_password_profiles();
            drop(session);
            drop(opened);
            if !pending.is_empty() {
                persist_forced_password_profiles(inner, &pending);
            }
            return Err(err);
        }
        let prev_pid = session.peek_resident_profile_and_keyfiles().0;
        let post_now = Instant::now().max(now);
        let outcome = session.finish_cold_biometric_unlock(
            profile.clone(),
            opened,
            fido2_pin
                .as_ref()
                .map(|pin| SensitiveString::new(pin.as_str())),
            yubikey_serial,
            post_now,
        );
        let (unlocked_slot, item_count) = match outcome {
            Ok(pair) => {
                inner.record_known_profile_data_dir(profile.profile_id, &profile.data_dir);
                pair
            }
            Err(err) => {
                let pending = session.take_pending_forced_password_profiles();
                drop(session);
                if !pending.is_empty() {
                    persist_forced_password_profiles(inner, &pending);
                }
                return Err(err);
            }
        };
        if bootstrap_interrupted_by_distress(inner, start_distress_epoch) {
            let _ = session.lock(true, post_now);
            let pending = session.take_pending_forced_password_profiles();
            drop(session);
            if !pending.is_empty() {
                persist_forced_password_profiles(inner, &pending);
            }
            return Err(VaultError::AuthenticationFailed);
        }
        let (_, epoch) = session
            .unlocked_profile_with_epoch_background(post_now)
            .ok_or(VaultError::AuthenticationFailed)?;
        let (channel, pending_outbound, commitment, slot_stamp) = match session
            .with_vault_background(post_now, |vault| {
                let (commitment, slot_stamp) =
                    vault.fast_authenticated_slot_dek_stamp(&unlocked_slot)?;
                let state = vault.sync_state()?;
                let channel = state.channel.blind_channel_id_hex()?;
                let pending_outbound =
                    vault.has_pending_outbound_sync()? || !state.pending_file_manifests.is_empty();
                Ok((channel, pending_outbound, commitment, slot_stamp))
            }) {
            Ok(meta) => meta,
            Err(err) => {
                let (did_lock, _) = cold_lock_if_cache_manifest_shredded(
                    &mut session,
                    profile.profile_id,
                    epoch,
                    post_now,
                );
                let _ = session.lock(true, post_now);
                let pending = session.take_pending_forced_password_profiles();
                drop(session);
                if did_lock {
                    inner.bump_distress_wipe_epoch();
                }
                if !pending.is_empty() {
                    persist_forced_password_profiles(inner, &pending);
                }
                return Err(err);
            }
        };
        reset_runtime_sync_posture_on_adopt(
            inner,
            prev_pid != Some(profile.profile_id),
            pending_outbound,
            None,
        );
        let pending = session.take_pending_forced_password_profiles();
        drop(session);
        if !pending.is_empty() {
            persist_forced_password_profiles(inner, &pending);
        }
        (
            unlocked_slot,
            item_count,
            epoch,
            channel,
            commitment,
            slot_stamp,
        )
    };

    if !bootstrap_interrupted_by_distress(inner, start_distress_epoch)
        && let Ok(mut session) = inner.session.lock()
    {
        session.update_active_profile_channel_bound(
            profile.profile_id,
            unlocked_epoch,
            actual_channel.clone(),
        );
    }
    let initial_slot_stamps = merge_authenticated_slot_stamps(
        &entry_registry_stamps,
        &profile.cache_vault_path,
        &initial_commitment,
        unlocked_slot,
        initial_slot_stamp,
    );
    let mut updated_profile = profile;
    updated_profile.blind_channel_id = actual_channel.clone();
    {
        let _reg_guard = inner
            .profile_registry_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let forced_now = {
            let session = inner
                .session
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            session.is_profile_forced_master_password(updated_profile.profile_id)
        };
        let external_shred =
            detect_external_cache_slot_shred(
                inner,
                &updated_profile.cache_vault_path,
                &initial_commitment,
                &initial_slot_stamps,
            ) || any_snapshotted_cache_shredded(inner, &entry_registry_stamps, None);
        let distress_now =
            external_shred || bootstrap_interrupted_by_distress(inner, start_distress_epoch);
        if (!distress_now || forced_now)
            && let Ok(mut reg) = VaultProfileRegistry::load(&inner.state_dir)
        {
            if !distress_now {
                if let Ok(now_unix) = current_unix_seconds() {
                    reg.touch_opened(&updated_profile.profile_id, now_unix);
                }
                reg.update_channel(&updated_profile.profile_id, actual_channel);
            }
            if forced_now {
                reg.set_master_password_schedule(&updated_profile.profile_id, None, true);
            }
            if let Some(saved) = reg.get(&updated_profile.profile_id) {
                updated_profile = saved.clone();
            }
            let _ = reg.save(&inner.state_dir);
        }
    }
    if bootstrap_interrupted_by_distress(inner, start_distress_epoch)
        || detect_external_cache_slot_shred(
            inner,
            &updated_profile.cache_vault_path,
            &initial_commitment,
            &initial_slot_stamps,
        )
        || any_snapshotted_cache_shredded(inner, &entry_registry_stamps, None)
    {
        return Err(abort_adopted_unlock_on_distress(
            inner,
            updated_profile.profile_id,
            unlocked_epoch,
            now,
        ));
    }
    Ok(DaemonResponse::Unlocked {
        profile: profile_to_view(&updated_profile, Some(updated_profile.profile_id)),
        slot_id: unlocked_slot,
        item_count,
        state: SessionState::Unlocked,
        used_keychain: false,
    })
}

/// Enforces non-biometric human Master Password + Device Key (+ YubiKey) step-up verification
/// before acknowledging and dismissing an Anti-Harvesting Velocity Guard incident.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `step_up_auth` - Supplied `StepUpAuth` payload (`Biometric` is rejected with `StepUpRequired`).
/// * `now` - Monotonic timestamp for active-session verification.
///
/// # Returns
/// `Ok((profile_id, unlock_epoch))` when human slot credentials verify cleanly on the bound unlock
/// epoch, or `Err(RequestError)` otherwise.
fn require_human_step_up_for_harvest_dismissal(
    inner: &Arc<ServerInner>,
    step_up_auth: &StepUpAuth,
    now: Instant,
) -> Result<(Uuid, u64), RequestError> {
    match step_up_auth {
        StepUpAuth::HumanCredentials { credentials } => {
            let verified = verify_human_credentials_for_security_op(inner, credentials, now)?;
            Ok((verified.profile_id, verified.unlock_epoch))
        }
        StepUpAuth::Biometric { .. } => Err(RequestError::StepUpRequired(
            "dismissing an anti-harvesting security incident requires Master Password verification",
        )),
    }
}

/// Enforces non-biometric human Master Password + Device Key (+ YubiKey) step-up verification
/// before inviting/revoking shared-folder members or promoting personal items/files into a shared folder.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `step_up_auth` - Optional `StepUpAuth` supplied on the IPC request (`None` or `Biometric` returns `StepUpRequired`).
/// * `now` - Monotonic timestamp for active-session verification.
///
/// # Returns
/// `Ok((profile_id, unlock_epoch))` when a human unlock slot is cryptographically re-verified on the
/// bound unlock epoch, or `Err(RequestError)` otherwise.
fn require_human_step_up_for_shared_boundary(
    inner: &Arc<ServerInner>,
    step_up_auth: Option<&StepUpAuth>,
    now: Instant,
) -> Result<(Uuid, u64), RequestError> {
    match step_up_auth {
        Some(StepUpAuth::HumanCredentials { credentials }) => {
            let verified = verify_human_credentials_for_security_op(inner, credentials, now)?;
            Ok((verified.profile_id, verified.unlock_epoch))
        }
        Some(StepUpAuth::Biometric { .. }) => Err(RequestError::StepUpRequired(
            "shared-vault membership and item promotion require Master Password verification",
        )),
        None => Err(RequestError::StepUpRequired(
            "human step-up authentication is required for shared-vault boundary changes",
        )),
    }
}

/// Verifies explicit `StepUpAuth` before full-vault `Lookout` scans, breach audits, or `.1pux` /
/// `.kdbx` / `.csv` exports—either verifying a non-biometric human slot (with Distress PIN
/// pre-screening) or unwrapping an enrolled biometric split-secret slot outside the `Session`
/// mutex and comparing its re-derived DEK via `Vault::verify_slot` against the exact bound
/// `(profile_id, unlock_epoch)`.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `auth` - `StepUpAuth` (`HumanCredentials` or `Biometric`) supplied by the caller.
/// * `purpose` - User-facing prompt reason passed to the OS biometric provider.
/// * `now` - Monotonic timestamp confirming the session is currently unlocked.
///
/// # Returns
/// `Ok((profile_id, unlock_epoch))` when cryptographic slot re-derivation matches the open vault's
/// DEK on the unchanged unlock epoch, or a `VaultError` on locked/switched session, unavailable
/// biometrics, Distress execution, or factor mismatch.
fn verify_step_up_auth(
    inner: &Arc<ServerInner>,
    auth: &StepUpAuth,
    purpose: &str,
    now: Instant,
) -> Result<(Uuid, u64), VaultError> {
    let (active_profile, unlock_epoch) = lock_session(inner)?
        .unlocked_profile_with_epoch_background(now)
        .ok_or(VaultError::AuthenticationFailed)?;

    match auth {
        StepUpAuth::HumanCredentials { credentials } => {
            let verified = verify_human_credentials_for_security_op(inner, credentials, now)?;
            if verified.profile_id != active_profile.profile_id
                || verified.unlock_epoch != unlock_epoch
            {
                return Err(VaultError::AuthenticationFailed);
            }
            Ok((verified.profile_id, verified.unlock_epoch))
        }
        StepUpAuth::Biometric {
            yubikey_serial,
            fido2_pin,
        } => {
            if !inner.biometric.is_available() {
                cold_lock_server_if_cache_manifest_shredded(
                    inner,
                    active_profile.profile_id,
                    unlock_epoch,
                    now,
                );
                return Err(VaultError::Crypto(
                    "biometric authentication is unavailable",
                ));
            }
            let enrolled_ids = enrolled_biometric_slot_ids(&inner.state_dir);
            let mut biometric_slots = {
                let mut session = lock_session(inner)?;
                match session.with_vault_bound(
                    now,
                    active_profile.profile_id,
                    unlock_epoch,
                    true,
                    |vault| {
                        Ok(vault
                            .list_slots()?
                            .into_iter()
                            .filter(|slot| enrolled_ids.contains(&slot.slot_id))
                            .collect::<Vec<_>>())
                    },
                ) {
                    Ok(slots) => slots,
                    Err(error) => {
                        let (did_lock, pending) = cold_lock_if_cache_manifest_shredded(
                            &mut session,
                            active_profile.profile_id,
                            unlock_epoch,
                            now,
                        );
                        drop(session);
                        if did_lock {
                            inner.bump_distress_wipe_epoch();
                        }
                        if !pending.is_empty() {
                            persist_forced_password_profiles(inner, &pending);
                        }
                        return Err(error);
                    }
                }
            };
            // Prefer a slot that needs no hardware key; only one biometric prompt is shown.
            biometric_slots.sort_by_key(|slot| {
                (
                    slot.yubikey_config.is_some(),
                    slot.created_at_unix,
                    slot.slot_id,
                )
            });
            let Some(slot) = biometric_slots.into_iter().next() else {
                cold_lock_server_if_cache_manifest_shredded(
                    inner,
                    active_profile.profile_id,
                    unlock_epoch,
                    now,
                );
                return Err(VaultError::AuthenticationFailed);
            };
            // Prompt and unwrap the OS-held half OUTSIDE the session lock so a slow or cancelled
            // Touch ID / Windows Hello prompt never blocks other daemon requests.
            let (password, keyfile_factor) = crate::biometrics::load_biometric_slot_factors(
                &inner.state_dir,
                inner.biometric.as_ref(),
                &slot.slot_id,
                purpose,
            )
            .inspect_err(|_| {
                cold_lock_server_if_cache_manifest_shredded(
                    inner,
                    active_profile.profile_id,
                    unlock_epoch,
                    now,
                );
            })?;
            let provider = slot.yubikey_config.is_some().then(|| {
                let pin = fido2_pin
                    .as_ref()
                    .map(|pin| Zeroizing::new(pin.as_str().to_owned()));
                inner.hardware_factory.create(*yubikey_serial, pin)
            });
            // Cryptographically re-derive this slot's DEK and compare it (constant time) with the
            // open session's DEK on the exact `(profile_id, unlock_epoch)` captured at entry.
            let post_now = Instant::now().max(now);
            {
                let mut session = lock_session(inner)?;
                if let Err(error) = session.with_vault_bound(
                    post_now,
                    active_profile.profile_id,
                    unlock_epoch,
                    false,
                    |vault| {
                        vault
                            .verify_slot(UnlockFactors {
                                master_password: &password,
                                keyfile_factor: &keyfile_factor,
                                hardware_provider: provider.as_deref(),
                                target_slot_id: Some(slot.slot_id),
                            })
                            .map(|_| ())
                    },
                ) {
                    let (did_lock, pending) = cold_lock_if_cache_manifest_shredded(
                        &mut session,
                        active_profile.profile_id,
                        unlock_epoch,
                        post_now,
                    );
                    drop(session);
                    if did_lock {
                        inner.bump_distress_wipe_epoch();
                    }
                    if !pending.is_empty() {
                        persist_forced_password_profiles(inner, &pending);
                    }
                    return Err(error);
                }
            }
            Ok((active_profile.profile_id, unlock_epoch))
        }
    }
}

/// Origin of the 512-bit Device Key material verified during a human security operation.
enum VerifiedKeyfileSource {
    Disk,
    Keychain(Zeroizing<String>),
    None,
}

/// Drop-zeroizing wrapper for `(Uuid, String)` folder lists exchanged with `archive_worker`.
struct ZeroizeFolderList(Vec<(Uuid, String)>);

impl Drop for ZeroizeFolderList {
    /// Zeroizes every folder name string in `self.0` before dropping the vector.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// `()` after scrubbing folder name buffers.
    fn drop(&mut self) {
        for (_, name) in &mut self.0 {
            zeroize::Zeroize::zeroize(name);
        }
    }
}

/// Verified non-biometric human unlock slot, bound `(profile_id, unlock_epoch)`, prepared factor
/// bundle, and Device Key source returned by `verify_human_credentials_for_security_op`.
struct VerifiedHumanCredentials {
    profile_id: Uuid,
    unlock_epoch: u64,
    slot: KeySlotSummary,
    prepared: PreparedCredentials,
    keyfile_source: VerifiedKeyfileSource,
}

/// Re-verifies non-biometric human slot credentials (`Master Password` + `.key` Device Key + any
/// enrolled YubiKey) against the open vault via `Vault::verify_slot` bound to `(profile_id, unlock_epoch)`,
/// running pre-authentication Distress PIN evaluation outside `Session`'s mutex first, never
/// substituting soft-lock material, and equalizing Argon2id KDF counts on failure.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `current` - Human and hardware `FactorCredentials` supplied for the security operation.
/// * `now` - Monotonic timestamp for active-session access.
///
/// # Returns
/// `Ok(VerifiedHumanCredentials)` identifying the verified human slot, bound unlock epoch, and
/// Device Key source, or a `VaultError` if `.key` isolation fails, Distress triggers, the session
/// switched/locked mid-verification, or no human slot authenticates.
fn verify_human_credentials_for_security_op(
    inner: &Arc<ServerInner>,
    current: &FactorCredentials,
    now: Instant,
) -> Result<VerifiedHumanCredentials, VaultError> {
    let kdf_before = coyote_vault_core::failpoints::thread_argon2_evaluations();
    let (active_profile, unlock_epoch) = lock_session(inner)?
        .unlocked_profile_with_epoch_background(now)
        .ok_or(VaultError::AuthenticationFailed)?;
    let candidate_pw = current.master_password.as_str();
    let attempt = (|| -> Result<VerifiedHumanCredentials, VaultError> {
        validate_master_password(&current.master_password)?;
        let registry = VaultProfileRegistry::load(&inner.state_dir)?;
        for path in &current.keyfile_paths {
            reject_key_path_inside_data_dirs(path, Some(&active_profile.data_dir), &registry)?;
        }
        if let Some(default_path) = current.default_keyfile_path.as_deref() {
            reject_key_path_inside_data_dirs(
                default_path,
                Some(&active_profile.data_dir),
                &registry,
            )?;
        }
        if !candidate_pw.is_empty() {
            let effective_default_key = current.default_keyfile_path.clone().or_else(|| {
                let candidate =
                    default_profile_key_path(&inner.state_dir, &active_profile.profile_id);
                candidate.symlink_metadata().is_ok().then_some(candidate)
            });
            if let Some(matched) = distress::verify_distress_candidate(
                &inner.state_dir,
                inner.keychain.as_ref(),
                &active_profile.cache_vault_path,
                candidate_pw,
            )? {
                return Err(execute_matched_distress(
                    inner,
                    &matched,
                    &active_profile,
                    &current.keyfile_paths,
                    effective_default_key.as_deref(),
                    now,
                ));
            }
        }
        let mut active_keyfiles = {
            let mut session = lock_session(inner)?;
            if !session.matches_unlocked_epoch(
                Instant::now().max(now),
                active_profile.profile_id,
                unlock_epoch,
            ) {
                return Err(VaultError::AuthenticationFailed);
            }
            session.protected_paths(Instant::now().max(now))?.1
        };
        let profile_default_key =
            default_profile_key_path(&inner.state_dir, &active_profile.profile_id);
        if active_keyfiles.is_empty()
            && fs::symlink_metadata(&profile_default_key).is_ok_and(|meta| {
                meta.is_file()
                    && !meta.file_type().is_symlink()
                    && meta.len() > 0
                    && meta.len() <= MAX_KEYFILE_BYTES
            })
        {
            active_keyfiles.push(profile_default_key);
        }
        let mut prepared = PreparedCredentials::new(current, inner.hardware_factory.as_ref())?;
        let mut disk_default = if current.keyfile_paths.is_empty() {
            prepared.default_keyfile.take()
        } else {
            None
        };
        let post_now = Instant::now().max(now);
        let mut session = lock_session(inner)?;
        let verify_res = session.with_vault_bound(
            post_now,
            active_profile.profile_id,
            unlock_epoch,
            false,
            |vault| {
                let active = vault.unlocked_via_slot_id();
                let mut candidates = vault
                    .list_slots()?
                    .into_iter()
                    .filter(|slot| {
                        !slot.label.starts_with("biometric:")
                            && !biometric_file(&inner.state_dir, &slot.slot_id).is_file()
                    })
                    .collect::<Vec<_>>();
                let requested_hardware = current.use_yubikey || current.yubikey_serial.is_some();
                let prefer_keychain =
                    current.keyfile_paths.is_empty() && inner.keychain.is_available();
                candidates.sort_by_key(|slot| {
                    (
                        slot.slot_id != active,
                        slot.yubikey_config.is_some() != requested_hardware,
                        prefer_keychain
                            && !(slot.requires_keyfile
                                && inner.keychain.has_slot_key(&slot.slot_id)),
                        !slot.requires_keyfile,
                        slot.created_at_unix,
                        slot.slot_id,
                    )
                });
                if candidates.is_empty() {
                    return Err(VaultError::AuthenticationFailed);
                }
                let mut last_error = VaultError::AuthenticationFailed;
                for slot in &candidates {
                    prepared.use_yubikey = current.use_yubikey
                        || current.yubikey_serial.is_some()
                        || slot.yubikey_config.is_some();
                    if prepared.keyfile.is_none()
                        && current.keyfile_paths.is_empty()
                        && slot.requires_keyfile
                        && inner.keychain.is_available()
                        && let Ok((factor, material)) =
                            load_slot_locked_key(inner.keychain.as_ref(), &slot.slot_id)
                    {
                        prepared.keyfile = Some(factor);
                        match vault.verify_slot(prepared.factors(Some(slot.slot_id))?) {
                            Ok(_) => {
                                return Ok(VerifiedHumanCredentials {
                                    profile_id: active_profile.profile_id,
                                    unlock_epoch,
                                    slot: slot.clone(),
                                    prepared,
                                    keyfile_source: VerifiedKeyfileSource::Keychain(material),
                                });
                            }
                            Err(error) => {
                                last_error = error;
                                prepared.keyfile = None;
                                continue;
                            }
                        }
                    }
                    if prepared.keyfile.is_some() && !slot.requires_keyfile {
                        continue;
                    }
                    if let Ok(factors) = prepared.factors(Some(slot.slot_id)) {
                        match vault.verify_slot(factors) {
                            Ok(_) => {
                                if slot.requires_keyfile && prepared.keyfile.is_none() {
                                    prepared.keyfile = disk_default.take();
                                }
                                let keyfile_source = if slot.requires_keyfile {
                                    VerifiedKeyfileSource::Disk
                                } else {
                                    VerifiedKeyfileSource::None
                                };
                                return Ok(VerifiedHumanCredentials {
                                    profile_id: active_profile.profile_id,
                                    unlock_epoch,
                                    slot: slot.clone(),
                                    prepared,
                                    keyfile_source,
                                });
                            }
                            Err(error) => last_error = error,
                        }
                    }
                }
                if prepared.keyfile.is_none() && current.keyfile_paths.is_empty() {
                    let mut fallback_candidates = Vec::new();
                    if let Some(default_factor) = disk_default.take() {
                        fallback_candidates.push(default_factor);
                    }
                    if !active_keyfiles.is_empty()
                        && let Some(active_factor) = derive_optional_keyfiles(&active_keyfiles)?
                    {
                        fallback_candidates.push(active_factor);
                    }
                    for factor in fallback_candidates {
                        prepared.keyfile = Some(factor);
                        for slot in &candidates {
                            if !slot.requires_keyfile {
                                continue;
                            }
                            prepared.use_yubikey = current.use_yubikey
                                || current.yubikey_serial.is_some()
                                || slot.yubikey_config.is_some();
                            match vault.verify_slot(prepared.factors(Some(slot.slot_id))?) {
                                Ok(_) => {
                                    return Ok(VerifiedHumanCredentials {
                                        profile_id: active_profile.profile_id,
                                        unlock_epoch,
                                        slot: slot.clone(),
                                        prepared,
                                        keyfile_source: VerifiedKeyfileSource::Disk,
                                    });
                                }
                                Err(error) => last_error = error,
                            }
                        }
                        prepared.keyfile = None;
                    }
                }
                Err(last_error)
            },
        );
        if verify_res.is_err() {
            let (did_lock, pending) = cold_lock_if_cache_manifest_shredded(
                &mut session,
                active_profile.profile_id,
                unlock_epoch,
                post_now,
            );
            drop(session);
            if did_lock {
                inner.bump_distress_wipe_epoch();
            }
            if !pending.is_empty() {
                persist_forced_password_profiles(inner, &pending);
            }
        }
        verify_res
    })();
    if attempt.is_err() {
        cold_lock_server_if_cache_manifest_shredded(
            inner,
            active_profile.profile_id,
            unlock_epoch,
            now,
        );
        equalize_failed_password_kdfs(&inner.kdf_params, candidate_pw, kdf_before);
    }
    attempt
}

/// Re-verifies human unlock credentials and exports the open vault's immutable `CYQ1` Recovery
/// Kit QR modules and grouped recovery code.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `current` - Human `FactorCredentials` verified before unsealing the recovery seed.
/// * `now` - Monotonic timestamp for session access.
///
/// # Returns
/// `Ok(DaemonResponse::RecoveryQrGenerated)` containing the `CYQ1` export view, or a `VaultError`
/// if human credential verification or recovery seed export fails.
fn generate_recovery_qr(
    inner: &Arc<ServerInner>,
    current: &FactorCredentials,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    let verified = verify_human_credentials_for_security_op(inner, current, now)?;
    let slot_id = verified.slot.slot_id;
    let prepared = verified.prepared;
    let bundle = lock_session(inner)?.with_vault_bound(
        Instant::now().max(now),
        verified.profile_id,
        verified.unlock_epoch,
        false,
        |vault| vault.export_recovery_qr(prepared.factors(Some(slot_id))?),
    )?;
    Ok(DaemonResponse::RecoveryQrGenerated {
        qr: recovery_qr_view(&bundle),
    })
}

/// Projects a core `RecoveryQrBundle` into an IPC `RecoveryQrExportView` with both compact and
/// grouped `CYQ1` codes wrapped in zeroizing `SensitiveString` fields.
///
/// # Arguments
/// * `bundle` - Core `RecoveryQrBundle` containing `CYQ1` text encodings and QR matrix modules.
///
/// # Returns
/// A `RecoveryQrExportView` ready for AEAD IPC transmission.
fn recovery_qr_view(
    bundle: &coyote_vault_core::recovery_qr::RecoveryQrBundle,
) -> RecoveryQrExportView {
    RecoveryQrExportView {
        compact_code: SensitiveString::new(bundle.compact_code.as_str()),
        grouped_code: SensitiveString::new(bundle.grouped_code.as_str()),
        qr_size: bundle.qr_size,
        qr_modules: bundle.qr_modules.clone(),
    }
}

/// Borrowed parameters for `DaemonRequest::CreateVault` handled by `create_vault`.
struct CreateVaultOptions<'a> {
    display_name: &'a str,
    data_dir: &'a Path,
    master_password: &'a SensitiveString,
    label: &'a str,
    keyfile_path: Option<&'a PathBuf>,
    remember_in_keychain: bool,
    enroll_biometric_requested: bool,
}

/// Validates and resolves an explicit `.key` Device Key output or input path, rejecting symlinks,
/// non-`.key` extensions, any overlap with `active_data_dir` or registered Vault Data Folders, and
/// any overlap with `vault_path` or protected daemon runtime/biometric/keychain/Distress/vaults directories.
///
/// # Arguments
/// * `inner` - `ServerInner` holding `state_dir` and `runtime_dir`.
/// * `raw_path` - User-supplied `.key` path to validate.
/// * `active_data_dir` - Canonical Vault Data Folder for the profile being created, connected, or backed up.
/// * `registry` - Loaded `VaultProfileRegistry` checked for cross-profile `data_dir` overlaps.
/// * `vault_path` - Resolved `.vault` SQLite cache path that must remain distinct from the `.key` file.
///
/// # Returns
/// `Ok(PathBuf)` with the ancestor-resolved `.key` path, or `Err(VaultError::InvalidKeyfile)` on violation.
fn validate_isolated_key_destination(
    inner: &ServerInner,
    raw_path: &Path,
    active_data_dir: &Path,
    registry: &VaultProfileRegistry,
    vault_path: &Path,
) -> Result<PathBuf, VaultError> {
    if fs::symlink_metadata(raw_path).is_ok_and(|meta| meta.file_type().is_symlink()) {
        return Err(VaultError::InvalidKeyfile(
            "keyfile cannot be a symbolic link".into(),
        ));
    }
    reject_key_path_inside_data_dirs(raw_path, Some(active_data_dir), registry)?;
    let resolved = resolve_with_existing_ancestor(raw_path)?;
    reject_key_path_inside_data_dirs(&resolved, Some(active_data_dir), registry)?;
    if resolved
        .extension()
        .and_then(|ext| ext.to_str())
        .is_none_or(|ext| !ext.eq_ignore_ascii_case("key"))
    {
        return Err(VaultError::InvalidKeyfile(
            "device key file path must end in .key".into(),
        ));
    }
    let state_root = resolve_with_existing_ancestor(&inner.state_dir)?;
    let runtime = resolve_with_existing_ancestor(&inner.runtime_dir)?;
    if paths_equal(&resolved, vault_path)
        || path_overlaps_root(&resolved, &state_root)
        || path_overlaps_root(&resolved, &runtime)
    {
        return Err(VaultError::InvalidKeyfile(
            "device key path overlaps protected daemon state".into(),
        ));
    }
    Ok(resolved)
}

/// Zero-wipes and removes a `.vault` SQLite cache file and its `-wal`, `-shm`, and `-journal`
/// sidecars when rolling back failed vault initialization/connection or retiring a superseded cache.
///
/// # Arguments
/// * `vault_path` - Filesystem path to the `.vault` SQLite database file.
///
/// # Returns
/// `()` after best-effort zero-wiping and unlinking of the SQLite file family.
fn cleanup_vault_cache_and_sidecars(vault_path: &Path) {
    let _ = zero_wipe_and_remove_file(vault_path);
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut sidecar = vault_path.as_os_str().to_os_string();
        sidecar.push(suffix);
        let _ = zero_wipe_and_remove_file(&PathBuf::from(sidecar));
    }
}

/// Creates a brand-new Vault Profile backed by a mandatory isolated Vault Data Folder (`data_dir`)
/// and a private local SQLite cache (`state_dir/vaults/<profile_id>.vault`), mints or loads the
/// permanent 512-bit `.key` Device Key (in OS keychain or isolated `.key` file), publishes the
/// quantized 8-object (`4 MiB`) `512 KiB` Setup Capsule pool, adopts the unlocked session, and
/// optionally enrolls biometrics (keeping the vault unlocked if the OS prompt is canceled).
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `options` - `CreateVaultOptions` specifying profile name, `data_dir`, password, slot label, Device Key mode, and biometric opt-in.
/// * `now` - Monotonic timestamp for session adoption.
///
/// # Returns
/// `Ok(DaemonResponse::VaultCreated)` with profile metadata, `CYQ1` Recovery Kit, and hybrid public
/// key (rolling back keychain entries, generated `.key` files, `.vault` sidecars, and blind channel
/// on error), or `Err(VaultError)` otherwise.
fn create_vault(
    inner: &Arc<ServerInner>,
    options: CreateVaultOptions<'_>,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    let start_distress_epoch = inner.distress_wipe_epoch.load(Ordering::SeqCst);
    let entry_registry_stamps = snapshot_registry_cache_stamps(&inner.state_dir);
    prepare_bootstrap_distress_guard(inner, start_distress_epoch)?;
    validate_slot_label(options.label)?;
    reject_reserved_biometric_label(options.label)?;
    validate_master_password(options.master_password)?;
    let canonical_data_dir =
        validate_data_dir_isolation(options.data_dir, &inner.state_dir, &inner.runtime_dir, true)?;
    let display_name = if options.display_name.trim().is_empty() {
        derive_default_display_name(&canonical_data_dir)
    } else {
        validate_profile_display_name(options.display_name)?
    };
    if options.remember_in_keychain && options.keyfile_path.is_some() {
        return Err(VaultError::InvalidKeyfile(
            "keychain initialization cannot also write a disk keyfile".into(),
        ));
    }
    if options.remember_in_keychain && !inner.keychain.is_available() {
        return Err(VaultError::InvalidKeyfile(
            "system keychain is unavailable; choose a separate disk keyfile".into(),
        ));
    }
    // Flush any currently unlocked profile (including re-connecting the same profile_id) to its
    // Vault Data Folder BEFORE reading frames so unsynced local mutations are exported first.
    flush_profile_before_switch(inner, None, now)?;

    let registry = VaultProfileRegistry::load(&inner.state_dir)?;
    let profile_id = random_uuid()?;
    create_private_directory(&vaults_directory(&inner.state_dir))?;
    let vault_path =
        resolve_with_existing_ancestor(&default_profile_cache_path(&inner.state_dir, &profile_id))?;
    let disk_keyfile_path = if options.remember_in_keychain {
        None
    } else if let Some(explicit) = options.keyfile_path {
        let resolved = validate_isolated_key_destination(
            inner,
            explicit,
            &canonical_data_dir,
            &registry,
            &vault_path,
        )?;
        Some(resolved)
    } else {
        create_private_directory(&keys_directory(&inner.state_dir))?;
        Some(resolve_with_existing_ancestor(&default_profile_key_path(
            &inner.state_dir,
            &profile_id,
        ))?)
    };

    let mut generated_disk_key = false;
    let mut enrolled_keychain_slot: Option<Uuid> = None;
    let mut enrolled_biometric_slot: Option<Uuid> = None;
    let mut created_channel: Option<(BlindSyncPool, String)> = None;
    let mut registered_profile = false;
    let mut adopted_epoch: Option<u64> = None;

    let outcome = (|| -> Result<DaemonResponse, VaultError> {
        let keychain_material = if options.remember_in_keychain {
            Some(generate_keyfile_bytes()?)
        } else {
            None
        };
        let mut pending_disk_key_material: Option<Zeroizing<String>> = None;
        let keyfile_factor = if let Some(material) = &keychain_material {
            derive_keyfile_slices_factor(&[material.as_bytes()])?
        } else {
            let path = disk_keyfile_path.as_ref().ok_or_else(|| {
                VaultError::InvalidKeyfile("a 64-byte device key is required".into())
            })?;
            if path.symlink_metadata().is_ok() {
                derive_keyfiles_factor(&[path.as_path()])?
            } else {
                validate_parent_directory(path)?;
                let generated = generate_keyfile_bytes()?;
                let derived = derive_keyfile_slices_factor(&[generated.as_bytes()])?;
                pending_disk_key_material = Some(generated);
                derived
            }
        };

        let password = SecretString::from(options.master_password.as_str().to_owned());
        let mut vault = Vault::init_with_enrollment(
            &vault_path,
            NewSlotEnrollment {
                label: options.label.to_owned(),
                master_password: &password,
                keyfile_factor: &keyfile_factor,
                yubikey: None,
                kdf_params: fresh_kdf_params(inner)?,
            },
        )?;
        ensure_bootstrap_distress_intact(inner, start_distress_epoch)?;
        let pending_capsule = vault
            .pending_sync_capsule()?
            .ok_or(VaultError::AuthenticationFailed)?;
        let channel_hex = vault.sync_channel_id_hex()?;
        let object_bytes = vault.sync_state()?.channel.object_bytes;
        let transport = BlindSyncPool::new(canonical_data_dir.clone())?;
        created_channel = Some((transport.clone(), channel_hex.clone()));
        let capsule_frame = CloudSyncFrame {
            id: pending_capsule.object_id,
            bytes: pending_capsule.bytes.clone(),
        };
        transport.write_object_for_bytes(&channel_hex, &capsule_frame, object_bytes)?;
        vault.commit_pending_sync_capsule(&pending_capsule)?;
        let mut structured = BTreeSet::new();
        structured.insert(pending_capsule.object_id);
        transport.quantize_pool_for_vault(&mut vault, &channel_hex, &structured, object_bytes)?;

        let recovery_bundle = seal_recovery_seed(&vault.recovery_seed()?)?;
        let recovery_qr = recovery_qr_view(&recovery_bundle);
        let public_key = RecipientKeyBundle::from_public_key(vault.public_key());
        let created_slot_id = vault.unlocked_via_slot_id();
        let (created_commitment, created_slot_stamp) =
            vault.fast_authenticated_slot_dek_stamp(&created_slot_id)?;

        flush_profile_before_switch(inner, Some(profile_id), now)?;
        ensure_bootstrap_distress_intact(inner, start_distress_epoch)?;

        if let Some(material) = &keychain_material {
            let slot_id = vault.unlocked_via_slot_id();
            inner.keychain.store_slot_key(&slot_id, material.as_str())?;
            enrolled_keychain_slot = Some(slot_id);
        } else if let Some(generated) = &pending_disk_key_material {
            let path = disk_keyfile_path.as_ref().ok_or_else(|| {
                VaultError::InvalidKeyfile("a 64-byte device key is required".into())
            })?;
            if options.keyfile_path.is_some() {
                write_new_restricted_user_file(path, generated.as_bytes())?;
            } else {
                write_new_private_file(path, generated.as_bytes())?;
            }
            generated_disk_key = true;
        }

        let now_unix = current_unix_seconds()?;
        let due_at = vault.record_master_password_verified(now_unix)?;
        let entry = VaultProfileEntry {
            profile_id,
            display_name,
            data_dir: canonical_data_dir.clone(),
            blind_channel_id: channel_hex,
            cache_vault_path: vault_path.clone(),
            last_opened_unix: now_unix,
            master_password_due_at_unix: Some(due_at),
            force_master_password_unlock: false,
        };
        {
            let _reg_guard = inner
                .profile_registry_lock
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            ensure_bootstrap_distress_intact(inner, start_distress_epoch)?;
            let mut latest_registry = VaultProfileRegistry::load(&inner.state_dir)?;
            latest_registry.upsert(entry.clone());
            latest_registry.save(&inner.state_dir)?;
        }
        registered_profile = true;

        let active_keyfile_paths = disk_keyfile_path.iter().cloned().collect::<Vec<_>>();
        let (slot_id, mut pending_forced_adopt) = {
            let _sync_guard =
                lock_sync_for_profile_timeout(inner, profile_id, Duration::from_millis(500));
            let mut session = lock_session(inner)?;
            ensure_bootstrap_distress_intact(inner, start_distress_epoch)?;
            let prev_pid = session.peek_resident_profile_and_keyfiles().0;
            if session.state() != SessionState::ColdLocked {
                let _ = session.lock(true, now);
            }
            let (slot_id, _) = session.adopt_vault(
                vault,
                entry.clone(),
                password,
                Some(keyfile_factor),
                active_keyfile_paths,
                None,
                None,
                now,
            )?;
            inner.record_known_profile_data_dir(entry.profile_id, &entry.data_dir);
            adopted_epoch = session.current_resident_epoch().map(|(_, ep)| ep);
            if bootstrap_interrupted_by_distress(inner, start_distress_epoch) {
                let _ = session.lock(true, Instant::now().max(now));
                let pending = session.take_pending_forced_password_profiles();
                drop(session);
                if !pending.is_empty() {
                    persist_forced_password_profiles(inner, &pending);
                }
                return Err(VaultError::AuthenticationFailed);
            }
            let pending = session.take_pending_forced_password_profiles();
            session.clear_master_password_lockout(profile_id);
            reset_runtime_sync_posture_on_adopt(
                inner,
                prev_pid != Some(profile_id),
                false,
                Some(now_unix),
            );
            (slot_id, pending)
        };
        pending_forced_adopt.retain(|pid| *pid != profile_id);
        if !pending_forced_adopt.is_empty() {
            persist_forced_password_profiles(inner, &pending_forced_adopt);
        }

        // Biometric Cancellation Resilience (Section 6.4): keep the new vault unlocked even if
        // Touch ID / Windows Hello prompt is canceled or unavailable during setup, unless a
        // concurrent IPC client triggered Emergency Distress.
        let mut biometric_enrolled = false;
        if options.enroll_biometric_requested {
            let current = FactorCredentials {
                master_password: SensitiveString::new(options.master_password.as_str()),
                keyfile_paths: disk_keyfile_path.iter().cloned().collect(),
                default_keyfile_path: None,
                use_yubikey: false,
                yubikey_serial: None,
                fido2_pin: None,
            };
            if let Ok(DaemonResponse::BiometricEnrolled {
                slot_id: bio_slot_id,
            }) = enroll_biometric(
                inner,
                "This device",
                &current,
                None,
                false,
                None,
                &None,
                now,
            ) {
                enrolled_biometric_slot = Some(bio_slot_id);
                biometric_enrolled = true;
            }
        }
        let missing_generated_key = generated_disk_key
            && disk_keyfile_path.as_ref().is_some_and(|path| {
                !fs::symlink_metadata(path)
                    .is_ok_and(|meta| meta.is_file() && !meta.file_type().is_symlink())
            });
        if missing_generated_key {
            inner.bump_distress_wipe_epoch();
        }
        let created_slot_stamps = [(created_slot_id, created_slot_stamp)];
        if bootstrap_interrupted_by_distress(inner, start_distress_epoch)
            || detect_external_cache_slot_shred(
                inner,
                &vault_path,
                &created_commitment,
                &created_slot_stamps,
            )
            || any_snapshotted_cache_shredded(inner, &entry_registry_stamps, None)
            || missing_generated_key
        {
            return Err(VaultError::AuthenticationFailed);
        }
        Ok(DaemonResponse::VaultCreated {
            profile: profile_to_view(&entry, Some(profile_id)),
            slot_id,
            recovery_qr,
            public_key,
            stored_in_keychain: options.remember_in_keychain,
            keyfile_path: disk_keyfile_path.clone(),
            biometric_enrolled,
        })
    })();

    if outcome.is_err() {
        let mut closed_adopted_session = false;
        {
            let mut session = inner
                .session
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if adopted_epoch
                .is_some_and(|ep| session.current_resident_epoch() == Some((profile_id, ep)))
            {
                let _ = session.lock(true, Instant::now().max(now));
                closed_adopted_session = true;
            }
            let pending_forced = session.take_pending_forced_password_profiles();
            drop(session);
            if !pending_forced.is_empty() {
                persist_forced_password_profiles(inner, &pending_forced);
            }
        }
        if closed_adopted_session || registered_profile {
            inner.wait_for_inflight_sync_bounded(&[profile_id], Duration::from_millis(500));
        }
        {
            let _artifact_guard = inner
                .distress_artifact_lock
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if registered_profile {
                let _reg_guard = inner
                    .profile_registry_lock
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if let Ok(mut reg) = VaultProfileRegistry::load(&inner.state_dir)
                    && reg.remove(&profile_id)
                {
                    let _ = reg.save(&inner.state_dir);
                }
            }
            if let Some(bio_slot_id) = enrolled_biometric_slot {
                let _ = inner.biometric.delete_biometric_secret(&bio_slot_id);
                let _ = zero_wipe_and_remove_file(&crate::biometrics::biometric_file(
                    &inner.state_dir,
                    &bio_slot_id,
                ));
            }
            if let Some(slot_id) = enrolled_keychain_slot {
                let _ = inner.keychain.delete_slot_key(&slot_id);
            }
            if generated_disk_key && let Some(path) = &disk_keyfile_path {
                let _ = zero_wipe_and_remove_file(path);
            }
            cleanup_vault_cache_and_sidecars(&vault_path);
        }
        if let Some((transport, channel_hex)) = created_channel {
            let _ = transport.purge_channel(&channel_hex);
        }
        if bootstrap_interrupted_by_distress(inner, start_distress_epoch) {
            return Err(VaultError::AuthenticationFailed);
        }
    }
    outcome
}

/// Re-verifies human unlock credentials, cryptographically confirms the raw 512-bit Device Key
/// bytes match the verified slot's `LockedKey`, and writes a new `0600` `.key` backup file outside
/// all Vault Data Folders and protected daemon directories.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `current` - Human `FactorCredentials` used for step-up verification and Device Key resolution.
/// * `out_path` - New `.key` destination path supplied by the caller.
/// * `now` - Monotonic timestamp for session access.
///
/// # Returns
/// `Ok(DaemonResponse::PathWritten)` with the resolved backup `.key` path, or a `VaultError` if
/// destination isolation fails, the file exists, or credential/key verification fails.
fn export_device_key_backup(
    inner: &Arc<ServerInner>,
    current: &FactorCredentials,
    out_path: &Path,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    let (active_profile, precheck_epoch, _vault_path, mut active_keyfiles) =
        lock_session(inner)?.unlocked_protected_paths_with_epoch(now)?;
    let registry = VaultProfileRegistry::load(&inner.state_dir)?;
    let resolved_out = validate_isolated_key_destination(
        inner,
        out_path,
        &active_profile.data_dir,
        &registry,
        &active_profile.cache_vault_path,
    )?;
    validate_parent_directory(&resolved_out)?;
    if resolved_out.symlink_metadata().is_ok() {
        return Err(VaultError::InvalidKeyfile(
            "backup .key destination already exists".into(),
        ));
    }
    let default_key = default_profile_key_path(&inner.state_dir, &active_profile.profile_id);
    if active_keyfiles.is_empty() && default_key.is_file() {
        active_keyfiles.push(default_key);
    }
    let verified = verify_human_credentials_for_security_op(inner, current, now)?;
    if verified.profile_id != active_profile.profile_id
        || verified.unlock_epoch != precheck_epoch
        || !session_matches_epoch(inner, verified.profile_id, verified.unlock_epoch)
    {
        return Err(VaultError::AuthenticationFailed);
    }
    let keychain_material = match verified.keyfile_source {
        VerifiedKeyfileSource::Keychain(material) => Some(material),
        _ => None,
    };
    let factor = verified
        .prepared
        .keyfile
        .as_ref()
        .or(verified.prepared.default_keyfile.as_ref())
        .ok_or(VaultError::AuthenticationFailed)?;
    let bytes = verified_device_key_bytes(
        current,
        keychain_material.as_deref().map(String::as_str),
        &active_keyfiles,
        factor,
    )?;
    write_new_restricted_user_file(&resolved_out, &bytes)?;
    Ok(DaemonResponse::PathWritten { path: resolved_out })
}

/// Derived in-memory Master Password, Device Key `LockedKey` factors, and hardware-key provider
/// prepared from IPC `FactorCredentials`.
struct PreparedCredentials {
    password: SecretString,
    keyfile: Option<LockedKey>,
    default_keyfile: Option<LockedKey>,
    provider: Arc<dyn HardwareKeyProvider>,
    use_yubikey: bool,
}

impl PreparedCredentials {
    /// Validates `credentials.master_password`, derives explicit or default `.key` `LockedKey`
    /// factors, and instantiates a `HardwareKeyProvider` with any supplied YubiKey serial and FIDO2 PIN.
    ///
    /// # Arguments
    /// * `credentials` - IPC `FactorCredentials` submitted by the client.
    /// * `factory` - `HardwareProviderFactory` used to construct the hardware token provider.
    ///
    /// # Returns
    /// `Ok(PreparedCredentials)` ready to build `UnlockFactors`, or a `VaultError` if password
    /// bounds or explicit `.key` derivation fail.
    fn new(
        credentials: &FactorCredentials,
        factory: &dyn HardwareProviderFactory,
    ) -> Result<Self, VaultError> {
        validate_master_password(&credentials.master_password)?;
        let pin = credentials
            .fido2_pin
            .as_ref()
            .map(|pin| Zeroizing::new(pin.as_str().to_owned()));
        let keyfile = derive_optional_keyfiles(&credentials.keyfile_paths)?;
        let default_keyfile = if keyfile.is_none() {
            credentials.default_keyfile_path.as_ref().and_then(|path| {
                let valid = fs::symlink_metadata(path).is_ok_and(|metadata| {
                    metadata.is_file() && metadata.len() > 0 && metadata.len() <= MAX_KEYFILE_BYTES
                });
                if valid {
                    derive_keyfiles_factor(&[path]).ok()
                } else {
                    None
                }
            })
        } else {
            None
        };
        Ok(Self {
            password: SecretString::from(credentials.master_password.as_str().to_owned()),
            keyfile,
            default_keyfile,
            provider: factory.create(credentials.yubikey_serial, pin),
            use_yubikey: credentials.use_yubikey || credentials.yubikey_serial.is_some(),
        })
    }

    /// Assembles borrowed `UnlockFactors` targeting `target_slot_id`, requiring a non-empty
    /// explicit or default 512-bit Device Key `LockedKey` factor.
    ///
    /// # Arguments
    /// * `target_slot_id` - Optional specific unlock slot UUID to verify against.
    ///
    /// # Returns
    /// `Ok(UnlockFactors)` referencing `self`, or `Err(VaultError::AuthenticationFailed)` if no
    /// Device Key factor is available.
    fn factors(&self, target_slot_id: Option<Uuid>) -> Result<UnlockFactors<'_>, VaultError> {
        let keyfile_factor = self
            .keyfile
            .as_ref()
            .or(self.default_keyfile.as_ref())
            .ok_or(VaultError::AuthenticationFailed)?;
        Ok(UnlockFactors {
            master_password: &self.password,
            keyfile_factor,
            hardware_provider: if self.use_yubikey {
                Some(self.provider.as_ref())
            } else {
                None
            },
            target_slot_id,
        })
    }
}

/// Loads the raw 512-bit Device Key bytes from `keychain_material` or disk (`current` /
/// `fallback_paths`) into a `Zeroizing<Vec<u8>>` buffer and verifies in constant time that their
/// derived factor equals `expected_factor`.
///
/// # Arguments
/// * `current` - Caller-supplied `FactorCredentials` providing explicit or default keyfile paths.
/// * `keychain_material` - Optional raw Device Key string retrieved from the OS keychain.
/// * `fallback_paths` - Active session/default `.key` paths tried when `current` omits keyfile paths.
/// * `expected_factor` - Verified `LockedKey` factor that the loaded bytes must reproduce.
///
/// # Returns
/// `Ok(Zeroizing<Vec<u8>>)` containing the verified raw `.key` bytes, or
/// `Err(VaultError::AuthenticationFailed)` on missing/symlink/oversized files or factor mismatch.
fn verified_device_key_bytes(
    current: &FactorCredentials,
    keychain_material: Option<&str>,
    fallback_paths: &[PathBuf],
    expected_factor: &LockedKey,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let bytes = if let Some(material) = keychain_material {
        Zeroizing::new(material.as_bytes().to_vec())
    } else {
        let path = current
            .keyfile_paths
            .first()
            .or(current.default_keyfile_path.as_ref())
            .or_else(|| fallback_paths.first())
            .ok_or(VaultError::AuthenticationFailed)?;
        let metadata = fs::symlink_metadata(path)?;
        if metadata.file_type().is_symlink()
            || !metadata.is_file()
            || metadata.len() == 0
            || metadata.len() > 4096
        {
            return Err(VaultError::AuthenticationFailed);
        }
        let mut bytes = Zeroizing::new(Vec::new());
        std::io::Read::take(fs::File::open(path)?, 4097)
            .read_to_end(&mut bytes)
            .map_err(VaultError::Io)?;
        bytes
    };
    let factor = derive_keyfile_slices_factor(&[bytes.as_slice()])?;
    if !bool::from(
        factor
            .expose()
            .as_slice()
            .ct_eq(expected_factor.expose().as_slice()),
    ) {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(bytes)
}

/// Probes (with `background = true` so idle timers are untouched) whether the active SQLite
/// `.vault` cache's `DEK`-authenticated `SlotsManifest` is no longer valid on disk (indicating an
/// external Stage-1/Stage-2 Distress shred), immediately cold-locking `session` only when the
/// manifest probe actually executed and failed authentication, and always draining any queued
/// forced-password profile IDs.
///
/// # Arguments
/// * `session` - Held mutable [`Session`] guard for the daemon.
/// * `profile_id` - Expected active profile UUID.
/// * `unlock_epoch` - Expected active unlock epoch.
/// * `now` - Monotonic timestamp floor for session checks and cold-lock execution.
///
/// # Returns
/// Tuple `(did_cold_lock, pending_forced_password_profiles)` to persist after dropping `session`.
fn cold_lock_if_cache_manifest_shredded(
    session: &mut Session,
    profile_id: Uuid,
    unlock_epoch: u64,
    now: Instant,
) -> (bool, Vec<Uuid>) {
    let check_now = Instant::now().max(now);
    let mut probed = false;
    let manifest_invalid = matches!(
        session.with_vault_bound(check_now, profile_id, unlock_epoch, true, |vault| {
            probed = true;
            vault.list_slots().map(|_| ())
        }),
        Err(VaultError::AuthenticationFailed)
    ) && probed;
    if manifest_invalid {
        let _ = session.lock(true, check_now);
        (true, session.take_pending_forced_password_profiles())
    } else {
        (false, session.take_pending_forced_password_profiles())
    }
}

/// Acquires `Session`, runs [`cold_lock_if_cache_manifest_shredded`] for `(profile_id, unlock_epoch)`,
/// advances `distress_wipe_epoch` and `distress_epoch` if a shredded on-disk manifest triggered a
/// cold-lock, and persists any pending forced-password profile flags outside `Session`.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `profile_id` - Expected active profile UUID.
/// * `unlock_epoch` - Expected active unlock epoch.
/// * `now` - Monotonic timestamp floor for session inspection.
///
/// # Returns
/// `()` after cold-locking `Session` if the bound cache's `SlotsManifest` was shredded.
fn cold_lock_server_if_cache_manifest_shredded(
    inner: &Arc<ServerInner>,
    profile_id: Uuid,
    unlock_epoch: u64,
    now: Instant,
) {
    let mut session = inner
        .session
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let (did_lock, pending) =
        cold_lock_if_cache_manifest_shredded(&mut session, profile_id, unlock_epoch, now);
    drop(session);
    if did_lock {
        inner.bump_distress_wipe_epoch();
    }
    if !pending.is_empty() {
        persist_forced_password_profiles(inner, &pending);
    }
}

/// Acquires `Session`, snapshots any currently `Unlocked` `(profile_id, unlock_epoch)` without
/// refreshing idle timers, and runs [`cold_lock_if_cache_manifest_shredded`] (persisting any
/// queued forced-password profile IDs outside `Session`).
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `now` - Monotonic timestamp floor for session inspection.
///
/// # Returns
/// `()` after cold-locking `Session` if an active cache's `SlotsManifest` was shredded.
fn cold_lock_active_session_if_cache_manifest_shredded(inner: &Arc<ServerInner>, now: Instant) {
    let mut session = inner
        .session
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let Some((profile, unlock_epoch)) = session.unlocked_profile_with_epoch_background(now) else {
        let pending = session.take_pending_forced_password_profiles();
        drop(session);
        if !pending.is_empty() {
            persist_forced_password_profiles(inner, &pending);
        }
        return;
    };
    let (did_lock, pending) =
        cold_lock_if_cache_manifest_shredded(&mut session, profile.profile_id, unlock_epoch, now);
    drop(session);
    if did_lock {
        inner.bump_distress_wipe_epoch();
    }
    if !pending.is_empty() {
        persist_forced_password_profiles(inner, &pending);
    }
}

/// Verifies post-registration slot survival after out-of-lock credential storage and Distress
/// artifact registration, cold-locking only a shredded `(profile_id, vault_path)` session while
/// preserving unrelated profiles, reconnected cache paths, benign `RevokeSlot` revocations, and
/// `RotateMasterPassword` re-wraps (where `kdf_salt` rotates alongside `(dek_salt, dek_nonce)`,
/// unlike Stage-1 Distress which randomizes `(dek_salt, dek_nonce)` while leaving `kdf_salt` unchanged).
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `profile_id` - Bound profile UUID of the enrolling request.
/// * `vault_path` - Resolved SQLite `.vault` cache path into which `slot_id` was inserted.
/// * `initial_commitment` - Authenticated 48-byte `identity_commitment` at slot insertion.
/// * `initial_slot_stamp` - Authenticated `(kdf_salt, dek_salt, dek_nonce)` stamp at slot insertion.
/// * `slot_id` - Newly inserted unlock slot UUID.
/// * `floor_now` - Monotonic timestamp floor for bound session checks.
///
/// # Returns
/// `Ok(())` when `slot_id` remains validly enrolled in an unshredded vault, or
/// `Err(VaultError::AuthenticationFailed)` when Distress or slot revocation invalidated enrollment.
#[allow(clippy::too_many_arguments)]
fn reconcile_post_slot_registration(
    inner: &Arc<ServerInner>,
    profile_id: Uuid,
    vault_path: &Path,
    initial_commitment: &[u8; 48],
    initial_slot_stamp: &coyote_vault_core::storage::PreAuthSlotDekStamp,
    slot_id: Uuid,
    floor_now: Instant,
) -> Result<(), VaultError> {
    if Vault::inspect_preauth_identity_commitment(vault_path)
        .is_ok_and(|current| bool::from(current.ct_eq(initial_commitment)))
        && let Ok(Some((ref kdf_salt, ref dek_salt, ref dek_nonce))) =
            Vault::inspect_preauth_slot_dek_stamp(vault_path, &slot_id)
        && bool::from(kdf_salt.ct_eq(&initial_slot_stamp.0))
        && bool::from(dek_salt.ct_eq(&initial_slot_stamp.1))
        && bool::from(dek_nonce.ct_eq(&initial_slot_stamp.2))
    {
        return Ok(());
    }

    let Ok(mut session) = lock_session(inner) else {
        return Err(VaultError::AuthenticationFailed);
    };
    let commitment_survives = Vault::inspect_preauth_identity_commitment(vault_path)
        .is_ok_and(|current| bool::from(current.ct_eq(initial_commitment)));
    let current_stamp_res = Vault::inspect_preauth_slot_dek_stamp(vault_path, &slot_id);
    let unchanged_slot_signature = commitment_survives
        && matches!(
            current_stamp_res,
            Ok(Some((ref kdf_salt, ref dek_salt, ref dek_nonce)))
                if bool::from(kdf_salt.ct_eq(&initial_slot_stamp.0))
                    && bool::from(dek_salt.ct_eq(&initial_slot_stamp.1))
                    && bool::from(dek_nonce.ct_eq(&initial_slot_stamp.2))
        );
    let rotated_password_signature = commitment_survives
        && match current_stamp_res {
            Ok(Some((ref kdf_salt, ref dek_salt, ref dek_nonce)))
                if !bool::from(kdf_salt.ct_eq(&initial_slot_stamp.0)) =>
            {
                inner.rotated_slot_stamps.lock().is_ok_and(|stamps| {
                    stamps.iter().any(|(path, sid, recorded)| {
                        *sid == slot_id
                            && paths_equal(path, vault_path)
                            && bool::from(kdf_salt.ct_eq(&recorded.0))
                            && bool::from(dek_salt.ct_eq(&recorded.1))
                            && bool::from(dek_nonce.ct_eq(&recorded.2))
                    })
                })
            }
            _ => false,
        };
    let authentic_slot_signature = unchanged_slot_signature || rotated_password_signature;
    let stage1_or_stage2_shred_signature = match current_stamp_res {
        _ if !commitment_survives => true,
        Err(_) => true,
        Ok(None) => false,
        Ok(Some(_)) => !authentic_slot_signature,
    };
    let check_now = Instant::now().max(floor_now);
    let same_profile_and_cache = session.peek_resident_profile_and_keyfiles().0 == Some(profile_id)
        && session
            .current_vault_path(check_now)
            .ok()
            .and_then(|p| resolve_with_existing_ancestor(&p).ok())
            .is_some_and(|resident| paths_equal(&resident, vault_path));
    let mut did_lock = false;
    let outcome = if same_profile_and_cache && session.state() == SessionState::Unlocked {
        let mut probed = false;
        match session.with_vault_background(check_now, |vault| {
            probed = true;
            vault.list_slots()
        }) {
            Ok(slots) if slots.iter().any(|entry| entry.slot_id == slot_id) => Ok(()),
            Ok(_) => Err(VaultError::AuthenticationFailed),
            Err(VaultError::AuthenticationFailed) if probed => {
                let _ = session.lock(true, check_now);
                did_lock = true;
                Err(VaultError::AuthenticationFailed)
            }
            Err(_) => {
                if stage1_or_stage2_shred_signature && session.state() != SessionState::ColdLocked {
                    let _ = session.lock(true, check_now);
                    did_lock = true;
                }
                if authentic_slot_signature {
                    Ok(())
                } else {
                    Err(VaultError::AuthenticationFailed)
                }
            }
        }
    } else {
        if same_profile_and_cache
            && stage1_or_stage2_shred_signature
            && session.state() == SessionState::SoftLocked
        {
            let _ = session.lock(true, check_now);
            did_lock = true;
        }
        if authentic_slot_signature {
            Ok(())
        } else {
            Err(VaultError::AuthenticationFailed)
        }
    };
    let pending = session.take_pending_forced_password_profiles();
    drop(session);
    if did_lock {
        inner.bump_distress_wipe_epoch();
    }
    if !pending.is_empty() {
        persist_forced_password_profiles(inner, &pending);
    }
    outcome
}

/// Enrolls an additional non-biometric human or YubiKey-protected unlock slot after validating
/// label rules, `.key` isolation, Distress PIN non-collision, and existing human credentials,
/// storing reused keychain material or newly generated `.key` backups and registering Distress tracking.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `label` - Human-readable label for the new slot (cannot start with `biometric:`).
/// * `current` - Verified `FactorCredentials` for an existing human slot.
/// * `new_keyfile_path` - Optional isolated `.key` path to load or newly generate.
/// * `generate_keyfile` - When `true`, writes verified backup Device Key bytes to `new_keyfile_path`.
/// * `reuse_current_keyfiles` - When `true`, reuses the verified Device Key factor (and OS keychain entry if keychain-backed).
/// * `yubikey_slot` - Optional YubiKey OTP HMAC-SHA1 slot (`1` or `2`) for the new slot.
/// * `yubikey_fido2` - When `true`, enrolls a YubiKey FIDO2 `hmac-secret` credential for the new slot.
/// * `new_yubikey_serial` - Optional YubiKey serial number binding for the new slot.
/// * `new_fido2_pin` - Optional FIDO2 PIN used when enrolling a FIDO2 credential.
/// * `now` - Monotonic timestamp for session access.
///
/// # Returns
/// `Ok(DaemonResponse::SlotAdded)` with the new `slot_id` and optional `.key` path (wiping any
/// newly written `.key` file on failure), or a `VaultError` otherwise.
#[allow(clippy::too_many_arguments)]
fn add_unlock_slot(
    inner: &Arc<ServerInner>,
    label: &str,
    current: &FactorCredentials,
    new_keyfile_path: &Option<PathBuf>,
    generate_keyfile: bool,
    reuse_current_keyfiles: bool,
    yubikey_slot: Option<u8>,
    yubikey_fido2: bool,
    new_yubikey_serial: Option<u32>,
    new_fido2_pin: &Option<SensitiveString>,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    add_unlock_slot_inner(
        inner,
        label,
        current,
        new_keyfile_path,
        generate_keyfile,
        reuse_current_keyfiles,
        yubikey_slot,
        yubikey_fido2,
        new_yubikey_serial,
        new_fido2_pin,
        now,
    )
    .inspect_err(|_| {
        cold_lock_active_session_if_cache_manifest_shredded(inner, now);
    })
}

/// Inner implementation of [`add_unlock_slot`] wrapped by an active-session shredded-manifest probe.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `label` - Human-readable label for the new slot (cannot start with `biometric:`).
/// * `current` - Verified `FactorCredentials` for an existing human slot.
/// * `new_keyfile_path` - Optional isolated `.key` path to load or newly generate.
/// * `generate_keyfile` - When `true`, writes verified backup Device Key bytes to `new_keyfile_path`.
/// * `reuse_current_keyfiles` - When `true`, reuses the verified Device Key factor (and OS keychain entry if keychain-backed).
/// * `yubikey_slot` - Optional YubiKey OTP HMAC-SHA1 slot (`1` or `2`) for the new slot.
/// * `yubikey_fido2` - When `true`, enrolls a YubiKey FIDO2 `hmac-secret` credential for the new slot.
/// * `new_yubikey_serial` - Optional YubiKey serial number binding for the new slot.
/// * `new_fido2_pin` - Optional FIDO2 PIN used when enrolling a FIDO2 credential.
/// * `now` - Monotonic timestamp for session access.
///
/// # Returns
/// `Ok(DaemonResponse::SlotAdded)` with the new `slot_id` and optional `.key` path, or `Err(VaultError)`.
#[allow(clippy::too_many_arguments)]
fn add_unlock_slot_inner(
    inner: &Arc<ServerInner>,
    label: &str,
    current: &FactorCredentials,
    new_keyfile_path: &Option<PathBuf>,
    generate_keyfile: bool,
    reuse_current_keyfiles: bool,
    yubikey_slot: Option<u8>,
    yubikey_fido2: bool,
    new_yubikey_serial: Option<u32>,
    new_fido2_pin: &Option<SensitiveString>,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    validate_slot_label(label)?;
    reject_reserved_biometric_label(label)?;
    if new_keyfile_path.is_none()
        && !reuse_current_keyfiles
        && yubikey_slot.is_none()
        && !yubikey_fido2
    {
        return Err(VaultError::Crypto(
            "a new unlock slot requires a possession factor",
        ));
    }
    if new_keyfile_path.is_some() && reuse_current_keyfiles {
        return Err(VaultError::Crypto(
            "choose either a new keyfile or the current keyfile",
        ));
    }
    if generate_keyfile && new_keyfile_path.is_none() {
        return Err(VaultError::InvalidKeyfile(
            "a generated keyfile requires an output path".into(),
        ));
    }
    let (active_profile, precheck_epoch, _vault_path, mut active_keyfiles) =
        lock_session(inner)?.unlocked_protected_paths_with_epoch(now)?;
    let registry = VaultProfileRegistry::load(&inner.state_dir)?;
    let new_keyfile_path = new_keyfile_path
        .as_ref()
        .map(|path| {
            validate_isolated_key_destination(
                inner,
                path,
                &active_profile.data_dir,
                &registry,
                &active_profile.cache_vault_path,
            )
        })
        .transpose()?;
    if generate_keyfile && let Some(path) = &new_keyfile_path {
        validate_parent_directory(path)?;
        if path.symlink_metadata().is_ok() {
            return Err(VaultError::Crypto("generated keyfile path already exists"));
        }
    }
    if let Some(slot) = yubikey_slot
        && !matches!(slot, 1 | 2)
    {
        return Err(VaultError::Crypto(
            "YubiKey challenge-response slot must be 1 or 2",
        ));
    }
    let default_key = default_profile_key_path(&inner.state_dir, &active_profile.profile_id);
    if active_keyfiles.is_empty() && default_key.is_file() {
        active_keyfiles.push(default_key);
    }
    // Screen for Emergency Distress PIN and verify human Step-Up credentials BEFORE enrolling any
    // hardware FIDO2 credential so coercion never leaks Distress enrollment or stalls behind touch.
    let verified = verify_human_credentials_for_security_op(inner, current, now)?;
    if verified.profile_id != active_profile.profile_id || verified.unlock_epoch != precheck_epoch {
        return Err(VaultError::AuthenticationFailed);
    }
    let new_pin = new_fido2_pin
        .as_ref()
        .map(|pin| Zeroizing::new(pin.as_str().to_owned()));
    let hardware = hardware_config(
        inner.hardware_factory.as_ref(),
        new_yubikey_serial,
        new_pin,
        yubikey_slot,
        yubikey_fido2,
    )
    .inspect_err(|_| {
        cold_lock_server_if_cache_manifest_shredded(
            inner,
            verified.profile_id,
            verified.unlock_epoch,
            now,
        );
    })?;
    let verified_slot = verified.slot;
    let keychain_material = match verified.keyfile_source {
        VerifiedKeyfileSource::Keychain(material) => Some(material),
        _ => None,
    };
    let prepared = verified.prepared;
    let backup_bytes = if generate_keyfile {
        let factor = prepared
            .keyfile
            .as_ref()
            .or(prepared.default_keyfile.as_ref())
            .ok_or(VaultError::AuthenticationFailed)?;
        Some(
            verified_device_key_bytes(
                current,
                keychain_material.as_deref().map(String::as_str),
                &active_keyfiles,
                factor,
            )
            .inspect_err(|_| {
                cold_lock_server_if_cache_manifest_shredded(
                    inner,
                    verified.profile_id,
                    verified.unlock_epoch,
                    now,
                );
            })?,
        )
    } else {
        None
    };
    let post_now = Instant::now().max(now);
    let mut session = lock_session(inner)?;
    if !session.matches_unlocked_epoch(post_now, verified.profile_id, verified.unlock_epoch) {
        return Err(VaultError::AuthenticationFailed);
    }
    let vault_path = resolve_with_existing_ancestor(&session.current_vault_path(post_now)?)?;
    let slot_password = SecretString::from(current.master_password.as_str().to_owned());
    let mut generated = false;
    let outcome = session.with_vault_mut_bound(
        post_now,
        verified.profile_id,
        verified.unlock_epoch,
        false,
        |vault| {
            let created_id =
                vault.add_slot_with(prepared.factors(Some(verified_slot.slot_id))?, || {
                    let keyfile_factor = if let Some(path) = &new_keyfile_path {
                        if generate_keyfile {
                            let bytes = backup_bytes
                                .as_deref()
                                .ok_or(VaultError::AuthenticationFailed)?;
                            write_new_restricted_user_file(path, bytes)?;
                            generated = true;
                        }
                        derive_keyfiles_factor(&[path.as_path()])?
                    } else if reuse_current_keyfiles {
                        let factor = prepared
                            .keyfile
                            .as_ref()
                            .or(prepared.default_keyfile.as_ref())
                            .ok_or_else(|| {
                                VaultError::InvalidKeyfile(
                                    "the active keyfile is required to reuse it".into(),
                                )
                            })?;
                        let mut copied = Zeroizing::new(*factor.expose());
                        LockedKey::from_mut_array(&mut copied)?
                    } else {
                        return Err(VaultError::InvalidKeyfile(
                            "a 64-byte device key is required for every unlock slot".into(),
                        ));
                    };
                    Ok(OwnedSlotEnrollment {
                        label: label.to_owned(),
                        master_password: slot_password,
                        keyfile_factor,
                        yubikey: hardware
                            .as_ref()
                            .map(|(config, provider)| (config.clone(), provider.as_ref())),
                        kdf_params: fresh_kdf_params(inner)?,
                    })
                })?;
            match vault.authenticated_slot_dek_stamp(&created_id) {
                Ok((commitment, stamp)) => Ok((created_id, commitment, stamp)),
                Err(error) => {
                    if let Ok(factors) = prepared.factors(Some(verified_slot.slot_id)) {
                        let _ = vault.revoke_slot(factors, &created_id);
                    }
                    Err(error)
                }
            }
        },
    );
    let (slot_id, initial_commitment, initial_slot_stamp) = match outcome {
        Ok(created) => created,
        Err(error) => {
            let (did_lock, pending) = cold_lock_if_cache_manifest_shredded(
                &mut session,
                verified.profile_id,
                verified.unlock_epoch,
                post_now,
            );
            drop(session);
            if did_lock {
                inner.bump_distress_wipe_epoch();
            }
            if !pending.is_empty() {
                persist_forced_password_profiles(inner, &pending);
            }
            if generated && let Some(path) = &new_keyfile_path {
                let _ = zero_wipe_and_remove_file(path);
            }
            return Err(error);
        }
    };
    drop(session);
    let mut stored_in_keychain = false;
    if reuse_current_keyfiles
        && new_keyfile_path.is_none()
        && let Some(material) = &keychain_material
    {
        match inner.keychain.store_slot_key(&slot_id, material.as_str()) {
            Ok(()) => {
                stored_in_keychain = true;
            }
            Err(error) => {
                let mut did_lock = false;
                let mut pending = Vec::new();
                if let Ok(mut rollback_session) = lock_session(inner) {
                    let rollback_now = Instant::now().max(post_now);
                    let _ = rollback_session.with_vault_mut_bound(
                        rollback_now,
                        verified.profile_id,
                        verified.unlock_epoch,
                        false,
                        |vault| {
                            let factors = prepared.factors(Some(verified_slot.slot_id))?;
                            vault.revoke_slot(factors, &slot_id)
                        },
                    );
                    (did_lock, pending) = cold_lock_if_cache_manifest_shredded(
                        &mut rollback_session,
                        verified.profile_id,
                        verified.unlock_epoch,
                        rollback_now,
                    );
                }
                if did_lock {
                    inner.bump_distress_wipe_epoch();
                }
                if !pending.is_empty() {
                    persist_forced_password_profiles(inner, &pending);
                }
                if generated && let Some(path) = &new_keyfile_path {
                    let _ = zero_wipe_and_remove_file(path);
                }
                return Err(error);
            }
        }
    }
    let added_paths: Vec<PathBuf> = new_keyfile_path.iter().cloned().collect();
    {
        let _artifact_guard = inner
            .distress_artifact_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if Vault::inspect_preauth_identity_commitment(&vault_path)
            .is_ok_and(|current| bool::from(current.ct_eq(&initial_commitment)))
        {
            distress::register_enrolled_slot_and_paths(
                &inner.state_dir,
                inner.keychain.as_ref(),
                &vault_path,
                Some(slot_id),
                &added_paths,
            );
        }
    }
    if let Err(error) = reconcile_post_slot_registration(
        inner,
        verified.profile_id,
        &vault_path,
        &initial_commitment,
        &initial_slot_stamp,
        slot_id,
        post_now,
    ) {
        if stored_in_keychain {
            let _ = inner.keychain.delete_slot_key(&slot_id);
        }
        if generated && let Some(path) = &new_keyfile_path {
            let _ = zero_wipe_and_remove_file(path);
        }
        return Err(error);
    }
    Ok(DaemonResponse::SlotAdded {
        slot_id,
        keyfile_path: new_keyfile_path.clone(),
    })
}

/// Rotates the Master Password on the verified human unlock slot, rejects collisions with an
/// enrolled Distress PIN, clears any in-memory `SoftCapsule`, updates the periodic Master Password
/// verification schedule, and flushes the re-wrapped Setup Capsule to the Vault Data Folder
/// without invalidating the printed `CYQ1` Recovery Kit.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `current` - Existing human `FactorCredentials` verified via `verify_human_credentials_for_security_op`.
/// * `new_password` - Replacement Master Password wrapped in `SensitiveString`.
/// * `now` - Monotonic timestamp for session mutation.
///
/// # Returns
/// `Ok(DaemonResponse::PasswordRotated)` with the rotated `slot_id`, or a `VaultError` on invalid
/// password length, Distress PIN collision, or credential verification failure.
fn rotate_master_password(
    inner: &Arc<ServerInner>,
    current: &FactorCredentials,
    new_password: &SensitiveString,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    validate_master_password(new_password)?;
    let verified = verify_human_credentials_for_security_op(inner, current, now)?;
    let vault_path = {
        let mut session = lock_session(inner)?;
        let post_now = Instant::now().max(now);
        if !session.matches_unlocked_epoch(post_now, verified.profile_id, verified.unlock_epoch) {
            return Err(VaultError::AuthenticationFailed);
        }
        session.current_vault_path(post_now)?
    };
    distress::reject_distress_password(
        &inner.state_dir,
        inner.keychain.as_ref(),
        &vault_path,
        new_password.as_str(),
    )?;
    let prepared = verified.prepared;
    let slot = verified.slot;
    let current_keyfile = prepared
        .keyfile
        .as_ref()
        .or(prepared.default_keyfile.as_ref())
        .ok_or(VaultError::AuthenticationFailed)?;
    let resolved_rotation_vault_path =
        resolve_with_existing_ancestor(&vault_path).unwrap_or_else(|_| vault_path.clone());
    let post_now = Instant::now().max(now);
    let mut session = lock_session(inner)?;
    let active_pid = verified.profile_id;
    let mut refreshed_due = None;
    let mut post_rotation_stamps = Vec::new();
    let result = session.with_vault_mut_bound(
        post_now,
        verified.profile_id,
        verified.unlock_epoch,
        false,
        |vault| {
            let password = SecretString::from(new_password.as_str().to_owned());
            let rotated = vault.rotate_slot_credentials(
                UnlockFactors {
                    master_password: &prepared.password,
                    keyfile_factor: current_keyfile,
                    hardware_provider: Some(prepared.provider.as_ref()),
                    target_slot_id: Some(slot.slot_id),
                },
                NewSlotEnrollment {
                    label: slot.label.clone(),
                    master_password: &password,
                    keyfile_factor: current_keyfile,
                    yubikey: slot
                        .yubikey_config
                        .as_ref()
                        .map(|config| (config, prepared.provider.as_ref())),
                    kdf_params: fresh_kdf_params(inner)?,
                },
            )?;
            if let Ok(slots) = vault.list_slots() {
                for entry in slots {
                    if let Ok((_, stamp)) = vault.authenticated_slot_dek_stamp(&entry.slot_id) {
                        post_rotation_stamps.push((entry.slot_id, stamp));
                    }
                }
            }
            refreshed_due = vault
                .security_state()
                .ok()
                .map(|state| state.master_password_due_at_unix());
            Ok(rotated)
        },
    );
    let rotation = match result {
        Ok(rotation) => {
            session.clear_soft_capsule();
            if let Some(due_at) = refreshed_due {
                session.update_active_master_password_due_bound(
                    verified.profile_id,
                    verified.unlock_epoch,
                    due_at,
                    true,
                );
            }
            if !post_rotation_stamps.is_empty()
                && let Ok(mut stamps) = inner.rotated_slot_stamps.lock()
            {
                for (sid, stamp) in post_rotation_stamps {
                    stamps.retain(|(path, existing_sid, _)| {
                        !(*existing_sid == sid && paths_equal(path, &resolved_rotation_vault_path))
                    });
                    if stamps.len() >= 64 {
                        stamps.pop_front();
                    }
                    stamps.push_back((resolved_rotation_vault_path.clone(), sid, stamp));
                }
            }
            rotation
        }
        Err(error) => {
            let (did_lock, pending) = cold_lock_if_cache_manifest_shredded(
                &mut session,
                verified.profile_id,
                verified.unlock_epoch,
                post_now,
            );
            drop(session);
            if did_lock {
                inner.bump_distress_wipe_epoch();
            }
            if !pending.is_empty() {
                persist_forced_password_profiles(inner, &pending);
            }
            return Err(error);
        }
    };
    let slot_id = rotation.slot_id;
    drop(session);
    if let Some(due_at) = refreshed_due {
        persist_master_password_schedule_bound(
            inner,
            active_pid,
            verified.unlock_epoch,
            due_at,
            true,
        );
    }
    if let Some(_sync_guard) =
        lock_sync_for_profile_timeout(inner, verified.profile_id, Duration::from_secs(1))
    {
        let binding = SyncSessionBinding {
            profile_id: verified.profile_id,
            unlock_epoch: verified.unlock_epoch,
            background: false,
        };
        if session_matches_epoch(inner, binding.profile_id, binding.unlock_epoch)
            && let Err(error) = flush_sync_capsule(inner, Instant::now().max(now), binding)
            && session_matches_epoch(inner, binding.profile_id, binding.unlock_epoch)
            && let Ok(mut slot) = inner.last_sync_error.lock()
        {
            *slot = Some(error.to_string());
        }
    }
    Ok(DaemonResponse::PasswordRotated { slot_id })
}

/// Marks each profile in `profile_ids` as `force_master_password_unlock = true` inside
/// `profiles.json` under `profile_registry_lock` when periodic Master Password re-verification
/// expires or `LockRequireMasterPassword` runs.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state owning `profile_registry_lock` and `state_dir`.
/// * `profile_ids` - Slice of profile UUIDs requiring a human Master Password on their next unlock.
///
/// # Returns
/// `()` after best-effort persistence to `profiles.json`.
fn persist_forced_password_profiles(inner: &ServerInner, profile_ids: &[Uuid]) {
    if profile_ids.is_empty() {
        return;
    }
    let _reg_guard = inner
        .profile_registry_lock
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let Ok(mut registry) = VaultProfileRegistry::load(&inner.state_dir) else {
        return;
    };
    let mut dirty = false;
    for pid in profile_ids {
        if let Some(existing) = registry.get(pid)
            && !existing.force_master_password_unlock
        {
            registry.set_master_password_schedule(pid, None, true);
            dirty = true;
        }
    }
    if dirty {
        let _ = registry.save(&inner.state_dir);
    }
}

/// Persists an updated `master_password_due_at_unix` timestamp to `profiles.json` under
/// `profile_registry_lock` while bound to `(profile_id, unlock_epoch)`, clearing
/// `force_master_password_unlock` strictly when `human_password_verified` is `true` and the bound
/// session has not been forced-password locked.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `profile_id` - Expected active profile UUID.
/// * `unlock_epoch` - Expected monotonic `Session` unlock epoch.
/// * `due_at` - Next Unix timestamp (seconds) when Master Password re-verification becomes mandatory.
/// * `human_password_verified` - Whether a non-biometric human Master Password was verified on this request.
///
/// # Returns
/// `()` after best-effort serialized persistence to `profiles.json`.
fn persist_master_password_schedule_bound(
    inner: &Arc<ServerInner>,
    profile_id: Uuid,
    unlock_epoch: u64,
    due_at: i64,
    human_password_verified: bool,
) {
    let _reg_guard = inner
        .profile_registry_lock
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let (still_bound, forced_now) = {
        let mut session = inner
            .session
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let bound = !inner.shutdown.load(Ordering::SeqCst)
            && session.matches_unlocked_epoch(Instant::now(), profile_id, unlock_epoch);
        let forced = session.is_profile_forced_master_password(profile_id);
        (bound, forced)
    };
    let Ok(mut reg) = VaultProfileRegistry::load(&inner.state_dir) else {
        return;
    };
    if !still_bound {
        if forced_now
            && reg
                .get(&profile_id)
                .is_some_and(|entry| !entry.force_master_password_unlock)
        {
            reg.set_master_password_schedule(&profile_id, None, true);
            let _ = reg.save(&inner.state_dir);
        }
        return;
    }
    let force_unlock = if forced_now {
        true
    } else if human_password_verified {
        false
    } else {
        reg.get(&profile_id)
            .is_some_and(|entry| entry.force_master_password_unlock)
    };
    reg.set_master_password_schedule(&profile_id, Some(due_at), force_unlock);
    let _ = reg.save(&inner.state_dir);
}

/// Re-verifies the active profile's human Master Password + Device Key (+ YubiKey) without
/// rotating keys and advances the periodic Master Password verification due timestamp in SQLite,
/// `Session`, and `profiles.json`.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `current` - Human `FactorCredentials` to verify against a non-biometric slot.
/// * `now` - Monotonic timestamp for session access.
///
/// # Returns
/// `Ok(DaemonResponse::Ack)` once the verification timestamp is recorded, or a `VaultError` if
/// human credential verification fails.
fn reverify_master_password(
    inner: &Arc<ServerInner>,
    current: &FactorCredentials,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    let verified = verify_human_credentials_for_security_op(inner, current, now)?;
    let now_unix = current_unix_seconds()?;
    let post_now = Instant::now().max(now);
    let mut session = lock_session(inner)?;
    let due_at = match session.with_vault_mut_bound(
        post_now,
        verified.profile_id,
        verified.unlock_epoch,
        false,
        |vault| vault.record_master_password_verified(now_unix),
    ) {
        Ok(due_at) => due_at,
        Err(error) => {
            let (did_lock, pending) = cold_lock_if_cache_manifest_shredded(
                &mut session,
                verified.profile_id,
                verified.unlock_epoch,
                post_now,
            );
            drop(session);
            if did_lock {
                inner.bump_distress_wipe_epoch();
            }
            if !pending.is_empty() {
                persist_forced_password_profiles(inner, &pending);
            }
            return Err(error);
        }
    };
    session.update_active_master_password_due_bound(
        verified.profile_id,
        verified.unlock_epoch,
        due_at,
        true,
    );
    drop(session);
    persist_master_password_schedule_bound(
        inner,
        verified.profile_id,
        verified.unlock_epoch,
        due_at,
        true,
    );
    Ok(DaemonResponse::Ack)
}

/// Updates the periodic Master Password re-verification cadence (`cadence_secs`), requiring fresh
/// human `FactorCredentials` whenever lengthening the interval or when the new cadence would
/// immediately expire relative to the current baseline.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `cadence_secs` - Requested Master Password verification cadence in seconds.
/// * `current` - Optional human `FactorCredentials` for step-up confirmation.
/// * `now` - Monotonic timestamp for session access.
///
/// # Returns
/// `Ok(DaemonResponse::Ack)` after persisting the updated schedule in SQLite, `Session`, and
/// `profiles.json`, or `Err(RequestError)` (`StepUpRequired` or `VaultError`) on failure.
fn set_master_password_cadence(
    inner: &Arc<ServerInner>,
    cadence_secs: u64,
    current: Option<&FactorCredentials>,
    now: Instant,
) -> Result<DaemonResponse, RequestError> {
    let validated =
        coyote_vault_core::lookout::validate_master_password_cadence_secs(cadence_secs)?;
    let now_unix = current_unix_seconds()?;
    let (profile_id, unlock_epoch, existing) = {
        let mut session = lock_session(inner)?;
        let (profile, epoch) = session
            .unlocked_profile_with_epoch_background(now)
            .ok_or(VaultError::AuthenticationFailed)?;
        let sec = match session.with_vault_bound(
            now,
            profile.profile_id,
            epoch,
            true,
            Vault::security_state,
        ) {
            Ok(sec) => sec,
            Err(error) => {
                let (did_lock, pending) = cold_lock_if_cache_manifest_shredded(
                    &mut session,
                    profile.profile_id,
                    epoch,
                    now,
                );
                drop(session);
                if did_lock {
                    inner.bump_distress_wipe_epoch();
                }
                if !pending.is_empty() {
                    persist_forced_password_profiles(inner, &pending);
                }
                return Err(RequestError::Vault(error));
            }
        };
        (profile.profile_id, epoch, sec)
    };
    let lengthening = validated > existing.master_password_cadence_secs;
    let projected_due = existing
        .effective_master_password_baseline_unix()
        .saturating_add(i64::try_from(validated).unwrap_or(2_592_000));
    let would_expire_now = now_unix >= projected_due;

    let verified_now = if let Some(creds) = current {
        let verified = verify_human_credentials_for_security_op(inner, creds, now)?;
        if verified.profile_id != profile_id || verified.unlock_epoch != unlock_epoch {
            return Err(RequestError::Vault(VaultError::AuthenticationFailed));
        }
        true
    } else if lengthening || would_expire_now {
        return Err(RequestError::StepUpRequired(
            "Confirm your Master Password to update the periodic Master Password schedule.",
        ));
    } else {
        false
    };

    let post_now = Instant::now().max(now);
    let mut session = lock_session(inner)?;
    let commit_now_unix = current_unix_seconds()?;
    if !verified_now {
        let latest = match session.with_vault_bound(
            post_now,
            profile_id,
            unlock_epoch,
            true,
            Vault::security_state,
        ) {
            Ok(sec) => sec,
            Err(error) => {
                let (did_lock, pending) = cold_lock_if_cache_manifest_shredded(
                    &mut session,
                    profile_id,
                    unlock_epoch,
                    post_now,
                );
                drop(session);
                if did_lock {
                    inner.bump_distress_wipe_epoch();
                }
                if !pending.is_empty() {
                    persist_forced_password_profiles(inner, &pending);
                }
                return Err(RequestError::Vault(error));
            }
        };
        let latest_projected_due = latest
            .effective_master_password_baseline_unix()
            .saturating_add(i64::try_from(validated).unwrap_or(2_592_000));
        if validated > latest.master_password_cadence_secs
            || commit_now_unix >= latest_projected_due
        {
            return Err(RequestError::StepUpRequired(
                "Confirm your Master Password to update the periodic Master Password schedule.",
            ));
        }
    }
    let due_at =
        match session.with_vault_mut_bound(post_now, profile_id, unlock_epoch, false, |vault| {
            if verified_now {
                let _ = vault.record_master_password_verified(commit_now_unix)?;
            }
            vault.set_master_password_cadence(validated)
        }) {
            Ok(due_at) => due_at,
            Err(error) => {
                let (did_lock, pending) = cold_lock_if_cache_manifest_shredded(
                    &mut session,
                    profile_id,
                    unlock_epoch,
                    post_now,
                );
                drop(session);
                if did_lock {
                    inner.bump_distress_wipe_epoch();
                }
                if !pending.is_empty() {
                    persist_forced_password_profiles(inner, &pending);
                }
                return Err(RequestError::Vault(error));
            }
        };
    session.update_active_master_password_due_bound(profile_id, unlock_epoch, due_at, verified_now);
    drop(session);

    persist_master_password_schedule_bound(inner, profile_id, unlock_epoch, due_at, verified_now);
    Ok(DaemonResponse::Ack)
}

/// Revokes a human or biometric unlock slot after verifying human `FactorCredentials`, preventing
/// removal of the last remaining human slot or sole OS-Keychain-backed local human slot, clearing
/// affected `SoftCapsule` state, and deleting retired keychain or biometric split-secret artifacts.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `slot_id` - UUID of the unlock slot to revoke.
/// * `allow_active` - Whether revoking the slot that unlocked the current session is permitted.
/// * `current` - Human `FactorCredentials` authorizing the slot revocation.
/// * `now` - Monotonic timestamp for session access.
/// * `biometric_request` - When `true`, requires `slot_id` to be an enrolled biometric slot.
///
/// # Returns
/// `Ok(())` once the slot and its local credentials are revoked, or a `VaultError` on safety-rail
/// violation or failed human verification.
fn revoke_slot(
    inner: &Arc<ServerInner>,
    slot_id: Uuid,
    allow_active: bool,
    current: &FactorCredentials,
    now: Instant,
    biometric_request: bool,
) -> Result<(), VaultError> {
    // Screen Emergency Distress PIN and verify human credentials BEFORE inspecting slot topology so
    // coercion on any slot_id triggers Distress and unauthenticated callers never probe topology or
    // reset idle timers.
    let verified = verify_human_credentials_for_security_op(inner, current, now)?;
    let target_has_keychain_key = inner.keychain.has_slot_key(&slot_id);
    let precheck_now = Instant::now().max(now);
    let keychain_backed_other_slots = if target_has_keychain_key {
        let other_human_ids = {
            let mut session = lock_session(inner)?;
            match session.with_vault_bound(
                precheck_now,
                verified.profile_id,
                verified.unlock_epoch,
                true,
                |vault| {
                    Ok(vault
                        .list_slots()?
                        .into_iter()
                        .filter(|slot| {
                            slot.slot_id != slot_id
                                && slot.requires_keyfile
                                && !slot.label.starts_with("biometric:")
                                && !biometric_file(&inner.state_dir, &slot.slot_id).is_file()
                        })
                        .map(|slot| slot.slot_id)
                        .collect::<Vec<_>>())
                },
            ) {
                Ok(ids) => ids,
                Err(error) => {
                    let (did_lock, pending) = cold_lock_if_cache_manifest_shredded(
                        &mut session,
                        verified.profile_id,
                        verified.unlock_epoch,
                        precheck_now,
                    );
                    drop(session);
                    if did_lock {
                        inner.bump_distress_wipe_epoch();
                    }
                    if !pending.is_empty() {
                        persist_forced_password_profiles(inner, &pending);
                    }
                    return Err(error);
                }
            }
        };
        other_human_ids
            .into_iter()
            .filter(|candidate_id| inner.keychain.has_slot_key(candidate_id))
            .collect::<std::collections::BTreeSet<_>>()
    } else {
        std::collections::BTreeSet::new()
    };
    let prepared = verified.prepared;
    let human_slot_id = verified.slot.slot_id;
    let post_now = Instant::now().max(precheck_now);
    let mut session = lock_session(inner)?;
    if !session.matches_unlocked_epoch(post_now, verified.profile_id, verified.unlock_epoch) {
        return Err(VaultError::AuthenticationFailed);
    }
    let vault_path = session.current_vault_path(post_now)?;
    let resolved_vault_path =
        resolve_with_existing_ancestor(&vault_path).unwrap_or_else(|_| vault_path.clone());
    let bio_path = biometric_file(&inner.state_dir, &slot_id);
    let had_local_bio_file = bio_path.is_file();
    let result = session.with_vault_mut_bound(
        post_now,
        verified.profile_id,
        verified.unlock_epoch,
        false,
        |vault| {
            let active = vault.unlocked_via_slot_id();
            let slots = vault.list_slots()?;
            let target = slots
                .iter()
                .find(|slot| slot.slot_id == slot_id)
                .ok_or(VaultError::SlotNotFound(slot_id))?;
            let is_biometric = target.label.starts_with("biometric:") || had_local_bio_file;
            if biometric_request && !is_biometric {
                return Err(VaultError::Crypto(
                    "target slot is not a biometric unlock slot",
                ));
            }
            if !is_biometric {
                let remaining_human = slots
                    .iter()
                    .filter(|slot| {
                        slot.slot_id != slot_id
                            && !slot.label.starts_with("biometric:")
                            && !biometric_file(&inner.state_dir, &slot.slot_id).is_file()
                    })
                    .collect::<Vec<_>>();
                if remaining_human.is_empty() {
                    return Err(VaultError::LastUnlockSlot);
                }
                if active == slot_id && !allow_active {
                    return Err(VaultError::Crypto(
                        "unlock with your backup method first before removing your active Master Password method",
                    ));
                }
                if target_has_keychain_key
                    && !remaining_human.iter().any(|slot| {
                        !slot.requires_keyfile || keychain_backed_other_slots.contains(&slot.slot_id)
                    })
                {
                    return Err(VaultError::Crypto(
                        "this slot holds the only OS Keychain device key usable for local Master Password unlock",
                    ));
                }
            } else if active == slot_id && !allow_active {
                return Err(VaultError::Crypto(
                    "revoking the active slot requires explicit confirmation",
                ));
            }
            let factors = prepared.factors(Some(human_slot_id))?;
            vault.revoke_slot(factors, &slot_id)?;
            Ok((is_biometric, active == slot_id && allow_active))
        },
    );
    let target_is_biometric = match result {
        Ok((target_is_biometric, targets_active_slot)) => {
            if targets_active_slot {
                session.clear_soft_capsule();
            } else if target_is_biometric {
                let _ = session.clear_soft_capsule_if_no_enrolled_biometric_bound(
                    post_now,
                    verified.profile_id,
                    verified.unlock_epoch,
                );
            }
            if let Ok(mut stamps) = inner.rotated_slot_stamps.lock() {
                stamps.retain(|(path, existing_sid, _)| {
                    !(*existing_sid == slot_id && paths_equal(path, &resolved_vault_path))
                });
            }
            target_is_biometric
        }
        Err(error) => {
            let (did_lock, pending) = cold_lock_if_cache_manifest_shredded(
                &mut session,
                verified.profile_id,
                verified.unlock_epoch,
                post_now,
            );
            drop(session);
            if did_lock {
                inner.bump_distress_wipe_epoch();
            }
            if !pending.is_empty() {
                persist_forced_password_profiles(inner, &pending);
            }
            return Err(error);
        }
    };
    drop(session);
    let os_secret_removed = if target_is_biometric {
        let file_result = match zero_wipe_and_remove_file(&bio_path) {
            Err(VaultError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            result => result,
        };
        let bio_result = inner.biometric.delete_biometric_secret(&slot_id);
        let bio_removed = bio_result.is_ok();
        let cleanup_result = if had_local_bio_file {
            file_result.and(bio_result)
        } else {
            file_result
        };
        if let Err(cleanup_err) = cleanup_result {
            inner.bump_vault_generation();
            return Err(cleanup_err);
        }
        bio_removed
    } else {
        inner.keychain.delete_slot_key(&slot_id).is_ok()
    };
    if os_secret_removed {
        let _artifact_guard = inner
            .distress_artifact_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        distress::unregister_revoked_slot(
            &inner.state_dir,
            inner.keychain.as_ref(),
            &vault_path,
            &slot_id,
        );
    }
    Ok(())
}

/// Enrolls a device biometric split-secret unlock slot (optionally bound to YubiKey OTP or FIDO2
/// `hmac-secret`): verifies human `FactorCredentials`, runs the interactive OS biometric presence
/// prompt **outside** the `Session` mutex, commits the split-secret slot, refreshes `SoftCapsule`
/// eligibility, and registers the slot with Distress tracking.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `device_label` - Human-readable label for this device's biometric enrollment.
/// * `current` - Verified human `FactorCredentials` authorizing biometric enrollment.
/// * `yubikey_slot` - Optional YubiKey OTP slot (`1` or `2`) paired with the biometric slot.
/// * `yubikey_fido2` - When `true`, pairs a YubiKey FIDO2 `hmac-secret` credential with the biometric slot.
/// * `new_yubikey_serial` - Optional YubiKey serial number binding.
/// * `new_fido2_pin` - Optional FIDO2 PIN used during FIDO2 enrollment.
/// * `now` - Monotonic timestamp for session access.
///
/// # Returns
/// `Ok(DaemonResponse::BiometricEnrolled)` with the new `slot_id`, or a `VaultError` if biometrics
/// are unavailable, user presence is canceled, or human credential verification fails.
#[allow(clippy::too_many_arguments)]
fn enroll_biometric(
    inner: &Arc<ServerInner>,
    device_label: &str,
    current: &FactorCredentials,
    yubikey_slot: Option<u8>,
    yubikey_fido2: bool,
    new_yubikey_serial: Option<u32>,
    new_fido2_pin: &Option<SensitiveString>,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    enroll_biometric_inner(
        inner,
        device_label,
        current,
        yubikey_slot,
        yubikey_fido2,
        new_yubikey_serial,
        new_fido2_pin,
        now,
    )
    .inspect_err(|_| {
        cold_lock_active_session_if_cache_manifest_shredded(inner, now);
    })
}

/// Inner implementation of [`enroll_biometric`] that stages `.bio` material, performs OS secret
/// storage, and runs zero-wipe rollback strictly outside `Session`'s mutex.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `device_label` - Human-readable label for this device's biometric enrollment.
/// * `current` - Verified human `FactorCredentials` authorizing biometric enrollment.
/// * `yubikey_slot` - Optional YubiKey OTP slot (`1` or `2`) paired with the biometric slot.
/// * `yubikey_fido2` - When `true`, pairs a YubiKey FIDO2 `hmac-secret` credential with the biometric slot.
/// * `new_yubikey_serial` - Optional YubiKey serial number binding.
/// * `new_fido2_pin` - Optional FIDO2 PIN used during FIDO2 enrollment.
/// * `now` - Monotonic timestamp for session access.
///
/// # Returns
/// `Ok(DaemonResponse::BiometricEnrolled)` with the new `slot_id`, or `Err(VaultError)`.
#[allow(clippy::too_many_arguments)]
fn enroll_biometric_inner(
    inner: &Arc<ServerInner>,
    device_label: &str,
    current: &FactorCredentials,
    yubikey_slot: Option<u8>,
    yubikey_fido2: bool,
    new_yubikey_serial: Option<u32>,
    new_fido2_pin: &Option<SensitiveString>,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    if !inner.biometric.is_available() {
        return Err(VaultError::Crypto("biometric unlock is unavailable"));
    }
    validate_biometric_device_label(device_label)?;
    if let Some(slot) = yubikey_slot
        && !matches!(slot, 1 | 2)
    {
        return Err(VaultError::Crypto(
            "YubiKey challenge-response slot must be 1 or 2",
        ));
    }
    let verified = verify_human_credentials_for_security_op(inner, current, now)?;
    let new_pin = new_fido2_pin
        .as_ref()
        .map(|pin| Zeroizing::new(pin.as_str().to_owned()));
    let config = hardware_config(
        inner.hardware_factory.as_ref(),
        new_yubikey_serial,
        new_pin,
        yubikey_slot,
        yubikey_fido2,
    )?;
    // Interactive biometric presence prompt and temporary `.bio` staging run OUTSIDE `Session`'s mutex.
    inner
        .biometric
        .verify_presence(enroll_biometric_presence_prompt())?;
    let staged = crate::biometrics::stage_biometric_slot_material(&inner.state_dir, device_label)?;
    let prepared = verified.prepared;
    let human_slot_id = verified.slot.slot_id;
    let human_slot_requires_yubikey = verified.slot.yubikey_config.is_some();
    let post_prompt_now = Instant::now().max(now);
    let insert_outcome = (|| -> Result<
        (
            Uuid,
            PathBuf,
            [u8; 48],
            coyote_vault_core::storage::PreAuthSlotDekStamp,
        ),
        VaultError,
    > {
        let mut session = lock_session(inner)?;
        if !session.matches_unlocked_epoch(
            post_prompt_now,
            verified.profile_id,
            verified.unlock_epoch,
        ) {
            return Err(VaultError::AuthenticationFailed);
        }
        let vpath = resolve_with_existing_ancestor(&session.current_vault_path(post_prompt_now)?)?;
        let enroll_res = session.with_vault_mut_bound(
            post_prompt_now,
            verified.profile_id,
            verified.unlock_epoch,
            false,
            |vault| {
                let factors = prepared.factors(Some(human_slot_id))?;
                let created_id = vault.add_slot(
                    factors,
                    coyote_vault_core::storage::NewSlotEnrollment {
                        label: format!("biometric:{device_label}"),
                        master_password: &staged.master_password,
                        keyfile_factor: &staged.keyfile_factor,
                        yubikey: config
                            .as_ref()
                            .map(|(cfg, provider)| (cfg, provider.as_ref())),
                        kdf_params: fresh_kdf_params(inner)?,
                    },
                )?;
                match vault.authenticated_slot_dek_stamp(&created_id) {
                    Ok((id_commit, slot_stamp)) => Ok((created_id, id_commit, slot_stamp)),
                    Err(error) => {
                        if let Ok(rollback_factors) = prepared.factors(Some(human_slot_id)) {
                            let _ = vault.revoke_slot(rollback_factors, &created_id);
                        }
                        Err(error)
                    }
                }
            },
        );
        match enroll_res {
            Ok((created, commitment, stamp)) => Ok((created, vpath, commitment, stamp)),
            Err(error) => {
                let (did_lock, pending) = cold_lock_if_cache_manifest_shredded(
                    &mut session,
                    verified.profile_id,
                    verified.unlock_epoch,
                    post_prompt_now,
                );
                drop(session);
                if did_lock {
                    inner.bump_distress_wipe_epoch();
                }
                if !pending.is_empty() {
                    persist_forced_password_profiles(inner, &pending);
                }
                Err(error)
            }
        }
    })();
    let (slot_id, enrolled_vault_path, initial_commitment, initial_slot_stamp) =
        match insert_outcome {
            Ok(inserted) => inserted,
            Err(error) => {
                let _ = zero_wipe_and_remove_file(&staged.temporary_path);
                return Err(error);
            }
        };

    let final_bio_path = crate::biometrics::biometric_file(&inner.state_dir, &slot_id);
    let publish_outcome = (|| -> Result<(), VaultError> {
        if final_bio_path.symlink_metadata().is_ok() {
            return Err(VaultError::AuthenticationFailed);
        }
        crate::atomic_fs::replace_file(&staged.temporary_path, &final_bio_path)
            .map_err(VaultError::Io)?;
        inner
            .biometric
            .store_biometric_secret(&slot_id, staged.bio_secret_os.expose())
    })();
    if let Err(error) = publish_outcome {
        let mut did_lock = false;
        let mut pending = Vec::new();
        if let Ok(mut rollback_session) = lock_session(inner) {
            let rollback_now = Instant::now().max(post_prompt_now);
            let _ = rollback_session.with_vault_mut_bound(
                rollback_now,
                verified.profile_id,
                verified.unlock_epoch,
                false,
                |vault| {
                    let factors = prepared.factors(Some(human_slot_id))?;
                    vault.revoke_slot(factors, &slot_id)
                },
            );
            (did_lock, pending) = cold_lock_if_cache_manifest_shredded(
                &mut rollback_session,
                verified.profile_id,
                verified.unlock_epoch,
                rollback_now,
            );
        }
        if did_lock {
            inner.bump_distress_wipe_epoch();
        }
        if !pending.is_empty() {
            persist_forced_password_profiles(inner, &pending);
        }
        let _ = zero_wipe_and_remove_file(&staged.temporary_path);
        let _ = zero_wipe_and_remove_file(&final_bio_path);
        return Err(error);
    }

    {
        let _artifact_guard = inner
            .distress_artifact_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if Vault::inspect_preauth_identity_commitment(&enrolled_vault_path)
            .is_ok_and(|current| bool::from(current.ct_eq(&initial_commitment)))
        {
            distress::register_enrolled_slot_and_paths(
                &inner.state_dir,
                inner.keychain.as_ref(),
                &enrolled_vault_path,
                Some(slot_id),
                &[],
            );
        }
    }
    if let Err(error) = reconcile_post_slot_registration(
        inner,
        verified.profile_id,
        &enrolled_vault_path,
        &initial_commitment,
        &initial_slot_stamp,
        slot_id,
        post_prompt_now,
    ) {
        let _ = inner.biometric.delete_biometric_secret(&slot_id);
        let _ = zero_wipe_and_remove_file(&final_bio_path);
        return Err(error);
    }
    if let Ok(mut session) = lock_session(inner) {
        let refresh_now = Instant::now().max(post_prompt_now);
        let _ = session.refresh_soft_capsule_after_enrollment_bound(
            refresh_now,
            verified.profile_id,
            verified.unlock_epoch,
            human_slot_id,
            current.master_password.as_str(),
            prepared.keyfile.as_ref(),
            current
                .fido2_pin
                .as_ref()
                .map(|pin| SensitiveString::new(pin.as_str())),
            current.yubikey_serial,
            human_slot_requires_yubikey,
        );
    }
    Ok(DaemonResponse::BiometricEnrolled { slot_id })
}

/// Constructs an optional `(YubiKeyConfig, Arc<dyn HardwareKeyProvider>)` pair for slot enrollment
/// using either YubiKey OTP HMAC-SHA1 (`slot` `1` or `2`) or FIDO2 `hmac-secret` (`coyote.local`).
///
/// # Arguments
/// * `factory` - `HardwareProviderFactory` used to create providers or enroll FIDO2 credentials.
/// * `serial` - Optional YubiKey serial number filter.
/// * `pin` - Optional zeroized FIDO2 PIN for FIDO2 token operations.
/// * `yubikey_slot` - Optional OTP challenge-response slot number (`1` or `2`).
/// * `yubikey_fido2` - When `true`, enrolls a FIDO2 `hmac-secret` credential via `factory`.
///
/// # Returns
/// `Ok(Some((config, provider)))` when a hardware factor was requested, `Ok(None)` when neither
/// hardware mode is enabled, or `Err(VaultError)` on invalid slot number or token failure.
fn hardware_config(
    factory: &dyn HardwareProviderFactory,
    serial: Option<u32>,
    pin: Option<Zeroizing<String>>,
    yubikey_slot: Option<u8>,
    yubikey_fido2: bool,
) -> Result<HardwareEnrollment, VaultError> {
    if let Some(slot) = yubikey_slot {
        let slot = match slot {
            1 => YubiKeyOtpSlot::Slot1,
            2 => YubiKeyOtpSlot::Slot2,
            _ => return Err(VaultError::Crypto("YubiKey OTP slot must be 1 or 2")),
        };
        let config = YubiKeyConfig::OtpHmacSha1 { slot, serial };
        return Ok(Some((config, factory.create(serial, pin))));
    }
    if yubikey_fido2 {
        let (provider, credential_id) = factory.enroll_fido2(serial, pin, FIDO2_RP_ID)?;
        let config = YubiKeyConfig::Fido2HmacSecret {
            rp_id: FIDO2_RP_ID.into(),
            credential_id,
        };
        config.validate()?;
        return Ok(Some((config, provider)));
    }
    Ok(None)
}

/// Rejects human unlock slot labels that begin with the reserved case-insensitive `"biometric:"`
/// prefix used to distinguish biometric split-secret slots.
///
/// # Arguments
/// * `label` - Candidate human slot label to check.
///
/// # Returns
/// `Ok(())` when `label` does not use the reserved prefix, or `Err(VaultError::Crypto)` otherwise.
fn reject_reserved_biometric_label(label: &str) -> Result<(), VaultError> {
    if label
        .trim()
        .get(..10)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("biometric:"))
    {
        return Err(VaultError::Crypto(
            "human unlock slot labels cannot start with biometric:",
        ));
    }
    Ok(())
}

/// Validates pre-KDF Master Password byte-length bounds (`1..=MAX_MASTER_PASSWORD_BYTES`, `1 MiB`)
/// so empty or oversized inputs are rejected before Argon2id hashing.
///
/// # Arguments
/// * `password` - Candidate `SensitiveString` Master Password.
///
/// # Returns
/// `Ok(())` if `password` is non-empty and within `1 MiB`, or `Err(VaultError::Crypto)` otherwise.
fn validate_master_password(password: &SensitiveString) -> Result<(), VaultError> {
    if password.as_str().is_empty() || password.as_str().len() > MAX_MASTER_PASSWORD_BYTES {
        return Err(VaultError::Crypto("invalid master password length"));
    }
    Ok(())
}

/// Resolves a required secret field from an incoming IPC `SensitiveString`, falling back to
/// `existing` when `value` is `None` (concealed/unchanged UI edit) or `""` when neither exists.
///
/// # Arguments
/// * `value` - Optional replacement secret sent by the IPC client.
/// * `existing` - Optional secret currently stored on the `VaultRecord`.
///
/// # Returns
/// An owned `String` containing the updated or preserved secret value.
fn input_secret(value: Option<&SensitiveString>, existing: Option<&String>) -> String {
    value
        .map(|value| value.as_str().to_owned())
        .or_else(|| existing.cloned())
        .unwrap_or_default()
}

/// Resolves an optional secret field from an incoming IPC `SensitiveString` or `existing`,
/// normalizing empty strings to `None`.
///
/// # Arguments
/// * `value` - Optional replacement secret sent by the IPC client.
/// * `existing` - Optional secret currently stored on the `VaultRecord`.
///
/// # Returns
/// `Some(String)` when the effective secret is non-empty, or `None` when cleared or unset.
fn optional_input_secret(
    value: Option<&SensitiveString>,
    existing: Option<&String>,
) -> Option<String> {
    let value = input_secret(value, existing);
    (!value.is_empty()).then_some(value)
}

/// Merges incoming IPC `ItemDetailsInput` with optional `existing` `ItemDetails` so concealed UI
/// fields (`None` secret inputs) preserve stored card numbers, CVVs, PINs, ID numbers, and SSH private keys.
///
/// # Arguments
/// * `input` - Optional structured `ItemDetailsInput` from `AddItem` or `UpdateItem`.
/// * `existing` - Optional existing `ItemDetails` from the stored `VaultRecord` of matching type.
///
/// # Returns
/// `Some(ItemDetails)` for rich credential payloads, or `None` when neither `input` nor `existing` is present.
fn details_from_input(
    input: Option<&ItemDetailsInput>,
    existing: Option<&ItemDetails>,
) -> Option<ItemDetails> {
    match input {
        Some(ItemDetailsInput::PaymentCard(card)) => {
            let existing = match existing {
                Some(ItemDetails::PaymentCard(card)) => Some(card),
                _ => None,
            };
            Some(ItemDetails::PaymentCard(CardDetails {
                cardholder_name: card.cardholder_name.clone(),
                brand: card.brand.clone(),
                card_number: input_secret(
                    card.card_number.as_ref(),
                    existing.map(|card| &card.card_number),
                ),
                expiry_month: card.expiry_month,
                expiry_year: card.expiry_year,
                cvv: optional_input_secret(
                    card.cvv.as_ref(),
                    existing.and_then(|card| card.cvv.as_ref()),
                ),
                pin: optional_input_secret(
                    card.pin.as_ref(),
                    existing.and_then(|card| card.pin.as_ref()),
                ),
                billing_zip: card.billing_zip.clone(),
            }))
        }
        Some(ItemDetailsInput::Identity(identity)) => {
            let existing = match existing {
                Some(ItemDetails::Identity(identity)) => Some(identity),
                _ => None,
            };
            Some(ItemDetails::Identity(IdentityDetails {
                full_name: identity.full_name.clone(),
                email: identity.email.clone(),
                phone: identity.phone.clone(),
                company: identity.company.clone(),
                address_line1: identity.address_line1.clone(),
                address_line2: identity.address_line2.clone(),
                city: identity.city.clone(),
                state_or_region: identity.state_or_region.clone(),
                postal_code: identity.postal_code.clone(),
                country: identity.country.clone(),
                id_number: optional_input_secret(
                    identity.id_number.as_ref(),
                    existing.and_then(|identity| identity.id_number.as_ref()),
                ),
            }))
        }
        Some(ItemDetailsInput::SshKey(ssh)) => {
            let existing = match existing {
                Some(ItemDetails::SshKey(ssh)) => Some(ssh),
                _ => None,
            };
            Some(ItemDetails::SshKey(SshKeyDetails {
                public_key: ssh.public_key.clone(),
                private_key: input_secret(
                    ssh.private_key.as_ref(),
                    existing.map(|ssh| &ssh.private_key),
                ),
                fingerprint: ssh.fingerprint.clone(),
                key_type: ssh.key_type.clone(),
            }))
        }
        Some(ItemDetailsInput::ApiCredential(api)) => {
            Some(ItemDetails::ApiCredential(ApiCredentialDetails {
                access_key_id: api.access_key_id.clone(),
                scope: api.scope.clone(),
                expires_at_unix: api.expires_at_unix,
            }))
        }
        None => existing.cloned(),
    }
}

/// Builds a `Vec<CustomField>` from IPC `CustomFieldInput` entries, preserving existing concealed
/// `Hidden` field values via `existing_index` (or label + kind match) whenever `field.value` is `None`.
///
/// # Arguments
/// * `input` - Slice of `CustomFieldInput` records submitted by the client.
/// * `existing` - Slice of `CustomField` records currently stored on the item.
///
/// # Returns
/// A `Vec<CustomField>` ready to store inside an encrypted `VaultRecord`.
fn custom_fields_from_input(
    input: &[crate::protocol::CustomFieldInput],
    existing: &[CustomField],
) -> Vec<CustomField> {
    input
        .iter()
        .map(|field| {
            let previous = if field.value.is_some() {
                None
            } else if let Some(index) = field.existing_index {
                existing
                    .get(index)
                    .filter(|candidate| candidate.kind == field.kind)
            } else {
                existing.iter().find(|candidate| {
                    candidate.label == field.label && candidate.kind == field.kind
                })
            };
            CustomField {
                label: field.label.clone(),
                kind: field.kind,
                value: input_secret(field.value.as_ref(), previous.map(|field| &field.value)),
            }
        })
        .collect()
}

/// Projects core `ItemDetails` into an IPC `ItemDetailsView`, redacting sensitive card numbers
/// (exposing only `card_last4` and presence booleans), CVVs, PINs, ID numbers, and SSH private
/// keys unless `reveal` is `true`.
///
/// # Arguments
/// * `details` - Optional `ItemDetails` from a decrypted `VaultRecord`.
/// * `reveal` - Whether secret fields should be populated in `SensitiveString` fields.
///
/// # Returns
/// `Some(ItemDetailsView)` when `details` is present, or `None` for `Login` and `SecureNote` items.
fn details_view(details: Option<&ItemDetails>, reveal: bool) -> Option<ItemDetailsView> {
    match details {
        Some(ItemDetails::PaymentCard(card)) => {
            Some(ItemDetailsView::PaymentCard(CardDetailsView {
                cardholder_name: card.cardholder_name.clone(),
                brand: card.brand.clone(),
                card_last4: card_last4(&card.card_number),
                has_card_number: !card.card_number.is_empty(),
                card_number: reveal.then(|| SensitiveString::new(card.card_number.as_str())),
                expiry_month: card.expiry_month,
                expiry_year: card.expiry_year,
                has_cvv: card.cvv.as_ref().is_some_and(|value| !value.is_empty()),
                cvv: card
                    .cvv
                    .as_ref()
                    .filter(|_| reveal)
                    .map(|value| SensitiveString::new(value.as_str())),
                has_pin: card.pin.as_ref().is_some_and(|value| !value.is_empty()),
                pin: card
                    .pin
                    .as_ref()
                    .filter(|_| reveal)
                    .map(|value| SensitiveString::new(value.as_str())),
                billing_zip: card.billing_zip.clone(),
            }))
        }
        Some(ItemDetails::Identity(identity)) => {
            Some(ItemDetailsView::Identity(IdentityDetailsView {
                full_name: identity.full_name.clone(),
                email: identity.email.clone(),
                phone: identity.phone.clone(),
                company: identity.company.clone(),
                address_line1: identity.address_line1.clone(),
                address_line2: identity.address_line2.clone(),
                city: identity.city.clone(),
                state_or_region: identity.state_or_region.clone(),
                postal_code: identity.postal_code.clone(),
                country: identity.country.clone(),
                has_id_number: identity
                    .id_number
                    .as_ref()
                    .is_some_and(|value| !value.is_empty()),
                id_number: identity
                    .id_number
                    .as_ref()
                    .filter(|_| reveal)
                    .map(|value| SensitiveString::new(value.as_str())),
            }))
        }
        Some(ItemDetails::SshKey(ssh)) => Some(ItemDetailsView::SshKey(SshKeyDetailsView {
            public_key: ssh.public_key.clone(),
            has_private_key: !ssh.private_key.is_empty(),
            private_key: reveal.then(|| SensitiveString::new(ssh.private_key.as_str())),
            fingerprint: ssh.fingerprint.clone(),
            key_type: ssh.key_type.clone(),
        })),
        Some(ItemDetails::ApiCredential(api)) => {
            Some(ItemDetailsView::ApiCredential(ApiCredentialDetailsView {
                access_key_id: api.access_key_id.clone(),
                scope: api.scope.clone(),
                expires_at_unix: api.expires_at_unix,
            }))
        }
        None => None,
    }
}

/// Validates lengths and control/bidirectional character rules on `title`, `username`, `password`,
/// `url`, and `notes` and constructs a fresh revision-`1` `RecordKind::Real` `VaultRecord`.
///
/// # Arguments
/// * `title` - Non-empty single-line item title (`<= 4,096` chars, no control/bidi characters).
/// * `username` - Single-line item username (`<= 4,096` chars, no control/bidi characters).
/// * `password` - Primary password or secret (`<= 1 MiB`).
/// * `url` - Optional single-line URL (`<= 65,536` chars, no control/bidi characters).
/// * `notes` - Optional multiline notes (`<= 65,536` chars, `\n` and `\t` allowed, no other control/bidi).
/// * `folder_id` - Optional shared-folder UUID.
///
/// # Returns
/// `Ok(VaultRecord)` stamped with `current_unix_seconds()`, or `Err(VaultError)` if validation fails.
fn new_record(
    title: String,
    username: String,
    password: SensitiveString,
    url: Option<String>,
    notes: Option<String>,
    folder_id: Option<Uuid>,
) -> Result<VaultRecord, VaultError> {
    if title.is_empty()
        || title.chars().count() > 4096
        || username.chars().count() > 4096
        || title
            .chars()
            .any(|ch| ch.is_control() || coyote_vault_core::envelope::is_bidi_control(ch))
        || username
            .chars()
            .any(|ch| ch.is_control() || coyote_vault_core::envelope::is_bidi_control(ch))
    {
        return Err(VaultError::Crypto("invalid item title or username"));
    }
    if password.as_str().len() > MAX_MASTER_PASSWORD_BYTES {
        return Err(VaultError::Crypto(
            "entry password exceeds the size boundary",
        ));
    }
    if url.as_ref().is_some_and(|url| {
        url.chars().count() > 64 * 1024
            || url
                .chars()
                .any(|ch| ch.is_control() || coyote_vault_core::envelope::is_bidi_control(ch))
    }) {
        return Err(VaultError::Crypto("invalid item URL"));
    }
    if notes.as_ref().is_some_and(|notes| {
        notes.chars().count() > 64 * 1024
            || notes.chars().any(|character| {
                coyote_vault_core::envelope::is_bidi_control(character)
                    || (character.is_control() && character != '\n' && character != '\t')
            })
    }) {
        return Err(VaultError::Crypto("invalid item notes"));
    }
    Ok(VaultRecord {
        kind: RecordKind::Real,
        revision: 1,
        title,
        username,
        password: password.as_str().to_owned(),
        item_type: coyote_vault_core::envelope::ItemType::Login,
        totp: None,
        details: None,
        custom_fields: Vec::new(),
        password_history: Vec::new(),
        history_cleared_hlc: HlcTimestamp::default(),
        url,
        notes,
        updated_at_unix: current_unix_seconds()?,
        folder_id,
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
    })
}

/// Converts a core `FileSummary` into an IPC `FileSummaryView`.
///
/// # Arguments
/// * `file` - Core `coyote_vault_core::files::FileSummary` metadata record.
///
/// # Returns
/// A `FileSummaryView` describing the encrypted file's metadata without exposing file bytes.
fn file_view(file: coyote_vault_core::files::FileSummary) -> FileSummaryView {
    FileSummaryView {
        id: file.id,
        revision: file.revision,
        filename: file.filename.clone(),
        mime_type: file.mime_type.clone(),
        byte_len: file.byte_len,
        notes: file.notes.clone(),
        updated_at_unix: file.updated_at_unix,
        folder_id: file.folder_id,
        parent_id: file.parent_id,
        trashed_at_unix: file.trashed_at_unix,
    }
}

/// Returns the current wall-clock timestamp in milliseconds since `UNIX_EPOCH` (or `0` on clock
/// underflow/overflow) for outbound sync debounce and auto-compaction quiet-window calculations.
///
/// # Arguments
/// * None.
///
/// # Returns
/// Unsigned 64-bit Unix epoch milliseconds.
fn current_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| u64::try_from(duration.as_millis()).ok())
        .unwrap_or(0)
}

const OUTBOUND_QUIET_DEBOUNCE_MS: u64 = 1_500;
const OUTBOUND_MAX_COALESCE_MS: u64 = 5_000;
const AUTO_COMPACT_IDLE_QUIET_MS: u64 = 30_000;
const AUTO_COMPACT_HARD_CEILING_DELTAS: u32 = 2_048;

/// Computes how many milliseconds remain before `coyoted-autosync` may flush dirty local mutations,
/// enforcing a `1,500 ms` quiet window capped by a `5,000 ms` maximum batch-coalescing ceiling
/// since `first_dirty_mutation_ms`.
///
/// # Arguments
/// * `inner` - `ServerInner` holding `last_local_mutation_ms` and `first_dirty_mutation_ms`.
///
/// # Returns
/// Remaining debounce delay in milliseconds (`0` when ready to flush immediately).
fn outbound_debounce_remaining_ms(inner: &ServerInner) -> u64 {
    let now_ms = current_millis();
    let quiet_elapsed = now_ms.saturating_sub(inner.last_local_mutation_ms.load(Ordering::SeqCst));
    if quiet_elapsed >= OUTBOUND_QUIET_DEBOUNCE_MS {
        return 0;
    }
    let first_ms = inner.first_dirty_mutation_ms.load(Ordering::SeqCst);
    if first_ms > 0 {
        let batch_age = now_ms.saturating_sub(first_ms);
        if batch_age >= OUTBOUND_MAX_COALESCE_MS {
            return 0;
        }
        return (OUTBOUND_QUIET_DEBOUNCE_MS - quiet_elapsed)
            .min(OUTBOUND_MAX_COALESCE_MS - batch_age);
    }
    OUTBOUND_QUIET_DEBOUNCE_MS - quiet_elapsed
}

/// Draws a CSPRNG-jittered delta threshold in `512..=639` so peers sharing a Vault Data Folder do
/// not trigger background blind-pool auto-compaction at identical deterministic delta counts.
///
/// # Arguments
/// * None.
///
/// # Returns
/// `Ok(u32)` with the randomized auto-compaction delta threshold, or `Err(VaultError::Rng)` on CSPRNG failure.
fn random_auto_compact_threshold() -> Result<u32, VaultError> {
    let mut byte = [0u8; 1];
    getrandom::fill(&mut byte).map_err(|_| VaultError::Rng)?;
    let sample = byte.first().copied().unwrap_or(0);
    Ok(512 + u32::from(sample) / 2)
}

/// Reports whether executing `request` modifies persistent vault state and therefore requires
/// incrementing `vault_generation` and scheduling outbound blind-pool synchronization.
///
/// # Arguments
/// * `request` - Incoming `DaemonRequest` to classify (`dry_run: true` imports return `false`).
///
/// # Returns
/// `true` if `request` mutates vault records, files, folders, slots, or settings; `false` otherwise.
fn request_mutates_vault(request: &DaemonRequest) -> bool {
    if let DaemonRequest::Import1PuxFromPath { dry_run, .. }
    | DaemonRequest::ImportKdbxFromPath { dry_run, .. } = request
    {
        return !*dry_run;
    }
    matches!(
        request,
        DaemonRequest::CreateVault { .. }
            | DaemonRequest::RotateRecoveryKit { .. }
            | DaemonRequest::AddItem { .. }
            | DaemonRequest::UpdateItem { .. }
            | DaemonRequest::DeleteItem { .. }
            | DaemonRequest::ClearPasswordHistory { .. }
            | DaemonRequest::TrashItem { .. }
            | DaemonRequest::RestoreItem { .. }
            | DaemonRequest::TrashFile { .. }
            | DaemonRequest::RestoreFile { .. }
            | DaemonRequest::EmptyTrash
            | DaemonRequest::SetItemFavorite { .. }
            | DaemonRequest::AddFileFromPath { .. }
            | DaemonRequest::DeleteFile { .. }
            | DaemonRequest::UpdateFileMetadata { .. }
            | DaemonRequest::ReplaceFileFromPath { .. }
            | DaemonRequest::CreatePersonalFolder { .. }
            | DaemonRequest::RenamePersonalFolder { .. }
            | DaemonRequest::DeletePersonalFolder { .. }
            | DaemonRequest::CreateSharedFolder { .. }
            | DaemonRequest::UnshareFolderItem { .. }
            | DaemonRequest::InviteFolderMemberToPath { .. }
            | DaemonRequest::RevokeFolderMemberToPath { .. }
            | DaemonRequest::AcceptFolderInviteFromPath { .. }
            | DaemonRequest::AddUnlockSlot { .. }
            | DaemonRequest::RotateMasterPassword { .. }
            | DaemonRequest::RevokeSlot { .. }
            | DaemonRequest::EnrollBiometricSlot { .. }
            | DaemonRequest::RevokeBiometricSlot { .. }
            | DaemonRequest::CompactTombstones { .. }
            | DaemonRequest::UpdateIntegrationSettings { .. }
            | DaemonRequest::ConfigureEmergencyRecovery { .. }
            | DaemonRequest::DisableEmergencyRecovery { .. }
            | DaemonRequest::AcceptGuardianInvite { .. }
            | DaemonRequest::AcceptGuardianInviteFromPath { .. }
            | DaemonRequest::DeleteGuardianPass { .. }
            | DaemonRequest::StartGuardianRecoveryClaim { .. }
            | DaemonRequest::ExportGuardianLocatorToken { .. }
            | DaemonRequest::ApproveGuardianRecoveryShare { .. }
            | DaemonRequest::CancelGuardianRecoveryClaim { .. }
            | DaemonRequest::BrowserSaveLogin { .. }
    )
}

/// Outbound push strategy used by `sync_shared_pool` for a single shared-folder sync pass.
enum SharedPushMode {
    None,
    Delta(BTreeSet<Uuid>),
    FullCheckpoint,
}

/// Advances `vault_generation` (waking subscribed `WatchVaultActivity` listeners) and arms the
/// outbound blind-pool sync debounce timers on `inner` (shared-folder dirty sets are persisted
/// atomically inside `DEK`-encrypted `CloudSyncState`).
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state to update after a committed local mutation or unlock.
/// * `response` - Committed `DaemonResponse` distinguishing session unlocks from content mutations.
///
/// # Returns
/// `()` after updating atomic generation counters and debounce timestamps.
fn note_local_mutation(inner: &Arc<ServerInner>, response: &DaemonResponse) {
    inner.bump_vault_generation();
    if !matches!(
        response,
        DaemonResponse::VaultCreated { .. }
            | DaemonResponse::VaultConnected { .. }
            | DaemonResponse::EmergencyRecoveryCompleted { .. }
            | DaemonResponse::Unlocked { .. }
            | DaemonResponse::BrowserBridgeState { .. }
            | DaemonResponse::RecoveryKitRotated { .. }
    ) && !inner.is_watcher_paused()
    {
        let now_ms = current_millis();
        inner.last_local_mutation_ms.store(now_ms, Ordering::SeqCst);
        let _ = inner.first_dirty_mutation_ms.compare_exchange(
            0,
            now_ms,
            Ordering::SeqCst,
            Ordering::SeqCst,
        );
        inner.outbound_dirty.store(true, Ordering::SeqCst);
    }
}

/// Advances `vault_generation` and marks `outbound_dirty` whenever a foreground `SyncReportView`
/// inserted or merged at least one peer record.
///
/// # Arguments
/// * `inner` - `ServerInner` state tracking generation and dirty flags.
/// * `report` - Completed `SyncReportView` from `SyncDataDirectory`.
///
/// # Returns
/// `()` after conditionally bumping `vault_generation` and `outbound_dirty`.
fn note_sync_report(inner: &ServerInner, report: &SyncReportView) {
    if report.inserted > 0 || report.merged > 0 {
        inner.bump_vault_generation();
        if !inner.is_watcher_paused() {
            inner.outbound_dirty.store(true, Ordering::SeqCst);
        }
    }
}

/// Selects `BootstrapKdfProfile::Testing` when `inner.kdf_params` uses `MIN_TEST_M_COST_KIB` and
/// `BootstrapKdfProfile::Production` otherwise for Setup Capsule sealing and bootstrap operations.
///
/// # Arguments
/// * `inner` - `ServerInner` holding configured `kdf_params`.
///
/// # Returns
/// The matching `BootstrapKdfProfile` variant.
fn sync_bootstrap_profile(inner: &ServerInner) -> BootstrapKdfProfile {
    if inner.kdf_params.m_cost_kib == coyote_vault_core::crypto::MIN_TEST_M_COST_KIB {
        BootstrapKdfProfile::Testing
    } else {
        BootstrapKdfProfile::Production
    }
}

const MAX_DISTRESS_VERIFY_ATTEMPTS_PER_WINDOW: usize = 5;
const DISTRESS_VERIFY_WINDOW: Duration = Duration::from_secs(60);

/// Re-verifies human unlock credentials, confirms in constant time that `pin` differs from the
/// Master Password, enrolls a keychain-peppered Argon2id Emergency Distress PIN verifier tracking
/// all current slot IDs and `.key` paths, and bumps `distress_epoch`.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `current` - Human `FactorCredentials` authorizing Distress PIN enrollment.
/// * `pin` - Candidate Emergency Distress PIN wrapped in `SensitiveString`.
/// * `now` - Monotonic timestamp for session access.
///
/// # Returns
/// `Ok(DaemonResponse::Ack)` once the Distress PIN verifier is durably stored, or a `VaultError`
/// on human auth failure, password collision, invalid PIN format, or storage error.
fn set_distress_pin(
    inner: &Arc<ServerInner>,
    current: &FactorCredentials,
    pin: &SensitiveString,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    let verified = verify_human_credentials_for_security_op(inner, current, now)?;
    if bool::from(
        pin.as_str()
            .as_bytes()
            .ct_eq(current.master_password.as_str().as_bytes()),
    ) {
        return Err(VaultError::Crypto(
            "distress PIN must differ from the Master Password",
        ));
    }
    let post_now = Instant::now().max(now);
    let (vault_path, slots, mut paths, start_distress_epoch) = {
        let mut session = lock_session(inner)?;
        if !session.matches_unlocked_epoch(post_now, verified.profile_id, verified.unlock_epoch) {
            return Err(VaultError::AuthenticationFailed);
        }
        let captured_distress_epoch = inner.distress_epoch.load(Ordering::SeqCst);
        let (vpath, paths) = session.protected_paths(post_now)?;
        let slots = match session.with_vault_bound(
            post_now,
            verified.profile_id,
            verified.unlock_epoch,
            false,
            |vault| {
                Ok(vault
                    .list_slots()?
                    .into_iter()
                    .map(|slot| slot.slot_id)
                    .collect::<Vec<_>>())
            },
        ) {
            Ok(slots) => slots,
            Err(error) => {
                let (did_lock, pending) = cold_lock_if_cache_manifest_shredded(
                    &mut session,
                    verified.profile_id,
                    verified.unlock_epoch,
                    post_now,
                );
                drop(session);
                if did_lock {
                    inner.bump_distress_wipe_epoch();
                }
                if !pending.is_empty() {
                    persist_forced_password_profiles(inner, &pending);
                }
                return Err(error);
            }
        };
        (vpath, slots, paths, captured_distress_epoch)
    };
    paths.push(default_profile_key_path(
        &inner.state_dir,
        &verified.profile_id,
    ));
    paths.extend(current.keyfile_paths.iter().cloned());
    paths.extend(current.default_keyfile_path.iter().cloned());
    paths.sort();
    paths.dedup();
    let kdf_params = fresh_kdf_params(inner)?;
    let mut authorize_pass = 0u8;
    distress::set_distress_pin_authorized_locked(
        &inner.state_dir,
        inner.keychain.as_ref(),
        &vault_path,
        current.master_password.as_str(),
        pin.as_str(),
        kdf_params,
        slots,
        paths,
        &inner.distress_artifact_lock,
        || {
            if inner.distress_epoch.load(Ordering::SeqCst) != start_distress_epoch {
                return Err(VaultError::AuthenticationFailed);
            }
            ensure_bound_manifest_intact_for_distress_mutation(
                inner,
                verified.profile_id,
                verified.unlock_epoch,
                post_now,
            )?;
            authorize_pass = authorize_pass.saturating_add(1);
            if authorize_pass >= 2 {
                if let Ok(mut attempts) = inner.distress_verify_attempts.lock() {
                    attempts.clear();
                }
                inner.distress_epoch.fetch_add(1, Ordering::SeqCst);
            }
            Ok(())
        },
    )?;
    Ok(DaemonResponse::Ack)
}

/// Verifies under `distress_artifact_lock -> session` ordering that the daemon is neither shutting
/// down nor paused for Distress, that `Session` remains `Unlocked` on `(profile_id, unlock_epoch)`,
/// and that the on-disk `SlotsManifest` has not been shredded by external Stage-1 Distress
/// (cold-locking `Session` immediately if shredded).
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `profile_id` - Expected active profile UUID.
/// * `unlock_epoch` - Expected monotonic `Session` unlock epoch.
/// * `floor_now` - Monotonic timestamp floor for session bounds checking.
///
/// # Returns
/// `Ok(())` when the bound session and on-disk `SlotsManifest` remain intact, or
/// `Err(VaultError::AuthenticationFailed)` otherwise.
fn ensure_bound_manifest_intact_for_distress_mutation(
    inner: &Arc<ServerInner>,
    profile_id: Uuid,
    unlock_epoch: u64,
    floor_now: Instant,
) -> Result<(), VaultError> {
    if inner.shutdown.load(Ordering::SeqCst) || inner.is_watcher_paused() {
        return Err(VaultError::AuthenticationFailed);
    }
    let mut session = lock_session(inner)?;
    let check_now = Instant::now().max(floor_now);
    let probe = session.with_vault_bound(check_now, profile_id, unlock_epoch, true, |vault| {
        vault.list_slots().map(|_| ())
    });
    if probe.is_err() {
        let (did_lock, pending) =
            cold_lock_if_cache_manifest_shredded(&mut session, profile_id, unlock_epoch, check_now);
        drop(session);
        if did_lock {
            inner.bump_distress_wipe_epoch();
        }
        if !pending.is_empty() {
            persist_forced_password_profiles(inner, &pending);
        }
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(())
}

/// Re-verifies human unlock credentials, deletes all local Emergency Distress PIN verifier and
/// keychain-pepper artifacts for the active vault cache, resets rate-limit state, and bumps `distress_epoch`.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `current` - Human `FactorCredentials` authorizing Distress PIN removal.
/// * `now` - Monotonic timestamp for session access.
///
/// # Returns
/// `Ok(DaemonResponse::Ack)` after clearing Distress artifacts, or a `VaultError` if verification
/// or removal fails.
fn clear_distress_pin(
    inner: &Arc<ServerInner>,
    current: &FactorCredentials,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    let verified = verify_human_credentials_for_security_op(inner, current, now)?;
    let post_now = Instant::now().max(now);
    let vault_path = {
        let mut session = lock_session(inner)?;
        if !session.matches_unlocked_epoch(post_now, verified.profile_id, verified.unlock_epoch) {
            return Err(VaultError::AuthenticationFailed);
        }
        session.current_vault_path(post_now)?
    };
    {
        let _artifact_guard = inner
            .distress_artifact_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        ensure_bound_manifest_intact_for_distress_mutation(
            inner,
            verified.profile_id,
            verified.unlock_epoch,
            post_now,
        )?;
        distress::clear_distress_pin(&inner.state_dir, inner.keychain.as_ref(), &vault_path)?;
        if let Ok(mut attempts) = inner.distress_verify_attempts.lock() {
            attempts.clear();
        }
        inner.distress_epoch.fetch_add(1, Ordering::SeqCst);
    }
    Ok(DaemonResponse::Ack)
}

/// Non-destructively checks whether `candidate_pin` matches the active vault's enrolled Emergency
/// Distress PIN verifier, enforcing a sliding-window rate limit of `5` attempts per `60s`.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state holding the rate-limiter queue and keychain handle.
/// * `candidate_pin` - Candidate PIN to test without triggering destructive Distress execution.
/// * `now` - Monotonic timestamp used for sliding-window rate limiting.
///
/// # Returns
/// `Ok(DaemonResponse::DistressPinVerified { matches })`, or a `VaultError` if the session is
/// locked, PIN syntax is invalid, the rate limit is exceeded, or no Distress PIN is configured.
fn verify_distress_pin(
    inner: &Arc<ServerInner>,
    candidate_pin: &SensitiveString,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    distress::validate_pin(candidate_pin.as_str())?;
    let (active_profile, unlock_epoch, vault_path) = {
        let mut session = lock_session(inner)?;
        let (profile, epoch, vpath, _) = session.unlocked_protected_paths_with_epoch(now)?;
        if let Err(error) =
            session.with_vault_bound(now, profile.profile_id, epoch, true, |vault| {
                vault.list_slots().map(|_| ())
            })
        {
            let (did_lock, pending) =
                cold_lock_if_cache_manifest_shredded(&mut session, profile.profile_id, epoch, now);
            drop(session);
            if did_lock {
                inner.bump_distress_wipe_epoch();
            }
            if !pending.is_empty() {
                persist_forced_password_profiles(inner, &pending);
            }
            return Err(error);
        }
        (profile, epoch, vpath)
    };
    {
        let mut attempts = inner
            .distress_verify_attempts
            .lock()
            .map_err(|_| VaultError::Crypto("distress rate-limiter unavailable"))?;
        while let Some(&front) = attempts.front() {
            if now.saturating_duration_since(front) >= DISTRESS_VERIFY_WINDOW {
                attempts.pop_front();
            } else {
                break;
            }
        }
        if attempts.len() >= MAX_DISTRESS_VERIFY_ATTEMPTS_PER_WINDOW {
            return Err(VaultError::Crypto(
                "too many Distress PIN checks; wait a minute before trying again",
            ));
        }
        attempts.push_back(now);
    }
    let verify_res = distress::verify_remembered_distress_pin(
        &inner.state_dir,
        inner.keychain.as_ref(),
        &vault_path,
        candidate_pin.as_str(),
    );
    let post_now = Instant::now().max(now);
    {
        let mut session = lock_session(inner)?;
        if let Err(error) = session.with_vault_bound(
            post_now,
            active_profile.profile_id,
            unlock_epoch,
            verify_res.is_err(),
            |vault| vault.list_slots().map(|_| ()),
        ) {
            let (did_lock, pending) = cold_lock_if_cache_manifest_shredded(
                &mut session,
                active_profile.profile_id,
                unlock_epoch,
                post_now,
            );
            drop(session);
            if did_lock {
                inner.bump_distress_wipe_epoch();
            }
            if !pending.is_empty() {
                persist_forced_password_profiles(inner, &pending);
            }
            return Err(error);
        }
    }
    let matches = verify_res?;
    Ok(DaemonResponse::DistressPinVerified { matches })
}

/// Executes two-phase `RotateRecoveryKit` under `sync_lock` after verifying human credentials:
/// 1. Prepares a fresh `recovery_seed`, `Setup Capsule`, and full `0x03` checkpoint without
///    modifying SQLite.
/// 2. Publishes and quantizes `<data_dir>/<new_channel_id_hex>/` while leaving
///    `<data_dir>/<old_channel_id_hex>/` untouched.
/// 3. Atomically commits `SlotsManifest.recovery_seed`, `CloudSyncState`, and
///    `pending_recovery_rotation` in SQLite, retaining `<old_channel>/` until acknowledged via
///    `FinalizeRecoveryKitRotation`.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `current` - Human `FactorCredentials` verified before preparing rotation.
/// * `now` - Monotonic timestamp for session access.
///
/// # Returns
/// `Ok(DaemonResponse::RecoveryKitRotated)` containing the updated profile view and new `CYQ1`
/// Recovery Kit (rolling back `<new_channel>/` on pre-commit failure), or a `VaultError` otherwise.
fn rotate_recovery_kit(
    inner: &Arc<ServerInner>,
    current: &FactorCredentials,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    validate_master_password(&current.master_password)?;
    let verified = verify_human_credentials_for_security_op(inner, current, now)?;
    let _sync_guard = lock_sync_for_profile(inner, verified.profile_id)?;
    let (active_profile, current_epoch) =
        lock_session(inner)?.unlocked_profile_with_epoch(Instant::now().max(now))?;
    if verified.profile_id != active_profile.profile_id || verified.unlock_epoch != current_epoch {
        return Err(VaultError::AuthenticationFailed);
    }
    let data_dir = validate_data_dir_isolation(
        &active_profile.data_dir,
        &inner.state_dir,
        &inner.runtime_dir,
        false,
    )?;
    let binding = SyncSessionBinding {
        profile_id: verified.profile_id,
        unlock_epoch: verified.unlock_epoch,
        background: false,
    };
    let slot_id = verified.slot.slot_id;
    let prepared_creds = verified.prepared;
    let kdf_profile = sync_bootstrap_profile(inner);

    // Stage 1: Prepare new seed, channel, Setup Capsule, and full checkpoint without touching SQLite.
    let prepared = sync_write(inner, Instant::now().max(now), binding, |vault| {
        vault.prepare_recovery_kit_rotation(prepared_creds.factors(Some(slot_id))?, kdf_profile)
    })?;
    let object_bytes = prepared.channel_secrets.object_bytes;
    let rotated_at_unix = current_unix_seconds()?;
    let transport = BlindSyncPool::new(data_dir)?;

    // Stage 2: Publish and quantize `<data_dir>/<new_channel>/` while `<old_channel>/` stays intact.
    let publish_outcome = (|| -> Result<PoolMaintenance, VaultError> {
        ensure_sync_write_allowed(inner, binding)?;
        transport.write_object_for_bytes(
            &prepared.new_channel_id_hex,
            &prepared.capsule,
            object_bytes,
        )?;
        for blob in &prepared.checkpoint.blobs {
            ensure_sync_write_allowed(inner, binding)?;
            transport.write_cas_object_for_bytes(
                &prepared.new_channel_id_hex,
                &blob.frame,
                object_bytes,
                |existing| open_cas_blob(&prepared.channel_secrets, &existing.id, existing).is_ok(),
            )?;
        }
        for frame in &prepared.checkpoint.frames {
            ensure_sync_write_allowed(inner, binding)?;
            transport.write_object_for_bytes(&prepared.new_channel_id_hex, frame, object_bytes)?;
        }
        let mut new_structured = BTreeSet::new();
        new_structured.insert(prepared.capsule.id);
        new_structured.extend(prepared.checkpoint.token.object_ids.iter().copied());
        new_structured.extend(prepared.checkpoint.blobs.iter().map(|b| b.frame.id));
        if let Some(ref emg_frame) = prepared.emergency_capsule {
            ensure_sync_write_allowed(inner, binding)?;
            transport.write_object_for_bytes(
                &prepared.new_channel_id_hex,
                emg_frame,
                object_bytes,
            )?;
            new_structured.insert(emg_frame.id);
        }
        ensure_sync_write_allowed(inner, binding)?;
        transport.ensure_pool_quantized_with_hook_guarded(
            &prepared.new_channel_id_hex,
            &new_structured,
            &BTreeSet::new(),
            object_bytes,
            |_| Ok(()),
            || ensure_sync_write_allowed(inner, binding),
        )
    })();
    let maintenance = match publish_outcome {
        Ok(maintenance) => maintenance,
        Err(error) => {
            if prepared.new_channel_id_hex != prepared.old_channel_id_hex
                && ensure_sync_write_allowed(inner, binding).is_ok()
            {
                let _ = transport.purge_channel_guarded(&prepared.new_channel_id_hex, || {
                    ensure_sync_write_allowed(inner, binding)
                });
            }
            return Err(error);
        }
    };

    // Stage 3: Atomically commit local SQLite state (including `pending_recovery_rotation` and
    // published chaff IDs).
    let new_channel_id_hex = prepared.new_channel_id_hex.clone();
    let old_channel_id_hex = prepared.old_channel_id_hex.clone();
    let recovery_qr = match sync_write(inner, Instant::now().max(now), binding, |vault| {
        vault.commit_recovery_kit_rotation(prepared, &maintenance.created)
    }) {
        Ok(qr) => qr,
        Err(error) => {
            if new_channel_id_hex != old_channel_id_hex
                && ensure_sync_write_allowed(inner, binding).is_ok()
            {
                let _ = transport.purge_channel_guarded(&new_channel_id_hex, || {
                    ensure_sync_write_allowed(inner, binding)
                });
            }
            return Err(error);
        }
    };

    // Once `commit_recovery_kit_rotation` has committed in SQLite, NEVER fail the rotation
    // response: best-effort persist `profiles.json` channel metadata so the caller always receives
    // the new CYQ1 Recovery Kit.
    lock_session(inner)?.update_active_profile_channel_bound(
        binding.profile_id,
        binding.unlock_epoch,
        new_channel_id_hex.clone(),
    );
    let mut updated_profile = VaultProfileEntry {
        blind_channel_id: new_channel_id_hex.clone(),
        ..active_profile.clone()
    };
    let still_active_epoch = session_matches_epoch(inner, binding.profile_id, binding.unlock_epoch);
    {
        let _reg_guard = inner
            .profile_registry_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match VaultProfileRegistry::load(&inner.state_dir) {
            Ok(mut registry) => {
                registry.update_channel(&active_profile.profile_id, new_channel_id_hex);
                if let Err(error) = registry.save(&inner.state_dir) {
                    if still_active_epoch && let Ok(mut slot) = inner.last_sync_error.lock() {
                        *slot = Some(format!(
                            "Recovery Kit rotated; profile registry metadata will self-heal automatically ({error})."
                        ));
                    }
                } else if let Some(saved) = registry.get(&active_profile.profile_id) {
                    updated_profile = saved.clone();
                }
            }
            Err(error) => {
                if still_active_epoch && let Ok(mut slot) = inner.last_sync_error.lock() {
                    *slot = Some(format!(
                        "Recovery Kit rotated; profile registry metadata will self-heal automatically ({error})."
                    ));
                }
            }
        }
    }
    if still_active_epoch {
        inner
            .last_synced_unix
            .store(rotated_at_unix, Ordering::SeqCst);
    }
    Ok(DaemonResponse::RecoveryKitRotated {
        profile: profile_to_view(&updated_profile, Some(updated_profile.profile_id)),
        qr: recovery_qr_view(&recovery_qr),
    })
}

/// Re-verifies human unlock credentials and retrieves a committed-but-unacknowledged rotated
/// `CYQ1` Recovery Kit after an interrupted IPC response or daemon crash.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `current` - Human `FactorCredentials` authorizing kit retrieval.
/// * `now` - Monotonic timestamp for session access.
///
/// # Returns
/// `Ok(DaemonResponse::RecoveryQrGenerated)` with the pending rotated `CYQ1` kit, or a
/// `VaultError` if human verification fails or no unacknowledged rotation is pending.
fn retrieve_pending_recovery_kit(
    inner: &Arc<ServerInner>,
    current: &FactorCredentials,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    let verified = verify_human_credentials_for_security_op(inner, current, now)?;
    let (actual_channel, bundle) = lock_session(inner)?.with_vault_bound(
        Instant::now().max(now),
        verified.profile_id,
        verified.unlock_epoch,
        false,
        |vault| {
            let Some((_pending, bundle)) = vault.pending_recovery_rotation()? else {
                return Err(VaultError::Crypto(
                    "no pending Recovery Kit rotation awaits confirmation",
                ));
            };
            let channel = vault.sync_channel_id_hex()?;
            Ok((channel, bundle))
        },
    )?;
    self_heal_profile_channel(
        inner,
        verified.profile_id,
        verified.unlock_epoch,
        &actual_channel,
    );
    Ok(DaemonResponse::RecoveryQrGenerated {
        qr: recovery_qr_view(&bundle),
    })
}

/// Finalizes a two-phase `RotateRecoveryKit` once the client confirms receipt of the new `CYQ1`
/// Recovery Kit, recording acknowledgment in SQLite and idempotently purging
/// `<data_dir>/<previous_channel_id>/` under `sync_lock`.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `now` - Monotonic timestamp for session access.
///
/// # Returns
/// `Ok(DaemonResponse::Ack)` when no rotation is pending or after purging the superseded channel,
/// or a `VaultError` (recording `SYNC_WARNING_PURGE_PENDING` for auto-sync retry) if purge fails.
fn finalize_recovery_kit_rotation(
    inner: &Arc<ServerInner>,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    let (target_profile, _) = lock_session(inner)?.unlocked_profile_with_epoch(now)?;
    let _sync_guard = lock_sync_for_profile(inner, target_profile.profile_id)?;
    let post_now = Instant::now().max(now);
    let (active_profile, unlock_epoch) =
        lock_session(inner)?.unlocked_profile_with_epoch(post_now)?;
    if active_profile.profile_id != target_profile.profile_id {
        return Err(VaultError::AuthenticationFailed);
    }
    let binding = SyncSessionBinding {
        profile_id: active_profile.profile_id,
        unlock_epoch,
        background: false,
    };
    let actual_channel = sync_read(inner, now, binding, Vault::sync_channel_id_hex)?;
    self_heal_profile_channel(
        inner,
        active_profile.profile_id,
        unlock_epoch,
        &actual_channel,
    );
    let pending = sync_write(inner, now, binding, |vault| {
        vault.acknowledge_pending_recovery_rotation()
    })?;
    let Some(pending) = pending else {
        return Ok(DaemonResponse::Ack);
    };
    if pending.previous_channel_id != pending.new_channel_id {
        ensure_sync_write_allowed(inner, binding)?;
        let data_dir = validate_data_dir_isolation(
            &active_profile.data_dir,
            &inner.state_dir,
            &inner.runtime_dir,
            false,
        )?;
        let transport = BlindSyncPool::new(data_dir)?;
        if let Err(error) = transport.purge_channel_guarded(&pending.previous_channel_id, || {
            ensure_sync_write_allowed(inner, binding)
        }) {
            if session_matches_epoch(inner, binding.profile_id, binding.unlock_epoch)
                && let Ok(mut slot) = inner.last_sync_error.lock()
            {
                *slot = Some(SYNC_WARNING_PURGE_PENDING.to_owned());
            }
            return Err(error);
        }
    }
    sync_write(inner, Instant::now().max(now), binding, |vault| {
        vault.clear_pending_recovery_rotation(Some(&pending.previous_channel_id))
    })?;
    if session_matches_epoch(inner, binding.profile_id, binding.unlock_epoch)
        && let Ok(mut slot) = inner.last_sync_error.lock()
        && slot.as_deref() == Some(SYNC_WARNING_PURGE_PENDING)
    {
        *slot = None;
    }
    Ok(DaemonResponse::Ack)
}

/// Borrowed parameters for `DaemonRequest::ConnectVaultDataFolder` handled by `connect_vault_data_folder`.
struct ConnectVaultOptions<'a> {
    display_name: Option<&'a str>,
    data_dir: &'a Path,
    recovery_qr_code: &'a SensitiveString,
    master_password: &'a SensitiveString,
    remember_in_keychain: bool,
    keyfile_path: Option<&'a PathBuf>,
    enroll_biometric_requested: bool,
}

/// Atomically writes 512-bit Device Key bytes to `destination` via a `0600` temporary sibling file
/// inside a private `0700` directory, rejecting symlink/non-file targets and zero-wiping the temp
/// file on failure.
///
/// # Arguments
/// * `destination` - Target default per-profile `.key` path under `state_dir/keys/`.
/// * `bytes` - Raw Device Key bytes to persist.
///
/// # Returns
/// `Ok(())` on durable atomic replacement, or a `VaultError` if `destination` is invalid or I/O fails.
fn overwrite_private_key_file(destination: &Path, bytes: &[u8]) -> Result<(), VaultError> {
    if let Some(parent) = destination.parent() {
        create_private_directory(parent)?;
    }
    if destination
        .symlink_metadata()
        .is_ok_and(|meta| meta.file_type().is_symlink() || !meta.is_file())
    {
        return Err(VaultError::InvalidKeyfile(
            "invalid device key target".into(),
        ));
    }
    let parent = destination
        .parent()
        .ok_or_else(|| VaultError::InvalidKeyfile("invalid device key parent".into()))?;
    let temporary = parent.join(format!(".key-{}.tmp", Uuid::new_v4()));
    let result = (|| {
        write_new_private_file(&temporary, bytes)?;
        crate::atomic_fs::replace_file(&temporary, destination)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = zero_wipe_and_remove_file(&temporary);
    }
    result
}

/// Restores `previous_backup` onto `default_key` during bootstrap/cutover rollback whenever THIS
/// vault was not shredded (`!same_vault_shredded`) and `default_key` on disk still matches
/// `staged_material` (never undoing a Distress keyfile wipe), or zero-wipes `default_key` otherwise.
///
/// # Arguments
/// * `default_key` - Default `<state_dir>/keys/<profile_id>.key` path overwritten during commit.
/// * `staged_material` - Exact bytes written by the aborted bootstrap or recovery cutover attempt.
/// * `previous_backup` - Optional pre-existing `.key` bytes backed up prior to overwrite.
/// * `same_vault_shredded` - Whether THIS vault's target or superseded `.vault` cache was shredded.
/// * `recheck_same_vault_shredded` - Post-restore closure re-verifying THIS vault was not shredded concurrently.
///
/// # Returns
/// `()` after either safely restoring `previous_backup` or zero-wiping `default_key`.
fn restore_or_wipe_rolled_back_default_key(
    default_key: &Path,
    staged_material: &[u8],
    previous_backup: Option<&Zeroizing<Vec<u8>>>,
    same_vault_shredded: bool,
    recheck_same_vault_shredded: impl FnOnce() -> bool,
) {
    let still_holds_staged = !same_vault_shredded
        && fs::symlink_metadata(default_key).is_ok_and(|meta| {
            meta.is_file()
                && !meta.file_type().is_symlink()
                && meta.len() == staged_material.len() as u64
        })
        && fs::read(default_key)
            .map(Zeroizing::new)
            .is_ok_and(|cur| bool::from(cur.as_slice().ct_eq(staged_material)));
    if still_holds_staged && let Some(prev_bytes) = previous_backup {
        let _ = overwrite_private_key_file(default_key, prev_bytes.as_slice());
        let post_holds_prev = fs::symlink_metadata(default_key).is_ok_and(|meta| {
            meta.is_file()
                && !meta.file_type().is_symlink()
                && meta.len() == prev_bytes.len() as u64
        });
        if !post_holds_prev || recheck_same_vault_shredded() {
            let _ = zero_wipe_and_remove_file(default_key);
        }
    } else {
        let _ = zero_wipe_and_remove_file(default_key);
    }
}

/// Connects an existing Vault Data Folder (`ConnectVaultDataFolder`) for new-device pairing or
/// local disaster recovery: validates `CYQ1` CRC-32 pre-KDF, resolves `<selected_dir>` or
/// `<selected_dir>/<blind_channel_id>`, authenticates the Setup Capsule (`0x01`) under `CYQ1` +
/// Master Password, creates a fresh `.vault` SQLite cache with a brand-new local `DEK` and 512-bit
/// `.key` Device Key without mutating `data_dir` on failure, ingests personal/CAS/shared objects,
/// cleans up any superseded local cache, adopts the session, and optionally enrolls biometrics.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `options` - `ConnectVaultOptions` specifying `data_dir`, `CYQ1` recovery code, Master Password, Device Key storage, and biometric opt-in.
/// * `now` - Monotonic timestamp for session adoption.
///
/// # Returns
/// `Ok(DaemonResponse::VaultConnected)` summarizing imported counts and active profile state
/// (rolling back partial cache/keychain/keyfile artifacts on failure), or a `VaultError` otherwise.
fn connect_vault_data_folder(
    inner: &Arc<ServerInner>,
    options: ConnectVaultOptions<'_>,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    let start_distress_epoch = inner.distress_wipe_epoch.load(Ordering::SeqCst);
    let entry_registry_stamps = snapshot_registry_cache_stamps(&inner.state_dir);
    prepare_bootstrap_distress_guard(inner, start_distress_epoch)?;
    validate_master_password(options.master_password)?;
    if options.remember_in_keychain && !inner.keychain.is_available() {
        return Err(VaultError::InvalidKeyfile(
            "system keychain is unavailable".into(),
        ));
    }
    if options.remember_in_keychain && options.keyfile_path.is_some() {
        return Err(VaultError::InvalidKeyfile(
            "keychain connection cannot also write a disk keyfile".into(),
        ));
    }
    let recovery_seed = open_recovery_qr(options.recovery_qr_code.as_str())?;
    let sync_root_key = derive_sync_root_key(recovery_seed.expose())?;
    let (canonical_data_dir, object_bytes, channel_hex) = resolve_connect_data_dir(
        options.data_dir,
        &sync_root_key,
        &inner.state_dir,
        &inner.runtime_dir,
    )?;

    // Flush any currently unlocked profile (including re-connecting the same profile_id) to its
    // Vault Data Folder BEFORE reading frames so unsynced local mutations are exported first.
    flush_profile_before_switch(inner, None, now)?;

    let registry = VaultProfileRegistry::load(&inner.state_dir)?;
    let existing_profile = registry
        .find_by_data_dir_and_channel(&canonical_data_dir, &channel_hex)
        .cloned();
    let snapshot_existing_cache_stamp = |cache_path: &Path| {
        Vault::inspect_preauth_all_slot_dek_stamps(cache_path)
            .ok()
            .filter(|(_, slots)| !slots.is_empty())
            .map(|(commitment, slots)| (cache_path.to_path_buf(), commitment, slots))
    };
    let mut prior_cache_stamp = existing_profile
        .as_ref()
        .and_then(|entry| snapshot_existing_cache_stamp(&entry.cache_vault_path));
    let profile_id = existing_profile
        .as_ref()
        .map_or_else(random_uuid, |entry| Ok(entry.profile_id))?;
    let display_name = match options
        .display_name
        .map(str::trim)
        .filter(|name| !name.is_empty())
    {
        Some(explicit) => validate_profile_display_name(explicit)?,
        None => existing_profile
            .as_ref()
            .map(|entry| entry.display_name.clone())
            .unwrap_or_else(|| derive_default_display_name(&canonical_data_dir)),
    };

    create_private_directory(&vaults_directory(&inner.state_dir))?;
    let cache_id = if existing_profile.is_none()
        && !default_profile_cache_path(&inner.state_dir, &profile_id).exists()
    {
        profile_id
    } else {
        random_uuid()?
    };
    let target_cache_path =
        resolve_with_existing_ancestor(&default_profile_cache_path(&inner.state_dir, &cache_id))?;

    let explicit_disk_key_path = if options.remember_in_keychain {
        None
    } else if let Some(requested) = options.keyfile_path {
        let resolved = validate_isolated_key_destination(
            inner,
            requested,
            &canonical_data_dir,
            &registry,
            &target_cache_path,
        )?;
        validate_parent_directory(&resolved)?;
        if resolved.symlink_metadata().is_ok() {
            return Err(VaultError::InvalidKeyfile(
                "connection requires a new, unused .key file path".into(),
            ));
        }
        Some(resolved)
    } else {
        None
    };
    let effective_disk_key_path = if options.remember_in_keychain {
        None
    } else if let Some(explicit) = explicit_disk_key_path.clone() {
        Some(explicit)
    } else {
        create_private_directory(&keys_directory(&inner.state_dir))?;
        Some(resolve_with_existing_ancestor(&default_profile_key_path(
            &inner.state_dir,
            &profile_id,
        ))?)
    };

    let transport = BlindSyncPool::new(canonical_data_dir.clone())?;
    let capsule = transport.read_capsule_for_bytes(&sync_root_key, object_bytes)?;
    let kdf_profile = sync_bootstrap_profile(inner);
    let params = fresh_kdf_params(inner)?;
    let generated_material = generate_keyfile_bytes()?;
    let generated_factor = derive_keyfile_slices_factor(&[generated_material.as_bytes()])?;

    let mut vault = Vault::create_from_bootstrap_capsule_with_profile(
        &target_cache_path,
        options.master_password.as_str().as_bytes(),
        &recovery_seed,
        &capsule,
        coyote_vault_core::storage::BootstrapOptions {
            kdf_params: params,
            keyfile_factor: &generated_factor,
            profile: kdf_profile,
        },
    )?;

    let ingest_outcome = (|| -> Result<(usize, usize), VaultError> {
        let state = vault.sync_state()?;
        let (frames, newly_ignored) = transport.personal_frames(
            &state.channel,
            &state.applied_op_ids,
            &state.ignored_object_ids,
        )?;
        vault.record_sync_ignored_object_ids(&newly_ignored)?;
        let empty_blobs = BTreeMap::new();
        match vault.merge_sync_frames_isolated(&frames, &empty_blobs) {
            Ok(_) | Err(VaultError::UpdateRequired { .. }) => {}
            Err(error) => return Err(error),
        }
        let pending = vault.sync_pending_blob_ids()?;
        if !pending.is_empty() {
            let blobs = transport.read_blobs(&channel_hex, &pending)?;
            let _ = vault.retry_pending_files_isolated(&blobs)?;
        }
        for folder in vault.list_shared_folders()? {
            let Ok(folder_bytes) = vault.shared_folder_object_bytes(&folder.folder_id) else {
                continue;
            };
            let shared_channel = vault
                .shared_folder_sync_channel_id(&folder.folder_id)?
                .to_hex();
            let discovery = vault.shared_folder_discovery_key(&folder.folder_id)?;
            let ignored = vault.sync_ignored_shared_object_ids(&shared_channel)?;
            let (shared_frames, newly_ignored) = transport.shared_frames_filtered(
                &shared_channel,
                &discovery,
                &folder.folder_id,
                folder_bytes,
                &ignored,
            )?;
            if !newly_ignored.is_empty() {
                vault.record_sync_ignored_shared_object_ids(&shared_channel, &newly_ignored)?;
            }
            let mut remaining_shared = shared_frames;
            while !remaining_shared.is_empty() {
                let prev_len = remaining_shared.len();
                let Ok(batch) = coyote_vault_core::sync::open_shared_folder_objects_isolated(
                    &discovery,
                    &folder.folder_id,
                    folder_bytes,
                    &remaining_shared,
                ) else {
                    break;
                };
                let mut objects = batch.objects;
                objects.sort_by_key(|obj| {
                    (obj.bundle.recipient_grants.is_empty(), obj.bundle.key_epoch)
                });
                for object in objects {
                    match vault.merge_shared_folder_bundle(&object.bundle) {
                        Ok(_)
                        | Err(VaultError::AuthenticationFailed)
                        | Err(VaultError::UpdateRequired { .. }) => {}
                        Err(error) if is_invalid_peer_bundle_error(&error) => {}
                        Err(error) => return Err(error),
                    }
                }
                if batch.budget_deferred_object_ids.is_empty() {
                    break;
                }
                let deferred = batch
                    .budget_deferred_object_ids
                    .into_iter()
                    .collect::<BTreeSet<_>>();
                remaining_shared.retain(|frame| deferred.contains(&frame.id));
                if remaining_shared.len() >= prev_len {
                    break;
                }
            }
        }
        let imported_items = vault.item_count()?;
        let imported_files = vault.file_count()?;
        Ok((imported_items, imported_files))
    })();

    let (imported_items, imported_files) = match ingest_outcome {
        Ok(counts) => counts,
        Err(error) => {
            drop(vault);
            {
                let _artifact_guard = inner
                    .distress_artifact_lock
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                cleanup_vault_cache_and_sidecars(&target_cache_path);
            }
            if bootstrap_interrupted_by_distress(inner, start_distress_epoch) {
                return Err(VaultError::AuthenticationFailed);
            }
            return Err(error);
        }
    };

    let slot_id = vault.unlocked_via_slot_id();
    let (bootstrapped_commitment, bootstrapped_slot_stamp) =
        match vault.fast_authenticated_slot_dek_stamp(&slot_id) {
            Ok(stamps) => stamps,
            Err(error) => {
                drop(vault);
                {
                    let _artifact_guard = inner
                        .distress_artifact_lock
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    cleanup_vault_cache_and_sidecars(&target_cache_path);
                }
                if bootstrap_interrupted_by_distress(inner, start_distress_epoch) {
                    return Err(VaultError::AuthenticationFailed);
                }
                return Err(error);
            }
        };
    let mut enrolled_in_keychain = false;
    let mut wrote_explicit_key = false;
    let mut wrote_default_key = false;
    let mut previous_default_key_backup: Option<Zeroizing<Vec<u8>>> = None;
    let commit_result =
        (|| -> Result<(VaultProfileEntry, i64, Option<VaultProfileEntry>), VaultError> {
            flush_profile_before_switch(inner, None, now)?;
            ensure_bootstrap_distress_intact(inner, start_distress_epoch)?;
            if options.remember_in_keychain {
                inner
                    .keychain
                    .store_slot_key(&slot_id, generated_material.as_str())?;
                enrolled_in_keychain = true;
            } else if let Some(explicit) = &explicit_disk_key_path {
                write_new_restricted_user_file(explicit, generated_material.as_bytes())?;
                wrote_explicit_key = true;
            }
            let now_unix = current_unix_seconds()?;
            let due_at = vault.record_master_password_verified(now_unix)?;
            let entry = VaultProfileEntry {
                profile_id,
                display_name,
                data_dir: canonical_data_dir,
                blind_channel_id: channel_hex,
                cache_vault_path: target_cache_path.clone(),
                last_opened_unix: now_unix,
                master_password_due_at_unix: Some(due_at),
                force_master_password_unlock: false,
            };
            let _reg_guard = inner
                .profile_registry_lock
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            ensure_bootstrap_distress_intact(inner, start_distress_epoch)?;
            let mut latest_registry = VaultProfileRegistry::load(&inner.state_dir)?;
            if !options.remember_in_keychain
                && explicit_disk_key_path.is_none()
                && let Some(default_key) = &effective_disk_key_path
            {
                if let Ok(meta) = fs::symlink_metadata(default_key)
                    && meta.is_file()
                    && meta.len() <= MAX_KEYFILE_BYTES
                {
                    previous_default_key_backup = Some(Zeroizing::new(fs::read(default_key)?));
                }
                overwrite_private_key_file(default_key, generated_material.as_bytes())?;
                wrote_default_key = true;
            }
            let superseded_previous = latest_registry
                .get(&profile_id)
                .or_else(|| {
                    latest_registry
                        .find_by_data_dir_and_channel(&entry.data_dir, &entry.blind_channel_id)
                })
                .cloned()
                .or_else(|| existing_profile.clone());
            if prior_cache_stamp.is_none()
                && let Some(ref prev) = superseded_previous
            {
                prior_cache_stamp = snapshot_existing_cache_stamp(&prev.cache_vault_path);
            }
            latest_registry.upsert(entry.clone());
            latest_registry.save(&inner.state_dir)?;
            Ok((entry, now_unix, superseded_previous))
        })();
    let (entry, now_unix, superseded_previous) = match commit_result {
        Ok(committed) => committed,
        Err(error) => {
            drop(vault);
            let _artifact_guard = inner
                .distress_artifact_lock
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let bootstrapped_slot_stamps = [(slot_id, bootstrapped_slot_stamp)];
            let detect_same_vault_pre_commit_shred = || {
                detect_external_cache_slot_shred(
                    inner,
                    &target_cache_path,
                    &bootstrapped_commitment,
                    &bootstrapped_slot_stamps,
                ) || prior_cache_stamp.as_ref().is_some_and(
                    |(prior_path, prior_commit, prior_stamps)| {
                        !paths_equal(prior_path, &target_cache_path)
                            && detect_external_cache_slot_shred(
                                inner,
                                prior_path,
                                prior_commit,
                                prior_stamps,
                            )
                    },
                )
            };
            let same_vault_shred = detect_same_vault_pre_commit_shred();
            let external_shred = same_vault_shred
                || any_snapshotted_cache_shredded(inner, &entry_registry_stamps, None);
            if enrolled_in_keychain {
                let _ = inner.keychain.delete_slot_key(&slot_id);
            }
            if wrote_explicit_key && let Some(explicit) = &explicit_disk_key_path {
                let _ = zero_wipe_and_remove_file(explicit);
            } else if wrote_default_key && let Some(default_key) = &effective_disk_key_path {
                let _reg_guard = inner
                    .profile_registry_lock
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                restore_or_wipe_rolled_back_default_key(
                    default_key,
                    generated_material.as_bytes(),
                    previous_default_key_backup.as_ref(),
                    same_vault_shred,
                    detect_same_vault_pre_commit_shred,
                );
            }
            cleanup_vault_cache_and_sidecars(&target_cache_path);
            if external_shred || bootstrap_interrupted_by_distress(inner, start_distress_epoch) {
                return Err(VaultError::AuthenticationFailed);
            }
            return Err(error);
        }
    };

    let (outgoing_pid, mut pending_forced) = {
        let mut session = inner
            .session
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let prior = session.peek_resident_profile_and_keyfiles().0;
        if session.state() != SessionState::ColdLocked {
            let _ = session.lock(true, now);
        }
        (prior, session.take_pending_forced_password_profiles())
    };
    pending_forced.retain(|pid| *pid != profile_id && *pid != entry.profile_id);
    if !pending_forced.is_empty() {
        persist_forced_password_profiles(inner, &pending_forced);
    }
    let mut drain_pids = Vec::with_capacity(3);
    drain_pids.push(profile_id);
    if let Some(prior) = outgoing_pid
        && !drain_pids.contains(&prior)
    {
        drain_pids.push(prior);
    }
    if let Some(ref previous) = superseded_previous
        && !drain_pids.contains(&previous.profile_id)
    {
        drain_pids.push(previous.profile_id);
    }
    inner.wait_for_inflight_sync_bounded(&drain_pids, Duration::from_millis(500));

    let active_paths = effective_disk_key_path.iter().cloned().collect::<Vec<_>>();
    let password = SecretString::from(options.master_password.as_str().to_owned());
    let mut adopted_epoch: Option<u64> = None;
    let adopt_outcome = (|| -> Result<(Uuid, Vec<Uuid>), VaultError> {
        let _sync_guard =
            lock_sync_for_profile_timeout(inner, profile_id, Duration::from_millis(500));
        let mut session = lock_session(inner)?;
        ensure_bootstrap_distress_intact(inner, start_distress_epoch)?;
        let prev_pid = session.peek_resident_profile_and_keyfiles().0;
        if session.state() != SessionState::ColdLocked {
            let _ = session.lock(true, now);
        }
        let (slot_id_adopted, _) = session.adopt_vault(
            vault,
            entry.clone(),
            password,
            Some(generated_factor),
            active_paths,
            None,
            None,
            now,
        )?;
        inner.record_known_profile_data_dir(entry.profile_id, &entry.data_dir);
        adopted_epoch = session.current_resident_epoch().map(|(_, ep)| ep);
        if bootstrap_interrupted_by_distress(inner, start_distress_epoch) {
            let _ = session.lock(true, Instant::now().max(now));
            let pending = session.take_pending_forced_password_profiles();
            drop(session);
            if !pending.is_empty() {
                persist_forced_password_profiles(inner, &pending);
            }
            return Err(VaultError::AuthenticationFailed);
        }
        let pending = session.take_pending_forced_password_profiles();
        session.clear_master_password_lockout(profile_id);
        session.clear_master_password_lockout(entry.profile_id);
        reset_runtime_sync_posture_on_adopt(
            inner,
            prev_pid != Some(profile_id),
            false,
            Some(now_unix),
        );
        Ok((slot_id_adopted, pending))
    })();
    let rollback_post_commit_connect =
        |adopted_ep: Option<u64>, enrolled_bio: Option<Uuid>, _force_distress_wipe: bool| {
            let mut closed_adopted_session = false;
            {
                let mut session = inner
                    .session
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if adopted_ep
                    .is_some_and(|ep| session.current_resident_epoch() == Some((profile_id, ep)))
                {
                    let _ = session.lock(true, Instant::now().max(now));
                    closed_adopted_session = true;
                }
                let pending = session.take_pending_forced_password_profiles();
                drop(session);
                if !pending.is_empty() {
                    persist_forced_password_profiles(inner, &pending);
                }
            }
            if closed_adopted_session {
                inner.wait_for_inflight_sync_bounded(&[profile_id], Duration::from_millis(500));
            }
            let _artifact_guard = inner
                .distress_artifact_lock
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let bootstrapped_slot_stamps = [(slot_id, bootstrapped_slot_stamp)];
            let target_exists = fs::symlink_metadata(&target_cache_path)
                .is_ok_and(|meta| meta.is_file() && !meta.file_type().is_symlink());
            let target_stage2_shredded = target_exists
                && Vault::inspect_preauth_identity_commitment(&target_cache_path)
                    .map(|cur| !bool::from(cur.ct_eq(&bootstrapped_commitment)))
                    .unwrap_or(true);
            let target_stage1_shredded = detect_external_cache_slot_shred(
                inner,
                &target_cache_path,
                &bootstrapped_commitment,
                &bootstrapped_slot_stamps,
            ) || target_stage2_shredded;
            let same_profile_prior_stage2_shredded = prior_cache_stamp.as_ref().is_some_and(
                |(prior_path, prior_commit, _prior_stamps)| {
                    !paths_equal(prior_path, &target_cache_path)
                        && fs::symlink_metadata(prior_path)
                            .is_ok_and(|meta| meta.is_file() && !meta.file_type().is_symlink())
                        && Vault::inspect_preauth_identity_commitment(prior_path)
                            .map(|cur| !bool::from(cur.ct_eq(prior_commit)))
                            .unwrap_or(true)
                },
            );
            let same_profile_prior_stage1_shredded = prior_cache_stamp.as_ref().is_some_and(
                |(prior_path, prior_commit, prior_stamps)| {
                    !paths_equal(prior_path, &target_cache_path)
                        && detect_external_cache_slot_shred(
                            inner,
                            prior_path,
                            prior_commit,
                            prior_stamps,
                        )
                },
            ) || same_profile_prior_stage2_shredded;
            let same_vault_shredded = target_stage1_shredded || same_profile_prior_stage1_shredded;
            let same_vault_stage2_shredded =
                target_stage2_shredded || same_profile_prior_stage2_shredded;
            let prior_stage1_shredded =
                any_snapshotted_cache_shredded(inner, &entry_registry_stamps, None)
                    || same_profile_prior_stage1_shredded;
            let any_stage1_shredded = target_stage1_shredded || prior_stage1_shredded;
            if any_stage1_shredded {
                inner.bump_distress_wipe_epoch();
            }
            {
                let _reg_guard = inner
                    .profile_registry_lock
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let mut still_owns_profile_entry = true;
                if let Ok(mut reg) = VaultProfileRegistry::load(&inner.state_dir) {
                    still_owns_profile_entry = reg
                        .get(&profile_id)
                        .is_some_and(|cur| paths_equal(&cur.cache_vault_path, &target_cache_path));
                    if still_owns_profile_entry {
                        if let Some(ref previous) = superseded_previous
                            && previous.cache_vault_path.is_file()
                        {
                            if same_vault_shredded
                                && !paths_equal(&previous.cache_vault_path, &target_cache_path)
                            {
                                if let Ok(old_slots) =
                                    Vault::inspect_preauth_slots(&previous.cache_vault_path)
                                {
                                    for old_slot in old_slots {
                                        let _ = inner.keychain.delete_slot_key(&old_slot.slot_id);
                                        let _ = inner
                                            .biometric
                                            .delete_biometric_secret(&old_slot.slot_id);
                                        let _ = zero_wipe_and_remove_file(
                                            &crate::biometrics::biometric_file(
                                                &inner.state_dir,
                                                &old_slot.slot_id,
                                            ),
                                        );
                                    }
                                }
                                let _ = zero_wipe_and_remove_file(&default_profile_key_path(
                                    &inner.state_dir,
                                    &previous.profile_id,
                                ));
                                let _ = Vault::shred_slot_keys_and_manifests_at_path(
                                    &previous.cache_vault_path,
                                );
                                if same_vault_stage2_shredded {
                                    let _ = distress::clear_distress_pin(
                                        &inner.state_dir,
                                        inner.keychain.as_ref(),
                                        &previous.cache_vault_path,
                                    );
                                    let _ = Vault::shred_unlock_headers_at_path(
                                        &previous.cache_vault_path,
                                    );
                                }
                            }
                            let mut restored = previous.clone();
                            if reg
                                .get(&restored.profile_id)
                                .is_some_and(|cur| cur.force_master_password_unlock)
                            {
                                restored.force_master_password_unlock = true;
                            }
                            reg.upsert(restored);
                        } else {
                            let _ = reg.remove(&profile_id);
                        }
                        let _ = reg.save(&inner.state_dir);
                    }
                }
                if still_owns_profile_entry
                    && wrote_default_key
                    && let Some(default_key) = &effective_disk_key_path
                {
                    restore_or_wipe_rolled_back_default_key(
                        default_key,
                        generated_material.as_bytes(),
                        previous_default_key_backup.as_ref(),
                        same_vault_shredded,
                        || {
                            detect_external_cache_slot_shred(
                                inner,
                                &target_cache_path,
                                &bootstrapped_commitment,
                                &bootstrapped_slot_stamps,
                            ) || prior_cache_stamp.as_ref().is_some_and(
                                |(prior_path, prior_commit, prior_stamps)| {
                                    !paths_equal(prior_path, &target_cache_path)
                                        && detect_external_cache_slot_shred(
                                            inner,
                                            prior_path,
                                            prior_commit,
                                            prior_stamps,
                                        )
                                },
                            )
                        },
                    );
                }
            }
            if let Some(bio_slot_id) = enrolled_bio {
                let _ = inner.biometric.delete_biometric_secret(&bio_slot_id);
                let _ = zero_wipe_and_remove_file(&crate::biometrics::biometric_file(
                    &inner.state_dir,
                    &bio_slot_id,
                ));
            }
            if enrolled_in_keychain {
                let _ = inner.keychain.delete_slot_key(&slot_id);
            }
            if wrote_explicit_key && let Some(explicit) = &explicit_disk_key_path {
                let _ = zero_wipe_and_remove_file(explicit);
            }
            cleanup_vault_cache_and_sidecars(&target_cache_path);
        };

    let (slot_id_adopted, mut pending_forced_adopt) = match adopt_outcome {
        Ok(adopted) => adopted,
        Err(error) => {
            rollback_post_commit_connect(adopted_epoch, None, false);
            if bootstrap_interrupted_by_distress(inner, start_distress_epoch) {
                return Err(VaultError::AuthenticationFailed);
            }
            return Err(error);
        }
    };
    pending_forced_adopt.retain(|pid| *pid != profile_id && *pid != entry.profile_id);
    if !pending_forced_adopt.is_empty() {
        persist_forced_password_profiles(inner, &pending_forced_adopt);
    }
    let _ = slot_id_adopted;

    // Biometric Cancellation Resilience (Section 6.4): keep the connected vault unlocked if
    // biometric enrollment is skipped or canceled, unless concurrent Distress fired.
    let mut biometric_enrolled = false;
    let mut enrolled_biometric_slot: Option<Uuid> = None;
    if options.enroll_biometric_requested {
        let current = FactorCredentials {
            master_password: SensitiveString::new(options.master_password.as_str()),
            keyfile_paths: effective_disk_key_path.iter().cloned().collect(),
            default_keyfile_path: None,
            use_yubikey: false,
            yubikey_serial: None,
            fido2_pin: None,
        };
        if let Ok(DaemonResponse::BiometricEnrolled {
            slot_id: bio_slot_id,
        }) = enroll_biometric(
            inner,
            "This device",
            &current,
            None,
            false,
            None,
            &None,
            now,
        ) {
            enrolled_biometric_slot = Some(bio_slot_id);
            biometric_enrolled = true;
        }
    }
    let connect_disk_key_missing = || {
        (wrote_explicit_key
            && explicit_disk_key_path.as_ref().is_some_and(|path| {
                !fs::symlink_metadata(path)
                    .is_ok_and(|meta| meta.is_file() && !meta.file_type().is_symlink())
            }))
            || (wrote_default_key
                && effective_disk_key_path.as_ref().is_some_and(|path| {
                    !fs::symlink_metadata(path)
                        .is_ok_and(|meta| meta.is_file() && !meta.file_type().is_symlink())
                }))
    };
    let bootstrapped_slot_stamps = [(slot_id, bootstrapped_slot_stamp)];
    let connect_interrupted_by_distress = |check_prior: bool| {
        let missing_key = connect_disk_key_missing();
        if missing_key {
            inner.bump_distress_wipe_epoch();
        }
        let skip_unlinked_prior = (!check_prior)
            .then(|| {
                superseded_previous
                    .as_ref()
                    .map(|p| p.cache_vault_path.as_path())
            })
            .flatten();
        let prior_shred =
            any_snapshotted_cache_shredded(inner, &entry_registry_stamps, skip_unlinked_prior)
                || (check_prior
                    && prior_cache_stamp.as_ref().is_some_and(
                        |(prior_path, prior_commit, prior_stamps)| {
                            !paths_equal(prior_path, &target_cache_path)
                                && detect_external_cache_slot_shred(
                                    inner,
                                    prior_path,
                                    prior_commit,
                                    prior_stamps,
                                )
                        },
                    ));
        bootstrap_interrupted_by_distress(inner, start_distress_epoch)
            || detect_external_cache_slot_shred(
                inner,
                &target_cache_path,
                &bootstrapped_commitment,
                &bootstrapped_slot_stamps,
            )
            || prior_shred
            || missing_key
    };
    if connect_interrupted_by_distress(true) {
        rollback_post_commit_connect(adopted_epoch, enrolled_biometric_slot, true);
        return Err(VaultError::AuthenticationFailed);
    }

    if let Some(ref previous) = superseded_previous {
        let old_default_key = default_profile_key_path(&inner.state_dir, &previous.profile_id);
        if effective_disk_key_path
            .as_deref()
            .is_none_or(|eff| !paths_equal(eff, &old_default_key))
        {
            let _ = zero_wipe_and_remove_file(&old_default_key);
        }
        if !paths_equal(&previous.cache_vault_path, &target_cache_path) {
            let _artifact_guard = inner
                .distress_artifact_lock
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if connect_interrupted_by_distress(true) {
                drop(_artifact_guard);
                rollback_post_commit_connect(adopted_epoch, enrolled_biometric_slot, true);
                return Err(VaultError::AuthenticationFailed);
            }
            distress::cleanup_superseded_cache_artifacts(
                &inner.state_dir,
                inner.keychain.as_ref(),
                inner.biometric.as_ref(),
                &previous.cache_vault_path,
                Some(slot_id),
            );
            cleanup_vault_cache_and_sidecars(&previous.cache_vault_path);
        }
    }
    if bootstrap_interrupted_by_distress(inner, start_distress_epoch)
        || connect_interrupted_by_distress(false)
    {
        rollback_post_commit_connect(adopted_epoch, enrolled_biometric_slot, true);
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(DaemonResponse::VaultConnected {
        profile: profile_to_view(&entry, Some(profile_id)),
        slot_id,
        imported_items,
        imported_files,
        used_keychain: options.remember_in_keychain,
        keyfile_path: effective_disk_key_path,
        biometric_enrolled,
    })
}

/// Profile UUID, monotonic `unlock_epoch`, and background/foreground mode binding a sync pass to
/// a single unlocked session so profile switches, locks, or Distress PIN wipes abort immediately.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SyncSessionBinding {
    profile_id: Uuid,
    unlock_epoch: u64,
    background: bool,
}

/// Checks whether `Session` is still `State::Unlocked` for `(expected_profile_id, expected_unlock_epoch)`.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `expected_profile_id` - Profile UUID bound when the sync pass began.
/// * `expected_unlock_epoch` - Monotonic `unlock_epoch` bound when the sync pass began.
///
/// # Returns
/// `true` when `Session` remains unlocked on the exact profile and epoch; `false` otherwise.
fn session_matches_epoch(
    inner: &Arc<ServerInner>,
    expected_profile_id: Uuid,
    expected_unlock_epoch: u64,
) -> bool {
    lock_session(inner).is_ok_and(|mut session| {
        session.matches_unlocked_epoch(Instant::now(), expected_profile_id, expected_unlock_epoch)
    })
}

/// Verifies before any blind-pool `.bin` write or rotation that `coyoted` is not shutting down,
/// `watcher_paused` has not been armed by Distress execution, and `Session` still matches `binding`.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `binding` - [`SyncSessionBinding`] captured when the sync pass started.
///
/// # Returns
/// `Ok(())` when disk publication is still authorized, or `Err(VaultError::AuthenticationFailed)` to abort immediately.
fn ensure_sync_write_allowed(
    inner: &Arc<ServerInner>,
    binding: SyncSessionBinding,
) -> Result<(), VaultError> {
    if inner.shutdown.load(Ordering::SeqCst)
        || inner.is_watcher_paused()
        || !session_matches_epoch(inner, binding.profile_id, binding.unlock_epoch)
    {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(())
}

/// Synchronizes a single shared folder's blind pool in `sync_dir`: scans settled or immediate peer
/// frames, merges valid epoch-ordered bundles under memory-budgeted batches, optionally exports a
/// targeted delta or full shared checkpoint according to `push_mode`, prunes superseded grantless
/// groups, and re-quantizes `512 KiB` decoy chaff.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state (caller must hold `sync_lock`).
/// * `sync_dir` - Validated Vault Data Folder or explicit shared sync directory.
/// * `folder_id` - UUID of the shared folder being synchronized.
/// * `binding` - [`SyncSessionBinding`] pinning every read, write, and disk publication to one unlock epoch.
/// * `observed` - Optional mutable `ObservedPeers` cache tracking settled and rejected peer files across watcher ticks.
/// * `push_mode` - `SharedPushMode` controlling whether to pull only, push a delta, or push a full checkpoint.
/// * `acknowledge_outbound_push` - `true` when `sync_dir` is the active profile's primary `data_dir`
///   (clearing acknowledged dirty queues); `false` for ad-hoc external `--dir` syncs.
///
/// # Returns
/// `Ok(SyncReportView)` detailing inserted, merged, unchanged, and skipped-invalid counts, or a
/// `VaultError` on fatal vault or transport failure.
fn sync_shared_pool(
    inner: &Arc<ServerInner>,
    sync_dir: &Path,
    folder_id: Uuid,
    binding: SyncSessionBinding,
    mut observed: Option<&mut ObservedPeers>,
    push_mode: SharedPushMode,
    acknowledge_outbound_push: bool,
) -> Result<SyncReportView, VaultError> {
    let now = Instant::now();
    let transport = BlindSyncPool::new(sync_dir.to_path_buf())?;
    let (channel, discovery, object_bytes, ignored_shared) =
        sync_read(inner, now, binding, |vault| {
            let object_bytes = vault.shared_folder_object_bytes(&folder_id)?;
            let channel = vault.shared_folder_sync_channel_id(&folder_id)?.to_hex();
            let ignored = vault.sync_ignored_shared_object_ids(&channel)?;
            Ok((
                channel,
                vault.shared_folder_discovery_key(&folder_id)?,
                object_bytes,
                ignored,
            ))
        })?;
    let (incoming, newly_ignored) = if let Some(observed) = observed.as_deref_mut() {
        let scan = transport.stable_shared_frames(
            &channel,
            &discovery,
            &folder_id,
            object_bytes,
            &ignored_shared,
            observed,
        )?;
        if scan.transient_failures > 0 && binding.background {
            record_sync_warning(inner, SYNC_WARNING_TRANSIENT);
        }
        if scan.skipped_invalid > 0 && binding.background {
            record_sync_warning(inner, SYNC_WARNING_INVALID);
        }
        (scan.frames, scan.newly_ignored)
    } else {
        let (frames, newly_ignored) = transport.shared_frames_filtered(
            &channel,
            &discovery,
            &folder_id,
            object_bytes,
            &ignored_shared,
        )?;
        (
            frames
                .into_iter()
                .map(|frame| (frame, PathBuf::new()))
                .collect(),
            newly_ignored,
        )
    };
    if !newly_ignored.is_empty() {
        sync_write(inner, now, binding, |vault| {
            vault.record_sync_ignored_shared_object_ids(&channel, &newly_ignored)
        })?;
    }
    let mut effective_ignored = ignored_shared;
    effective_ignored.extend(newly_ignored.iter().copied());
    let paths = incoming
        .iter()
        .map(|(frame, path)| (frame.id, path.clone()))
        .collect::<BTreeMap<_, _>>();
    let mut remaining_frames = incoming
        .into_iter()
        .map(|(frame, _)| frame)
        .collect::<Vec<_>>();
    let mut total = SyncReportView::default();
    let (mut local_epoch, initial_folder_rev) = sync_read(inner, now, binding, |vault| {
        let record = vault.shared_folder_record(&folder_id)?;
        let epoch = record
            .shared_folder
            .as_ref()
            .map(|metadata| metadata.key_epoch)
            .ok_or(VaultError::AuthenticationFailed)?;
        Ok((epoch, record.revision))
    })?;
    let mut merged_groups = Vec::new();
    let mut any_bundle_applied = false;
    while !remaining_frames.is_empty() {
        let prev_len = remaining_frames.len();
        let batch = coyote_vault_core::sync::open_shared_folder_objects_isolated(
            &discovery,
            &folder_id,
            object_bytes,
            &remaining_frames,
        )?;
        if !batch.rejected_object_ids.is_empty() {
            total.skipped_invalid = total
                .skipped_invalid
                .saturating_add(batch.rejected_object_ids.len());
            if binding.background {
                record_sync_warning(inner, SYNC_WARNING_INVALID);
            }
            if let Some(observed) = observed.as_deref_mut() {
                for id in &batch.rejected_object_ids {
                    if let Some(path) = paths.get(id)
                        && !path.as_os_str().is_empty()
                    {
                        transport.mark_object_invalid(observed, Some(folder_id), path);
                    }
                }
            }
        }
        let budget_deferred = batch
            .budget_deferred_object_ids
            .into_iter()
            .collect::<BTreeSet<_>>();
        let mut objects = batch.objects;
        objects.sort_by_key(|object| {
            (
                object.bundle.recipient_grants.is_empty(),
                object.bundle.key_epoch,
            )
        });
        for object in objects {
            if object.bundle.key_epoch < local_epoch {
                if let Some(observed) = observed.as_deref_mut() {
                    for id in &object.object_ids {
                        if let Some(path) = paths.get(id)
                            && !path.as_os_str().is_empty()
                        {
                            transport.mark_object_observed(observed, Some(folder_id), path);
                        }
                    }
                }
                continue;
            }
            let result = sync_write(inner, now, binding, |vault| {
                Ok(vault.merge_shared_folder_bundle(&object.bundle))
            })?;
            match result {
                Ok(report) => {
                    any_bundle_applied = true;
                    local_epoch = local_epoch.max(object.bundle.key_epoch);
                    accumulate_sync_report(&mut total, report);
                    for id in &object.object_ids {
                        if let Some(path) = paths.get(id)
                            && !path.as_os_str().is_empty()
                            && let Some(observed) = observed.as_deref_mut()
                        {
                            transport.mark_object_observed(observed, Some(folder_id), path);
                        }
                    }
                    if object.object_ids.iter().any(|id| {
                        paths
                            .get(id)
                            .is_some_and(|path| !path.as_os_str().is_empty())
                    }) {
                        merged_groups.push((
                            object.object_ids,
                            object.bundle.recipient_grants.is_empty(),
                            object.bundle.key_epoch,
                        ));
                    }
                }
                Err(VaultError::AuthenticationFailed) => {
                    if let Some(observed) = observed.as_deref_mut() {
                        for id in &object.object_ids {
                            if let Some(path) = paths.get(id)
                                && !path.as_os_str().is_empty()
                            {
                                transport.mark_object_observed(observed, Some(folder_id), path);
                            }
                        }
                    }
                }
                Err(error) if is_invalid_peer_bundle_error(&error) => {
                    total.skipped_invalid = total.skipped_invalid.saturating_add(1);
                    if binding.background {
                        record_sync_warning(inner, SYNC_WARNING_INVALID);
                    }
                    if let Some(observed) = observed.as_deref_mut() {
                        for id in &object.object_ids {
                            if let Some(path) = paths.get(id)
                                && !path.as_os_str().is_empty()
                            {
                                transport.mark_object_invalid(observed, Some(folder_id), path);
                            }
                        }
                    }
                }
                Err(error) => return Err(error),
            }
        }
        if budget_deferred.is_empty() {
            break;
        }
        remaining_frames.retain(|frame| budget_deferred.contains(&frame.id));
        if remaining_frames.len() >= prev_len {
            break;
        }
    }
    let folder_meta_changed = if any_bundle_applied && total.inserted == 0 && total.merged == 0 {
        sync_read(inner, now, binding, |vault| {
            Ok(vault.shared_folder_record(&folder_id)?.revision != initial_folder_rev)
        })?
    } else {
        false
    };
    let mut effective_push_mode = push_mode;
    if total.inserted > 0 || total.merged > 0 || folder_meta_changed {
        inner.bump_vault_generation();
        if !acknowledge_outbound_push {
            sync_write(inner, now, binding, |vault| {
                vault.mark_shared_folder_full_checkpoint_needed(&folder_id)
            })?;
            inner.outbound_dirty.store(true, Ordering::SeqCst);
        } else {
            match &effective_push_mode {
                SharedPushMode::None => {
                    sync_write(inner, now, binding, |vault| {
                        vault.mark_shared_folder_full_checkpoint_needed(&folder_id)
                    })?;
                }
                SharedPushMode::Delta(_) => {
                    effective_push_mode = SharedPushMode::FullCheckpoint;
                }
                SharedPushMode::FullCheckpoint => {}
            }
        }
    }
    if !matches!(effective_push_mode, SharedPushMode::None) {
        let mut can_send_delta = false;
        if let SharedPushMode::Delta(record_ids) = &effective_push_mode
            && !record_ids.is_empty()
        {
            let (has_cp, cp_ignored) = transport.has_shared_checkpoint(
                &channel,
                &discovery,
                &folder_id,
                object_bytes,
                &effective_ignored,
            )?;
            if !cp_ignored.is_empty() {
                sync_write(inner, now, binding, |vault| {
                    vault.record_sync_ignored_shared_object_ids(&channel, &cp_ignored)
                })?;
                effective_ignored.extend(cp_ignored);
            }
            can_send_delta = has_cp;
        }
        let (bundle, receipt, is_checkpoint) = match &effective_push_mode {
            SharedPushMode::Delta(record_ids) if can_send_delta => {
                let (delta_bundle, receipt) = sync_read(inner, now, binding, |vault| {
                    vault.export_shared_folder_delta_with_receipt(&folder_id, record_ids)
                })?;
                (delta_bundle, receipt, false)
            }
            _ => {
                let (full_bundle, receipt) = sync_read(inner, now, binding, |vault| {
                    vault.export_shared_folder_bundle_with_receipt(&folder_id)
                })?;
                (full_bundle, receipt, true)
            }
        };
        let group_id = coyote_vault_core::sync::random_object_id()?;
        let frames = coyote_vault_core::sync::seal_shared_folder_objects(
            &discovery,
            &group_id,
            &bundle,
            is_checkpoint,
        )?;
        ensure_sync_write_allowed(inner, binding)?;
        for frame in &frames {
            ensure_sync_write_allowed(inner, binding)?;
            transport.write_object_for_bytes(&channel, frame, object_bytes)?;
        }
        if is_checkpoint {
            for (ids, was_grantless, merged_epoch) in merged_groups {
                if !bundle.recipient_grants.is_empty()
                    || (was_grantless && merged_epoch <= bundle.key_epoch)
                {
                    ensure_sync_write_allowed(inner, binding)?;
                    let _ = transport.delete_objects_guarded(&channel, &ids, || {
                        ensure_sync_write_allowed(inner, binding)
                    })?;
                }
            }
        }
        let (remaining_frames, post_push_ignored) = transport.shared_frames_filtered(
            &channel,
            &discovery,
            &folder_id,
            object_bytes,
            &effective_ignored,
        )?;
        if !post_push_ignored.is_empty() {
            sync_write(inner, now, binding, |vault| {
                vault.record_sync_ignored_shared_object_ids(&channel, &post_push_ignored)
            })?;
        }
        let remaining_shared = remaining_frames
            .into_iter()
            .map(|frame| frame.id)
            .collect::<BTreeSet<_>>();
        let local_chaff = sync_read(inner, now, binding, |vault| {
            vault.sync_local_chaff_ids(&channel)
        })?;
        ensure_sync_write_allowed(inner, binding)?;
        let maintenance = transport.ensure_pool_quantized_with_hook_guarded(
            &channel,
            &remaining_shared,
            &local_chaff,
            object_bytes,
            |planned| {
                sync_write(inner, now, binding, |vault| {
                    vault.record_sync_pool_maintenance(&channel, planned, &[])
                })
            },
            || ensure_sync_write_allowed(inner, binding),
        )?;
        if !maintenance.created.is_empty() || !maintenance.removed.is_empty() {
            sync_write(inner, now, binding, |vault| {
                vault.record_sync_pool_maintenance(
                    &channel,
                    &maintenance.created,
                    &maintenance.removed,
                )
            })?;
        }
        if acknowledge_outbound_push {
            sync_write(inner, now, binding, |vault| {
                vault.commit_shared_folder_push(&receipt)
            })?;
        }
        if let Some(observed) = observed {
            for frame in frames {
                let path = transport.channel_path(&channel)?.join(format!(
                    "{}.bin",
                    coyote_vault_core::sync::hex_lower(&frame.id)
                ));
                if let Ok(metadata) = fs::symlink_metadata(&path) {
                    observed.insert(
                        (Some(folder_id), path),
                        ObservedPeerState {
                            len: metadata.len(),
                            modified: metadata.modified().ok(),
                            settled: true,
                            rejected_invalid: false,
                        },
                    );
                }
            }
        }
    }
    if session_matches_epoch(inner, binding.profile_id, binding.unlock_epoch) {
        inner
            .last_synced_unix
            .store(current_unix_seconds()?, Ordering::SeqCst);
    }
    Ok(total)
}

/// Flushes any staged Setup Capsule (queued by `RotateMasterPassword`) write-first into
/// `<data_dir>/<channel>/`: writes the new random `.bin` capsule plus `2` fresh decoys, commits
/// the rotation in SQLite, unlinks the superseded capsule `.bin` plus `2` old decoys, and enforces
/// `Quantum: 8` (`>= 3` decoys).
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state (caller must hold `sync_lock`).
/// * `now` - Monotonic timestamp for session access.
/// * `binding` - [`SyncSessionBinding`] verifying profile and unlock epoch across capsule writes.
///
/// # Returns
/// `Ok(true)` when a pending Setup Capsule was flushed and committed, `Ok(false)` when none was
/// pending, or a `VaultError` on epoch mismatch, I/O, or SQLite error.
fn flush_sync_capsule(
    inner: &Arc<ServerInner>,
    now: Instant,
    binding: SyncSessionBinding,
) -> Result<bool, VaultError> {
    let profile = {
        let mut session = lock_session(inner)?;
        if !session.matches_unlocked_epoch(now, binding.profile_id, binding.unlock_epoch) {
            return Err(VaultError::AuthenticationFailed);
        }
        session.active_profile(now)?
    };
    let pending = sync_read(inner, now, binding, Vault::pending_sync_capsule)?;
    let Some(capsule) = pending else {
        return Ok(false);
    };
    let data_dir = validate_data_dir_isolation(
        &profile.data_dir,
        &inner.state_dir,
        &inner.runtime_dir,
        false,
    )?;
    let (channel_hex, object_bytes, old_capsule_id, structured, local_chaff) =
        sync_read(inner, now, binding, |vault| {
            let state = vault.sync_state()?;
            let channel_hex = state.channel.blind_channel_id_hex()?;
            let local_chaff = state
                .local_chaff_ids
                .get(&channel_hex)
                .cloned()
                .unwrap_or_default();
            Ok((
                channel_hex,
                state.channel.object_bytes,
                state.capsule_object_id,
                vault.sync_structured_object_ids()?,
                local_chaff,
            ))
        })?;
    let previous = capsule.previous_object_id.or(Some(old_capsule_id));
    let transport = BlindSyncPool::new(data_dir)?;
    ensure_sync_write_allowed(inner, binding)?;
    let maintenance = transport
        .rotate_capsule_write_first_with_commit_hook_guarded(
            &channel_hex,
            previous,
            &capsule,
            &structured,
            &local_chaff,
            object_bytes,
            |planned| {
                sync_write(inner, now, binding, |vault| {
                    vault.record_sync_pool_maintenance(&channel_hex, planned, &[])
                })
            },
            || {
                sync_write(inner, now, binding, |vault| {
                    vault.commit_rotated_sync_capsule(&capsule, previous)
                })
            },
            || ensure_sync_write_allowed(inner, binding),
        )
        .map_err(|error| sync_io_stage(error, "rotate sync capsule"))?;
    sync_write(inner, now, binding, |vault| {
        vault.record_sync_pool_maintenance(&channel_hex, &[], &maintenance.removed)
    })?;
    if session_matches_epoch(inner, binding.profile_id, binding.unlock_epoch) {
        inner
            .last_synced_unix
            .store(current_unix_seconds()?, Ordering::SeqCst);
    }
    Ok(true)
}

/// Unlinks any retired `0x07` Emergency Capsule `.bin` files queued in
/// `CloudSyncState.retired_emergency_capsule_ids` once `pending_emergency_capsule` is `None`,
/// acknowledging removal in SQLite under `binding`.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state (caller must hold the profile's sync lock).
/// * `now` - Monotonic timestamp for epoch-bound session access.
/// * `binding` - [`SyncSessionBinding`] pinning reads, unlinks, and acknowledgments to one unlock epoch.
/// * `transport` - `BlindSyncPool` bound to the active profile's Vault Data Folder.
/// * `channel_hex` - 64-character lowercase hex personal blind channel directory name.
///
/// # Returns
/// `Ok(true)` when one or more retired `0x07` IDs were drained and acknowledged, `Ok(false)` when
/// none were ready to drain, or `Err(VaultError)` on epoch mismatch, I/O, or SQLite error.
fn purge_retired_emergency_capsules_daemon(
    inner: &Arc<ServerInner>,
    now: Instant,
    binding: SyncSessionBinding,
    transport: &BlindSyncPool,
    channel_hex: &str,
) -> Result<bool, VaultError> {
    let (has_pending, retired) = sync_read(inner, now, binding, |vault| {
        Ok((
            vault.pending_emergency_capsule()?.is_some(),
            vault.retired_emergency_capsule_ids()?,
        ))
    })?;
    if has_pending || retired.is_empty() {
        return Ok(false);
    }
    ensure_sync_write_allowed(inner, binding)?;
    transport
        .delete_objects_guarded(channel_hex, &retired, || {
            ensure_sync_write_allowed(inner, binding)
        })
        .map_err(|error| sync_io_stage(error, "purge retired emergency capsules"))?;
    sync_write(inner, now, binding, |vault| {
        vault.acknowledge_retired_emergency_capsules(channel_hex, &retired)
    })?;
    Ok(true)
}

/// Flushes any staged `0x07` `PendingEmergencyCapsule` and unlinks any queued
/// `retired_emergency_capsule_ids` from `<data_dir>/<channel>/` using crash-safe write-first
/// publication and `Quantum: 8` quantization.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state (caller must hold the profile's sync lock).
/// * `now` - Monotonic timestamp for epoch-bound session access.
/// * `binding` - [`SyncSessionBinding`] pinning every read, write, and `.bin` mutation to one unlock epoch.
///
/// # Returns
/// `Ok(true)` when a pending `0x07` Emergency Capsule or retired `0x07` purge was executed and
/// committed, `Ok(false)` when none was pending, or a `VaultError` on epoch mismatch, I/O, or SQLite error.
fn flush_pending_emergency_capsule(
    inner: &Arc<ServerInner>,
    now: Instant,
    binding: SyncSessionBinding,
) -> Result<bool, VaultError> {
    let profile = {
        let mut session = lock_session(inner)?;
        if !session.matches_unlocked_epoch(now, binding.profile_id, binding.unlock_epoch) {
            return Err(VaultError::AuthenticationFailed);
        }
        session.active_profile(now)?
    };
    let (pending, has_retired) = sync_read(inner, now, binding, |vault| {
        Ok((
            vault.pending_emergency_capsule()?,
            !vault.retired_emergency_capsule_ids()?.is_empty(),
        ))
    })?;
    if pending.is_none() && !has_retired {
        return Ok(false);
    }
    let data_dir = validate_data_dir_isolation(
        &profile.data_dir,
        &inner.state_dir,
        &inner.runtime_dir,
        false,
    )?;
    let (channel_hex, object_bytes, structured, local_chaff) =
        sync_read(inner, now, binding, |vault| {
            let state = vault.sync_state()?;
            let channel_hex = state.channel.blind_channel_id_hex()?;
            let local_chaff = state
                .local_chaff_ids
                .get(&channel_hex)
                .cloned()
                .unwrap_or_default();
            Ok((
                channel_hex,
                state.channel.object_bytes,
                vault.sync_structured_object_ids()?,
                local_chaff,
            ))
        })?;
    let transport = BlindSyncPool::new(data_dir)?;
    if let Some(pending) = pending {
        ensure_sync_write_allowed(inner, binding)?;
        let maintenance = transport
            .rotate_emergency_capsule_write_first_guarded(
                &channel_hex,
                &pending,
                &structured,
                &local_chaff,
                object_bytes,
                |planned| {
                    sync_write(inner, now, binding, |vault| {
                        vault.record_sync_pool_maintenance(&channel_hex, planned, &[])
                    })
                },
                || {
                    sync_write(inner, now, binding, |vault| {
                        vault
                            .commit_pending_emergency_capsule(&pending.object_id)
                            .map(|_| ())
                    })
                },
                || ensure_sync_write_allowed(inner, binding),
            )
            .map_err(|error| sync_io_stage(error, "publish emergency capsule"))?;
        sync_write(inner, now, binding, |vault| {
            vault.record_sync_pool_maintenance(&channel_hex, &[], &maintenance.removed)
        })?;
    }
    let purged_retired =
        purge_retired_emergency_capsules_daemon(inner, now, binding, &transport, &channel_hex)?;
    if purged_retired {
        let (post_structured, post_chaff) = sync_read(inner, now, binding, |vault| {
            Ok((
                vault.sync_structured_object_ids()?,
                vault.sync_local_chaff_ids(&channel_hex)?,
            ))
        })?;
        ensure_sync_write_allowed(inner, binding)?;
        let maintenance = transport
            .ensure_pool_quantized_with_hook_guarded(
                &channel_hex,
                &post_structured,
                &post_chaff,
                object_bytes,
                |planned| {
                    sync_write(inner, now, binding, |vault| {
                        vault.record_sync_pool_maintenance(&channel_hex, planned, &[])
                    })
                },
                || ensure_sync_write_allowed(inner, binding),
            )
            .map_err(|error| sync_io_stage(error, "quantize personal sync pool"))?;
        if !maintenance.created.is_empty() || !maintenance.removed.is_empty() {
            sync_write(inner, now, binding, |vault| {
                vault.record_sync_pool_maintenance(
                    &channel_hex,
                    &maintenance.created,
                    &maintenance.removed,
                )
            })?;
        }
    }
    if session_matches_epoch(inner, binding.profile_id, binding.unlock_epoch) {
        inner
            .last_synced_unix
            .store(current_unix_seconds()?, Ordering::SeqCst);
    }
    Ok(true)
}

/// Adds all counters from `report` into `total` using saturating arithmetic across multi-step
/// personal blind-pool merge and pending-file retry passes.
///
/// # Arguments
/// * `total` - Mutable cumulative `CloudSyncMergeReport` accumulator.
/// * `report` - Incremental `CloudSyncMergeReport` to fold into `total`.
///
/// # Returns
/// `()` after saturating addition of all merge counters.
fn accumulate_binary_report(total: &mut CloudSyncMergeReport, report: CloudSyncMergeReport) {
    total.inserted = total.inserted.saturating_add(report.inserted);
    total.merged = total.merged.saturating_add(report.merged);
    total.unchanged = total.unchanged.saturating_add(report.unchanged);
    total.imported_files = total.imported_files.saturating_add(report.imported_files);
    total.pending_files = total.pending_files.saturating_add(report.pending_files);
    total.applied_frames = total.applied_frames.saturating_add(report.applied_frames);
}

/// Projects a core `CloudSyncMergeReport` into an IPC `SyncReportView` with `skipped_invalid`
/// initialized to `0`.
///
/// # Arguments
/// * `report` - Core `CloudSyncMergeReport` produced by personal sync frame merging.
///
/// # Returns
/// A `SyncReportView` carrying `inserted`, `merged`, and `unchanged` totals.
fn binary_report_view(report: &CloudSyncMergeReport) -> SyncReportView {
    SyncReportView {
        inserted: report.inserted,
        merged: report.merged,
        unchanged: report.unchanged,
        skipped_invalid: 0,
    }
}

/// Synchronizes the personal blind pool in `sync_dir`: flushes any pending Setup Capsule, merges
/// isolated peer frames and CAS file blobs, retries pending file assemblies, exports up to `256`
/// local delta batches when dirty or foreground, re-quantizes `512 KiB` decoy chaff, and updates
/// `vault_generation` and outbound debounce state.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state (caller must hold `sync_lock`).
/// * `sync_dir` - Validated filesystem path to the active profile's Vault Data Folder.
/// * `binding` - [`SyncSessionBinding`] pinning every read, write, and disk publication to one unlock epoch.
/// * `observed` - Optional mutable `ObservedPeers` tracker for background file-settle and corrupt-entry caching.
///
/// # Returns
/// `Ok(SyncReportView)` summarizing inserted, merged, unchanged, and skipped-invalid peer objects,
/// or a `VaultError` on epoch mismatch, storage error, or filesystem failure.
fn sync_pool(
    inner: &Arc<ServerInner>,
    sync_dir: &Path,
    binding: SyncSessionBinding,
    mut observed: Option<&mut ObservedPeers>,
) -> Result<SyncReportView, VaultError> {
    let now = Instant::now();
    let background = binding.background;
    flush_sync_capsule(inner, now, binding)?;
    flush_pending_emergency_capsule(inner, now, binding)?;
    let transport = BlindSyncPool::new(sync_dir.to_path_buf())?;
    let generation_at_start = inner.vault_generation.load(Ordering::SeqCst);
    let cache_vault_path = lock_session(inner)?
        .current_vault_path_bound(binding.profile_id, binding.unlock_epoch)
        .ok_or(VaultError::AuthenticationFailed)?;
    let (channel_id, applied, ignored, channel) = sync_read(inner, now, binding, |vault| {
        let state = vault.sync_state()?;
        Ok((
            state.channel.blind_channel_id_hex()?,
            state.applied_op_ids.clone(),
            state.ignored_object_ids.clone(),
            state.channel.clone(),
        ))
    })?;
    let pending = sync_read(inner, now, binding, Vault::sync_pending_blob_ids)?;
    let blob_frames = transport.read_blobs(&channel_id, &pending)?;
    let mut skipped_invalid = 0usize;
    let (incoming, newly_ignored) = if let Some(observed) = observed.as_deref_mut() {
        let scan = transport
            .stable_personal_frames(&channel, &applied, &ignored, observed)
            .map_err(|error| sync_io_stage(error, "scan stable personal objects"))?;
        skipped_invalid = scan.skipped_invalid;
        if scan.skipped_invalid > 0 && background {
            record_sync_warning(inner, SYNC_WARNING_INVALID);
        }
        if scan.transient_failures > 0 && background {
            record_sync_warning(inner, SYNC_WARNING_TRANSIENT);
        }
        (scan.frames, scan.newly_ignored)
    } else {
        let (frames, newly_ignored) = transport
            .personal_frames(&channel, &applied, &ignored)
            .map_err(|error| sync_io_stage(error, "scan personal objects"))?;
        (
            frames
                .into_iter()
                .map(|frame| (frame, PathBuf::new()))
                .collect(),
            newly_ignored,
        )
    };
    if !newly_ignored.is_empty() {
        sync_write(inner, now, binding, |vault| {
            vault.record_sync_ignored_object_ids(&newly_ignored)
        })?;
    }
    let incoming_paths = incoming
        .iter()
        .map(|(frame, path)| (frame.id, path.clone()))
        .collect::<BTreeMap<_, _>>();
    let valid = incoming
        .into_iter()
        .map(|(frame, _)| frame)
        .collect::<Vec<_>>();
    let in_flight_peer_shard_ids = valid.iter().map(|frame| frame.id).collect::<Vec<_>>();
    let isolated = sync_write(inner, now, binding, |vault| {
        vault.merge_sync_frames_isolated(&valid, &blob_frames)
    })?;
    if !isolated.rejected_object_ids.is_empty() {
        skipped_invalid = skipped_invalid.saturating_add(isolated.rejected_object_ids.len());
        if background {
            record_sync_warning(inner, SYNC_WARNING_INVALID);
        }
        if let Some(observed) = observed {
            for id in &isolated.rejected_object_ids {
                if let Some(path) = incoming_paths.get(id)
                    && !path.as_os_str().is_empty()
                {
                    transport.mark_object_invalid(observed, None, path);
                }
            }
        }
    }
    let mut total = isolated.report;
    let pending = sync_read(inner, now, binding, Vault::sync_pending_blob_ids)?;
    let blob_frames = transport.read_blobs(&channel_id, &pending)?;
    let has_empty_pending = sync_read(inner, now, binding, |vault| {
        Ok(vault
            .sync_state()?
            .pending_file_manifests
            .values()
            .any(|manifest| manifest.total_size == 0))
    })?;
    if !blob_frames.is_empty() || has_empty_pending {
        let (retried, saw_invalid_cas) = sync_write(inner, now, binding, |vault| {
            vault.retry_pending_files_isolated(&blob_frames)
        })?;
        if saw_invalid_cas {
            skipped_invalid = skipped_invalid.saturating_add(1);
            if background {
                record_sync_warning(inner, SYNC_WARNING_INVALID);
            }
        }
        let remaining_pending = retried.pending_files;
        accumulate_binary_report(&mut total, retried);
        total.pending_files = remaining_pending;
    }
    if total.inserted > 0 || total.merged > 0 || total.imported_files > 0 {
        inner.bump_vault_generation();
    }
    let should_export_outbound = !background
        || inner.outbound_dirty.load(Ordering::SeqCst)
        || sync_read(inner, now, binding, Vault::has_pending_outbound_sync)?;
    if should_export_outbound {
        let mut batches = 0usize;
        while batches < 256 && !inner.shutdown.load(Ordering::SeqCst) {
            let Some(prepared) = sync_write(inner, now, binding, Vault::prepare_sync_delta_batch)?
            else {
                break;
            };
            let export = prepared.seal()?;
            coyote_vault_core::failpoints::check(
                &cache_vault_path,
                coyote_vault_core::failpoints::CoreFailpoint::BeforeSyncPoolWrite,
            )?;
            ensure_sync_write_allowed(inner, binding)?;
            batches = batches.saturating_add(1);
            for blob in &export.blobs {
                ensure_sync_write_allowed(inner, binding)?;
                transport.write_cas_object_for_bytes(
                    &channel_id,
                    &blob.frame,
                    channel.object_bytes,
                    |existing| open_cas_blob(&channel, &existing.id, existing).is_ok(),
                )?;
            }
            for frame in &export.frames {
                ensure_sync_write_allowed(inner, binding)?;
                transport.write_object_for_bytes(&channel_id, frame, channel.object_bytes)?;
            }
            sync_write(inner, now, binding, |vault| {
                vault.commit_sync_delta(&export.token)
            })?;
        }
    }
    let _ = purge_retired_emergency_capsules_daemon(inner, now, binding, &transport, &channel_id)?;
    let (mut structured, local_chaff) = sync_read(inner, now, binding, |vault| {
        Ok((
            vault.sync_structured_object_ids()?,
            vault.sync_local_chaff_ids(&channel_id)?,
        ))
    })?;
    structured.extend(in_flight_peer_shard_ids);
    ensure_sync_write_allowed(inner, binding)?;
    let maintenance = transport
        .ensure_pool_quantized_with_hook_guarded(
            &channel_id,
            &structured,
            &local_chaff,
            channel.object_bytes,
            |planned| {
                sync_write(inner, now, binding, |vault| {
                    vault.record_sync_pool_maintenance(&channel_id, planned, &[])
                })
            },
            || ensure_sync_write_allowed(inner, binding),
        )
        .map_err(|error| sync_io_stage(error, "quantize personal sync pool"))?;
    if !maintenance.created.is_empty() || !maintenance.removed.is_empty() {
        sync_write(inner, now, binding, |vault| {
            vault.record_sync_pool_maintenance(
                &channel_id,
                &maintenance.created,
                &maintenance.removed,
            )
        })?;
    }
    if session_matches_epoch(inner, binding.profile_id, binding.unlock_epoch) {
        if background {
            if inner.vault_generation.load(Ordering::SeqCst) == generation_at_start {
                inner.outbound_dirty.store(false, Ordering::SeqCst);
                inner.first_dirty_mutation_ms.store(0, Ordering::SeqCst);
            } else {
                inner.first_dirty_mutation_ms.store(
                    inner.last_local_mutation_ms.load(Ordering::SeqCst),
                    Ordering::SeqCst,
                );
            }
        } else if inner.vault_generation.load(Ordering::SeqCst) == generation_at_start {
            inner.outbound_dirty.store(false, Ordering::SeqCst);
            inner.first_dirty_mutation_ms.store(0, Ordering::SeqCst);
        }
        inner
            .last_synced_unix
            .store(current_unix_seconds()?, Ordering::SeqCst);
    }
    let mut view = binary_report_view(&total);
    view.skipped_invalid = skipped_invalid;
    Ok(view)
}

/// Annotates a `VaultError::Io` with a static non-secret pipeline `stage` description while
/// preserving its `std::io::ErrorKind` and leaving non-I/O `VaultError` variants unchanged.
///
/// # Arguments
/// * `error` - `VaultError` raised during a blind-pool sync or compaction step.
/// * `stage` - Static diagnostic stage label (such as `"rotate sync capsule"`).
///
/// # Returns
/// The stage-labeled `VaultError::Io` or the original non-I/O `VaultError`.
fn sync_io_stage(error: VaultError, stage: &'static str) -> VaultError {
    match error {
        VaultError::Io(error) => VaultError::Io(std::io::Error::new(error.kind(), stage)),
        error => error,
    }
}

/// Executes the 4-step write-first compaction protocol over `<data_dir>/<blind_channel_id>/`:
/// records superseded applied shards, writes all new CAS blobs, checkpoint shards, rotated
/// `512 KiB` Setup Capsule (`capsule_seq + 1`), and `2` fresh decoys **before** unlinking anything,
/// commits in SQLite, deletes superseded shards/old capsule/`2` locally minted decoys/aged
/// orphaned CAS blobs, and re-quantizes the pool to a multiple of `8` (`>= 3` decoys).
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state (caller must hold `sync_lock`).
/// * `transport` - `BlindSyncPool` bound to the active Vault Data Folder.
/// * `binding` - [`SyncSessionBinding`] pinning every read, write, and disk publication to one unlock epoch.
/// * `prepared_capsule` - Optional pre-built `PendingSyncCapsule`; prepared on demand when `None`.
///
/// # Returns
/// `Ok((compacted_groups, reclaimed_blobs))` reporting unlinked shard and GC'd CAS blob counts, or
/// a `VaultError` if checkpoint export, atomic writes, epoch verification, or SQLite commits fail.
fn compact_pool(
    inner: &Arc<ServerInner>,
    transport: &BlindSyncPool,
    binding: SyncSessionBinding,
    prepared_capsule: Option<coyote_vault_core::sync::PendingSyncCapsule>,
) -> Result<(usize, usize), VaultError> {
    let now = Instant::now();
    flush_pending_emergency_capsule(inner, now, binding)?;
    let (
        channel_hex,
        channel_secrets,
        old_capsule_id,
        emergency_capsule_ids,
        applied,
        existing_structured,
        local_chaff,
    ) = sync_read(inner, now, binding, |vault| {
        let state = vault.sync_state()?;
        let channel_hex = state.channel.blind_channel_id_hex()?;
        let local_chaff = state
            .local_chaff_ids
            .get(&channel_hex)
            .cloned()
            .unwrap_or_default();
        let mut emg_ids = BTreeSet::new();
        if let Some(ref emg) = state.emergency_recovery {
            if emg.capsule_object_id != [0u8; 16] {
                emg_ids.insert(emg.capsule_object_id);
            }
            if let Some(ref pending) = emg.pending_emergency_capsule {
                emg_ids.insert(pending.object_id);
            }
        }
        Ok((
            channel_hex,
            state.channel.clone(),
            state.capsule_object_id,
            emg_ids,
            state.applied_op_ids.clone(),
            vault.sync_structured_object_ids()?,
            local_chaff,
        ))
    })?;
    let object_bytes = channel_secrets.object_bytes;
    let on_disk_before = transport
        .object_ids(&channel_hex)
        .map_err(|error| sync_io_stage(error, "enumerate compaction objects"))?;
    let superseded_shards = on_disk_before
        .iter()
        .copied()
        .filter(|id| {
            *id != old_capsule_id && !emergency_capsule_ids.contains(id) && applied.contains(id)
        })
        .collect::<Vec<_>>();
    let superseded_set: BTreeSet<[u8; 16]> = superseded_shards.iter().copied().collect();
    let mut superseded_for_payload = superseded_shards.clone();
    for id in &applied {
        if superseded_for_payload.len() >= MAX_APPLIED_OP_IDS {
            break;
        }
        if *id != old_capsule_id
            && !emergency_capsule_ids.contains(id)
            && !superseded_set.contains(id)
        {
            superseded_for_payload.push(*id);
        }
    }

    let generation_at_start = inner.vault_generation.load(Ordering::SeqCst);
    let (export, referenced_blobs) = sync_write(inner, now, binding, |vault| {
        vault.export_sync_checkpoint_skipping_blobs(&superseded_for_payload, &on_disk_before)
    })?;
    let capsule = match prepared_capsule {
        Some(capsule) => capsule,
        None => match sync_read(inner, now, binding, Vault::pending_sync_capsule)? {
            Some(pending) => pending,
            None => sync_read(inner, now, binding, Vault::prepare_sync_capsule_compaction)?,
        },
    };

    // Only chaff this device provably minted may be churned; any other unrecognized object could
    // be a peer's freshly-arrived shard and must survive compaction.
    let old_chaff_victims = on_disk_before
        .intersection(&local_chaff)
        .filter(|id| {
            !existing_structured.contains(*id)
                && !referenced_blobs.contains(*id)
                && **id != old_capsule_id
        })
        .take(SYNC_CHURN_CHAFF_COUNT)
        .copied()
        .collect::<Vec<_>>();

    // Step 2: Write ALL new files (missing CAS slices, Checkpoint shards, renamed Setup Capsule,
    // and 2 fresh decoy chaff objects) BEFORE unlinking anything.
    ensure_sync_write_allowed(inner, binding)?;
    for blob in &export.blobs {
        ensure_sync_write_allowed(inner, binding)?;
        transport.write_cas_object_for_bytes(
            &channel_hex,
            &blob.frame,
            object_bytes,
            |existing| open_cas_blob(&channel_secrets, &existing.id, existing).is_ok(),
        )?;
    }
    for frame in &export.frames {
        ensure_sync_write_allowed(inner, binding)?;
        transport.write_object_for_bytes(&channel_hex, frame, object_bytes)?;
    }
    let capsule_frame = CloudSyncFrame {
        id: capsule.object_id,
        bytes: capsule.bytes.clone(),
    };
    ensure_sync_write_allowed(inner, binding)?;
    transport.write_object_for_bytes(&channel_hex, &capsule_frame, object_bytes)?;
    let mut planned_churn = Vec::with_capacity(SYNC_CHURN_CHAFF_COUNT);
    for _ in 0..SYNC_CHURN_CHAFF_COUNT {
        planned_churn.push(new_chaff_object_with_bytes(object_bytes)?);
    }
    let planned_churn_ids = planned_churn.iter().map(|c| c.id).collect::<Vec<_>>();
    sync_write(inner, now, binding, |vault| {
        vault.record_sync_pool_maintenance(&channel_hex, &planned_churn_ids, &[])
    })?;
    let mut maintenance = PoolMaintenance::default();
    for chaff in planned_churn {
        ensure_sync_write_allowed(inner, binding)?;
        if transport.write_object_for_bytes(&channel_hex, &chaff, object_bytes)? {
            maintenance.created.push(chaff.id);
        }
    }

    sync_write(inner, now, binding, |vault| {
        vault.commit_sync_checkpoint(&export)?;
        vault.commit_pending_sync_capsule(&capsule)
    })?;

    // Step 3: Delete superseded shards, previous Setup Capsule .bin, 2 old decoys, and orphaned CAS blobs.
    ensure_sync_write_allowed(inner, binding)?;
    let compacted_groups =
        transport.delete_objects_guarded(&channel_hex, &superseded_shards, || {
            ensure_sync_write_allowed(inner, binding)
        })?;
    if let Some(prev_capsule) = capsule.previous_object_id.or(Some(old_capsule_id))
        && prev_capsule != capsule.object_id
    {
        transport.delete_objects_guarded(&channel_hex, &[prev_capsule], || {
            ensure_sync_write_allowed(inner, binding)
        })?;
    }
    if !old_chaff_victims.is_empty() {
        transport.delete_objects_guarded(&channel_hex, &old_chaff_victims, || {
            ensure_sync_write_allowed(inner, binding)
        })?;
        maintenance
            .removed
            .extend(old_chaff_victims.iter().copied());
    }

    let mut protected_ids = BTreeSet::new();
    protected_ids.insert(capsule.object_id);
    protected_ids.extend(emergency_capsule_ids.iter().copied());
    protected_ids.extend(export.token.object_ids.iter().copied());
    protected_ids.extend(referenced_blobs.iter().copied());

    let old_chaff_victim_set: BTreeSet<[u8; 16]> = old_chaff_victims.iter().copied().collect();
    let mut orphaned_cas_ids = BTreeSet::new();
    for id in &on_disk_before {
        if protected_ids.contains(id)
            || superseded_set.contains(id)
            || old_chaff_victim_set.contains(id)
            || *id == old_capsule_id
        {
            continue;
        }
        ensure_sync_write_allowed(inner, binding)?;
        let obj_path = transport
            .channel_path(&channel_hex)?
            .join(format!("{}.bin", coyote_vault_core::sync::hex_lower(id)));
        let age_ready = fs::symlink_metadata(&obj_path)
            .ok()
            .and_then(|meta| meta.modified().ok())
            .and_then(|mtime| mtime.elapsed().ok())
            .is_some_and(|age| age >= inner.sync_blob_gc_grace);
        if age_ready
            && let Ok(frame) =
                crate::sync_transport::read_sync_object_for_bytes(&obj_path, *id, object_bytes)
            && open_cas_blob(&channel_secrets, id, &frame).is_ok()
        {
            orphaned_cas_ids.insert(*id);
        }
    }
    let reclaimed_blobs = transport.garbage_collect_blobs_guarded(
        &channel_hex,
        &orphaned_cas_ids,
        &protected_ids,
        inner.sync_blob_gc_grace,
        || ensure_sync_write_allowed(inner, binding),
    )?;

    // Step 4: Re-quantize directory to exact multiple of 8 (>= 3 decoys), trimming only own chaff.
    let mut own_chaff = local_chaff;
    own_chaff.extend(maintenance.created.iter().copied());
    for id in &maintenance.removed {
        own_chaff.remove(id);
    }
    ensure_sync_write_allowed(inner, binding)?;
    let requantized = transport
        .ensure_pool_quantized_with_hook_guarded(
            &channel_hex,
            &protected_ids,
            &own_chaff,
            object_bytes,
            |planned| {
                sync_write(inner, now, binding, |vault| {
                    vault.record_sync_pool_maintenance(&channel_hex, planned, &[])
                })
            },
            || ensure_sync_write_allowed(inner, binding),
        )
        .map_err(|error| sync_io_stage(error, "quantize compacted pool"))?;
    maintenance.absorb(requantized);
    sync_write(inner, now, binding, |vault| {
        vault.record_sync_pool_maintenance(&channel_hex, &maintenance.created, &maintenance.removed)
    })?;

    if session_matches_epoch(inner, binding.profile_id, binding.unlock_epoch) {
        if inner.vault_generation.load(Ordering::SeqCst) == generation_at_start {
            inner.outbound_dirty.store(false, Ordering::SeqCst);
            inner.first_dirty_mutation_ms.store(0, Ordering::SeqCst);
        }
        inner
            .last_synced_unix
            .store(current_unix_seconds()?, Ordering::SeqCst);
    }
    Ok((compacted_groups, reclaimed_blobs))
}

/// Handles foreground `DaemonRequest::CompactDataDirectory`: acquires `sync_lock`, validates
/// `data_dir` isolation, pulls and merges pending peer shards via `sync_pool`, executes write-first
/// `compact_pool` with Setup Capsule rotation, and refreshes `auto_compact_threshold`.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `now` - Monotonic timestamp for active-profile lookup.
///
/// # Returns
/// `Ok(DaemonResponse::DataDirectoryCompacted)` with `compacted_groups` and `reclaimed_blobs`, or
/// a `VaultError` if the session is locked or sync/compaction fails.
fn compact_data_directory(
    inner: &Arc<ServerInner>,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    let (target_profile, _) = lock_session(inner)?.unlocked_profile_with_epoch(now)?;
    let _sync_guard = lock_sync_for_profile(inner, target_profile.profile_id)?;
    let post_now = Instant::now().max(now);
    let (profile, unlock_epoch) = lock_session(inner)?.unlocked_profile_with_epoch(post_now)?;
    if profile.profile_id != target_profile.profile_id {
        return Err(VaultError::AuthenticationFailed);
    }
    let binding = SyncSessionBinding {
        profile_id: profile.profile_id,
        unlock_epoch,
        background: false,
    };
    let root = validate_data_dir_isolation(
        &profile.data_dir,
        &inner.state_dir,
        &inner.runtime_dir,
        false,
    )?;
    // Step 1: Pull & merge any complete peer shards in <data_dir>/<blind_channel_id>/ first.
    let _ = sync_pool(inner, &root, binding, None)?;
    let transport = BlindSyncPool::new(root)?;
    let capsule = sync_read(inner, now, binding, Vault::prepare_sync_capsule_compaction)?;
    let (compacted_groups, reclaimed_blobs) =
        compact_pool(inner, &transport, binding, Some(capsule)).map_err(|error| match error {
            VaultError::Io(error) => VaultError::Io(std::io::Error::new(
                error.kind(),
                "compact pool operation failed",
            )),
            error => error,
        })?;
    if let Ok(next_threshold) = random_auto_compact_threshold() {
        inner
            .auto_compact_threshold
            .store(next_threshold, Ordering::SeqCst);
    }
    Ok(DaemonResponse::DataDirectoryCompacted {
        compacted_groups,
        reclaimed_blobs,
    })
}

/// Runs one non-blocking tick of the background `coyoted-autosync` pipeline: skips when paused,
/// contended on `sync_lock`, debouncing, or locked; retries acknowledged recovery-channel purges;
/// syncs the personal pool; flushes deferred SQLite WAL checkpoints when clean; auto-compacts
/// above `auto_compact_threshold`; and synchronizes all shared folders (re-queuing dirty flags on error).
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `observed` - Mutable `ObservedPeers` cache persisted across background watcher ticks.
/// * `last_binding` - Mutable slot tracking the `(profile_id, unlock_epoch)` observed on the prior tick so profile/epoch switches clear `observed` cleanly.
///
/// # Returns
/// `(Option<SyncSessionBinding>, Result<(), VaultError>)` pairing the bound session identity (if unlocked) with the sync outcome.
fn run_auto_sync(
    inner: &Arc<ServerInner>,
    observed: &mut ObservedPeers,
    last_binding: &mut Option<(Uuid, u64)>,
) -> (Option<SyncSessionBinding>, Result<(), VaultError>) {
    if inner.is_watcher_paused() {
        return (None, Ok(()));
    }
    let now = Instant::now();
    let (shutdown_now, unlocked, pending_forced) = {
        let mut session = inner
            .session
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let shutdown_now = inner.shutdown.load(Ordering::SeqCst);
        let unlocked = if shutdown_now {
            None
        } else {
            session.unlocked_profile_with_epoch_background(now)
        };
        let pending = session.take_pending_forced_password_profiles();
        (shutdown_now, unlocked, pending)
    };
    if !pending_forced.is_empty() {
        persist_forced_password_profiles(inner, &pending_forced);
    }
    if shutdown_now {
        return (None, Err(VaultError::AuthenticationFailed));
    }
    let Some((profile, unlock_epoch)) = unlocked else {
        *last_binding = None;
        observed.clear();
        return (None, Ok(()));
    };
    if inner.outbound_dirty.load(Ordering::SeqCst) && outbound_debounce_remaining_ms(inner) > 0 {
        return (None, Ok(()));
    }
    let Some(_sync_guard) = try_lock_sync_for_profile(inner, profile.profile_id) else {
        return (None, Ok(()));
    };
    if !session_matches_epoch(inner, profile.profile_id, unlock_epoch) {
        *last_binding = None;
        observed.clear();
        return (None, Ok(()));
    }
    if *last_binding != Some((profile.profile_id, unlock_epoch)) {
        observed.clear();
        *last_binding = Some((profile.profile_id, unlock_epoch));
    }
    if let Ok(mut warning) = inner.sync_warning.lock() {
        *warning = None;
    }
    let binding = SyncSessionBinding {
        profile_id: profile.profile_id,
        unlock_epoch,
        background: true,
    };
    let outcome = (|| -> Result<(), VaultError> {
        let (external_before, _) = lock_session(inner)?.poll_external_sqlite_mutation_background(
            Instant::now(),
            binding.profile_id,
            binding.unlock_epoch,
        )?;
        if external_before {
            inner.bump_vault_generation();
        }
        let data_dir = validate_data_dir_isolation(
            &profile.data_dir,
            &inner.state_dir,
            &inner.runtime_dir,
            false,
        )?;
        retry_acknowledged_recovery_purge(inner, &data_dir, binding);
        let _report = sync_pool(inner, &data_dir, binding, Some(observed))?;
        if let Ok(mut session) = lock_session(inner)
            && let Ok((external_after, _)) = session.poll_external_sqlite_mutation_background(
                Instant::now(),
                binding.profile_id,
                binding.unlock_epoch,
            )
            && external_after
        {
            inner.bump_vault_generation();
        }
        if !inner.outbound_dirty.load(Ordering::SeqCst) {
            let _ = sync_read(inner, Instant::now(), binding, |vault| {
                vault.flush_deferred_wal_checkpoint();
                Ok(())
            });
        }

        let applied_deltas = sync_read(
            inner,
            Instant::now(),
            binding,
            Vault::sync_applied_delta_count,
        )?;
        let quiet_ms =
            current_millis().saturating_sub(inner.last_local_mutation_ms.load(Ordering::SeqCst));
        if applied_deltas >= inner.auto_compact_threshold.load(Ordering::SeqCst)
            && (quiet_ms >= AUTO_COMPACT_IDLE_QUIET_MS
                || applied_deltas >= AUTO_COMPACT_HARD_CEILING_DELTAS)
        {
            let transport = BlindSyncPool::new(data_dir.clone())?;
            let capsule = sync_read(
                inner,
                Instant::now(),
                binding,
                Vault::prepare_sync_capsule_compaction,
            )?;
            let _ = compact_pool(inner, &transport, binding, Some(capsule))?;
            if let Ok(next_threshold) = random_auto_compact_threshold() {
                inner
                    .auto_compact_threshold
                    .store(next_threshold, Ordering::SeqCst);
            }
        }

        let has_shared_folders =
            sync_read(inner, Instant::now(), binding, Vault::has_shared_folders)?;
        if !has_shared_folders {
            return Ok(());
        }
        let (folders, pending_pushes) = sync_read(inner, Instant::now(), binding, |vault| {
            Ok((
                vault.list_shared_folders()?,
                vault.pending_shared_folder_pushes()?,
            ))
        })?;
        let mut pending_by_folder: BTreeMap<
            Uuid,
            coyote_vault_core::sync::PendingSharedFolderPush,
        > = pending_pushes
            .into_iter()
            .map(|entry| (entry.folder_id, entry))
            .collect();
        for folder in folders {
            let push_mode = match pending_by_folder.remove(&folder.folder_id) {
                None => SharedPushMode::None,
                Some(pending) if pending.full_checkpoint || pending.dirty_record_ids.is_empty() => {
                    SharedPushMode::FullCheckpoint
                }
                Some(pending) => SharedPushMode::Delta(pending.dirty_record_ids),
            };
            if let Err(error) = sync_shared_pool(
                inner,
                &data_dir,
                folder.folder_id,
                binding,
                Some(observed),
                push_mode,
                true,
            ) {
                if matches!(error, VaultError::UpdateRequired { .. }) {
                    continue;
                }
                if session_matches_epoch(inner, binding.profile_id, binding.unlock_epoch) {
                    inner.outbound_dirty.store(true, Ordering::SeqCst);
                }
                return Err(error);
            }
        }
        Ok(())
    })();
    (Some(binding), outcome)
}

/// RAII guard broadcasting `auto_sync_exited` on every exit path from `auto_sync_loop` so
/// `DaemonServer::stop` can bound its join wait and wipe `coyoted.auth` promptly even when an
/// offline network mount stalls a background sync pass.
struct AutoSyncExitGuard<'a>(&'a (Mutex<bool>, Condvar));

impl Drop for AutoSyncExitGuard<'_> {
    /// Marks `auto_sync_exited` complete and notifies any `DaemonServer::stop` waiter.
    ///
    /// # Arguments
    /// * `&mut self` - Exit guard dropped when `auto_sync_loop` returns.
    ///
    /// # Returns
    /// `()` after broadcasting completion.
    fn drop(&mut self) {
        if let Ok(mut done) = self.0.0.lock() {
            *done = true;
            self.0.1.notify_all();
        }
    }
}

/// Main worker loop for the `coyoted-autosync` background thread: sleeps on `shutdown_signal`
/// across `interval` and outbound debounce windows (`0%` idle CPU), runs `run_auto_sync`, clears
/// `ObservedPeers` whenever the session locks or switches profiles, and publishes non-secret sync
/// warnings or errors to `last_sync_error`.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `interval` - Base polling/wakeup interval between background sync passes.
///
/// # Returns
/// `()` when `coyoted` signals shutdown.
fn auto_sync_loop(inner: Arc<ServerInner>, interval: Duration) {
    let _exit_guard = AutoSyncExitGuard(&inner.auto_sync_exited);
    let mut observed = ObservedPeers::new();
    let mut last_binding: Option<(Uuid, u64)> = None;
    let mut last_run = Instant::now();
    while !inner.shutdown.load(Ordering::SeqCst) {
        if !inner.activity_notifier.is_unlocked() {
            observed.clear();
            last_binding = None;
            if let Ok(mut warning) = inner.sync_warning.lock() {
                *warning = None;
            }
            if let Ok(mut slot) = inner.last_sync_error.lock() {
                *slot = None;
            }
            if inner
                .activity_notifier
                .wait_until_unlocked_or_shutdown(Duration::from_secs(3600))
            {
                return;
            }
            last_run = Instant::now();
            continue;
        }
        let elapsed = last_run.elapsed();
        if elapsed < interval {
            if inner.wait_shutdown_timeout(interval.saturating_sub(elapsed)) {
                return;
            }
            continue;
        }
        if inner.outbound_dirty.load(Ordering::SeqCst) {
            let remaining_ms = outbound_debounce_remaining_ms(&inner);
            if remaining_ms > 0 {
                if inner.wait_shutdown_timeout(Duration::from_millis(remaining_ms)) {
                    return;
                }
                continue;
            }
        }
        last_run = Instant::now();
        let (started_binding, outcome) = run_auto_sync(&inner, &mut observed, &mut last_binding);
        let same_unlocked_epoch = started_binding.is_some_and(|b| {
            !inner.is_watcher_paused()
                && session_matches_epoch(&inner, b.profile_id, b.unlock_epoch)
        });
        let still_unlocked_any = !inner.is_watcher_paused()
            && lock_session(&inner).is_ok_and(|session| session.state() == SessionState::Unlocked);
        if !still_unlocked_any {
            observed.clear();
            last_binding = None;
            if let Ok(mut warning) = inner.sync_warning.lock() {
                *warning = None;
            }
            if let Ok(mut slot) = inner.last_sync_error.lock() {
                *slot = None;
            }
            continue;
        }
        let Some(_active_binding) = started_binding else {
            // Skipped tick (outbound debounce window or profile sync lock currently held by a
            // foreground command): preserve the active profile's existing `last_sync_error`.
            continue;
        };
        if !same_unlocked_epoch {
            // Profile switched or re-unlocked mid-pass: clear stale peer state from the outgoing
            // epoch without clobbering the newly adopted profile's `last_sync_error`.
            observed.clear();
            if let Ok(mut warning) = inner.sync_warning.lock() {
                *warning = None;
            }
            continue;
        }
        let warning = inner
            .sync_warning
            .lock()
            .ok()
            .and_then(|mut warning| warning.take());
        let message = match outcome {
            Ok(()) => warning.map(str::to_owned),
            // `UpdateRequired` pauses writes and is surfaced via `status.update_required_bytes`.
            Err(VaultError::UpdateRequired { .. }) => warning.map(str::to_owned),
            Err(VaultError::AuthenticationFailed) => Some(SYNC_WARNING_AUTH.to_owned()),
            Err(error) => Some(error.to_string()),
        };
        if let Ok(mut slot) = inner.last_sync_error.lock() {
            *slot = message;
        }
    }
}

/// Some objects could not be read right now and will be retried automatically.
const SYNC_WARNING_TRANSIENT: &str =
    "Some files in your Vault Data Folder could not be read yet. Coyote will retry automatically.";
/// Objects whose header authenticated but whose contents did not; they were skipped.
const SYNC_WARNING_INVALID: &str = "Some sync data in your Vault Data Folder failed verification and was skipped. Affected files may be damaged or still syncing.";
/// A sync pass failed authentication while the vault was unlocked.
const SYNC_WARNING_AUTH: &str =
    "Sync data in your Vault Data Folder failed verification. Your local vault was left unchanged.";
/// The superseded sync folder from an acknowledged Recovery Kit rotation could not be deleted yet.
const SYNC_WARNING_PURGE_PENDING: &str = "Your new Recovery Kit is active, and cleanup of the superseded sync folder will retry when available.";

/// Retries purging `<data_dir>/<previous_channel_id>/` in the background once a two-phase
/// `CYQ1` Recovery Kit rotation has been acknowledged by the client, clearing the pending marker
/// on success or recording `SYNC_WARNING_PURGE_PENDING` if files remain locked by a cloud client.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state (caller holds `sync_lock`).
/// * `data_dir` - Validated active Vault Data Folder path.
/// * `binding` - [`SyncSessionBinding`] verifying profile and unlock epoch before clearing state.
///
/// # Returns
/// `()` after best-effort superseded channel cleanup or warning recording.
fn retry_acknowledged_recovery_purge(
    inner: &Arc<ServerInner>,
    data_dir: &Path,
    binding: SyncSessionBinding,
) {
    let now = Instant::now();
    let Ok(Some((pending, _qr))) = sync_read(inner, now, binding, Vault::pending_recovery_rotation)
    else {
        return;
    };
    if !pending.acknowledged {
        return;
    }
    if ensure_sync_write_allowed(inner, binding).is_err() {
        return;
    }
    if pending.previous_channel_id != pending.new_channel_id {
        let Ok(transport) = BlindSyncPool::new(data_dir.to_path_buf()) else {
            record_sync_warning(inner, SYNC_WARNING_PURGE_PENDING);
            return;
        };
        if transport
            .purge_channel_guarded(&pending.previous_channel_id, || {
                ensure_sync_write_allowed(inner, binding)
            })
            .is_err()
        {
            record_sync_warning(inner, SYNC_WARNING_PURGE_PENDING);
            return;
        }
    }
    let _ = sync_write(inner, now, binding, |vault| {
        vault.clear_pending_recovery_rotation(Some(&pending.previous_channel_id))
    });
}

/// Records a non-fatal sync integrity or transient-read warning on `inner.sync_warning` for the
/// active sync pass, prioritizing `SYNC_WARNING_INVALID` over transient retry notices.
///
/// # Arguments
/// * `inner` - `ServerInner` state holding the current pass's `sync_warning` slot.
/// * `warning` - Static non-secret user-facing warning message to surface in `DaemonStatus`.
///
/// # Returns
/// `()` after updating `inner.sync_warning`.
fn record_sync_warning(inner: &ServerInner, warning: &'static str) {
    if let Ok(mut slot) = inner.sync_warning.lock() {
        // Prefer the more serious "failed verification" warning over "retry later".
        if slot.is_none() || warning == SYNC_WARNING_INVALID {
            *slot = Some(warning);
        }
    }
}

/// Executes a read-only `Vault` closure under `session` strictly while `Session` remains `Unlocked`
/// for `binding.profile_id` and `binding.unlock_epoch`.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `now` - Monotonic timestamp for timeout evaluation.
/// * `binding` - [`SyncSessionBinding`] specifying expected profile, unlock epoch, and background mode.
/// * `operation` - Read-only closure invoked with `&Vault`.
///
/// # Returns
/// `Ok(T)` returned by `operation`, or `Err(VaultError::AuthenticationFailed)` if locked, paused, switched, or epoch-mismatched.
fn sync_read<T>(
    inner: &Arc<ServerInner>,
    now: Instant,
    binding: SyncSessionBinding,
    operation: impl FnOnce(&Vault) -> Result<T, VaultError>,
) -> Result<T, VaultError> {
    if inner.is_watcher_paused() {
        return Err(VaultError::AuthenticationFailed);
    }
    lock_session(inner)?.with_vault_bound(
        now,
        binding.profile_id,
        binding.unlock_epoch,
        binding.background,
        operation,
    )
}

/// Executes a mutating `Vault` closure under `session` strictly while `Session` remains `Unlocked`
/// for `binding.profile_id` and `binding.unlock_epoch`.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `now` - Monotonic timestamp for timeout evaluation.
/// * `binding` - [`SyncSessionBinding`] specifying expected profile, unlock epoch, and background mode.
/// * `operation` - Mutating closure invoked with `&mut Vault`.
///
/// # Returns
/// `Ok(T)` returned by `operation`, or `Err(VaultError::AuthenticationFailed)` if locked, paused, switched, or epoch-mismatched.
fn sync_write<T>(
    inner: &Arc<ServerInner>,
    now: Instant,
    binding: SyncSessionBinding,
    operation: impl FnOnce(&mut Vault) -> Result<T, VaultError>,
) -> Result<T, VaultError> {
    if inner.is_watcher_paused() {
        return Err(VaultError::AuthenticationFailed);
    }
    lock_session(inner)?.with_vault_mut_bound(
        now,
        binding.profile_id,
        binding.unlock_epoch,
        binding.background,
        operation,
    )
}

/// Folds incremental shared-folder `SyncMergeReport` counters (`inserted`, `merged`, `unchanged`)
/// into `total` using saturating addition.
///
/// # Arguments
/// * `total` - Mutable `SyncReportView` accumulator.
/// * `report` - Incremental `SyncMergeReport` from `Vault::merge_shared_folder_bundle`.
///
/// # Returns
/// `()` after saturating counter updates.
fn accumulate_sync_report(total: &mut SyncReportView, report: SyncMergeReport) {
    total.inserted = total.inserted.saturating_add(report.inserted);
    total.merged = total.merged.saturating_add(report.merged);
    total.unchanged = total.unchanged.saturating_add(report.unchanged);
}

/// Clones the configured Argon2id memory, time, and parallelism costs from `inner.kdf_params` into
/// a freshly validated `KdfParams` struct with a new random salt when needed by callers.
///
/// # Arguments
/// * `inner` - `ServerInner` holding the daemon's configured `kdf_params` template.
///
/// # Returns
/// `Ok(KdfParams)` matching `inner.kdf_params` costs, or a `VaultError` if cost validation fails.
fn fresh_kdf_params(inner: &ServerInner) -> Result<KdfParams, VaultError> {
    let template = &inner.kdf_params;
    KdfParams::with_costs(template.m_cost_kib, template.t_cost, template.p_cost)
}

/// Derives a combined 512-bit Device Key `LockedKey` factor from `paths`, returning `Ok(None)`
/// when `paths` is empty.
///
/// # Arguments
/// * `paths` - Slice of `.key` keyfile paths supplied in `FactorCredentials`.
///
/// # Returns
/// `Ok(Some(LockedKey))` when one or more valid keyfiles are derived, `Ok(None)` when `paths` is
/// empty, or a `VaultError` if any keyfile is missing, oversized, all-zero, or unreadable.
fn derive_optional_keyfiles(paths: &[PathBuf]) -> Result<Option<LockedKey>, VaultError> {
    if paths.is_empty() {
        return Ok(None);
    }
    let paths: Vec<&Path> = paths.iter().map(PathBuf::as_path).collect();
    derive_keyfiles_factor(&paths).map(Some)
}

/// RAII wrapper around a per-profile [`ProfileSyncMutex`] that increments `sync_in_flight`
/// (`total_active` + `per_profile_active[profile_id]`) on acquisition and releases the profile
/// lock before decrementing and waking `sync_in_flight` waiters on drop.
struct SyncLockGuard<'a> {
    inner: &'a ServerInner,
    profile_id: Uuid,
    lock: Arc<ProfileSyncMutex>,
}

impl<'a> SyncLockGuard<'a> {
    /// Wraps an already-claimed per-profile [`ProfileSyncMutex`] and increments `sync_in_flight`
    /// atomically for `profile_id`.
    ///
    /// # Arguments
    /// * `inner` - Shared `ServerInner` state owning `sync_in_flight`.
    /// * `profile_id` - Profile UUID whose sync pipeline lock was acquired.
    /// * `lock` - Claimed `Arc<ProfileSyncMutex>` (`*lock.locked == true`).
    ///
    /// # Returns
    /// A [`SyncLockGuard`] tracking the active per-profile sync critical section until drop.
    fn new(inner: &'a ServerInner, profile_id: Uuid, lock: Arc<ProfileSyncMutex>) -> Self {
        let (count_lock, _) = &inner.sync_in_flight;
        let mut state = count_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.total_active = state.total_active.saturating_add(1);
        let entry = state.per_profile_active.entry(profile_id).or_insert(0);
        *entry = entry.saturating_add(1);
        drop(state);
        Self {
            inner,
            profile_id,
            lock,
        }
    }
}

impl Drop for SyncLockGuard<'_> {
    /// Releases the per-profile [`ProfileSyncMutex`] first, then decrements `sync_in_flight` for
    /// `self.profile_id` and wakes any bounded lock/Distress waiters on `sync_in_flight.1`.
    ///
    /// # Arguments
    /// * `&mut self` - [`SyncLockGuard`] leaving scope.
    ///
    /// # Returns
    /// `()` after unlocking `self.lock` and notifying `sync_in_flight` waiters.
    fn drop(&mut self) {
        {
            let mut busy = self
                .lock
                .locked
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *busy = false;
            self.lock.cvar.notify_one();
        }
        let (count_lock, cvar) = &self.inner.sync_in_flight;
        let mut state = count_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.total_active = state.total_active.saturating_sub(1);
        if let Some(count) = state.per_profile_active.get_mut(&self.profile_id) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                state.per_profile_active.remove(&self.profile_id);
            }
        }
        cvar.notify_all();
    }
}

/// Acquires `profile_id`'s [`ProfileSyncMutex`] (the outer lock in the `profile_sync_locks[pid]` ->
/// `session` hierarchy), checks `inner.shutdown` while holding the guard, and tracks active
/// execution in `sync_in_flight`.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `profile_id` - Vault profile UUID whose sync pipeline is being serialized.
///
/// # Returns
/// `Ok(SyncLockGuard<'_>)` serializing foreground and background sync operations for `profile_id`,
/// or `Err(VaultError::AuthenticationFailed)` if `coyoted` is shutting down.
fn lock_sync_for_profile(
    inner: &Arc<ServerInner>,
    profile_id: Uuid,
) -> Result<SyncLockGuard<'_>, VaultError> {
    let lock = inner.profile_sync_mutex(profile_id);
    let mut busy = lock
        .locked
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    while *busy {
        if inner.shutdown.load(Ordering::SeqCst) {
            return Err(VaultError::AuthenticationFailed);
        }
        let (next_busy, _) = lock
            .cvar
            .wait_timeout(busy, Duration::from_millis(100))
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        busy = next_busy;
    }
    if inner.shutdown.load(Ordering::SeqCst) {
        return Err(VaultError::AuthenticationFailed);
    }
    *busy = true;
    drop(busy);
    Ok(SyncLockGuard::new(inner, profile_id, lock))
}

/// Attempts to acquire `profile_id`'s [`ProfileSyncMutex`] within `timeout` for bounded pre-switch
/// flushes and unlock/adoption handoffs so a stalled network share cannot deadlock session control.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `profile_id` - Vault profile UUID whose sync lock is requested.
/// * `timeout` - Maximum duration to wait before returning `None`.
///
/// # Returns
/// `Some(SyncLockGuard<'_>)` if acquired before `timeout` while `coyoted` is active; `None` on
/// timeout or daemon shutdown.
fn lock_sync_for_profile_timeout(
    inner: &Arc<ServerInner>,
    profile_id: Uuid,
    timeout: Duration,
) -> Option<SyncLockGuard<'_>> {
    let deadline = Instant::now() + timeout;
    let lock = inner.profile_sync_mutex(profile_id);
    let mut busy = lock
        .locked
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    while *busy {
        if inner.shutdown.load(Ordering::SeqCst) {
            return None;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return None;
        }
        let (next_busy, res) = lock
            .cvar
            .wait_timeout(busy, remaining.min(Duration::from_millis(100)))
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        busy = next_busy;
        if res.timed_out() && Instant::now() >= deadline && *busy {
            return None;
        }
    }
    if inner.shutdown.load(Ordering::SeqCst) {
        return None;
    }
    *busy = true;
    drop(busy);
    Some(SyncLockGuard::new(inner, profile_id, lock))
}

/// Attempts a non-blocking acquisition of `profile_id`'s [`ProfileSyncMutex`] for background
/// `coyoted-autosync` passes, returning a [`SyncLockGuard`] tracked in `sync_in_flight` when uncontended.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `profile_id` - Active unlocked profile UUID.
///
/// # Returns
/// `Some(SyncLockGuard<'_>)` when `profile_id`'s sync lock was uncontended and `coyoted` is not
/// shutting down; `None` otherwise.
fn try_lock_sync_for_profile(
    inner: &Arc<ServerInner>,
    profile_id: Uuid,
) -> Option<SyncLockGuard<'_>> {
    let lock = inner.profile_sync_mutex(profile_id);
    let mut busy = lock
        .locked
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if *busy || inner.shutdown.load(Ordering::SeqCst) {
        return None;
    }
    *busy = true;
    drop(busy);
    Some(SyncLockGuard::new(inner, profile_id, lock))
}

/// Acquires `inner.session` and verifies while holding the mutex that `inner.shutdown` has not
/// been signaled so post-shutdown requests never reopen or access session state.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
///
/// # Returns
/// `Ok(MutexGuard<'_, Session>)` when active, or `Err(VaultError::AuthenticationFailed)` if
/// poisoned or shutting down.
fn lock_session(
    inner: &Arc<ServerInner>,
) -> Result<std::sync::MutexGuard<'_, Session>, VaultError> {
    let guard = inner
        .session
        .lock()
        .map_err(|_| VaultError::AuthenticationFailed)?;
    if inner.shutdown.load(Ordering::SeqCst) {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(guard)
}

/// Maps an internal `VaultError` to a categorized, non-secret `DaemonResponse::Error` reply,
/// collapsing authentication and missing-entity errors into `DaemonErrorKind::Authentication`.
///
/// # Arguments
/// * `error` - `VaultError` returned during IPC request execution.
///
/// # Returns
/// A `DaemonResponse::Error` carrying the mapped `DaemonErrorKind` and non-secret message string.
fn error_response(error: VaultError) -> DaemonResponse {
    let kind = match error {
        VaultError::AuthenticationFailed
        | VaultError::SlotNotFound(_)
        | VaultError::ItemNotFound(_)
        | VaultError::FileNotFound(_)
        | VaultError::FolderNotFound(_) => DaemonErrorKind::Authentication,
        VaultError::UpdateRequired { .. } => DaemonErrorKind::UpdateRequired,
        VaultError::Io(_) | VaultError::MemoryLock(_) | VaultError::Rng => {
            DaemonErrorKind::Unavailable
        }
        VaultError::Storage(_) | VaultError::Serialization => DaemonErrorKind::Internal,
        VaultError::InvalidPublicKey
        | VaultError::Crypto(_)
        | VaultError::InvalidKeyfile(_)
        | VaultError::HardwareKey(_)
        | VaultError::LastUnlockSlot => DaemonErrorKind::InvalidInput,
    };
    DaemonResponse::Error {
        kind,
        message: error.to_string(),
    }
}

/// Parses the required `object_bytes` integer out of a serialized `UpdateRequired` diagnostic
/// string (for example `"... (1048576 bytes)"`) when reconstructing `VaultError::UpdateRequired`.
///
/// # Arguments
/// * `message` - Remote daemon error message text to scan for a parenthesized positive `u32`.
///
/// # Returns
/// `Some(u32)` with the parsed `required_object_bytes` value when present and non-zero, or `None` otherwise.
fn extract_update_required_bytes(message: &str) -> Option<u32> {
    let open = message.find('(')?;
    let rest = message.get(open.checked_add(1)?..)?;
    let digits = rest
        .chars()
        .take_while(|ch| ch.is_ascii_digit())
        .collect::<String>();
    digits.parse::<u32>().ok().filter(|bytes| *bytes > 0)
}

/// Collapses a `DaemonClientError` into a `VaultError` for callers using `DaemonClient::request`
/// or `IpcChannel::read_response`, sanitizing remote `Unavailable` and `Internal` diagnostics.
///
/// # Arguments
/// * `error` - `DaemonClientError` (local `Vault` or remote `DaemonResponse::Error`).
///
/// # Returns
/// The corresponding `VaultError` variant.
fn client_error_to_vault(error: DaemonClientError) -> VaultError {
    match error {
        DaemonClientError::Vault(error) => error,
        DaemonClientError::Remote { kind, ref message } => match kind {
            DaemonErrorKind::Authentication | DaemonErrorKind::HarvestLocked => {
                VaultError::AuthenticationFailed
            }
            DaemonErrorKind::UpdateRequired => VaultError::UpdateRequired {
                required_object_bytes: extract_update_required_bytes(message).unwrap_or(1_048_576),
            },
            DaemonErrorKind::InvalidInput => VaultError::Crypto("daemon rejected the request"),
            DaemonErrorKind::StepUpRequired => {
                VaultError::Crypto("human step-up authentication is required")
            }
            // Keep the daemon's sanitized, non-secret diagnostic (for example the failing I/O
            // stage) so platform-specific failures are actionable instead of a generic string.
            DaemonErrorKind::Unavailable => VaultError::Io(std::io::Error::other(
                sanitize_remote_diagnostic("daemon operation is unavailable", message),
            )),
            DaemonErrorKind::Internal => VaultError::Io(std::io::Error::other(
                sanitize_remote_diagnostic("daemon internal operation failed", message),
            )),
        },
    }
}

/// Strips control characters from an untrusted remote daemon diagnostic string, clamps it to `240`
/// printable characters, and prefixes it with `context`.
///
/// # Arguments
/// * `context` - Static human-readable prefix describing the failed client operation category.
/// * `message` - Raw diagnostic string received in `DaemonResponse::Error`.
///
/// # Returns
/// A bounded, control-character-free `String` safe for terminal or log display.
fn sanitize_remote_diagnostic(context: &str, message: &str) -> String {
    let cleaned = message
        .chars()
        .filter(|character| !character.is_control())
        .take(240)
        .collect::<String>();
    if cleaned.is_empty() {
        context.to_owned()
    } else {
        format!("{context}: {cleaned}")
    }
}

/// Resolves and validates an IPC-supplied file input path (`AddFileFromPath`, `ReplaceFileFromPath`,
/// `AcceptFolderInviteFromPath`), rejecting any overlap with protected vault/keyfile/state/runtime/
/// `data_dir` material or reserved Coyote file extensions on both raw and ancestor-resolved paths.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `path` - Untrusted input path received over IPC.
/// * `now` - Monotonic timestamp for active-session protected-path lookup.
///
/// # Returns
/// `Ok((PathBuf, Uuid, u64))` containing the validated ancestor-resolved input path and bound
/// `(profile_id, unlock_epoch)`, or `Err(VaultError)` on violation.
fn validate_input(
    inner: &Arc<ServerInner>,
    path: &Path,
    now: Instant,
) -> Result<(PathBuf, Uuid, u64), VaultError> {
    let (active_profile, unlock_epoch, vault_path, active_keyfiles) =
        lock_session(inner)?.unlocked_protected_paths_with_epoch(now)?;
    let candidate = resolve_with_existing_ancestor(path)?;
    if is_protected_path(inner, &vault_path, &active_keyfiles, path)? {
        return Err(VaultError::Crypto(
            "input overlaps protected vault material",
        ));
    }
    validate_binary_file_input(path)?;
    validate_binary_file_input(&candidate)?;
    Ok((candidate, active_profile.profile_id, unlock_epoch))
}

/// Validates an IPC-supplied `.1pux` import path: rejects protected Coyote path overlap, symlinks,
/// non-files, files larger than `MAX_1PUX_ARCHIVE_BYTES` (`512 MiB`), and non-`.1pux` extensions.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `path` - Untrusted `.1pux` archive path received over IPC.
/// * `now` - Monotonic timestamp for active-session protected-path lookup.
///
/// # Returns
/// `Ok((PathBuf, Uuid, u64))` with the validated ancestor-resolved `.1pux` path and bound
/// `(profile_id, unlock_epoch)`, or `Err(VaultError)` otherwise.
fn validate_1pux_input(
    inner: &Arc<ServerInner>,
    path: &Path,
    now: Instant,
) -> Result<(PathBuf, Uuid, u64), VaultError> {
    let (active_profile, unlock_epoch, vault_path, active_keyfiles) =
        lock_session(inner)?.unlocked_protected_paths_with_epoch(now)?;
    if is_protected_path(inner, &vault_path, &active_keyfiles, path)? {
        return Err(VaultError::Crypto(
            "input overlaps protected vault material",
        ));
    }
    let candidate = resolve_with_existing_ancestor(path)?;
    for input in [path, candidate.as_path()] {
        let metadata = fs::symlink_metadata(input)?;
        if metadata.file_type().is_symlink()
            || !metadata.is_file()
            || metadata.len() > crate::import_1pux::MAX_1PUX_ARCHIVE_BYTES as u64
        {
            return Err(VaultError::Crypto("invalid 1PUX input file"));
        }
    }
    if candidate
        .extension()
        .and_then(|extension| extension.to_str())
        .is_none_or(|extension| !extension.eq_ignore_ascii_case("1pux"))
    {
        return Err(VaultError::Crypto("input must be a .1pux file"));
    }
    Ok((candidate, active_profile.profile_id, unlock_epoch))
}

/// Validates an IPC-supplied `.kdbx` import path: rejects protected Coyote path overlap, overlap
/// with `state_dir` or `runtime_dir`, symlinks, empty files, files exceeding `MAX_KDBX_BYTES`
/// (`256 MiB`), and non-`.kdbx` extensions.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `path` - Untrusted `.kdbx` database path received over IPC.
/// * `now` - Monotonic timestamp for active-session protected-path lookup.
///
/// # Returns
/// `Ok((PathBuf, Uuid, u64))` with the validated ancestor-resolved `.kdbx` path and bound
/// `(profile_id, unlock_epoch)`, or `Err(VaultError)` otherwise.
fn validate_kdbx_input(
    inner: &Arc<ServerInner>,
    path: &Path,
    now: Instant,
) -> Result<(PathBuf, Uuid, u64), VaultError> {
    let (active_profile, unlock_epoch, vault_path, active_keyfiles) =
        lock_session(inner)?.unlocked_protected_paths_with_epoch(now)?;
    if is_protected_path(inner, &vault_path, &active_keyfiles, path)? {
        return Err(VaultError::Crypto(
            "KDBX input overlaps protected vault material",
        ));
    }
    let candidate = resolve_with_existing_ancestor(path)?;
    let resolved_state = resolve_with_existing_ancestor(&inner.state_dir)?;
    let resolved_runtime = resolve_with_existing_ancestor(&inner.runtime_dir)?;
    if path_overlaps_root(&candidate, &resolved_state)
        || path_overlaps_root(&candidate, &resolved_runtime)
    {
        return Err(VaultError::Crypto(
            "KDBX input must be outside Coyote state and runtime directories",
        ));
    }
    for input in [path, candidate.as_path()] {
        let metadata = fs::symlink_metadata(input)?;
        if metadata.file_type().is_symlink()
            || !metadata.is_file()
            || metadata.len() == 0
            || metadata.len() > crate::import_kdbx::MAX_KDBX_BYTES
        {
            return Err(VaultError::Crypto("invalid KDBX input file"));
        }
    }
    if candidate
        .extension()
        .and_then(|extension| extension.to_str())
        .is_none_or(|extension| !extension.eq_ignore_ascii_case("kdbx"))
    {
        return Err(VaultError::Crypto("input must be a .kdbx file"));
    }
    Ok((candidate, active_profile.profile_id, unlock_epoch))
}

/// Validates an optional `.kdbx` keyfile path supplied to `ImportKdbxFromPath`, ensuring it is a
/// non-empty regular non-symlink file (`<= 256 MiB`) distinct from `kdbx_path` and disjoint from
/// Coyote's `state_dir`, `runtime_dir`, `.vault` caches, Vault Data Folders, and `.key` Device Keys.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `path` - Untrusted `.kdbx` keyfile path received over IPC.
/// * `kdbx_path` - Already-resolved `.kdbx` archive path that the keyfile must not equal.
/// * `now` - Monotonic timestamp for active-session protected-path lookup.
///
/// # Returns
/// `Ok((PathBuf, Uuid, u64))` with the validated ancestor-resolved keyfile path and bound
/// `(profile_id, unlock_epoch)`, or `Err(VaultError)` otherwise.
fn validate_kdbx_keyfile_input(
    inner: &Arc<ServerInner>,
    path: &Path,
    kdbx_path: &Path,
    now: Instant,
) -> Result<(PathBuf, Uuid, u64), VaultError> {
    let (active_profile, unlock_epoch, vault_path, active_keyfiles) =
        lock_session(inner)?.unlocked_protected_paths_with_epoch(now)?;
    if is_protected_path(inner, &vault_path, &active_keyfiles, path)? {
        return Err(VaultError::Crypto(
            "KDBX keyfile overlaps protected Coyote vault or Device Key material",
        ));
    }
    let candidate = resolve_with_existing_ancestor(path)?;
    if paths_equal(&candidate, kdbx_path) {
        return Err(VaultError::Crypto(
            "KDBX keyfile must differ from its .kdbx database",
        ));
    }
    let resolved_state = resolve_with_existing_ancestor(&inner.state_dir)?;
    let resolved_runtime = resolve_with_existing_ancestor(&inner.runtime_dir)?;
    if path_overlaps_root(&candidate, &resolved_state)
        || path_overlaps_root(&candidate, &resolved_runtime)
    {
        return Err(VaultError::Crypto(
            "KDBX keyfile must be outside Coyote state and runtime directories",
        ));
    }
    for input in [path, candidate.as_path()] {
        let metadata = fs::symlink_metadata(input)?;
        if metadata.file_type().is_symlink()
            || !metadata.is_file()
            || metadata.len() == 0
            || metadata.len() > crate::import_kdbx::MAX_KDBX_BYTES
        {
            return Err(VaultError::Crypto("invalid KDBX keyfile"));
        }
    }
    Ok((candidate, active_profile.profile_id, unlock_epoch))
}

/// Validates an IPC-supplied `ExportVaultToPath` destination before step-up KDFs run: confirms an
/// existing parent directory, refuses to overwrite existing files, verifies the format extension,
/// and rejects overlap with protected vault material, `state_dir`, `runtime_dir`, and every
/// active or registered Vault Data Folder.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `path` - Proposed export destination path.
/// * `format` - Requested `ExportFormat` (`.1pux`, `.kdbx`, or `.csv`).
/// * `now` - Monotonic timestamp for active-session lookup.
///
/// # Returns
/// `Ok((PathBuf, Uuid, u64))` with the ancestor-resolved export destination path and bound
/// `(profile_id, unlock_epoch)`, or `Err(VaultError)` on violation.
fn validate_export_output(
    inner: &Arc<ServerInner>,
    path: &Path,
    format: ExportFormat,
    now: Instant,
) -> Result<(PathBuf, Uuid, u64), VaultError> {
    let (active_profile, unlock_epoch, vault_path, active_keyfiles) =
        lock_session(inner)?.unlocked_protected_paths_with_epoch(now)?;
    if is_protected_path(inner, &vault_path, &active_keyfiles, path)? {
        return Err(VaultError::Crypto(
            "export destination overlaps protected vault material",
        ));
    }
    validate_parent_directory(path)?;
    if path.symlink_metadata().is_ok() {
        return Err(VaultError::Crypto("refusing to overwrite an existing path"));
    }
    let candidate = resolve_with_existing_ancestor(path)?;
    if candidate.symlink_metadata().is_ok() {
        return Err(VaultError::Crypto("refusing to overwrite an existing path"));
    }
    let resolved_state = resolve_with_existing_ancestor(&inner.state_dir)?;
    let resolved_runtime = resolve_with_existing_ancestor(&inner.runtime_dir)?;
    if path_overlaps_root(&candidate, &resolved_state)
        || path_overlaps_root(&candidate, &resolved_runtime)
    {
        return Err(VaultError::Crypto(
            "export destination must be outside Coyote state and runtime directories",
        ));
    }
    let active_data_dir = resolve_with_existing_ancestor(&active_profile.data_dir)?;
    if path_overlaps_root(&candidate, &active_data_dir)
        || path_overlaps_root(path, &active_profile.data_dir)
    {
        return Err(VaultError::Crypto(
            "export destination must be outside your synced Vault Data Folder",
        ));
    }
    let registry = VaultProfileRegistry::load(&inner.state_dir)?;
    for profile in &registry.profiles {
        let profile_data_dir = resolve_with_existing_ancestor(&profile.data_dir)?;
        if path_overlaps_root(&candidate, &profile_data_dir)
            || path_overlaps_root(path, &profile.data_dir)
        {
            return Err(VaultError::Crypto(
                "export destination must be outside your synced Vault Data Folder",
            ));
        }
    }
    crate::export_vault::validate_export_extension(&candidate, format)?;
    Ok((candidate, active_profile.profile_id, unlock_epoch))
}

/// Validates a new output path for `SaveFileToPath`, `InviteFolderMemberToPath`, or
/// `RevokeFolderMemberToPath`: rejects protected vault/state/runtime/`data_dir` overlap, existing
/// targets, missing parent directories, and reserved Coyote file extensions.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `path` - Proposed new output file path received over IPC.
/// * `now` - Monotonic timestamp for active-session lookup.
///
/// # Returns
/// `Ok((PathBuf, Uuid, u64))` with the ancestor-resolved destination path and bound
/// `(profile_id, unlock_epoch)`, or `Err(VaultError)` on violation.
fn validate_new_output(
    inner: &Arc<ServerInner>,
    path: &Path,
    now: Instant,
) -> Result<(PathBuf, Uuid, u64), VaultError> {
    let (active_profile, unlock_epoch, vault_path, active_keyfiles) =
        lock_session(inner)?.unlocked_protected_paths_with_epoch(now)?;
    if is_protected_path(inner, &vault_path, &active_keyfiles, path)? {
        return Err(VaultError::Crypto(
            "output overlaps protected vault material",
        ));
    }
    let candidate = resolve_with_existing_ancestor(path)?;
    let resolved_state = resolve_with_existing_ancestor(&inner.state_dir)?;
    let resolved_runtime = resolve_with_existing_ancestor(&inner.runtime_dir)?;
    if path_overlaps_root(&candidate, &resolved_state)
        || path_overlaps_root(&candidate, &resolved_runtime)
    {
        return Err(VaultError::Crypto(
            "output destination must be outside Coyote state and runtime directories",
        ));
    }
    let active_data_dir = resolve_with_existing_ancestor(&active_profile.data_dir)?;
    if path_overlaps_root(&candidate, &active_data_dir)
        || path_overlaps_root(path, &active_profile.data_dir)
    {
        return Err(VaultError::Crypto(
            "output destination must be outside your synced Vault Data Folder",
        ));
    }
    let registry = VaultProfileRegistry::load(&inner.state_dir)?;
    for profile in &registry.profiles {
        let profile_data_dir = resolve_with_existing_ancestor(&profile.data_dir)?;
        if path_overlaps_root(&candidate, &profile_data_dir)
            || path_overlaps_root(path, &profile.data_dir)
        {
            return Err(VaultError::Crypto(
                "output destination must be outside your synced Vault Data Folder",
            ));
        }
    }
    if candidate.symlink_metadata().is_ok() {
        return Err(VaultError::Crypto("refusing to overwrite an existing path"));
    }
    validate_new_output_path(path)?;
    reject_protected_extension(
        &candidate,
        &[
            "vault",
            "vault-wal",
            "vault-shm",
            "vault-journal",
            "key",
            "bio",
            "dpapi",
            "kdbx",
            "auth",
            "sock",
        ],
    )?;
    Ok((candidate, active_profile.profile_id, unlock_epoch))
}

/// Checks whether `candidate_raw` (in raw or ancestor-resolved form, using platform-aware
/// case-insensitive containment on macOS/Windows) overlaps the active `.vault` SQLite family,
/// `state_dir`, `runtime_dir`, biometric/keychain/Distress/vaults/keys directories, active `.key`
/// files, or any registered profile's `data_dir` or blind sync channel.
///
/// # Arguments
/// * `inner` - `ServerInner` holding `state_dir` and `runtime_dir`.
/// * `vault_path` - Active session's `.vault` SQLite cache path.
/// * `active_keyfiles` - Active session's `.key` Device Key file paths.
/// * `candidate_raw` - Untrusted filesystem path being checked for containment or equality.
///
/// # Returns
/// `Ok(true)` if `candidate_raw` touches or resides inside any protected Coyote path, `Ok(false)`
/// when completely disjoint, or `Err(VaultError)` if path or registry resolution fails.
fn is_protected_path(
    inner: &ServerInner,
    vault_path: &Path,
    active_keyfiles: &[PathBuf],
    candidate_raw: &Path,
) -> Result<bool, VaultError> {
    let candidate = resolve_with_existing_ancestor(candidate_raw)?;
    let resolved_vault = resolve_with_existing_ancestor(vault_path)?;
    let resolved_state = resolve_with_existing_ancestor(&inner.state_dir)?;
    let resolved_bio =
        resolve_with_existing_ancestor(&crate::biometrics::biometric_directory(&inner.state_dir))?;
    let resolved_runtime = resolve_with_existing_ancestor(&inner.runtime_dir)?;
    let resolved_keychain = resolve_with_existing_ancestor(&keychain_directory(&inner.state_dir))?;
    let resolved_distress = resolve_with_existing_ancestor(&inner.state_dir.join("distress"))?;
    let resolved_emergency_ceremony =
        resolve_with_existing_ancestor(&inner.state_dir.join("emergency-recovery"))?;
    let resolved_vaults_dir = resolve_with_existing_ancestor(&vaults_directory(&inner.state_dir))?;
    let resolved_keys_dir = resolve_with_existing_ancestor(&keys_directory(&inner.state_dir))?;
    let resolved_profiles = resolve_with_existing_ancestor(&profiles_file_path(&inner.state_dir))?;
    let resolved_default_key = resolve_with_existing_ancestor(&inner.state_dir.join("coyote.key"))?;
    let resolved_desktop_prefs =
        resolve_with_existing_ancestor(&inner.state_dir.join("desktop-prefs.json"))?;
    let resolved_vault_sibling_key = resolved_vault.parent().map(|dir| dir.join("coyote.key"));
    let vault_sidecars = ["-wal", "-shm", "-journal"]
        .iter()
        .map(|suffix| {
            let mut path = resolved_vault.as_os_str().to_os_string();
            path.push(suffix);
            PathBuf::from(path)
        })
        .collect::<Vec<_>>();
    if paths_equal(&candidate, &resolved_vault)
        || vault_sidecars
            .iter()
            .any(|sidecar| paths_equal(&candidate, sidecar))
        || paths_equal(&candidate, &resolved_default_key)
        || paths_equal(&candidate, &resolved_desktop_prefs)
        || paths_equal(&candidate, &resolved_profiles)
        || resolved_vault_sibling_key
            .as_ref()
            .is_some_and(|path| paths_equal(&candidate, path))
        || path_overlaps_root(&candidate, &resolved_state)
        || path_overlaps_root(candidate_raw, &inner.state_dir)
        || path_overlaps_root(&candidate, &resolved_bio)
        || path_overlaps_root(&candidate, &resolved_keychain)
        || path_overlaps_root(&candidate, &resolved_distress)
        || path_overlaps_root(&candidate, &resolved_emergency_ceremony)
        || path_overlaps_root(&candidate, &resolved_vaults_dir)
        || path_overlaps_root(&candidate, &resolved_keys_dir)
        || path_overlaps_root(&candidate, &resolved_runtime)
        || path_overlaps_root(candidate_raw, &inner.runtime_dir)
    {
        return Ok(true);
    }
    let registry = VaultProfileRegistry::load(&inner.state_dir)?;
    for profile in &registry.profiles {
        let resolved_data_dir = resolve_with_existing_ancestor(&profile.data_dir)?;
        if path_overlaps_root(&candidate, &resolved_data_dir)
            || path_overlaps_root(candidate_raw, &profile.data_dir)
        {
            return Ok(true);
        }
        let channel_dir = profile.data_dir.join(&profile.blind_channel_id);
        if path_overlaps_root(&candidate, &channel_dir)
            || path_overlaps_root(candidate_raw, &channel_dir)
        {
            return Ok(true);
        }
    }
    for keyfile in active_keyfiles {
        if paths_equal(&candidate, &resolve_with_existing_ancestor(keyfile)?) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Rejects binary input paths that carry reserved Coyote credential, SQLite cache, biometric,
/// DPAPI, or IPC socket/capability extensions.
///
/// # Arguments
/// * `path` - Candidate binary input path to inspect.
///
/// # Returns
/// `Ok(())` when `path` does not use a reserved extension, or `Err(VaultError::Crypto)` otherwise.
fn validate_binary_file_input(path: &Path) -> Result<(), VaultError> {
    reject_protected_extension(
        path,
        &[
            "vault",
            "vault-wal",
            "vault-shm",
            "vault-journal",
            "key",
            "bio",
            "dpapi",
            "auth",
            "sock",
        ],
    )
}

/// Verifies that `path` has an existing parent directory, does not yet exist on disk, and does not
/// use any reserved Coyote or `.kdbx` file extension.
///
/// # Arguments
/// * `path` - Proposed new output file path.
///
/// # Returns
/// `Ok(())` when `path` is safe to create exclusively, or `Err(VaultError)` otherwise.
fn validate_new_output_path(path: &Path) -> Result<(), VaultError> {
    validate_parent_directory(path)?;
    if path.symlink_metadata().is_ok() {
        return Err(VaultError::Crypto("refusing to overwrite an existing path"));
    }
    reject_protected_extension(
        path,
        &[
            "vault",
            "vault-wal",
            "vault-shm",
            "vault-journal",
            "key",
            "bio",
            "dpapi",
            "kdbx",
            "auth",
            "sock",
        ],
    )
}

/// Rejects `path` if its file extension matches any entry in `protected` (compared ASCII case-insensitively).
///
/// # Arguments
/// * `path` - Filesystem path whose extension is tested.
/// * `protected` - Slice of forbidden lowercase extension strings without leading dots.
///
/// # Returns
/// `Ok(())` when the extension is not in `protected`, or `Err(VaultError::Crypto)` on a match.
fn reject_protected_extension(path: &Path, protected: &[&str]) -> Result<(), VaultError> {
    if path
        .extension()
        .and_then(|value| value.to_str())
        .is_some_and(|extension| {
            protected
                .iter()
                .any(|protected| extension.eq_ignore_ascii_case(protected))
        })
    {
        return Err(VaultError::Crypto("path uses a protected file extension"));
    }
    Ok(())
}

/// Confirms that any non-empty parent component of `path` exists on disk and is a directory.
///
/// # Arguments
/// * `path` - Candidate filesystem path whose parent directory is checked.
///
/// # Returns
/// `Ok(())` when the parent directory exists (or `path` has no parent component), or
/// `Err(VaultError::Io)` with `ErrorKind::NotFound` otherwise.
pub(crate) fn validate_parent_directory(path: &Path) -> Result<(), VaultError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && !fs::metadata(parent).is_ok_and(|metadata| metadata.is_dir())
    {
        return Err(VaultError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "parent directory is unavailable",
        )));
    }
    Ok(())
}

/// Reads a regular non-symlink file up to `maximum` bytes into a `Zeroizing<Vec<u8>>` buffer while
/// verifying on Unix that `dev` and `ino` did not change between `symlink_metadata` and `File::open`.
///
/// # Arguments
/// * `path` - Validated filesystem path to read.
/// * `maximum` - Maximum allowed byte length for the file.
///
/// # Returns
/// `Ok(Zeroizing<Vec<u8>>)` containing the file bytes, or `Err(VaultError)` if `path` is a
/// symlink, not a regular file, swapped mid-open, or larger than `maximum`.
fn read_file_bounded(path: &Path, maximum: u64) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let pre_metadata = fs::symlink_metadata(path)?;
    if pre_metadata.file_type().is_symlink()
        || !pre_metadata.is_file()
        || pre_metadata.len() > maximum
    {
        return Err(VaultError::Crypto("input exceeds the file size boundary"));
    }
    let file = fs::File::open(path)?;
    let post_metadata = file.metadata()?;
    if !post_metadata.is_file() || post_metadata.len() > maximum {
        return Err(VaultError::Crypto("input exceeds the file size boundary"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if pre_metadata.dev() != post_metadata.dev() || pre_metadata.ino() != post_metadata.ino() {
            return Err(VaultError::Crypto("input file changed during bounded read"));
        }
    }
    let capacity = usize::try_from(post_metadata.len()).map_err(|_| VaultError::Serialization)?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(capacity));
    file.take(maximum.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > maximum {
        return Err(VaultError::Crypto("input exceeds the file size boundary"));
    }
    Ok(bytes)
}

/// Reads a regular non-symlink JSON file up to `MAX_INPUT_FILE_BYTES` (`128 MiB`) into zeroizing
/// memory and deserializes an instance of `T`.
///
/// # Arguments
/// * `path` - Validated filesystem path to the JSON input file.
///
/// # Returns
/// `Ok(T)` on valid JSON within size bounds, or `Err(VaultError)` on I/O, size-cap, or parse failure.
fn read_json_bounded<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T, VaultError> {
    let bytes = read_file_bounded(path, MAX_INPUT_FILE_BYTES)?;
    serde_json::from_slice(&bytes).map_err(|_| VaultError::AuthenticationFailed)
}

/// Serializes `value` as pretty-printed JSON with a trailing newline inside a zeroizing buffer and
/// writes it exclusively (`0600` on Unix) via `write_new_restricted_user_file`.
///
/// # Arguments
/// * `path` - Validated non-existent user-chosen destination path.
/// * `value` - Serializable value (such as a shared-folder invite or revocation bundle).
///
/// # Returns
/// `Ok(())` once the JSON file is durably created and synced, or `Err(VaultError)` on failure.
fn write_json_new<T: Serialize>(path: &Path, value: &T) -> Result<(), VaultError> {
    let mut serialized =
        Zeroizing::new(serde_json::to_vec_pretty(value).map_err(|_| VaultError::Serialization)?);
    serialized.push(b'\n');
    write_new_restricted_user_file(path, &serialized)
}

/// Creates a brand-new private file (`create_new(true)`, mode `0600` on Unix, strict Zone-1
/// NTFS DACL required on Windows), writes `bytes`, and flushes data and metadata with `sync_all()`.
///
/// # Arguments
/// * `path` - Destination filesystem path inside machine-local secret state that must not exist.
/// * `bytes` - Raw byte slice to persist.
///
/// # Returns
/// `Ok(())` on durable creation, or `Err(VaultError)` if `path` exists, NTFS DACLs are unsupported, or disk writing fails.
pub(crate) fn write_new_private_file(path: &Path, bytes: &[u8]) -> Result<(), VaultError> {
    crate::biometrics::create_new_private_file_sync(path, bytes)
}

/// Exclusively creates `path` (`0600` on Unix) and strips inherited Windows NTFS ACLs on
/// standalone user-chosen external destinations while still `0` bytes before writing `bytes`
/// (allowing `FAT32`/`exFAT` removable media capability exit codes strictly for external exports/keys).
///
/// # Arguments
/// * `path` - Destination filesystem path that must not already exist.
/// * `bytes` - Secret byte slice to persist.
///
/// # Returns
/// `Ok(())` once durably written with restricted user-only permissions, or `Err(VaultError)` if
/// creation, Windows pre-write NTFS DACL restriction, or disk writing fails.
pub(crate) fn write_new_restricted_user_file(path: &Path, bytes: &[u8]) -> Result<(), VaultError> {
    crate::biometrics::create_new_external_user_file_sync(path, bytes)
}

/// Generates a fresh version-4 random `Uuid` directly from the OS CSPRNG (`getrandom`).
///
/// # Arguments
/// * None.
///
/// # Returns
/// `Ok(Uuid)` containing 122 bits of CSPRNG entropy, or `Err(VaultError::Rng)` if the OS CSPRNG fails.
fn random_uuid() -> Result<Uuid, VaultError> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| VaultError::Rng)?;
    Ok(uuid::Builder::from_random_bytes(bytes).into_uuid())
}

/// Builds `DaemonResponse::BreachAuditStatus` for the active unlocked profile by combining current
/// vault breach candidates, persisted `breach_cache` entries, and live `BreachAuditCoordinator`
/// progress without resetting inactivity auto-lock.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `now` - Monotonic timestamp for background-safe session access.
///
/// # Returns
/// `Ok(DaemonResponse::BreachAuditStatus)` with projected findings and job phase, or
/// `Err(VaultError)` if the session is locked or candidate inspection fails.
fn get_breach_audit_status(
    inner: &Arc<ServerInner>,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    let status = lock_session(inner)?
        .project_breach_audit_status_background(now, &inner.breach_coordinator)?;
    Ok(DaemonResponse::BreachAuditStatus { status })
}

/// Launches a cancellable background `coyoted-breach-audit` worker thread for the bound unlocked
/// `(profile_id, unlock_epoch)` (checking password k-anonymity / offline raw dumps and optional
/// HIBP account breaches), persisting results only if that exact `(profile_id, unlock_epoch)`
/// remains unlocked upon completion.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state (caller must already have verified Lookout `StepUpAuth`).
/// * `profile_id` - Verified active profile UUID bound during Step-Up authorization.
/// * `unlock_epoch` - Verified monotonic unlock epoch bound during Step-Up authorization.
/// * `force_refresh` - When `true`, re-checks candidates even when unexpired cached results exist.
/// * `now` - Monotonic timestamp for session access.
///
/// # Returns
/// `Ok(DaemonResponse::BreachAuditStatus)` reflecting the newly started job, or `Err(VaultError)`
/// if the session is locked/switched, another job cannot be prepared, or thread spawning fails.
fn start_breach_audit(
    inner: &Arc<ServerInner>,
    profile_id: Uuid,
    unlock_epoch: u64,
    force_refresh: bool,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    let binding = SyncSessionBinding {
        profile_id,
        unlock_epoch,
        background: true,
    };
    let host_prefs = load_host_preferences(&inner.state_dir);
    let forbidden_roots = collect_forbidden_raw_dump_roots(&inner.state_dir, &inner.runtime_dir);
    let (settings, items, existing_cache) = lock_session(inner)?.with_vault_bound(
        now,
        binding.profile_id,
        binding.unlock_epoch,
        binding.background,
        |vault| {
            let settings = vault.integration_settings()?;
            let candidates = vault.collect_breach_audit_candidates()?;
            let security_state = vault.security_state()?;
            let existing_cache = security_state
                .breach_cache
                .clone()
                .into_iter()
                .map(|entry| (entry.item_id, entry))
                .collect();
            let items = prepare_breach_items(candidates);
            Ok((settings, items, existing_cache))
        },
    )?;
    let cancel_flag = inner.breach_coordinator.prepare_job(binding.profile_id)?;
    let job = PreparedBreachJob {
        profile_id: binding.profile_id,
        settings,
        local_raw_dump_path: host_prefs.hibp_raw_dump_path,
        forbidden_roots,
        force_refresh,
        items,
        existing_cache,
    };
    let worker_inner = Arc::clone(inner);
    let worker_flag = Arc::clone(&cancel_flag);
    let profile_id = binding.profile_id;
    let handle = thread::Builder::new()
        .name("coyoted-breach-audit".into())
        .spawn(move || {
            let still_unlocked = || -> bool {
                !worker_inner.shutdown.load(Ordering::SeqCst)
                    && session_matches_epoch(
                        &worker_inner,
                        binding.profile_id,
                        binding.unlock_epoch,
                    )
            };
            match run_breach_job_checks(
                &worker_inner.provider_registry,
                &worker_inner.breach_coordinator,
                job,
                &worker_flag,
                still_unlocked,
            ) {
                Ok((persisted, checked_at_unix)) => {
                    if worker_flag.load(Ordering::SeqCst) {
                        worker_inner.breach_coordinator.finish_job(
                            profile_id,
                            &worker_flag,
                            crate::protocol::BreachAuditPhase::Cancelled,
                            0,
                            0,
                            None,
                        );
                        return;
                    }
                    let saved = worker_inner.session.lock().ok().and_then(|mut s| {
                        s.with_vault_mut_bound(
                            Instant::now(),
                            binding.profile_id,
                            binding.unlock_epoch,
                            true,
                            |vault| vault.persist_breach_audit_cache(checked_at_unix, persisted),
                        )
                        .ok()
                    });
                    if saved.is_some() {
                        worker_inner.bump_vault_generation();
                        let (_, _, done, total, _) = worker_inner
                            .breach_coordinator
                            .snapshot_progress(profile_id);
                        worker_inner.breach_coordinator.finish_job(
                            profile_id,
                            &worker_flag,
                            crate::protocol::BreachAuditPhase::Completed,
                            total.max(done),
                            total.max(done),
                            None,
                        );
                    } else {
                        worker_inner.breach_coordinator.finish_job(
                            profile_id,
                            &worker_flag,
                            crate::protocol::BreachAuditPhase::Cancelled,
                            0,
                            0,
                            None,
                        );
                    }
                }
                Err(coyote_vault_integrations::IntegrationError::Cancelled) => {
                    worker_inner.breach_coordinator.finish_job(
                        profile_id,
                        &worker_flag,
                        crate::protocol::BreachAuditPhase::Cancelled,
                        0,
                        0,
                        None,
                    );
                }
                Err(err) => {
                    let message = map_integration_error(err).to_string();
                    let (_, _, done, total, _) = worker_inner
                        .breach_coordinator
                        .snapshot_progress(profile_id);
                    worker_inner.breach_coordinator.finish_job(
                        profile_id,
                        &worker_flag,
                        crate::protocol::BreachAuditPhase::Failed,
                        done,
                        total,
                        Some(message),
                    );
                }
            }
        })
        .map_err(VaultError::Io)?;
    inner.breach_coordinator.attach_worker(&cancel_flag, handle);
    get_breach_audit_status(inner, now)
}

/// Returns the current wall-clock UTC timestamp in whole seconds since `UNIX_EPOCH` as an `i64`.
///
/// # Arguments
/// * None.
///
/// # Returns
/// `Ok(i64)` with the current Unix timestamp, or `Err(VaultError::Crypto)` if the system clock
/// precedes `UNIX_EPOCH` or overflows `i64`.
fn current_unix_seconds() -> Result<i64, VaultError> {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| VaultError::Crypto("system clock is before the Unix epoch"))?
        .as_secs();
    i64::try_from(seconds).map_err(|_| VaultError::Crypto("system timestamp exceeds range"))
}

/// Returns the daemon's effective UTC Unix timestamp in seconds, adding any deterministic test
/// offset configured via [`DaemonServer::set_simulated_clock_offset_for_testing`] (`0` in production).
///
/// # Arguments
/// * `inner` - `ServerInner` owning `simulated_clock_offset_secs`.
///
/// # Returns
/// `Ok(i64)` effective Unix timestamp, or `Err(VaultError::Crypto)` on clock or overflow error.
fn server_unix_seconds(inner: &ServerInner) -> Result<i64, VaultError> {
    let base = current_unix_seconds()?;
    let offset = inner.simulated_clock_offset_secs.load(Ordering::SeqCst);
    let wall_jump = inner.simulated_wall_clock_jump_secs.load(Ordering::SeqCst);
    base.checked_add(offset)
        .and_then(|ts| ts.checked_add(wall_jump))
        .ok_or(VaultError::Crypto("system timestamp exceeds range"))
}

// ============================================================================
// Trusted Contact Emergency Recovery (`ADR-036`)
// ============================================================================

/// HKDF-SHA384 `info` label deriving the single-use AES-256-GCM subkey sealing `<state_dir>/emergency-recovery/active.bin`.
const EMERGENCY_CEREMONY_STATE_SUBKEY: &[u8] = b"coyote:v1:cnsa2:emergency-ceremony-state-subkey";
/// AES-256-GCM AAD binding `<state_dir>/emergency-recovery/active.bin` ciphertexts.
const EMERGENCY_CEREMONY_STATE_AAD: &[u8] = b"coyote:v1:cnsa2:emergency-ceremony-state-aad:v1";
/// Maximum lifetime (`7` days) of an unfinished pre-auth emergency recovery ceremony on disk.
const EMERGENCY_CEREMONY_TTL_SECS: i64 = 7 * 86_400;
/// Maximum size (`512 KiB`) accepted when reading `<state_dir>/emergency-recovery/active.bin`.
const MAX_EMERGENCY_CEREMONY_FILE_BYTES: u64 = 512 * 1024;
/// Maximum backward wall-clock drift (`300s`) tolerated during a Trusted Contact waiting period.
const GUARDIAN_CLOCK_ROLLBACK_TOLERANCE_SECS: i64 = 300;

/// Borrowed parameters for `DaemonRequest::ConfigureEmergencyRecovery`.
struct ConfigureEmergencyOptions<'a> {
    owner_display_name: Option<&'a str>,
    threshold: u8,
    cooldown_hours: u16,
    verification_question: Option<&'a str>,
    guardians: &'a [crate::protocol::GuardianEnrollmentInput],
    invite_out_dir: Option<&'a Path>,
    current: &'a FactorCredentials,
}

/// Borrowed parameters for `DaemonRequest::CompleteEmergencyRecovery`.
struct CompleteEmergencyOptions<'a> {
    display_name: Option<&'a str>,
    new_master_password: &'a SensitiveString,
    remember_in_keychain: bool,
    keyfile_path: Option<&'a PathBuf>,
    enroll_biometric_requested: bool,
}

/// Authenticated `0x07` Emergency Capsule metadata persisted inside `active.bin` once a contact's
/// `CYEL1` Locator Reply has been applied and $K_{\text{loc}}$ has been zeroized.
#[derive(Clone, Serialize, serde::Deserialize, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct DiscoveredEmergencyCapsule {
    channel_hex: String,
    capsule_object_id: [u8; 16],
    capsule_body: coyote_vault_core::emergency::EmergencyCapsuleBody,
}

/// Pre-auth recovering-device state AEAD-sealed in `<state_dir>/emergency-recovery/active.bin`.
#[derive(Serialize, serde::Deserialize, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct PersistedEmergencyCeremony {
    #[zeroize(skip)]
    format_version: u16,
    #[zeroize(skip)]
    data_dir: PathBuf,
    requester_note: Option<String>,
    #[zeroize(skip)]
    created_at_unix: i64,
    #[zeroize(skip)]
    expires_at_unix: i64,
    recovery_seed_base64: Zeroizing<String>,
    #[serde(default)]
    recovery_public_key: Option<RecipientKeyBundle>,
    discovered: Option<DiscoveredEmergencyCapsule>,
    collected_shares: Vec<(u8, [u8; 32])>,
}

/// Projects an optional core [`coyote_vault_core::emergency::EmergencyPolicyRecord`] into an IPC
/// [`crate::protocol::EmergencyRecoveryStatusView`].
///
/// # Arguments
/// * `policy` - Optional decrypted owner `EmergencyPolicyRecord`.
///
/// # Returns
/// [`crate::protocol::EmergencyRecoveryStatusView`] describing active/inactive emergency policy state.
fn project_emergency_policy_view(
    policy: Option<coyote_vault_core::emergency::EmergencyPolicyRecord>,
) -> crate::protocol::EmergencyRecoveryStatusView {
    let Some(policy) = policy else {
        return crate::protocol::EmergencyRecoveryStatusView::default();
    };
    if !policy.active {
        return crate::protocol::EmergencyRecoveryStatusView {
            active: false,
            relationship_id: Some(policy.relationship_id),
            owner_display_name: (!policy.owner_display_name.is_empty())
                .then_some(policy.owner_display_name.clone()),
            policy_epoch: policy.policy_epoch,
            threshold: 0,
            total_guardians: 0,
            cooldown_hours: policy.cooldown_hours,
            verification_question: None,
            guardians: Vec::new(),
        };
    }
    let total_guardians = u8::try_from(policy.guardians.len()).unwrap_or(0);
    let guardians = policy
        .guardians
        .iter()
        .map(|g| crate::protocol::EnrolledGuardianView {
            guardian_index: g.guardian_index,
            label: g.label.clone(),
            fingerprint: g.fingerprint.clone(),
            public_key: g.public_key_bundle.clone(),
        })
        .collect();
    crate::protocol::EmergencyRecoveryStatusView {
        active: true,
        relationship_id: Some(policy.relationship_id),
        owner_display_name: Some(policy.owner_display_name.clone()),
        policy_epoch: policy.policy_epoch,
        threshold: policy.threshold,
        total_guardians,
        cooldown_hours: policy.cooldown_hours,
        verification_question: policy.verification_question.clone(),
        guardians,
    }
}

/// Re-anchors a monotonic `Instant` waiting-timer entry in `ServerInner.guardian_claim_timers`
/// after a daemon restart whenever `required_hours > 0`, no valid entry exists for
/// `(pass_id, claim.request_id)`, and the remaining cooldown duration computed from
/// `now_unix.max(claim.last_observed_unix).saturating_sub(claim.started_at_unix)` is non-zero.
///
/// # Arguments
/// * `inner` - `ServerInner` holding `guardian_claim_timers` and `simulated_clock_offset_secs`.
/// * `pass_id` - `GuardianPass` UUID.
/// * `claim` - Decrypted [`coyote_vault_core::emergency::PendingGuardianClaim`].
/// * `required_hours` - Effective waiting period in hours (`0 | 24 | 48 | 72`).
/// * `now_unix` - Effective daemon Unix timestamp in seconds.
///
/// # Returns
/// `()` after ensuring `(pass_id, claim.request_id)` has a monotonic `Instant` anchor when `remaining_secs > 0`.
fn ensure_monotonic_guardian_timer_anchored(
    inner: &ServerInner,
    pass_id: Uuid,
    claim: &coyote_vault_core::emergency::PendingGuardianClaim,
    required_hours: u16,
    now_unix: i64,
) {
    if required_hours == 0 {
        return;
    }
    let required_secs = u64::from(required_hours).saturating_mul(3600);
    let observed_unix = now_unix.max(claim.last_observed_unix);
    let elapsed_secs =
        u64::try_from(observed_unix.saturating_sub(claim.started_at_unix)).unwrap_or(0);
    let remaining_secs = required_secs.saturating_sub(elapsed_secs);
    if remaining_secs == 0 {
        return;
    }
    let current_offset = inner.simulated_clock_offset_secs.load(Ordering::SeqCst);
    if let Ok(mut timers) = inner.guardian_claim_timers.lock() {
        let has_valid_entry =
            timers
                .get(&pass_id)
                .is_some_and(|(stored_req_id, _, _, anchor_unix)| {
                    bool::from(stored_req_id.ct_eq(&claim.request_id))
                        && *anchor_unix >= claim.started_at_unix
                });
        if !has_valid_entry {
            timers.insert(
                pass_id,
                (
                    claim.request_id,
                    Instant::now(),
                    current_offset,
                    observed_unix,
                ),
            );
        }
    }
}

/// Reports whether any same-daemon monotonic timer entry in `ServerInner.guardian_claim_timers`
/// for `(pass_id, request_id)` has satisfied `required_hours` (accounting for simulated test clock offsets).
///
/// # Arguments
/// * `inner` - `ServerInner` holding `guardian_claim_timers` and `simulated_clock_offset_secs`.
/// * `pass_id` - `GuardianPass` UUID.
/// * `request_id` - 48-byte `SHA-384` recovery request identifier.
/// * `claim_started_at_unix` - Persisted Unix start timestamp of `active_claim`.
/// * `required_hours` - Effective waiting period in hours (`0 | 24 | 48 | 72`).
///
/// # Returns
/// `(monotonic_ready, monotonic_remaining_secs)` combining pre-anchor wall-clock progress prior to
/// daemon re-anchoring with same-daemon monotonic `Instant` progress since `anchor_instant`.
fn check_monotonic_guardian_timer(
    inner: &ServerInner,
    pass_id: Uuid,
    request_id: &[u8; 48],
    claim_started_at_unix: i64,
    required_hours: u16,
) -> (bool, u64) {
    if required_hours == 0 {
        return (true, 0);
    }
    let required_secs = u64::from(required_hours).saturating_mul(3600);
    let Ok(guard) = inner.guardian_claim_timers.lock() else {
        return (false, required_secs);
    };
    let Some((stored_req_id, anchor_instant, anchor_offset, anchor_unix)) = guard.get(&pass_id)
    else {
        return (true, 0);
    };
    if !bool::from(stored_req_id.ct_eq(request_id)) || *anchor_unix < claim_started_at_unix {
        return (true, 0);
    }
    let pre_anchor_elapsed =
        u64::try_from(anchor_unix.saturating_sub(claim_started_at_unix)).unwrap_or(0);
    let real_elapsed = Instant::now()
        .saturating_duration_since(*anchor_instant)
        .as_secs();
    let current_offset = inner.simulated_clock_offset_secs.load(Ordering::SeqCst);
    let simulated_advance =
        u64::try_from(current_offset.saturating_sub(*anchor_offset)).unwrap_or(0);
    let effective_elapsed = pre_anchor_elapsed
        .saturating_add(real_elapsed)
        .saturating_add(simulated_advance);
    if effective_elapsed >= required_secs {
        (true, 0)
    } else {
        (false, required_secs.saturating_sub(effective_elapsed))
    }
}

/// Projects a [`coyote_vault_core::emergency::PendingGuardianClaim`] into an IPC
/// [`crate::protocol::PendingGuardianClaimView`] combining wall-clock and monotonic timer state.
///
/// # Arguments
/// * `inner` - `ServerInner` holding monotonic timer anchors.
/// * `pass_id` - `GuardianPass` UUID.
/// * `cooldown_hours` - Configured waiting period in hours on the `GuardianPass`.
/// * `claim` - Decrypted `PendingGuardianClaim`.
/// * `now_unix` - Effective daemon Unix timestamp in seconds.
///
/// # Returns
/// [`crate::protocol::PendingGuardianClaimView`] with `remaining_seconds` and `ready` flags.
fn project_pending_claim_view(
    inner: &ServerInner,
    pass_id: Uuid,
    cooldown_hours: u16,
    claim: &coyote_vault_core::emergency::PendingGuardianClaim,
    now_unix: i64,
) -> crate::protocol::PendingGuardianClaimView {
    let recovery_fp = claim
        .recovery_public_key
        .to_public_key()
        .map(|pk| pk.short_fingerprint())
        .unwrap_or_default();
    let wall_remaining = u64::try_from(claim.unlocks_at_unix.saturating_sub(now_unix)).unwrap_or(0);
    ensure_monotonic_guardian_timer_anchored(inner, pass_id, claim, cooldown_hours, now_unix);
    let (mono_ready, mono_remaining) = check_monotonic_guardian_timer(
        inner,
        pass_id,
        &claim.request_id,
        claim.started_at_unix,
        cooldown_hours,
    );
    let remaining_seconds = wall_remaining.max(mono_remaining);
    let clock_intact =
        now_unix.saturating_add(GUARDIAN_CLOCK_ROLLBACK_TOLERANCE_SECS) >= claim.last_observed_unix;
    let ready = clock_intact && now_unix >= claim.unlocks_at_unix && mono_ready;
    crate::protocol::PendingGuardianClaimView {
        request_id_hex: coyote_vault_core::sync::hex_lower(&claim.request_id),
        recovery_fingerprint: recovery_fp,
        sas_words: claim.sas_words.clone(),
        requester_note: claim.requester_note.clone(),
        started_at_unix: claim.started_at_unix,
        unlocks_at_unix: claim.unlocks_at_unix,
        remaining_seconds,
        ready,
    }
}

/// Projects a `(pass_id, GuardianPassMeta)` pair into an IPC [`crate::protocol::GuardianPassView`].
///
/// # Arguments
/// * `inner` - `ServerInner` holding monotonic timer anchors.
/// * `pass_id` - `GuardianPass` UUID.
/// * `meta` - Decrypted `GuardianPassMeta`.
/// * `now_unix` - Effective daemon Unix timestamp in seconds.
///
/// # Returns
/// [`crate::protocol::GuardianPassView`] for CLI and desktop rendering.
fn project_guardian_pass_view(
    inner: &ServerInner,
    pass_id: Uuid,
    meta: &coyote_vault_core::emergency::GuardianPassMeta,
    now_unix: i64,
) -> crate::protocol::GuardianPassView {
    if meta.active_claim.is_none()
        && let Ok(mut timers) = inner.guardian_claim_timers.lock()
    {
        timers.remove(&pass_id);
    }
    let active_claim = meta.active_claim.as_ref().map(|claim| {
        project_pending_claim_view(inner, pass_id, meta.cooldown_hours, claim, now_unix)
    });
    crate::protocol::GuardianPassView {
        pass_id,
        relationship_id: meta.relationship_id,
        owner_display_name: meta.owner_display_name.clone(),
        guardian_index: meta.guardian_index,
        guardian_fingerprint: meta.guardian_fingerprint.clone(),
        threshold: meta.threshold,
        total_guardians: meta.total_guardians,
        cooldown_hours: meta.cooldown_hours,
        verification_question: meta.verification_question.clone(),
        accepted_at_unix: meta.accepted_at_unix,
        active_claim,
    }
}

/// Returns the current Emergency Recovery policy posture for the active unlocked vault.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `now` - Monotonic timestamp for active-session lookup.
///
/// # Returns
/// `Ok(DaemonResponse::EmergencyRecoveryStatus)` or `Err(VaultError)` if locked or corrupted.
fn get_emergency_recovery_status(
    inner: &Arc<ServerInner>,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    let policy = lock_session(inner)?.with_vault(now, Vault::emergency_policy)?;
    Ok(DaemonResponse::EmergencyRecoveryStatus {
        status: project_emergency_policy_view(policy),
    })
}

/// Exports the active unlocked vault's post-quantum `RecipientKeyBundle` Contact Card to `out_path`.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `out_path` - Destination `.coyote-contact` file path outside protected directories.
/// * `now` - Monotonic timestamp for active-session lookup.
///
/// # Returns
/// `Ok(DaemonResponse::PathWritten)` once durably written, or `Err(VaultError)` on path or lock error.
fn export_contact_card_to_path(
    inner: &Arc<ServerInner>,
    out_path: &Path,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    let (validated_out, profile_id, unlock_epoch) = validate_new_output(inner, out_path, now)?;
    let bundle = lock_session(inner)?.with_vault_bound(
        Instant::now().max(now),
        profile_id,
        unlock_epoch,
        false,
        |vault| Ok(RecipientKeyBundle::from_public_key(vault.public_key())),
    )?;
    write_json_new(&validated_out, &bundle)?;
    Ok(DaemonResponse::PathWritten {
        path: validated_out,
    })
}

/// Loads and validates a contact's `.coyote-contact` `RecipientKeyBundle` file from `input_path`.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `input_path` - Untrusted path to a `.coyote-contact` JSON file.
/// * `now` - Monotonic timestamp for active-session protected-path validation.
///
/// # Returns
/// `Ok(DaemonResponse::ContactCardLoaded)` with verified 32-hex fingerprint and optional filename
/// label hint, or `Err(VaultError)` if `input_path` overlaps protected state or holds an invalid key.
fn load_contact_card_from_path(
    inner: &Arc<ServerInner>,
    input_path: &Path,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    let (validated_in, profile_id, unlock_epoch) = validate_input(inner, input_path, now)?;
    let bundle: RecipientKeyBundle = read_json_bounded(&validated_in)?;
    let pk = bundle.to_public_key()?;
    let owner_pk = lock_session(inner)?.with_vault_bound(
        Instant::now().max(now),
        profile_id,
        unlock_epoch,
        false,
        |vault| Ok(vault.public_key().clone()),
    )?;
    if pk == owner_pk {
        return Err(VaultError::Crypto(
            "cannot enroll your own vault Contact Card as a Trusted Contact",
        ));
    }
    let fingerprint = pk.short_fingerprint();
    let label_hint = validated_in
        .file_stem()
        .and_then(|stem| stem.to_str())
        .map(str::trim)
        .filter(|stem| {
            !stem.is_empty()
                && stem.chars().count() <= 64
                && !stem
                    .chars()
                    .any(|c| c.is_control() || coyote_vault_core::envelope::is_bidi_control(c))
        })
        .map(str::to_owned);
    Ok(DaemonResponse::ContactCardLoaded {
        label_hint,
        fingerprint,
        public_key: bundle,
    })
}

/// Sanitizes a contact label into an ASCII filename slug for `.coyote-guardian` export directories.
///
/// # Arguments
/// * `label` - Validated contact display label.
///
/// # Returns
/// Non-empty lowercase ASCII slug (`<= 32` chars).
fn guardian_filename_slug(label: &str) -> String {
    let mut slug = String::new();
    for ch in label.chars() {
        if slug.len() >= 32 {
            break;
        }
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
        } else if (ch == ' ' || ch == '-' || ch == '_') && !slug.ends_with('-') && !slug.is_empty()
        {
            slug.push('-');
        }
    }
    while slug.ends_with('-') {
        slug.pop();
    }
    if slug.is_empty() {
        "contact".to_owned()
    } else {
        slug
    }
}

/// Configures or updates Trusted Contact Emergency Recovery (`ConfigureEmergencyRecovery`),
/// verifying human credentials first, validating any optional `invite_out_dir` pre-commit,
/// sealing and publishing the `0x07` Emergency Capsule and `0x02` policy delta to `<data_dir>`,
/// and returning hybrid-KEM-encrypted `CYGI1` Guardian Invites.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `options` - [`ConfigureEmergencyOptions`] specifying threshold, cooldown, contacts, and human credentials.
/// * `now` - Monotonic timestamp for session verification.
///
/// # Returns
/// `Ok(DaemonResponse::EmergencyRecoveryConfigured)` with policy status and per-contact invites,
/// or `Err(VaultError)` on credential, policy, self/duplicate-contact, or path validation failure.
fn configure_emergency_recovery(
    inner: &Arc<ServerInner>,
    options: ConfigureEmergencyOptions<'_>,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    validate_master_password(&options.current.master_password)?;
    let verified = verify_human_credentials_for_security_op(inner, options.current, now)?;

    let mut planned_invite_paths: Vec<PathBuf> = Vec::new();
    if let Some(out_dir) = options.invite_out_dir {
        let meta = fs::symlink_metadata(out_dir)?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(VaultError::Crypto(
                "guardian invite output directory must be an existing non-symlink directory",
            ));
        }
        for idx in 0..options.guardians.len() {
            let Some(g) = options.guardians.get(idx) else {
                return Err(VaultError::Serialization);
            };
            let fname = format!(
                "guardian-{}-{}.coyote-guardian",
                idx + 1,
                guardian_filename_slug(&g.label)
            );
            let candidate_raw = out_dir.join(fname);
            let (validated_path, val_pid, val_epoch) =
                validate_new_output(inner, &candidate_raw, Instant::now().max(now))?;
            if val_pid != verified.profile_id || val_epoch != verified.unlock_epoch {
                return Err(VaultError::AuthenticationFailed);
            }
            planned_invite_paths.push(validated_path);
        }
    }

    let _sync_guard = lock_sync_for_profile(inner, verified.profile_id)?;
    let (active_profile, current_epoch) =
        lock_session(inner)?.unlocked_profile_with_epoch(Instant::now().max(now))?;
    if verified.profile_id != active_profile.profile_id || verified.unlock_epoch != current_epoch {
        return Err(VaultError::AuthenticationFailed);
    }
    let data_dir = validate_data_dir_isolation(
        &active_profile.data_dir,
        &inner.state_dir,
        &inner.runtime_dir,
        false,
    )?;
    let binding = SyncSessionBinding {
        profile_id: verified.profile_id,
        unlock_epoch: verified.unlock_epoch,
        background: false,
    };
    let slot_id = verified.slot.slot_id;
    let prepared_creds = verified.prepared;
    let resolved_owner_name = options
        .owner_display_name
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .unwrap_or(active_profile.display_name.as_str())
        .to_owned();
    let spec = coyote_vault_core::storage::EmergencyPolicySpec {
        owner_display_name: resolved_owner_name,
        threshold: options.threshold,
        cooldown_hours: options.cooldown_hours,
        verification_question: options.verification_question.map(str::to_owned),
        guardians: options
            .guardians
            .iter()
            .map(|g| coyote_vault_core::storage::GuardianEnrollmentInput {
                label: g.label.clone(),
                public_key_bundle: g.public_key.clone(),
            })
            .collect(),
    };
    let now_unix = server_unix_seconds(inner)?;
    let configured = sync_write(inner, Instant::now().max(now), binding, |vault| {
        vault.configure_emergency_recovery(
            prepared_creds.factors(Some(slot_id))?,
            spec.clone(),
            now_unix,
        )
    })?;
    let policy = configured.policy;
    let invites = configured.invites;

    // Immediately publish `0x07` and export the `0x02` `EmergencyPolicyRecord` delta to `<data_dir>`
    // so clean-device recovery works immediately even before the next background autosync tick.
    if let Err(sync_err) = sync_pool(inner, &data_dir, binding, None) {
        ensure_sync_write_allowed(inner, binding)?;
        if let Ok(mut slot) = inner.last_sync_error.lock() {
            *slot = Some(format!(
                "Emergency Recovery saved locally; Vault Data Folder publication will retry automatically ({sync_err})."
            ));
        }
    }
    ensure_sync_write_allowed(inner, binding)?;

    let mut written_invite_paths: Vec<PathBuf> = Vec::with_capacity(planned_invite_paths.len());
    let mut invite_views = Vec::with_capacity(invites.len());
    let write_invites_res = (|| -> Result<(), VaultError> {
        for (idx, (meta, token_str)) in invites.into_iter().enumerate() {
            ensure_sync_write_allowed(inner, binding)?;
            let token = Zeroizing::new(token_str);
            let saved_path = if let Some(path) = planned_invite_paths.get(idx) {
                let mut file_bytes = Zeroizing::new(Vec::with_capacity(token.len() + 1));
                file_bytes.extend_from_slice(token.as_bytes());
                file_bytes.push(b'\n');
                write_new_restricted_user_file(path, file_bytes.as_slice())?;
                written_invite_paths.push(path.clone());
                Some(path.clone())
            } else {
                None
            };
            invite_views.push(crate::protocol::IssuedGuardianInviteView {
                guardian_index: meta.guardian_index,
                label: meta.label.clone(),
                fingerprint: meta.fingerprint.clone(),
                invite_token: SensitiveString::new(token.as_str()),
                saved_path,
            });
        }
        ensure_sync_write_allowed(inner, binding)?;
        Ok(())
    })();
    if let Err(err) = write_invites_res {
        for path in &written_invite_paths {
            let _ = zero_wipe_and_remove_file(path);
        }
        return Err(err);
    }
    Ok(DaemonResponse::EmergencyRecoveryConfigured {
        status: project_emergency_policy_view(Some(policy)),
        invites: invite_views,
    })
}

/// Validates and writes a `CYGI1-...` Guardian Invite token to a brand-new `.coyote-guardian` file.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `invite_token` - Armored `CYGI1-...` Guardian Invite token.
/// * `out_path` - Proposed new file path outside protected directories.
/// * `now` - Monotonic timestamp for active-session verification.
///
/// # Returns
/// `Ok(DaemonResponse::PathWritten)` once written with `0600` permissions, or `Err(VaultError)`.
fn save_guardian_invite_to_path(
    inner: &Arc<ServerInner>,
    invite_token: &SensitiveString,
    out_path: &Path,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    let parsed =
        coyote_vault_core::emergency::GuardianInvitePayload::decode_token(invite_token.as_str())?;
    let canonical = parsed.encode_token()?;
    let (validated_out, profile_id, unlock_epoch) = validate_new_output(inner, out_path, now)?;
    lock_session(inner)?.with_vault_bound(
        Instant::now().max(now),
        profile_id,
        unlock_epoch,
        false,
        |_| Ok(()),
    )?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(canonical.len() + 1));
    bytes.extend_from_slice(canonical.as_bytes());
    bytes.push(b'\n');
    write_new_restricted_user_file(&validated_out, bytes.as_slice())?;
    Ok(DaemonResponse::PathWritten {
        path: validated_out,
    })
}

/// Disables Trusted Contact Emergency Recovery for the active vault, unlinking the superseded
/// `0x07` Emergency Capsule from `<data_dir>/<channel>/` and re-quantizing decoy chaff to `Quantum: 8`.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `current` - Human `FactorCredentials` authorizing deactivation.
/// * `now` - Monotonic timestamp for session verification.
///
/// # Returns
/// `Ok(DaemonResponse::EmergencyRecoveryStatus)` (`active: false`), or `Err(VaultError)`.
fn disable_emergency_recovery(
    inner: &Arc<ServerInner>,
    current: &FactorCredentials,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    validate_master_password(&current.master_password)?;
    let verified = verify_human_credentials_for_security_op(inner, current, now)?;
    let _sync_guard = lock_sync_for_profile(inner, verified.profile_id)?;
    let (active_profile, current_epoch) =
        lock_session(inner)?.unlocked_profile_with_epoch(Instant::now().max(now))?;
    if verified.profile_id != active_profile.profile_id || verified.unlock_epoch != current_epoch {
        return Err(VaultError::AuthenticationFailed);
    }
    let data_dir = validate_data_dir_isolation(
        &active_profile.data_dir,
        &inner.state_dir,
        &inner.runtime_dir,
        false,
    )?;
    let binding = SyncSessionBinding {
        profile_id: verified.profile_id,
        unlock_epoch: verified.unlock_epoch,
        background: false,
    };
    let slot_id = verified.slot.slot_id;
    let prepared_creds = verified.prepared;
    let now_unix = server_unix_seconds(inner)?;
    let (channel_hex, policy) = sync_write(inner, Instant::now().max(now), binding, |vault| {
        let channel_hex = vault.sync_channel_id_hex()?;
        let _ =
            vault.disable_emergency_recovery(prepared_creds.factors(Some(slot_id))?, now_unix)?;
        let policy = vault.emergency_policy()?;
        Ok((channel_hex, policy))
    })?;
    if let Ok(transport) = BlindSyncPool::new(data_dir.clone()) {
        let _ = purge_retired_emergency_capsules_daemon(
            inner,
            Instant::now().max(now),
            binding,
            &transport,
            &channel_hex,
        );
        if let Err(sync_err) = sync_pool(inner, &data_dir, binding, None) {
            ensure_sync_write_allowed(inner, binding)?;
            if let Ok(mut slot) = inner.last_sync_error.lock() {
                *slot = Some(format!(
                    "Emergency Recovery disabled locally; Vault Data Folder cleanup will retry automatically ({sync_err})."
                ));
            }
        }
    }
    ensure_sync_write_allowed(inner, binding)?;
    Ok(DaemonResponse::EmergencyRecoveryStatus {
        status: project_emergency_policy_view(policy),
    })
}

/// Accepts an armored `CYGI1-...` Guardian Invite token into the active unlocked vault.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `invite_token` - Armored `CYGI1-...` Guardian Invite token.
/// * `now` - Monotonic timestamp for active-session lookup.
///
/// # Returns
/// `Ok(DaemonResponse::GuardianPassAccepted)` with the persisted [`crate::protocol::GuardianPassView`],
/// or `Err(VaultError)` if locked, malformed, or addressed to a different vault's hybrid key.
fn accept_guardian_invite_token(
    inner: &Arc<ServerInner>,
    invite_token: &SensitiveString,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    let now_unix = server_unix_seconds(inner)?;
    let (pass_id, meta) = lock_session(inner)?.with_vault_mut(now, |vault| {
        vault.accept_guardian_invite(invite_token.as_str(), now_unix)
    })?;
    Ok(DaemonResponse::GuardianPassAccepted {
        pass: project_guardian_pass_view(inner, pass_id, &meta, now_unix),
    })
}

/// Reads a `.coyote-guardian` file from `input_path` and accepts its `CYGI1-...` Guardian Invite
/// into the bound unlocked vault.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `input_path` - Untrusted path to a `.coyote-guardian` invite file.
/// * `now` - Monotonic timestamp for active-session verification.
///
/// # Returns
/// `Ok(DaemonResponse::GuardianPassAccepted)` or `Err(VaultError)` on path, format, or key mismatch.
fn accept_guardian_invite_from_path(
    inner: &Arc<ServerInner>,
    input_path: &Path,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    let (validated_in, profile_id, unlock_epoch) = validate_input(inner, input_path, now)?;
    let raw_bytes = read_file_bounded(
        &validated_in,
        (coyote_vault_core::emergency::MAX_EMERGENCY_TOKEN_BYTES * 2) as u64,
    )?;
    let text = Zeroizing::new(
        std::str::from_utf8(raw_bytes.as_slice())
            .map_err(|_| VaultError::Serialization)?
            .to_owned(),
    );
    let now_unix = server_unix_seconds(inner)?;
    let (pass_id, meta) = lock_session(inner)?.with_vault_mut_bound(
        Instant::now().max(now),
        profile_id,
        unlock_epoch,
        false,
        |vault| vault.accept_guardian_invite(text.as_str(), now_unix),
    )?;
    Ok(DaemonResponse::GuardianPassAccepted {
        pass: project_guardian_pass_view(inner, pass_id, &meta, now_unix),
    })
}

/// Lists all Trusted Contact Passes (`RecordKind::GuardianPass`) held in the active unlocked vault.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `now` - Monotonic timestamp for active-session lookup.
///
/// # Returns
/// `Ok(DaemonResponse::GuardianPasses)` sorted deterministically, or `Err(VaultError)` if locked.
fn list_guardian_passes(
    inner: &Arc<ServerInner>,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    let now_unix = server_unix_seconds(inner)?;
    let passes = lock_session(inner)?.with_vault(now, Vault::list_guardian_passes)?;
    let views = passes
        .iter()
        .map(|(id, meta)| project_guardian_pass_view(inner, *id, meta, now_unix))
        .collect();
    Ok(DaemonResponse::GuardianPasses { passes: views })
}

/// Tombstones a `GuardianPass` in the active unlocked vault and removes any monotonic timer entry.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `pass_id` - `GuardianPass` UUID to remove.
/// * `now` - Monotonic timestamp for active-session lookup.
///
/// # Returns
/// `Ok(DaemonResponse::Ack)` once deleted, or `Err(VaultError)` if locked or not found.
fn delete_guardian_pass(
    inner: &Arc<ServerInner>,
    pass_id: Uuid,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    let now_unix = server_unix_seconds(inner)?;
    lock_session(inner)?.with_vault_mut(now, |vault| {
        vault.delete_guardian_pass(&pass_id, now_unix)?;
        if let Ok(mut timers) = inner.guardian_claim_timers.lock() {
            timers.remove(&pass_id);
        }
        Ok(())
    })?;
    Ok(DaemonResponse::Ack)
}

/// Inspects a pasted `CYER1-...` recovery request against the contact's held `GuardianPass` records
/// without mutating vault state, deriving the 4-Word Safety Phrase and waiting-timer status.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `pass_id` - Optional explicit `GuardianPass` UUID selected by the contact.
/// * `request_token` - Armored `CYER1-...` recovery request token.
/// * `now` - Monotonic timestamp for active-session lookup.
///
/// # Returns
/// `Ok(DaemonResponse::EmergencyRecoveryRequestInspected)` or `Err(VaultError)` on invalid token.
fn inspect_emergency_recovery_request(
    inner: &Arc<ServerInner>,
    pass_id: Option<Uuid>,
    request_token: &SensitiveString,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    let (req, recovery_pk) = coyote_vault_core::emergency::EmergencyRecoveryRequest::decode_token(
        request_token.as_str(),
    )?;
    let request_id = coyote_vault_core::emergency::compute_emergency_request_id(&recovery_pk);
    let sas_static = req.sas_words(&recovery_pk);
    let sas_words = sas_static.map(str::to_owned);
    let now_unix = server_unix_seconds(inner)?;

    let matched = lock_session(inner)?.with_vault(now, |vault| {
        if recovery_pk == *vault.public_key() {
            return Err(VaultError::Crypto(
                "recovery request public key cannot match the guardian vault identity",
            ));
        }
        let passes = vault.list_guardian_passes()?;
        if let Some(explicit_id) = pass_id {
            let meta = vault.get_guardian_pass(&explicit_id)?;
            if let Some(rid) = req.relationship_id
                && rid != meta.relationship_id
            {
                return Err(VaultError::AuthenticationFailed);
            }
            return Ok(Some((explicit_id, meta)));
        }
        if let Some(rid) = req.relationship_id {
            let mut by_rel = passes
                .into_iter()
                .filter(|(_, m)| m.relationship_id == rid)
                .collect::<Vec<_>>();
            if by_rel.len() == 1 {
                return Ok(by_rel.pop());
            }
            return Ok(None);
        }
        if passes.len() == 1 {
            let mut single = passes;
            return Ok(single.pop());
        }
        Ok(None)
    })?;

    let (
        matched_pass_id,
        relationship_id,
        owner_display_name,
        guardian_index,
        threshold,
        total_guardians,
        cooldown_hours,
        verification_question,
        active_claim_view,
        matches_active_claim,
    ) = match matched {
        Some((pid, meta)) => {
            let matches_claim = meta
                .active_claim
                .as_ref()
                .is_some_and(|c| bool::from(c.request_id.ct_eq(&request_id)));
            let claim_view = meta
                .active_claim
                .as_ref()
                .map(|c| project_pending_claim_view(inner, pid, meta.cooldown_hours, c, now_unix));
            (
                Some(pid),
                Some(meta.relationship_id),
                Some(meta.owner_display_name.clone()),
                Some(meta.guardian_index),
                Some(meta.threshold),
                Some(meta.total_guardians),
                Some(meta.cooldown_hours),
                meta.verification_question.clone(),
                claim_view,
                matches_claim,
            )
        }
        None => (
            None,
            req.relationship_id,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            false,
        ),
    };

    Ok(DaemonResponse::EmergencyRecoveryRequestInspected {
        inspection: crate::protocol::EmergencyRequestInspectionView {
            pass_id: matched_pass_id,
            relationship_id,
            owner_display_name,
            guardian_index,
            threshold,
            total_guardians,
            cooldown_hours,
            verification_question,
            request_id_hex: coyote_vault_core::sync::hex_lower(&request_id),
            recovery_fingerprint: recovery_pk.short_fingerprint(),
            sas_words,
            requester_note: req.requester_note.clone(),
            active_claim: active_claim_view,
            matches_active_claim,
        },
    })
}

/// Verifies the contact's human Master Password (screening Distress PIN outside `Session`),
/// validates `CYER1`, and starts (or idempotently ratchets) the contact's waiting timer.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `pass_id` - `GuardianPass` UUID being claimed.
/// * `request_token` - Armored `CYER1-...` recovery request token.
/// * `current` - Contact's human `FactorCredentials`.
/// * `now` - Monotonic timestamp for session verification.
///
/// # Returns
/// `Ok(DaemonResponse::GuardianPassUpdated)` with updated waiting-timer state, or `Err(VaultError)`.
fn start_guardian_recovery_claim(
    inner: &Arc<ServerInner>,
    pass_id: Uuid,
    request_token: &SensitiveString,
    current: &FactorCredentials,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    validate_master_password(&current.master_password)?;
    let verified = verify_human_credentials_for_security_op(inner, current, now)?;
    let (req, recovery_pk) = coyote_vault_core::emergency::EmergencyRecoveryRequest::decode_token(
        request_token.as_str(),
    )?;
    let request_id = coyote_vault_core::emergency::compute_emergency_request_id(&recovery_pk);
    let sas_words = req.sas_words(&recovery_pk).map(str::to_owned);
    let now_unix = server_unix_seconds(inner)?;
    let current_offset = inner.simulated_clock_offset_secs.load(Ordering::SeqCst);

    let updated_meta = lock_session(inner)?.with_vault_mut_bound(
        Instant::now().max(now),
        verified.profile_id,
        verified.unlock_epoch,
        false,
        |vault| {
            if recovery_pk == *vault.public_key() {
                return Err(VaultError::Crypto(
                    "recovery request public key cannot match the guardian vault identity",
                ));
            }
            let (pass, persisted_causal_floor) = vault.get_guardian_pass_with_floor(&pass_id)?;
            if let Some(rid) = req.relationship_id
                && rid != pass.relationship_id
            {
                return Err(VaultError::AuthenticationFailed);
            }
            if now_unix.saturating_add(GUARDIAN_CLOCK_ROLLBACK_TOLERANCE_SECS)
                < persisted_causal_floor
            {
                return Err(VaultError::Crypto(
                    "system clock moved backward during waiting period",
                ));
            }
            if let Some(ref existing) = pass.active_claim
                && bool::from(existing.request_id.ct_eq(&request_id))
            {
                let mut bounded_now = now_unix;
                if let Ok(timers) = inner.guardian_claim_timers.lock()
                    && let Some((stored_id, anchor_inst, anchor_offset, anchor_unix)) =
                        timers.get(&pass_id)
                    && bool::from(stored_id.ct_eq(&request_id))
                    && *anchor_unix >= existing.started_at_unix
                    && *anchor_unix >= persisted_causal_floor
                {
                    let mono_secs = i64::try_from(anchor_inst.elapsed().as_secs()).unwrap_or(0);
                    let offset_delta = current_offset.saturating_sub(*anchor_offset).max(0);
                    let max_plausible = anchor_unix
                        .saturating_add(mono_secs)
                        .saturating_add(offset_delta)
                        .saturating_add(GUARDIAN_CLOCK_ROLLBACK_TOLERANCE_SECS);
                    bounded_now = bounded_now.min(max_plausible).max(persisted_causal_floor);
                }
                let mut ratcheted = existing.clone();
                ratcheted.last_observed_unix = existing.last_observed_unix.max(bounded_now);
                let updated =
                    vault.update_guardian_pass_claim(&pass_id, Some(ratcheted), bounded_now)?;
                if let Ok(mut timers) = inner.guardian_claim_timers.lock() {
                    let min_valid_anchor = updated
                        .active_claim
                        .as_ref()
                        .map_or(persisted_causal_floor, |c| {
                            c.started_at_unix.max(persisted_causal_floor)
                        });
                    let needs_anchor =
                        timers
                            .get(&pass_id)
                            .is_none_or(|(stored_id, _, _, anchor_unix)| {
                                !bool::from(stored_id.ct_eq(&request_id))
                                    || *anchor_unix < min_valid_anchor
                            });
                    if needs_anchor {
                        let anchor_unix = updated
                            .active_claim
                            .as_ref()
                            .map_or(bounded_now, |c| c.last_observed_unix);
                        timers.insert(
                            pass_id,
                            (request_id, Instant::now(), current_offset, anchor_unix),
                        );
                    }
                }
                return Ok(updated);
            }
            let effective_start_unix = now_unix.max(persisted_causal_floor);
            let cooldown_secs = i64::from(pass.cooldown_hours).saturating_mul(3600);
            let unlocks_at_unix = effective_start_unix
                .checked_add(cooldown_secs)
                .ok_or(VaultError::Crypto("waiting timer timestamp overflow"))?;
            let fresh_claim = coyote_vault_core::emergency::PendingGuardianClaim {
                request_id,
                recovery_public_key: req.recovery_public_key.clone(),
                sas_words,
                requester_note: req.requester_note.clone(),
                started_at_unix: effective_start_unix,
                last_observed_unix: effective_start_unix,
                unlocks_at_unix,
            };
            let updated =
                vault.update_guardian_pass_claim(&pass_id, Some(fresh_claim), now_unix)?;
            if let Ok(mut timers) = inner.guardian_claim_timers.lock() {
                let anchor_unix = updated
                    .active_claim
                    .as_ref()
                    .map_or(effective_start_unix, |c| c.started_at_unix);
                timers.insert(
                    pass_id,
                    (request_id, Instant::now(), current_offset, anchor_unix),
                );
            }
            Ok(updated)
        },
    )?;

    Ok(DaemonResponse::GuardianPassUpdated {
        pass: project_guardian_pass_view(inner, pass_id, &updated_meta, now_unix),
    })
}

/// Verifies the contact's human Master Password, enforces both wall-clock and same-daemon monotonic
/// waiting-period completion (plus `-300s` clock-rollback detection), and exports a `CYEL1-...`
/// Locator Reply encrypted to the recovering device's ephemeral `PK_rec`.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `pass_id` - `GuardianPass` UUID.
/// * `request_token` - Armored `CYER1-...` recovery request token matching `active_claim`.
/// * `current` - Contact's human `FactorCredentials`.
/// * `now` - Monotonic timestamp for session verification.
///
/// # Returns
/// `Ok(DaemonResponse::EmergencyTokenIssued)` carrying `CYEL1-...`, or `Err(VaultError)` if the
/// waiting period is still active, clock skew occurred, or human authentication failed.
fn export_guardian_locator_token(
    inner: &Arc<ServerInner>,
    pass_id: Uuid,
    request_token: &SensitiveString,
    current: &FactorCredentials,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    validate_master_password(&current.master_password)?;
    let verified = verify_human_credentials_for_security_op(inner, current, now)?;
    let (_req, recovery_pk) = coyote_vault_core::emergency::EmergencyRecoveryRequest::decode_token(
        request_token.as_str(),
    )?;
    let request_id = coyote_vault_core::emergency::compute_emergency_request_id(&recovery_pk);
    let now_unix = server_unix_seconds(inner)?;

    let token = lock_session(inner)?.with_vault_mut_bound(
        Instant::now().max(now),
        verified.profile_id,
        verified.unlock_epoch,
        false,
        |vault| {
            let pass = vault.get_guardian_pass(&pass_id)?;
            let Some(mut claim) = pass.active_claim.clone() else {
                return Err(VaultError::Crypto(
                    "waiting timer has not been started for this recovery request",
                ));
            };
            if !bool::from(claim.request_id.ct_eq(&request_id)) {
                return Err(VaultError::AuthenticationFailed);
            }
            if now_unix.saturating_add(GUARDIAN_CLOCK_ROLLBACK_TOLERANCE_SECS)
                < claim.last_observed_unix
            {
                return Err(VaultError::Crypto(
                    "system clock moved backward during waiting period",
                ));
            }
            ensure_monotonic_guardian_timer_anchored(
                inner,
                pass_id,
                &claim,
                pass.cooldown_hours,
                now_unix,
            );
            let (mono_ready, _) = check_monotonic_guardian_timer(
                inner,
                pass_id,
                &request_id,
                claim.started_at_unix,
                pass.cooldown_hours,
            );
            if now_unix < claim.unlocks_at_unix || !mono_ready {
                return Err(VaultError::Crypto("waiting period has not elapsed yet"));
            }
            if now_unix > claim.last_observed_unix {
                claim.last_observed_unix = now_unix;
                let _ =
                    vault.update_guardian_pass_claim(&pass_id, Some(claim.clone()), now_unix)?;
            }
            let claim_pk = claim.recovery_public_key.to_public_key()?;
            vault.seal_guardian_locator_reply(&pass_id, &claim_pk)
        },
    )?;

    Ok(DaemonResponse::EmergencyTokenIssued {
        token: SensitiveString::new(token.as_str()),
    })
}

/// Verifies the contact's human Master Password, enforces `effective_cooldown_hours = max(pass, grant)`
/// against the Step-1 claim `started_at_unix` (and monotonic `Instant` without starting a second wait!),
/// unwraps this contact's Shamir share $y_i$, and re-encapsulates it to `PK_rec` as `CYRS1-...`.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `pass_id` - `GuardianPass` UUID.
/// * `challenge_token` - Armored `CYEC1-...` per-contact challenge ticket.
/// * `current` - Contact's human `FactorCredentials`.
/// * `now` - Monotonic timestamp for session verification.
///
/// # Returns
/// `Ok(DaemonResponse::EmergencyTokenIssued)` carrying `CYRS1-...`, or `Err(VaultError)`.
fn approve_guardian_recovery_share(
    inner: &Arc<ServerInner>,
    pass_id: Uuid,
    challenge_token: &SensitiveString,
    current: &FactorCredentials,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    validate_master_password(&current.master_password)?;
    let verified = verify_human_credentials_for_security_op(inner, current, now)?;
    let (challenge, challenge_params, challenge_pk) =
        coyote_vault_core::emergency::EmergencyShareChallenge::decode_token(
            challenge_token.as_str(),
        )?;
    let challenge_req_id =
        coyote_vault_core::emergency::compute_emergency_request_id(&challenge_pk);
    let now_unix = server_unix_seconds(inner)?;

    let token = lock_session(inner)?.with_vault_mut_bound(
        Instant::now().max(now),
        verified.profile_id,
        verified.unlock_epoch,
        false,
        |vault| {
            if challenge_pk == *vault.public_key() {
                return Err(VaultError::Crypto(
                    "recovery request public key cannot match the guardian vault identity",
                ));
            }
            let pass = vault.get_guardian_pass(&pass_id)?;
            if challenge.relationship_id != pass.relationship_id
                || challenge.grant.guardian_index != pass.guardian_index
            {
                return Err(VaultError::AuthenticationFailed);
            }
            let effective_cooldown_hours = pass
                .cooldown_hours
                .max(challenge.grant.policy_cooldown_hours);
            let claim_pk = match pass.active_claim.clone() {
                Some(mut claim) => {
                    if !bool::from(claim.request_id.ct_eq(&challenge_req_id)) {
                        return Err(VaultError::AuthenticationFailed);
                    }
                    if now_unix.saturating_add(GUARDIAN_CLOCK_ROLLBACK_TOLERANCE_SECS)
                        < claim.last_observed_unix
                    {
                        return Err(VaultError::Crypto(
                            "system clock moved backward during waiting period",
                        ));
                    }
                    let effective_unlocks_at = claim
                        .started_at_unix
                        .checked_add(i64::from(effective_cooldown_hours).saturating_mul(3600))
                        .ok_or(VaultError::Crypto("waiting timer timestamp overflow"))?;
                    ensure_monotonic_guardian_timer_anchored(
                        inner,
                        pass_id,
                        &claim,
                        effective_cooldown_hours,
                        now_unix,
                    );
                    let (mono_ready, _) = check_monotonic_guardian_timer(
                        inner,
                        pass_id,
                        &challenge_req_id,
                        claim.started_at_unix,
                        effective_cooldown_hours,
                    );
                    if now_unix < effective_unlocks_at || !mono_ready {
                        return Err(VaultError::Crypto("waiting period has not elapsed yet"));
                    }
                    if now_unix > claim.last_observed_unix {
                        claim.last_observed_unix = now_unix;
                        let _ = vault.update_guardian_pass_claim(
                            &pass_id,
                            Some(claim.clone()),
                            now_unix,
                        )?;
                    }
                    claim.recovery_public_key.to_public_key()?
                }
                None => {
                    return Err(VaultError::Crypto(
                        "waiting timer has not been started for this recovery request",
                    ));
                }
            };
            vault.approve_guardian_share_challenge(
                &pass_id,
                &challenge,
                &challenge_params,
                &claim_pk,
            )
        },
    )?;

    Ok(DaemonResponse::EmergencyTokenIssued {
        token: SensitiveString::new(token.as_str()),
    })
}

/// Immediately cancels any active waiting-timer recovery claim on `pass_id` without requiring Step-Up.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `pass_id` - `GuardianPass` UUID whose active claim is cleared.
/// * `now` - Monotonic timestamp for active-session lookup.
///
/// # Returns
/// `Ok(DaemonResponse::GuardianPassUpdated)` with `active_claim: None`, or `Err(VaultError)`.
fn cancel_guardian_recovery_claim(
    inner: &Arc<ServerInner>,
    pass_id: Uuid,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    let now_unix = server_unix_seconds(inner)?;
    let updated = lock_session(inner)?.with_vault_mut(now, |vault| {
        let meta = vault.update_guardian_pass_claim(&pass_id, None, now_unix)?;
        if let Ok(mut timers) = inner.guardian_claim_timers.lock() {
            timers.remove(&pass_id);
        }
        Ok(meta)
    })?;
    Ok(DaemonResponse::GuardianPassUpdated {
        pass: project_guardian_pass_view(inner, pass_id, &updated, now_unix),
    })
}

/// Resolves `<state_dir>/emergency-recovery/active.bin`.
///
/// # Arguments
/// * `state_dir` - Daemon private state root directory.
///
/// # Returns
/// `PathBuf` pointing to `<state_dir>/emergency-recovery/active.bin`.
fn emergency_ceremony_file_path(state_dir: &Path) -> PathBuf {
    state_dir.join("emergency-recovery").join("active.bin")
}

/// Stores or replaces the 256-bit AEAD key sealing `<state_dir>/emergency-recovery/active.bin`
/// inside `inner.keychain` (or `0600` headless fallback strictly when `!inner.keychain.is_available()`).
///
/// # Arguments
/// * `inner` - `ServerInner` owning `state_dir` and `keychain`.
/// * `key` - Page-locked 32-byte sealing key.
///
/// # Returns
/// `Ok(())` once durably stored and verified, or `Err(VaultError)`.
fn store_ceremony_sealing_key(inner: &ServerInner, key: &LockedKey) -> Result<(), VaultError> {
    if inner.keychain.is_available() {
        inner.keychain.store_emergency_ceremony_key(key.expose())
    } else {
        crate::keychain::provider_distress::ceremony_fallback_store(&inner.state_dir, key.expose())
    }
}

/// Loads the 256-bit AEAD key sealing `<state_dir>/emergency-recovery/active.bin` into a [`LockedKey`].
///
/// # Arguments
/// * `inner` - `ServerInner` owning `state_dir` and `keychain`.
///
/// # Returns
/// `Ok(LockedKey)` or `Err(VaultError)` if absent or unreadable.
fn load_ceremony_sealing_key(inner: &ServerInner) -> Result<LockedKey, VaultError> {
    let mut raw = if inner.keychain.is_available() {
        inner.keychain.load_emergency_ceremony_key().or_else(|_| {
            crate::keychain::provider_distress::ceremony_fallback_load(&inner.state_dir)
        })?
    } else {
        crate::keychain::provider_distress::ceremony_fallback_load(&inner.state_dir)?
    };
    LockedKey::from_mut_array(&mut raw)
}

/// Atomically seals and persists `ceremony` to Zone-1 `<state_dir>/emergency-recovery/active.bin` (`0600`).
///
/// # Arguments
/// * `inner` - `ServerInner` owning `state_dir` and `keychain` (caller holds `emergency_ceremony_lock`).
/// * `ceremony` - [`PersistedEmergencyCeremony`] state to encrypt and persist.
/// * `rotate_key` - When `true`, generates and stores a fresh 256-bit ceremony keychain key.
///
/// # Returns
/// `Ok(())` once durably written and replaced, or `Err(VaultError)`.
fn save_active_emergency_ceremony(
    inner: &ServerInner,
    ceremony: &PersistedEmergencyCeremony,
    rotate_key: bool,
) -> Result<(), VaultError> {
    let sealing_key = if rotate_key {
        let fresh = LockedKey::generate()?;
        store_ceremony_sealing_key(inner, &fresh)?;
        fresh
    } else {
        load_ceremony_sealing_key(inner)?
    };
    let dest = emergency_ceremony_file_path(&inner.state_dir);
    let dir = dest
        .parent()
        .ok_or(VaultError::Crypto("invalid emergency ceremony directory"))?;
    create_private_directory(dir)?;
    if dest
        .symlink_metadata()
        .is_ok_and(|meta| meta.file_type().is_symlink() || !meta.is_file())
    {
        return Err(VaultError::Crypto("invalid emergency ceremony state path"));
    }
    let json_plaintext =
        Zeroizing::new(serde_json::to_vec(ceremony).map_err(|_| VaultError::Serialization)?);
    let envelope = aead_seal_with_subkey(
        sealing_key.expose(),
        EMERGENCY_CEREMONY_STATE_SUBKEY,
        json_plaintext.as_slice(),
        EMERGENCY_CEREMONY_STATE_AAD,
    )?;
    let wire_bytes =
        Zeroizing::new(serde_json::to_vec(&envelope).map_err(|_| VaultError::Serialization)?);
    let temp = dir.join(format!(".active-{}.tmp", random_uuid()?));
    let outcome = (|| -> Result<(), VaultError> {
        write_new_private_file(&temp, wire_bytes.as_slice())?;
        crate::atomic_fs::replace_file(&temp, &dest)?;
        Ok(())
    })();
    if outcome.is_err() {
        let _ = zero_wipe_and_remove_file(&temp);
    }
    outcome
}

/// Loads, decrypts, and validates `<state_dir>/emergency-recovery/active.bin`, automatically wiping
/// expired (`> 7` days) ceremony artifacts.
///
/// # Arguments
/// * `inner` - `ServerInner` owning `state_dir` and `keychain` (caller holds `emergency_ceremony_lock`).
///
/// # Returns
/// `Ok(Some(PersistedEmergencyCeremony))` when an unexpired valid ceremony exists, `Ok(None)` when
/// absent or expired, or `Err(VaultError)` on I/O or authentication failure.
fn load_active_emergency_ceremony(
    inner: &ServerInner,
) -> Result<Option<PersistedEmergencyCeremony>, VaultError> {
    let dest = emergency_ceremony_file_path(&inner.state_dir);
    let meta = match fs::symlink_metadata(&dest) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(VaultError::Io(err)),
    };
    if meta.file_type().is_symlink()
        || !meta.is_file()
        || meta.len() > MAX_EMERGENCY_CEREMONY_FILE_BYTES
    {
        return Err(VaultError::AuthenticationFailed);
    }
    let raw = read_file_bounded(&dest, MAX_EMERGENCY_CEREMONY_FILE_BYTES)?;
    let envelope: DerivedAeadEnvelope =
        serde_json::from_slice(&raw).map_err(|_| VaultError::AuthenticationFailed)?;
    let sealing_key = load_ceremony_sealing_key(inner)?;
    let plaintext = aead_open_with_subkey(
        sealing_key.expose(),
        EMERGENCY_CEREMONY_STATE_SUBKEY,
        &envelope,
        EMERGENCY_CEREMONY_STATE_AAD,
    )?;
    let ceremony: PersistedEmergencyCeremony =
        serde_json::from_slice(&plaintext).map_err(|_| VaultError::AuthenticationFailed)?;
    if ceremony.format_version != 1 {
        return Err(VaultError::AuthenticationFailed);
    }
    let now_unix = server_unix_seconds(inner)?;
    if now_unix > ceremony.expires_at_unix
        || now_unix.saturating_add(GUARDIAN_CLOCK_ROLLBACK_TOLERANCE_SECS)
            < ceremony.created_at_unix
    {
        inner
            .emergency_ceremony_epoch
            .fetch_add(1, Ordering::SeqCst);
        distress::wipe_emergency_ceremony_artifacts(&inner.state_dir, inner.keychain.as_ref());
        return Ok(None);
    }
    Ok(Some(ceremony))
}

/// Decodes the 96-byte ephemeral `SK_rec` seed from `PersistedEmergencyCeremony` into a page-locked
/// [`coyote_vault_core::memory::LockedHybridSeed`] without expanding `ML-KEM-1024` matrices.
///
/// # Arguments
/// * `ceremony` - Active [`PersistedEmergencyCeremony`].
///
/// # Returns
/// `Ok(LockedHybridSeed)` or `Err(VaultError::AuthenticationFailed)`.
fn ceremony_locked_seed(
    ceremony: &PersistedEmergencyCeremony,
) -> Result<coyote_vault_core::memory::LockedHybridSeed, VaultError> {
    let decoded = Zeroizing::new(
        STANDARD_NO_PAD
            .decode(ceremony.recovery_seed_base64.as_bytes())
            .map_err(|_| VaultError::AuthenticationFailed)?,
    );
    let mut seed_arr = Zeroizing::new(
        <[u8; 96]>::try_from(decoded.as_slice()).map_err(|_| VaultError::AuthenticationFailed)?,
    );
    coyote_vault_core::memory::LockedHybridSeed::from_mut_array(&mut seed_arr)
}

/// Returns `(RecipientKeyBundle, HybridPublicKey)` for `ceremony`, reusing cached
/// `ceremony.recovery_public_key` when populated and deriving lazily from `recovery_seed_base64`
/// only when `None`.
///
/// # Arguments
/// * `ceremony` - Active [`PersistedEmergencyCeremony`].
///
/// # Returns
/// `Ok((RecipientKeyBundle, HybridPublicKey))` or `Err(VaultError::AuthenticationFailed)`.
fn ceremony_public_key_bundle_and_key(
    ceremony: &PersistedEmergencyCeremony,
) -> Result<(RecipientKeyBundle, coyote_vault_core::pqc::HybridPublicKey), VaultError> {
    if let Some(ref cached_bundle) = ceremony.recovery_public_key {
        let pk = cached_bundle
            .to_public_key()
            .map_err(|_| VaultError::AuthenticationFailed)?;
        return Ok((cached_bundle.clone(), pk));
    }
    let locked_seed = ceremony_locked_seed(ceremony)?;
    let pk = coyote_vault_core::pqc::derive_public_key_from_seed(&locked_seed);
    let bundle = RecipientKeyBundle::from_public_key(&pk);
    Ok((bundle, pk))
}

/// Decodes the 96-byte ephemeral `SK_rec` seed from `PersistedEmergencyCeremony` into a page-locked
/// [`coyote_vault_core::memory::LockedHybridSeed`] alongside its [`coyote_vault_core::pqc::HybridPublicKey`]
/// (reusing `ceremony.recovery_public_key` when cached to avoid redundant `ML-KEM-1024` keygen).
///
/// # Arguments
/// * `ceremony` - Active [`PersistedEmergencyCeremony`].
///
/// # Returns
/// `Ok((LockedHybridSeed, HybridPublicKey))` or `Err(VaultError::AuthenticationFailed)`.
fn ceremony_hybrid_keypair(
    ceremony: &PersistedEmergencyCeremony,
) -> Result<
    (
        coyote_vault_core::memory::LockedHybridSeed,
        coyote_vault_core::pqc::HybridPublicKey,
    ),
    VaultError,
> {
    let locked_seed = ceremony_locked_seed(ceremony)?;
    let pk = match ceremony.recovery_public_key {
        Some(ref cached_bundle) => cached_bundle
            .to_public_key()
            .map_err(|_| VaultError::AuthenticationFailed)?,
        None => coyote_vault_core::pqc::derive_public_key_from_seed(&locked_seed),
    };
    Ok((locked_seed, pk))
}

/// Projects an optional [`PersistedEmergencyCeremony`] into an IPC [`crate::protocol::EmergencyCeremonyView`].
///
/// # Arguments
/// * `ceremony` - Optional active [`PersistedEmergencyCeremony`].
///
/// # Returns
/// `Ok(EmergencyCeremonyView)` with `CYER1`, 4-word SAS, per-contact `CYEC1` tickets, and quorum progress.
fn project_emergency_ceremony_view(
    ceremony: Option<&PersistedEmergencyCeremony>,
) -> Result<crate::protocol::EmergencyCeremonyView, VaultError> {
    let Some(ceremony) = ceremony else {
        return Ok(crate::protocol::EmergencyCeremonyView::default());
    };
    let (pk_bundle, pk) = ceremony_public_key_bundle_and_key(ceremony)?;
    let relationship_id = ceremony
        .discovered
        .as_ref()
        .map(|d| d.capsule_body.relationship_id);
    let req = coyote_vault_core::emergency::EmergencyRecoveryRequest {
        version: 1,
        relationship_id: None,
        requester_note: ceremony.requester_note.clone(),
        recovery_public_key: pk_bundle.clone(),
    };
    let req_token = req.encode_token()?;
    let sas_words = req.sas_words(&pk).map(str::to_owned);
    let collected_indices: Vec<u8> = ceremony
        .collected_shares
        .iter()
        .map(|(idx, _)| *idx)
        .collect();

    let (
        locator_applied,
        policy_epoch,
        threshold,
        total_guardians,
        cooldown_hours,
        challenges,
        ready_to_complete,
    ) = if let Some(ref disc) = ceremony.discovered {
        let body = &disc.capsule_body;
        let mut challenge_views = Vec::with_capacity(body.guardian_grants.len());
        for grant in &body.guardian_grants {
            let challenge = coyote_vault_core::emergency::EmergencyShareChallenge {
                version: 1,
                relationship_id: body.relationship_id,
                policy_epoch: body.policy_epoch,
                threshold: body.threshold,
                total_guardians: body.total_guardians,
                blind_channel_id: body.blind_channel_id,
                object_bytes: body.object_bytes,
                grant: grant.clone(),
                recovery_public_key: pk_bundle.clone(),
            };
            let encoded_challenge = challenge.encode_token()?;
            challenge_views.push(crate::protocol::GuardianChallengeView {
                guardian_index: grant.guardian_index,
                recipient_fingerprint: coyote_vault_core::sync::hex_lower(
                    &grant.recipient_fingerprint,
                ),
                policy_cooldown_hours: grant.policy_cooldown_hours,
                challenge_token: SensitiveString::new(encoded_challenge.as_str()),
                reply_received: collected_indices.contains(&grant.guardian_index),
            });
        }
        let ready = ceremony.collected_shares.len() >= usize::from(body.threshold);
        (
            true,
            Some(body.policy_epoch),
            Some(body.threshold),
            Some(body.total_guardians),
            Some(body.cooldown_hours),
            challenge_views,
            ready,
        )
    } else {
        (false, None, None, None, None, Vec::new(), false)
    };

    Ok(crate::protocol::EmergencyCeremonyView {
        active: true,
        data_dir: Some(ceremony.data_dir.clone()),
        requester_note: ceremony.requester_note.clone(),
        request_token: Some(SensitiveString::new(req_token.as_str())),
        recovery_fingerprint: Some(pk.short_fingerprint()),
        sas_words: Some(sas_words),
        created_at_unix: Some(ceremony.created_at_unix),
        expires_at_unix: Some(ceremony.expires_at_unix),
        locator_applied,
        relationship_id,
        policy_epoch,
        threshold,
        total_guardians,
        cooldown_hours,
        challenges,
        collected_guardian_indices: collected_indices,
        ready_to_complete,
    })
}

/// Starts a fresh pre-auth emergency recovery ceremony (`BeginEmergencyRecoveryCeremony`),
/// generating a fresh 96-byte hybrid `SK_rec` seed, sealing `active.bin`, and returning `CYER1` + 4-word SAS.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `raw_data_dir` - User-selected Vault Data Folder path.
/// * `requester_note` - Optional short requester note (`<= 80` chars).
///
/// # Returns
/// `Ok(DaemonResponse::EmergencyRecoveryCeremonyStatus)` or `Err(VaultError)`.
fn begin_emergency_recovery_ceremony(
    inner: &Arc<ServerInner>,
    raw_data_dir: &Path,
    requester_note: Option<&str>,
) -> Result<DaemonResponse, VaultError> {
    let start_distress_epoch = inner.distress_wipe_epoch.load(Ordering::SeqCst);
    ensure_bootstrap_distress_intact(inner, start_distress_epoch)?;
    let canonical_data_dir =
        validate_data_dir_isolation(raw_data_dir, &inner.state_dir, &inner.runtime_dir, false)?;
    let cleaned_note = requester_note
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    if let Some(ref note) = cleaned_note
        && (note.chars().count() > 80
            || note
                .chars()
                .any(|c| c.is_control() || coyote_vault_core::envelope::is_bidi_control(c)))
    {
        return Err(VaultError::Crypto(
            "invalid emergency recovery requester note",
        ));
    }
    let sk_rec = coyote_vault_core::memory::LockedHybridSeed::generate()?;
    let pk_rec = coyote_vault_core::pqc::derive_public_key_from_seed(&sk_rec);
    let pk_bundle = RecipientKeyBundle::from_public_key(&pk_rec);
    let now_unix = server_unix_seconds(inner)?;
    let expires_at_unix = now_unix
        .checked_add(EMERGENCY_CEREMONY_TTL_SECS)
        .ok_or(VaultError::Crypto("ceremony expiry timestamp overflow"))?;
    let ceremony = PersistedEmergencyCeremony {
        format_version: 1,
        data_dir: canonical_data_dir,
        requester_note: cleaned_note,
        created_at_unix: now_unix,
        expires_at_unix,
        recovery_seed_base64: Zeroizing::new(STANDARD_NO_PAD.encode(sk_rec.expose())),
        recovery_public_key: Some(pk_bundle),
        discovered: None,
        collected_shares: Vec::new(),
    };
    let _guard = inner
        .emergency_ceremony_lock
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    ensure_bootstrap_distress_intact(inner, start_distress_epoch)?;
    inner
        .emergency_ceremony_epoch
        .fetch_add(1, Ordering::SeqCst);
    save_active_emergency_ceremony(inner, &ceremony, true)?;
    let view = project_emergency_ceremony_view(Some(&ceremony))?;
    Ok(DaemonResponse::EmergencyRecoveryCeremonyStatus {
        ceremony: Box::new(view),
    })
}

/// Resumes an existing unexpired pre-auth emergency recovery ceremony from `<state_dir>/emergency-recovery/active.bin`.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
///
/// # Returns
/// `Ok(DaemonResponse::EmergencyRecoveryCeremonyStatus)` (`active: false` if none exists), or `Err(VaultError)`.
fn resume_emergency_recovery_ceremony(
    inner: &Arc<ServerInner>,
) -> Result<DaemonResponse, VaultError> {
    let start_distress_epoch = inner.distress_wipe_epoch.load(Ordering::SeqCst);
    ensure_bootstrap_distress_intact(inner, start_distress_epoch)?;
    let _guard = inner
        .emergency_ceremony_lock
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    ensure_bootstrap_distress_intact(inner, start_distress_epoch)?;
    let mut loaded = load_active_emergency_ceremony(inner)?;
    if let Some(ref mut ceremony) = loaded
        && ceremony.recovery_public_key.is_none()
    {
        let (bundle, _) = ceremony_public_key_bundle_and_key(ceremony)?;
        ceremony.recovery_public_key = Some(bundle);
        let _ = save_active_emergency_ceremony(inner, ceremony, false);
    }
    let view = project_emergency_ceremony_view(loaded.as_ref())?;
    Ok(DaemonResponse::EmergencyRecoveryCeremonyStatus {
        ceremony: Box::new(view),
    })
}

/// Applies a contact's `CYEL1-...` Locator Reply to the active recovery ceremony: decapsulates
/// $K_{\text{loc}}$ using `SK_rec`, locates the highest-`policy_epoch` authenticated `0x07`
/// Emergency Capsule in `<data_dir>`, persists its grants in `active.bin`, zeroizes $K_{\text{loc}}$,
/// and returns per-contact `CYEC1-...` challenge tickets.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `locator_token` - Armored `CYEL1-...` Locator Reply from any 1 contact.
///
/// # Returns
/// `Ok(DaemonResponse::EmergencyRecoveryCeremonyStatus)` with `CYEC1` tickets, or `Err(VaultError)`.
fn apply_emergency_locator_token(
    inner: &Arc<ServerInner>,
    locator_token: &SensitiveString,
) -> Result<DaemonResponse, VaultError> {
    let start_distress_epoch = inner.distress_wipe_epoch.load(Ordering::SeqCst);
    ensure_bootstrap_distress_intact(inner, start_distress_epoch)?;
    let reply =
        coyote_vault_core::emergency::EmergencyLocatorReply::decode_token(locator_token.as_str())?;
    let (ceremony_data_dir, expected_req_id, reply_relationship_id, mut locator_key) = {
        let _guard = inner
            .emergency_ceremony_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        ensure_bootstrap_distress_intact(inner, start_distress_epoch)?;
        let Some(mut ceremony) = load_active_emergency_ceremony(inner)? else {
            return Err(VaultError::Crypto(
                "no active emergency recovery ceremony on this device",
            ));
        };
        let (sk_rec, pk_rec) = ceremony_hybrid_keypair(&ceremony)?;
        if ceremony.recovery_public_key.is_none() {
            ceremony.recovery_public_key = Some(RecipientKeyBundle::from_public_key(&pk_rec));
            let _ = save_active_emergency_ceremony(inner, &ceremony, false);
        }
        let req_id = coyote_vault_core::emergency::compute_emergency_request_id(&pk_rec);
        let (rel_id, loc_key) = reply.open(&sk_rec, &pk_rec)?;
        (ceremony.data_dir.clone(), req_id, rel_id, loc_key)
    };
    let validated_dir = validate_data_dir_isolation(
        &ceremony_data_dir,
        &inner.state_dir,
        &inner.runtime_dir,
        false,
    )?;
    let transport = BlindSyncPool::new(validated_dir)?;
    let found_res = transport.find_latest_emergency_capsule(&locator_key);
    zeroize::Zeroize::zeroize(&mut locator_key);
    ensure_bootstrap_distress_intact(inner, start_distress_epoch)?;
    let (normalized_root, channel_hex, frame, body) = found_res?;
    if body.relationship_id != reply_relationship_id {
        return Err(VaultError::AuthenticationFailed);
    }
    let canonical_root = validate_data_dir_isolation(
        &normalized_root,
        &inner.state_dir,
        &inner.runtime_dir,
        false,
    )?;
    let _guard = inner
        .emergency_ceremony_lock
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    ensure_bootstrap_distress_intact(inner, start_distress_epoch)?;
    let Some(mut ceremony) = load_active_emergency_ceremony(inner)? else {
        return Err(VaultError::Crypto(
            "no active emergency recovery ceremony on this device",
        ));
    };
    let (bundle_after, pk_after) = ceremony_public_key_bundle_and_key(&ceremony)?;
    if ceremony.recovery_public_key.is_none() {
        ceremony.recovery_public_key = Some(bundle_after);
    }
    let after_req_id = coyote_vault_core::emergency::compute_emergency_request_id(&pk_after);
    if !bool::from(after_req_id.ct_eq(&expected_req_id)) {
        return Err(VaultError::AuthenticationFailed);
    }
    let preserve_shares = ceremony.discovered.as_ref().is_some_and(|prev| {
        prev.capsule_object_id == frame.id
            && prev.capsule_body.policy_epoch == body.policy_epoch
            && prev.capsule_body.relationship_id == body.relationship_id
    });
    ceremony.data_dir = canonical_root;
    ceremony.discovered = Some(DiscoveredEmergencyCapsule {
        channel_hex,
        capsule_object_id: frame.id,
        capsule_body: body,
    });
    if !preserve_shares {
        zeroize::Zeroize::zeroize(&mut ceremony.collected_shares);
        ceremony.collected_shares.clear();
    }
    save_active_emergency_ceremony(inner, &ceremony, false)?;
    let view = project_emergency_ceremony_view(Some(&ceremony))?;
    Ok(DaemonResponse::EmergencyRecoveryCeremonyStatus {
        ceremony: Box::new(view),
    })
}

/// Decapsulates and records a contact's `CYRS1-...` Share Reply into `active.bin`, deduplicating
/// by `guardian_index` and reporting quorum readiness (`collected >= threshold`).
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `reply_token` - Armored `CYRS1-...` Share Reply from a contact.
///
/// # Returns
/// `Ok(DaemonResponse::EmergencyRecoveryCeremonyStatus)` or `Err(VaultError)`.
fn submit_emergency_share_reply(
    inner: &Arc<ServerInner>,
    reply_token: &SensitiveString,
) -> Result<DaemonResponse, VaultError> {
    let start_distress_epoch = inner.distress_wipe_epoch.load(Ordering::SeqCst);
    ensure_bootstrap_distress_intact(inner, start_distress_epoch)?;
    let reply =
        coyote_vault_core::emergency::EmergencyShareReply::decode_token(reply_token.as_str())?;
    let _guard = inner
        .emergency_ceremony_lock
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    ensure_bootstrap_distress_intact(inner, start_distress_epoch)?;
    let Some(mut ceremony) = load_active_emergency_ceremony(inner)? else {
        return Err(VaultError::Crypto(
            "no active emergency recovery ceremony on this device",
        ));
    };
    let (sk_rec, pk_rec) = ceremony_hybrid_keypair(&ceremony)?;
    if ceremony.recovery_public_key.is_none() {
        ceremony.recovery_public_key = Some(RecipientKeyBundle::from_public_key(&pk_rec));
    }
    let expected_req_id = coyote_vault_core::emergency::compute_emergency_request_id(&pk_rec);
    if !bool::from(reply.request_id.ct_eq(&expected_req_id)) {
        return Err(VaultError::AuthenticationFailed);
    }
    let Some(ref disc) = ceremony.discovered else {
        return Err(VaultError::Crypto(
            "apply a contact Locator Token (CYEL1) before submitting recovery shares",
        ));
    };
    if reply.relationship_id != disc.capsule_body.relationship_id
        || reply.policy_epoch != disc.capsule_body.policy_epoch
        || !disc
            .capsule_body
            .guardian_grants
            .iter()
            .any(|g| g.guardian_index == reply.guardian_index)
    {
        return Err(VaultError::AuthenticationFailed);
    }
    let expected_params = coyote_vault_core::emergency::EmergencyCapsuleParams {
        relationship_id: disc.capsule_body.relationship_id,
        policy_epoch: disc.capsule_body.policy_epoch,
        threshold: disc.capsule_body.threshold,
        total_guardians: disc.capsule_body.total_guardians,
        cooldown_hours: disc.capsule_body.cooldown_hours,
        blind_channel_id: disc.capsule_body.blind_channel_id,
        object_bytes: disc.capsule_body.object_bytes,
    };
    let (guardian_index, share_bytes) = reply.open(&expected_params, &sk_rec, &pk_rec)?;
    ensure_bootstrap_distress_intact(inner, start_distress_epoch)?;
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
    save_active_emergency_ceremony(inner, &ceremony, false)?;
    let view = project_emergency_ceremony_view(Some(&ceremony))?;
    Ok(DaemonResponse::EmergencyRecoveryCeremonyStatus {
        ceremony: Box::new(view),
    })
}

/// Cancels any active pre-auth emergency recovery ceremony on this device, zero-wiping `active.bin`
/// and deleting the `coyote-emergency-ceremony` keychain key.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
///
/// # Returns
/// `Ok(DaemonResponse::Ack)`.
fn cancel_emergency_recovery_ceremony(
    inner: &Arc<ServerInner>,
) -> Result<DaemonResponse, VaultError> {
    let _guard = inner
        .emergency_ceremony_lock
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    inner
        .emergency_ceremony_epoch
        .fetch_add(1, Ordering::SeqCst);
    distress::wipe_emergency_ceremony_artifacts(&inner.state_dir, inner.keychain.as_ref());
    Ok(DaemonResponse::Ack)
}

/// Completes a quorum-satisfied Trusted Contact Emergency Recovery ceremony (`CompleteEmergencyRecovery`):
/// combines $t$ Shamir shares over $GF(2^8)$, authenticates `BootstrapPayload`, ingests all personal,
/// CAS attachment, and post-quantum `SharedFolder` frames from `<old_channel>`, executes an immediate
/// two-phase `RotateRecoveryKit` cutover to `<new_channel>` (`new_recovery_seed`, new `0x01` Setup
/// Capsule under `new_master_password`, `0x03` checkpoint, and refreshed `0x07` Emergency Capsule at
/// `policy_epoch + 1`), binds every persistence step to `start_distress_epoch`, adopts the unlocked
/// session, zero-wipes `active.bin`, and returns the brand-new `CYQ1` Recovery Kit for confirmation.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `options` - [`CompleteEmergencyOptions`] specifying new Master Password, Device Key destination, and biometric opt-in.
/// * `now` - Monotonic timestamp for session adoption.
///
/// # Returns
/// `Ok(DaemonResponse::EmergencyRecoveryCompleted)` (rolling back `<new_channel>`, staged keys, and
/// `.vault` caches on failure or concurrent Distress), or `Err(VaultError)`.
fn complete_emergency_recovery(
    inner: &Arc<ServerInner>,
    options: CompleteEmergencyOptions<'_>,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    let start_distress_epoch = inner.distress_wipe_epoch.load(Ordering::SeqCst);
    let entry_registry_stamps = snapshot_registry_cache_stamps(&inner.state_dir);
    prepare_bootstrap_distress_guard(inner, start_distress_epoch)?;
    validate_master_password(options.new_master_password)?;
    if options.remember_in_keychain && !inner.keychain.is_available() {
        return Err(VaultError::InvalidKeyfile(
            "system keychain is unavailable".into(),
        ));
    }
    if options.remember_in_keychain && options.keyfile_path.is_some() {
        return Err(VaultError::InvalidKeyfile(
            "keychain recovery cannot also write a disk keyfile".into(),
        ));
    }

    if inner
        .emergency_ceremony_completing
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Err(VaultError::Crypto(
            "emergency recovery completion is already in progress",
        ));
    }
    struct CeremonyCompletingGuard<'a>(&'a AtomicBool);
    impl Drop for CeremonyCompletingGuard<'_> {
        /// Releases `emergency_ceremony_completing` on every normal or error exit path.
        ///
        /// # Arguments
        /// * `&mut self` - Dropping [`CeremonyCompletingGuard`].
        ///
        /// # Returns
        /// `()`.
        fn drop(&mut self) {
            self.0.store(false, Ordering::SeqCst);
        }
    }
    let _completing_guard = CeremonyCompletingGuard(&inner.emergency_ceremony_completing);

    let (
        start_ceremony_epoch,
        ceremony_data_dir,
        old_channel_hex,
        capsule_object_id,
        capsule_body,
        shares,
    ) = {
        let _guard = inner
            .emergency_ceremony_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        ensure_bootstrap_distress_intact(inner, start_distress_epoch)?;
        let Some(ceremony) = load_active_emergency_ceremony(inner)? else {
            return Err(VaultError::Crypto(
                "no active emergency recovery ceremony on this device",
            ));
        };
        let Some(ref disc) = ceremony.discovered else {
            return Err(VaultError::Crypto(
                "emergency locator token has not been applied yet",
            ));
        };
        if ceremony.collected_shares.len() < usize::from(disc.capsule_body.threshold) {
            return Err(VaultError::Crypto(
                "insufficient Trusted Contact recovery shares collected for threshold",
            ));
        }
        (
            inner.emergency_ceremony_epoch.load(Ordering::SeqCst),
            ceremony.data_dir.clone(),
            disc.channel_hex.clone(),
            disc.capsule_object_id,
            disc.capsule_body.clone(),
            Zeroizing::new(ceremony.collected_shares.clone()),
        )
    };
    let ensure_ceremony_intact = || -> Result<(), VaultError> {
        ensure_bootstrap_distress_intact(inner, start_distress_epoch)?;
        if inner.emergency_ceremony_epoch.load(Ordering::SeqCst) != start_ceremony_epoch {
            return Err(VaultError::Crypto(
                "emergency recovery ceremony was canceled or replaced",
            ));
        }
        Ok(())
    };

    let k_emg = coyote_vault_core::emergency::shamir_combine_key(
        shares.as_slice(),
        capsule_body.threshold,
    )?;
    let bootstrap_payload =
        coyote_vault_core::emergency::unseal_emergency_bootstrap(&capsule_body, &k_emg)?;
    let canonical_data_dir = validate_data_dir_isolation(
        &ceremony_data_dir,
        &inner.state_dir,
        &inner.runtime_dir,
        false,
    )?;
    let transport = BlindSyncPool::new(canonical_data_dir.clone())?;
    let on_disk_capsule = transport.object_path(&old_channel_hex, &capsule_object_id)?;
    let capsule_meta =
        fs::symlink_metadata(&on_disk_capsule).map_err(|_| VaultError::AuthenticationFailed)?;
    if capsule_meta.file_type().is_symlink()
        || !capsule_meta.is_file()
        || capsule_meta.len() != u64::from(bootstrap_payload.object_bytes)
    {
        return Err(VaultError::AuthenticationFailed);
    }

    flush_profile_before_switch(inner, None, now)?;

    let registry = VaultProfileRegistry::load(&inner.state_dir)?;
    let existing_profile = registry
        .find_by_data_dir_and_channel(&canonical_data_dir, &old_channel_hex)
        .cloned();
    let snapshot_existing_cache_stamp = |cache_path: &Path| {
        Vault::inspect_preauth_all_slot_dek_stamps(cache_path)
            .ok()
            .filter(|(_, slots)| !slots.is_empty())
            .map(|(commitment, slots)| (cache_path.to_path_buf(), commitment, slots))
    };
    let mut prior_cache_stamp = existing_profile
        .as_ref()
        .and_then(|entry| snapshot_existing_cache_stamp(&entry.cache_vault_path));
    let profile_id = existing_profile
        .as_ref()
        .map_or_else(random_uuid, |entry| Ok(entry.profile_id))?;
    let display_name = match options
        .display_name
        .map(str::trim)
        .filter(|name| !name.is_empty())
    {
        Some(explicit) => validate_profile_display_name(explicit)?,
        None => existing_profile
            .as_ref()
            .map(|entry| entry.display_name.clone())
            .unwrap_or_else(|| derive_default_display_name(&canonical_data_dir)),
    };

    create_private_directory(&vaults_directory(&inner.state_dir))?;
    let cache_id = if existing_profile.is_none()
        && !default_profile_cache_path(&inner.state_dir, &profile_id).exists()
    {
        profile_id
    } else {
        random_uuid()?
    };
    let target_cache_path =
        resolve_with_existing_ancestor(&default_profile_cache_path(&inner.state_dir, &cache_id))?;

    let explicit_disk_key_path = if options.remember_in_keychain {
        None
    } else if let Some(requested) = options.keyfile_path {
        let resolved = validate_isolated_key_destination(
            inner,
            requested,
            &canonical_data_dir,
            &registry,
            &target_cache_path,
        )?;
        validate_parent_directory(&resolved)?;
        if resolved.symlink_metadata().is_ok() {
            return Err(VaultError::InvalidKeyfile(
                "recovery requires a new, unused .key file path".into(),
            ));
        }
        Some(resolved)
    } else {
        None
    };
    let effective_disk_key_path = if options.remember_in_keychain {
        None
    } else if let Some(explicit) = explicit_disk_key_path.clone() {
        Some(explicit)
    } else {
        create_private_directory(&keys_directory(&inner.state_dir))?;
        Some(resolve_with_existing_ancestor(&default_profile_key_path(
            &inner.state_dir,
            &profile_id,
        ))?)
    };

    let kdf_profile = sync_bootstrap_profile(inner);
    let params = fresh_kdf_params(inner)?;
    let generated_material = generate_keyfile_bytes()?;
    let generated_factor = derive_keyfile_slices_factor(&[generated_material.as_bytes()])?;
    let new_password_secret = SecretString::from(options.new_master_password.as_str().to_owned());

    let mut vault = Vault::create_from_emergency_bootstrap(
        &target_cache_path,
        options.new_master_password.as_str().as_bytes(),
        &bootstrap_payload,
        coyote_vault_core::storage::BootstrapOptions {
            kdf_params: params,
            keyfile_factor: &generated_factor,
            profile: coyote_vault_core::sync::BootstrapKdfProfile::Testing,
        },
    )?;

    let mut published_new_channel: Option<String> = None;
    let cutover_outcome = (|| -> Result<
        (
            usize,
            usize,
            String,
            coyote_vault_core::recovery_qr::RecoveryQrBundle,
        ),
        VaultError,
    > {
        ensure_bootstrap_distress_intact(inner, start_distress_epoch)?;
        let state = vault.sync_state()?;
        let (frames, newly_ignored) = transport.personal_frames(
            &state.channel,
            &state.applied_op_ids,
            &state.ignored_object_ids,
        )?;
        vault.record_sync_ignored_object_ids(&newly_ignored)?;
        let empty_blobs = BTreeMap::new();
        match vault.merge_sync_frames_isolated(&frames, &empty_blobs) {
            Ok(_) | Err(VaultError::UpdateRequired { .. }) => {}
            Err(error) => return Err(error),
        }
        let pending = vault.sync_pending_blob_ids()?;
        let has_empty_pending = vault
            .sync_state()?
            .pending_file_manifests
            .values()
            .any(|manifest| manifest.total_size == 0);
        if !pending.is_empty() || has_empty_pending {
            let blobs = transport.read_blobs(&old_channel_hex, &pending)?;
            let _ = vault.retry_pending_files_isolated(&blobs)?;
        }
        for folder in vault.list_shared_folders()? {
            let Ok(folder_bytes) = vault.shared_folder_object_bytes(&folder.folder_id) else {
                continue;
            };
            let shared_channel = vault
                .shared_folder_sync_channel_id(&folder.folder_id)?
                .to_hex();
            let discovery = vault.shared_folder_discovery_key(&folder.folder_id)?;
            let ignored = vault.sync_ignored_shared_object_ids(&shared_channel)?;
            let (shared_frames, newly_ignored) = transport.shared_frames_filtered(
                &shared_channel,
                &discovery,
                &folder.folder_id,
                folder_bytes,
                &ignored,
            )?;
            if !newly_ignored.is_empty() {
                vault.record_sync_ignored_shared_object_ids(&shared_channel, &newly_ignored)?;
            }
            let mut remaining_shared = shared_frames;
            while !remaining_shared.is_empty() {
                let prev_len = remaining_shared.len();
                let Ok(batch) = coyote_vault_core::sync::open_shared_folder_objects_isolated(
                    &discovery,
                    &folder.folder_id,
                    folder_bytes,
                    &remaining_shared,
                ) else {
                    break;
                };
                let mut objects = batch.objects;
                objects.sort_by_key(|obj| {
                    (obj.bundle.recipient_grants.is_empty(), obj.bundle.key_epoch)
                });
                for object in objects {
                    match vault.merge_shared_folder_bundle(&object.bundle) {
                        Ok(_)
                        | Err(VaultError::AuthenticationFailed)
                        | Err(VaultError::UpdateRequired { .. }) => {}
                        Err(error) if is_invalid_peer_bundle_error(&error) => {}
                        Err(error) => return Err(error),
                    }
                }
                if batch.budget_deferred_object_ids.is_empty() {
                    break;
                }
                let deferred = batch
                    .budget_deferred_object_ids
                    .into_iter()
                    .collect::<BTreeSet<_>>();
                remaining_shared.retain(|frame| deferred.contains(&frame.id));
                if remaining_shared.len() >= prev_len {
                    break;
                }
            }
        }
        let _ = vault.clear_unmaterialized_pending_files_for_emergency_cutover()?;
        let imported_items = vault.item_count()?;
        let imported_files = vault.file_count()?;

        let _ = capsule_body
            .policy_epoch
            .checked_add(1)
            .ok_or(VaultError::Crypto("emergency policy epoch overflow"))?;
        let slot_for_cutover = vault.unlocked_via_slot_id();
        let prepared = vault.prepare_recovery_kit_rotation_for_cutover(
            UnlockFactors {
                master_password: &new_password_secret,
                keyfile_factor: &generated_factor,
                hardware_provider: None,
                target_slot_id: Some(slot_for_cutover),
            },
            kdf_profile,
            Some((capsule_body.relationship_id, capsule_body.policy_epoch)),
        )?;
        let object_bytes = prepared.channel_secrets.object_bytes;
        ensure_ceremony_intact()?;
        if prepared.new_channel_id_hex != prepared.old_channel_id_hex {
            published_new_channel = Some(prepared.new_channel_id_hex.clone());
        }
        transport.write_object_for_bytes(
            &prepared.new_channel_id_hex,
            &prepared.capsule,
            object_bytes,
        )?;
        for blob in &prepared.checkpoint.blobs {
            ensure_ceremony_intact()?;
            transport.write_cas_object_for_bytes(
                &prepared.new_channel_id_hex,
                &blob.frame,
                object_bytes,
                |existing| open_cas_blob(&prepared.channel_secrets, &existing.id, existing).is_ok(),
            )?;
        }
        for frame in &prepared.checkpoint.frames {
            ensure_ceremony_intact()?;
            transport.write_object_for_bytes(&prepared.new_channel_id_hex, frame, object_bytes)?;
        }
        let mut new_structured = BTreeSet::new();
        new_structured.insert(prepared.capsule.id);
        new_structured.extend(prepared.checkpoint.token.object_ids.iter().copied());
        new_structured.extend(prepared.checkpoint.blobs.iter().map(|b| b.frame.id));
        if let Some(ref emg_frame) = prepared.emergency_capsule {
            ensure_ceremony_intact()?;
            transport.write_object_for_bytes(
                &prepared.new_channel_id_hex,
                emg_frame,
                object_bytes,
            )?;
            new_structured.insert(emg_frame.id);
        }
        let maintenance = transport.ensure_pool_quantized_with_hook_guarded(
            &prepared.new_channel_id_hex,
            &new_structured,
            &BTreeSet::new(),
            object_bytes,
            |_| Ok(()),
            ensure_ceremony_intact,
        )?;
        let new_channel_hex = prepared.new_channel_id_hex.clone();
        let qr_bundle = vault.commit_recovery_kit_rotation(prepared, &maintenance.created)?;
        Ok((imported_items, imported_files, new_channel_hex, qr_bundle))
    })();

    let (imported_items, imported_files, new_channel_hex, qr_bundle) = match cutover_outcome {
        Ok(result) => result,
        Err(error) => {
            drop(vault);
            {
                let _artifact_guard = inner
                    .distress_artifact_lock
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                cleanup_vault_cache_and_sidecars(&target_cache_path);
            }
            if bootstrap_interrupted_by_distress(inner, start_distress_epoch) {
                let _ceremony_guard = inner
                    .emergency_ceremony_lock
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                distress::wipe_emergency_ceremony_artifacts(
                    &inner.state_dir,
                    inner.keychain.as_ref(),
                );
                return Err(VaultError::AuthenticationFailed);
            }
            if let Some(ref staged_ch) = published_new_channel {
                let _ = transport.purge_channel_guarded(staged_ch, || {
                    ensure_bootstrap_distress_intact(inner, start_distress_epoch)
                });
            }
            return Err(error);
        }
    };

    let slot_id = vault.unlocked_via_slot_id();
    let (bootstrapped_commitment, bootstrapped_slot_stamp) =
        match vault.fast_authenticated_slot_dek_stamp(&slot_id) {
            Ok(stamps) => stamps,
            Err(error) => {
                drop(vault);
                {
                    let _artifact_guard = inner
                        .distress_artifact_lock
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    cleanup_vault_cache_and_sidecars(&target_cache_path);
                }
                if bootstrap_interrupted_by_distress(inner, start_distress_epoch) {
                    let _ceremony_guard = inner
                        .emergency_ceremony_lock
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    distress::wipe_emergency_ceremony_artifacts(
                        &inner.state_dir,
                        inner.keychain.as_ref(),
                    );
                    return Err(VaultError::AuthenticationFailed);
                }
                if let Some(ref staged_ch) = published_new_channel {
                    let _ = transport.purge_channel_guarded(staged_ch, || {
                        ensure_bootstrap_distress_intact(inner, start_distress_epoch)
                    });
                }
                return Err(error);
            }
        };

    let mut enrolled_in_keychain = false;
    let mut wrote_explicit_key = false;
    let mut wrote_default_key = false;
    let mut previous_default_key_backup: Option<Zeroizing<Vec<u8>>> = None;
    let commit_result =
        (|| -> Result<(VaultProfileEntry, i64, Option<VaultProfileEntry>), VaultError> {
            flush_profile_before_switch(inner, None, now)?;
            ensure_ceremony_intact()?;
            if options.remember_in_keychain {
                inner
                    .keychain
                    .store_slot_key(&slot_id, generated_material.as_str())?;
                enrolled_in_keychain = true;
            } else if let Some(explicit) = &explicit_disk_key_path {
                write_new_restricted_user_file(explicit, generated_material.as_bytes())?;
                wrote_explicit_key = true;
            }
            let now_unix = server_unix_seconds(inner)?;
            let due_at = vault.record_master_password_verified(now_unix)?;
            let entry = VaultProfileEntry {
                profile_id,
                display_name,
                data_dir: canonical_data_dir,
                blind_channel_id: new_channel_hex.clone(),
                cache_vault_path: target_cache_path.clone(),
                last_opened_unix: now_unix,
                master_password_due_at_unix: Some(due_at),
                force_master_password_unlock: false,
            };
            let _reg_guard = inner
                .profile_registry_lock
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            ensure_ceremony_intact()?;
            let mut latest_registry = VaultProfileRegistry::load(&inner.state_dir)?;
            if !options.remember_in_keychain
                && explicit_disk_key_path.is_none()
                && let Some(default_key) = &effective_disk_key_path
            {
                if let Ok(meta) = fs::symlink_metadata(default_key)
                    && meta.is_file()
                    && meta.len() <= MAX_KEYFILE_BYTES
                {
                    previous_default_key_backup = Some(Zeroizing::new(fs::read(default_key)?));
                }
                overwrite_private_key_file(default_key, generated_material.as_bytes())?;
                wrote_default_key = true;
            }
            let superseded_previous = latest_registry
                .get(&profile_id)
                .or_else(|| {
                    latest_registry.find_by_data_dir_and_channel(&entry.data_dir, &old_channel_hex)
                })
                .cloned()
                .or_else(|| existing_profile.clone());
            if prior_cache_stamp.is_none()
                && let Some(ref prev) = superseded_previous
            {
                prior_cache_stamp = snapshot_existing_cache_stamp(&prev.cache_vault_path);
            }
            if let Some(ref prev) = superseded_previous
                && prev.profile_id != entry.profile_id
            {
                let _ = latest_registry.remove(&prev.profile_id);
            }
            latest_registry.upsert(entry.clone());
            latest_registry.save(&inner.state_dir)?;
            Ok((entry, now_unix, superseded_previous))
        })();

    let (entry, now_unix, superseded_previous) = match commit_result {
        Ok(committed) => committed,
        Err(error) => {
            drop(vault);
            let external_shred = {
                let _artifact_guard = inner
                    .distress_artifact_lock
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let bootstrapped_slot_stamps = [(slot_id, bootstrapped_slot_stamp)];
                let detect_same_vault_pre_commit_shred = || {
                    detect_external_cache_slot_shred(
                        inner,
                        &target_cache_path,
                        &bootstrapped_commitment,
                        &bootstrapped_slot_stamps,
                    ) || prior_cache_stamp.as_ref().is_some_and(
                        |(prior_path, prior_commit, prior_stamps)| {
                            !paths_equal(prior_path, &target_cache_path)
                                && detect_external_cache_slot_shred(
                                    inner,
                                    prior_path,
                                    prior_commit,
                                    prior_stamps,
                                )
                        },
                    )
                };
                let same_vault_shred = detect_same_vault_pre_commit_shred();
                let shred = same_vault_shred
                    || any_snapshotted_cache_shredded(inner, &entry_registry_stamps, None);
                if enrolled_in_keychain {
                    let _ = inner.keychain.delete_slot_key(&slot_id);
                }
                if wrote_explicit_key && let Some(explicit) = &explicit_disk_key_path {
                    let _ = zero_wipe_and_remove_file(explicit);
                } else if wrote_default_key && let Some(default_key) = &effective_disk_key_path {
                    let _reg_guard = inner
                        .profile_registry_lock
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    restore_or_wipe_rolled_back_default_key(
                        default_key,
                        generated_material.as_bytes(),
                        previous_default_key_backup.as_ref(),
                        same_vault_shred,
                        detect_same_vault_pre_commit_shred,
                    );
                }
                cleanup_vault_cache_and_sidecars(&target_cache_path);
                shred
            };
            if external_shred || bootstrap_interrupted_by_distress(inner, start_distress_epoch) {
                let _ceremony_guard = inner
                    .emergency_ceremony_lock
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                distress::wipe_emergency_ceremony_artifacts(
                    &inner.state_dir,
                    inner.keychain.as_ref(),
                );
                return Err(VaultError::AuthenticationFailed);
            }
            if let Some(ref staged_ch) = published_new_channel {
                let _ = transport.purge_channel_guarded(staged_ch, || {
                    ensure_bootstrap_distress_intact(inner, start_distress_epoch)
                });
            }
            return Err(error);
        }
    };

    let (outgoing_pid, mut pending_forced) = {
        let mut session = inner
            .session
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let prior = session.peek_resident_profile_and_keyfiles().0;
        if session.state() != SessionState::ColdLocked {
            let _ = session.lock(true, now);
        }
        (prior, session.take_pending_forced_password_profiles())
    };
    pending_forced.retain(|pid| *pid != profile_id && *pid != entry.profile_id);
    if !pending_forced.is_empty() {
        persist_forced_password_profiles(inner, &pending_forced);
    }
    let mut drain_pids = Vec::with_capacity(3);
    drain_pids.push(profile_id);
    if let Some(prior) = outgoing_pid
        && !drain_pids.contains(&prior)
    {
        drain_pids.push(prior);
    }
    if let Some(ref previous) = superseded_previous
        && !drain_pids.contains(&previous.profile_id)
    {
        drain_pids.push(previous.profile_id);
    }
    inner.wait_for_inflight_sync_bounded(&drain_pids, Duration::from_millis(500));

    let active_paths = effective_disk_key_path.iter().cloned().collect::<Vec<_>>();
    let mut adopted_epoch: Option<u64> = None;
    let adopt_outcome = (|| -> Result<(Uuid, Vec<Uuid>), VaultError> {
        let _sync_guard =
            lock_sync_for_profile_timeout(inner, profile_id, Duration::from_millis(500));
        let mut session = lock_session(inner)?;
        ensure_ceremony_intact()?;
        let prev_pid = session.peek_resident_profile_and_keyfiles().0;
        if session.state() != SessionState::ColdLocked {
            let _ = session.lock(true, now);
        }
        let (slot_id_adopted, _) = session.adopt_vault(
            vault,
            entry.clone(),
            new_password_secret,
            Some(generated_factor),
            active_paths,
            None,
            None,
            now,
        )?;
        inner.record_known_profile_data_dir(entry.profile_id, &entry.data_dir);
        adopted_epoch = session.current_resident_epoch().map(|(_, ep)| ep);
        if bootstrap_interrupted_by_distress(inner, start_distress_epoch) {
            let _ = session.lock(true, Instant::now().max(now));
            let pending = session.take_pending_forced_password_profiles();
            drop(session);
            if !pending.is_empty() {
                persist_forced_password_profiles(inner, &pending);
            }
            return Err(VaultError::AuthenticationFailed);
        }
        let pending = session.take_pending_forced_password_profiles();
        session.clear_master_password_lockout(profile_id);
        session.clear_master_password_lockout(entry.profile_id);
        reset_runtime_sync_posture_on_adopt(
            inner,
            prev_pid != Some(profile_id),
            false,
            Some(now_unix),
        );
        Ok((slot_id_adopted, pending))
    })();

    let rollback_post_commit_recovery =
        |adopted_ep: Option<u64>, enrolled_bio: Option<Uuid>, force_distress_wipe: bool| {
            let mut closed_adopted_session = false;
            {
                let mut session = inner
                    .session
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if adopted_ep
                    .is_some_and(|ep| session.current_resident_epoch() == Some((profile_id, ep)))
                {
                    let _ = session.lock(true, Instant::now().max(now));
                    closed_adopted_session = true;
                }
                let pending = session.take_pending_forced_password_profiles();
                drop(session);
                if !pending.is_empty() {
                    persist_forced_password_profiles(inner, &pending);
                }
            }
            if closed_adopted_session || adopted_ep.is_some() {
                inner.wait_for_inflight_sync_bounded(&[profile_id], Duration::from_millis(500));
            }
            let any_stage1_shredded = {
                let _artifact_guard = inner
                    .distress_artifact_lock
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let bootstrapped_slot_stamps = [(slot_id, bootstrapped_slot_stamp)];
                let target_exists = fs::symlink_metadata(&target_cache_path)
                    .is_ok_and(|meta| meta.is_file() && !meta.file_type().is_symlink());
                let target_stage2_shredded = target_exists
                    && Vault::inspect_preauth_identity_commitment(&target_cache_path)
                        .map(|cur| !bool::from(cur.ct_eq(&bootstrapped_commitment)))
                        .unwrap_or(true);
                let target_stage1_shredded = detect_external_cache_slot_shred(
                    inner,
                    &target_cache_path,
                    &bootstrapped_commitment,
                    &bootstrapped_slot_stamps,
                ) || target_stage2_shredded;
                let same_profile_prior_stage2_shredded = prior_cache_stamp.as_ref().is_some_and(
                    |(prior_path, prior_commit, _prior_stamps)| {
                        !paths_equal(prior_path, &target_cache_path)
                            && fs::symlink_metadata(prior_path)
                                .is_ok_and(|meta| meta.is_file() && !meta.file_type().is_symlink())
                            && Vault::inspect_preauth_identity_commitment(prior_path)
                                .map(|cur| !bool::from(cur.ct_eq(prior_commit)))
                                .unwrap_or(true)
                    },
                );
                let same_profile_prior_stage1_shredded = prior_cache_stamp.as_ref().is_some_and(
                    |(prior_path, prior_commit, prior_stamps)| {
                        !paths_equal(prior_path, &target_cache_path)
                            && detect_external_cache_slot_shred(
                                inner,
                                prior_path,
                                prior_commit,
                                prior_stamps,
                            )
                    },
                ) || same_profile_prior_stage2_shredded;
                let same_vault_shredded =
                    target_stage1_shredded || same_profile_prior_stage1_shredded;
                let same_vault_stage2_shredded =
                    target_stage2_shredded || same_profile_prior_stage2_shredded;
                let prior_stage1_shredded =
                    any_snapshotted_cache_shredded(inner, &entry_registry_stamps, None)
                        || same_profile_prior_stage1_shredded;
                let shredded = target_stage1_shredded || prior_stage1_shredded;
                if shredded {
                    inner.bump_distress_wipe_epoch();
                }
                {
                    let _reg_guard = inner
                        .profile_registry_lock
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    let mut still_owns_profile_entry = true;
                    if let Ok(mut reg) = VaultProfileRegistry::load(&inner.state_dir) {
                        still_owns_profile_entry = reg.get(&profile_id).is_some_and(|cur| {
                            paths_equal(&cur.cache_vault_path, &target_cache_path)
                        });
                        if still_owns_profile_entry {
                            if let Some(ref previous) = superseded_previous
                                && previous.cache_vault_path.is_file()
                            {
                                if same_vault_shredded
                                    && !paths_equal(&previous.cache_vault_path, &target_cache_path)
                                {
                                    if let Ok(old_slots) =
                                        Vault::inspect_preauth_slots(&previous.cache_vault_path)
                                    {
                                        for old_slot in old_slots {
                                            let _ =
                                                inner.keychain.delete_slot_key(&old_slot.slot_id);
                                            let _ = inner
                                                .biometric
                                                .delete_biometric_secret(&old_slot.slot_id);
                                            let _ = zero_wipe_and_remove_file(
                                                &crate::biometrics::biometric_file(
                                                    &inner.state_dir,
                                                    &old_slot.slot_id,
                                                ),
                                            );
                                        }
                                    }
                                    let _ = zero_wipe_and_remove_file(&default_profile_key_path(
                                        &inner.state_dir,
                                        &previous.profile_id,
                                    ));
                                    let _ = Vault::shred_slot_keys_and_manifests_at_path(
                                        &previous.cache_vault_path,
                                    );
                                    if same_vault_stage2_shredded {
                                        let _ = distress::clear_distress_pin(
                                            &inner.state_dir,
                                            inner.keychain.as_ref(),
                                            &previous.cache_vault_path,
                                        );
                                        let _ = Vault::shred_unlock_headers_at_path(
                                            &previous.cache_vault_path,
                                        );
                                    }
                                }
                                let mut restored = previous.clone();
                                if reg
                                    .get(&restored.profile_id)
                                    .is_some_and(|cur| cur.force_master_password_unlock)
                                {
                                    restored.force_master_password_unlock = true;
                                }
                                if restored.profile_id != profile_id {
                                    let _ = reg.remove(&profile_id);
                                }
                                reg.upsert(restored);
                            } else {
                                let _ = reg.remove(&profile_id);
                            }
                            let _ = reg.save(&inner.state_dir);
                        }
                    }
                    if still_owns_profile_entry
                        && wrote_default_key
                        && let Some(default_key) = &effective_disk_key_path
                    {
                        restore_or_wipe_rolled_back_default_key(
                            default_key,
                            generated_material.as_bytes(),
                            previous_default_key_backup.as_ref(),
                            same_vault_shredded,
                            || {
                                detect_external_cache_slot_shred(
                                    inner,
                                    &target_cache_path,
                                    &bootstrapped_commitment,
                                    &bootstrapped_slot_stamps,
                                ) || prior_cache_stamp.as_ref().is_some_and(
                                    |(prior_path, prior_commit, prior_stamps)| {
                                        !paths_equal(prior_path, &target_cache_path)
                                            && detect_external_cache_slot_shred(
                                                inner,
                                                prior_path,
                                                prior_commit,
                                                prior_stamps,
                                            )
                                    },
                                )
                            },
                        );
                    }
                }
                if let Some(bio_slot_id) = enrolled_bio {
                    let _ = inner.biometric.delete_biometric_secret(&bio_slot_id);
                    let _ = zero_wipe_and_remove_file(&crate::biometrics::biometric_file(
                        &inner.state_dir,
                        &bio_slot_id,
                    ));
                }
                if enrolled_in_keychain {
                    let _ = inner.keychain.delete_slot_key(&slot_id);
                }
                if wrote_explicit_key && let Some(explicit) = &explicit_disk_key_path {
                    let _ = zero_wipe_and_remove_file(explicit);
                }
                cleanup_vault_cache_and_sidecars(&target_cache_path);
                shredded
            };
            if force_distress_wipe
                || any_stage1_shredded
                || bootstrap_interrupted_by_distress(inner, start_distress_epoch)
            {
                let _ceremony_guard = inner
                    .emergency_ceremony_lock
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                distress::wipe_emergency_ceremony_artifacts(
                    &inner.state_dir,
                    inner.keychain.as_ref(),
                );
            } else if let Some(ref staged_ch) = published_new_channel {
                let _ = transport.purge_channel_guarded(staged_ch, || {
                    ensure_bootstrap_distress_intact(inner, start_distress_epoch)
                });
            }
        };

    let (slot_id_adopted, mut pending_forced_adopt) = match adopt_outcome {
        Ok(adopted) => adopted,
        Err(error) => {
            rollback_post_commit_recovery(adopted_epoch, None, false);
            if bootstrap_interrupted_by_distress(inner, start_distress_epoch) {
                return Err(VaultError::AuthenticationFailed);
            }
            return Err(error);
        }
    };
    pending_forced_adopt.retain(|pid| *pid != profile_id && *pid != entry.profile_id);
    if !pending_forced_adopt.is_empty() {
        persist_forced_password_profiles(inner, &pending_forced_adopt);
    }
    let _ = slot_id_adopted;

    let mut biometric_enrolled = false;
    let mut enrolled_biometric_slot: Option<Uuid> = None;
    if options.enroll_biometric_requested {
        let current = FactorCredentials {
            master_password: SensitiveString::new(options.new_master_password.as_str()),
            keyfile_paths: effective_disk_key_path.iter().cloned().collect(),
            default_keyfile_path: None,
            use_yubikey: false,
            yubikey_serial: None,
            fido2_pin: None,
        };
        if let Ok(DaemonResponse::BiometricEnrolled {
            slot_id: bio_slot_id,
        }) = enroll_biometric(
            inner,
            "This device",
            &current,
            None,
            false,
            None,
            &None,
            now,
        ) {
            enrolled_biometric_slot = Some(bio_slot_id);
            biometric_enrolled = true;
        }
    }

    let recovery_disk_key_missing = || {
        (wrote_explicit_key
            && explicit_disk_key_path.as_ref().is_some_and(|path| {
                !fs::symlink_metadata(path)
                    .is_ok_and(|meta| meta.is_file() && !meta.file_type().is_symlink())
            }))
            || (wrote_default_key
                && effective_disk_key_path.as_ref().is_some_and(|path| {
                    !fs::symlink_metadata(path)
                        .is_ok_and(|meta| meta.is_file() && !meta.file_type().is_symlink())
                }))
    };
    let bootstrapped_slot_stamps = [(slot_id, bootstrapped_slot_stamp)];
    let recovery_interrupted_by_distress = |check_prior: bool| {
        let missing_key = recovery_disk_key_missing();
        if missing_key {
            inner.bump_distress_wipe_epoch();
        }
        let skip_unlinked_prior = (!check_prior)
            .then(|| {
                superseded_previous
                    .as_ref()
                    .map(|p| p.cache_vault_path.as_path())
            })
            .flatten();
        let prior_shred =
            any_snapshotted_cache_shredded(inner, &entry_registry_stamps, skip_unlinked_prior)
                || (check_prior
                    && prior_cache_stamp.as_ref().is_some_and(
                        |(prior_path, prior_commit, prior_stamps)| {
                            !paths_equal(prior_path, &target_cache_path)
                                && detect_external_cache_slot_shred(
                                    inner,
                                    prior_path,
                                    prior_commit,
                                    prior_stamps,
                                )
                        },
                    ));
        bootstrap_interrupted_by_distress(inner, start_distress_epoch)
            || detect_external_cache_slot_shred(
                inner,
                &target_cache_path,
                &bootstrapped_commitment,
                &bootstrapped_slot_stamps,
            )
            || prior_shred
            || missing_key
    };
    if recovery_interrupted_by_distress(true) {
        rollback_post_commit_recovery(adopted_epoch, enrolled_biometric_slot, true);
        return Err(VaultError::AuthenticationFailed);
    }

    if let Some(ref previous) = superseded_previous {
        let old_default_key = default_profile_key_path(&inner.state_dir, &previous.profile_id);
        if effective_disk_key_path
            .as_deref()
            .is_none_or(|eff| !paths_equal(eff, &old_default_key))
        {
            let _ = zero_wipe_and_remove_file(&old_default_key);
        }
        if !paths_equal(&previous.cache_vault_path, &target_cache_path) {
            let _artifact_guard = inner
                .distress_artifact_lock
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if recovery_interrupted_by_distress(true) {
                drop(_artifact_guard);
                rollback_post_commit_recovery(adopted_epoch, enrolled_biometric_slot, true);
                return Err(VaultError::AuthenticationFailed);
            }
            distress::cleanup_superseded_cache_artifacts(
                &inner.state_dir,
                inner.keychain.as_ref(),
                inner.biometric.as_ref(),
                &previous.cache_vault_path,
                Some(slot_id),
            );
            cleanup_vault_cache_and_sidecars(&previous.cache_vault_path);
        }
    }
    if bootstrap_interrupted_by_distress(inner, start_distress_epoch)
        || recovery_interrupted_by_distress(false)
    {
        rollback_post_commit_recovery(adopted_epoch, enrolled_biometric_slot, true);
        return Err(VaultError::AuthenticationFailed);
    }

    {
        let _ceremony_guard = inner
            .emergency_ceremony_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if inner.emergency_ceremony_epoch.load(Ordering::SeqCst) == start_ceremony_epoch {
            inner
                .emergency_ceremony_epoch
                .fetch_add(1, Ordering::SeqCst);
            distress::wipe_emergency_ceremony_artifacts(&inner.state_dir, inner.keychain.as_ref());
        }
    }

    Ok(DaemonResponse::EmergencyRecoveryCompleted {
        profile: profile_to_view(&entry, Some(profile_id)),
        slot_id,
        recovery_qr: recovery_qr_view(&qr_bundle),
        imported_items,
        imported_files,
        used_keychain: enrolled_in_keychain,
        keyfile_path: effective_disk_key_path,
        biometric_enrolled,
    })
}

/// Returns the daemon's effective UTC Unix timestamp in milliseconds, incorporating any test clock offset.
///
/// # Arguments
/// * `inner` - `ServerInner` owning `simulated_clock_offset_secs`.
///
/// # Returns
/// * `Ok(i64)` effective Unix timestamp in milliseconds, or `Err(VaultError::Crypto)` on clock error.
fn server_unix_millis(inner: &ServerInner) -> Result<i64, VaultError> {
    let base_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| VaultError::Crypto("system clock is before the Unix epoch"))?
        .as_millis();
    let base_i64 =
        i64::try_from(base_ms).map_err(|_| VaultError::Crypto("system timestamp exceeds range"))?;
    let total_offset_secs = inner
        .simulated_clock_offset_secs
        .load(Ordering::SeqCst)
        .checked_add(inner.simulated_wall_clock_jump_secs.load(Ordering::SeqCst))
        .ok_or(VaultError::Crypto("system timestamp exceeds range"))?;
    let offset_ms = total_offset_secs
        .checked_mul(1_000)
        .ok_or(VaultError::Crypto("system timestamp exceeds range"))?;
    base_i64
        .checked_add(offset_ms)
        .ok_or(VaultError::Crypto("system timestamp exceeds range"))
}

/// Resolves the daemon's currently active (unlocked or soft-locked) or selected (`profiles.json`
/// most-recent) vault profile UUID for profile-bound browser pairing enforcement.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `now` - Monotonic timestamp for session timeout enforcement.
///
/// # Returns
/// * `Ok(Some(Uuid))` for the resident or selected profile, `Ok(None)` if no profiles exist, or
///   `Err(VaultError)` on lock or registry I/O error.
fn active_or_selected_browser_profile_id(
    inner: &Arc<ServerInner>,
    now: Instant,
) -> Result<Option<Uuid>, VaultError> {
    let resident = {
        let mut session = lock_session(inner)?;
        session.enforce_timeouts(now);
        session.peek_resident_profile_and_keyfiles().0
    };
    if let Some(pid) = resident {
        return Ok(Some(pid));
    }
    Ok(resolve_requested_profile(&inner.state_dir, None)?.map(|p| p.profile_id))
}

/// Mints a 120-second one-time 4-word EFF browser pairing code bound to the currently unlocked
/// `(profile_id, unlock_epoch)` session.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `raw_label` - Human-readable browser label supplied by Desktop or CLI.
/// * `now` - Monotonic timestamp anchor.
///
/// # Returns
/// * `Ok(DaemonResponse::BrowserPairingTicketIssued)` when unlocked, or `Err(VaultError)`.
fn begin_browser_pairing(
    inner: &Arc<ServerInner>,
    raw_label: &str,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    if inner.is_watcher_paused()
        || inner.has_any_active_distress()
        || inner.shutdown.load(Ordering::SeqCst)
    {
        return Err(VaultError::AuthenticationFailed);
    }
    let (profile_entry, unlock_epoch) = {
        let mut session = lock_session(inner)?;
        if inner.is_watcher_paused()
            || inner.has_any_active_distress()
            || inner.shutdown.load(Ordering::SeqCst)
        {
            return Err(VaultError::AuthenticationFailed);
        }
        let pair = session
            .unlocked_profile_with_epoch_background(now)
            .ok_or(VaultError::AuthenticationFailed)?;
        inner.browser_bridge.reset_distress_after_clean_unlock();
        pair
    };
    let now_unix = server_unix_seconds(inner)?;
    let (pairing_code, expires_at_unix, label) = inner.browser_bridge.begin_pairing(
        raw_label,
        profile_entry.profile_id,
        unlock_epoch,
        now,
        now_unix,
    )?;
    Ok(DaemonResponse::BrowserPairingTicketIssued {
        pairing_code,
        expires_at_unix,
        label,
    })
}

/// Lists all paired browser extensions bound strictly to the currently `Unlocked` vault profile.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `now` - Monotonic timestamp for session timeout enforcement.
///
/// # Returns
/// * `Ok(DaemonResponse::BrowserPairings)` or `Err(VaultError::AuthenticationFailed)` when locked.
fn list_browser_pairings(
    inner: &Arc<ServerInner>,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    if inner.is_watcher_paused() || inner.shutdown.load(Ordering::SeqCst) {
        return Err(VaultError::AuthenticationFailed);
    }
    let profile_id = {
        let mut session = lock_session(inner)?;
        session
            .unlocked_profile_with_epoch_background(now)
            .map(|(entry, _)| entry.profile_id)
            .ok_or(VaultError::AuthenticationFailed)?
    };
    let pairings = inner.browser_bridge.list_pairings(
        &inner.state_dir,
        inner.keychain.as_ref(),
        profile_id,
    )?;
    Ok(DaemonResponse::BrowserPairings { pairings })
}

/// Revokes a paired browser extension by UUID strictly while the owning vault profile is `Unlocked`.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `pairing_id` - Paired browser UUID to revoke.
/// * `now` - Monotonic timestamp for session timeout enforcement.
///
/// # Returns
/// * `Ok(DaemonResponse::Ack)` once removed, or `Err(VaultError)` when locked or owned by another profile.
fn revoke_browser_pairing(
    inner: &Arc<ServerInner>,
    pairing_id: Uuid,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    if inner.is_watcher_paused() || inner.shutdown.load(Ordering::SeqCst) {
        return Err(VaultError::AuthenticationFailed);
    }
    let profile_id = {
        let mut session = lock_session(inner)?;
        session
            .unlocked_profile_with_epoch_background(now)
            .map(|(entry, _)| entry.profile_id)
            .ok_or(VaultError::AuthenticationFailed)?
    };
    inner.browser_bridge.revoke_pairing(
        &inner.state_dir,
        inner.keychain.as_ref(),
        profile_id,
        pairing_id,
    )?;
    Ok(DaemonResponse::Ack)
}

/// Installs per-user Chrome/Chromium/Brave/Edge and Firefox Native Messaging host JSON manifests
/// pointing strictly to the daemon-resolved `coyote-nm-host` sibling binary while `Unlocked`.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state verifying an active unlocked session.
/// * `chrome_extension_ids` - Allowlisted 32-character Chrome extension IDs.
/// * `firefox_extension_ids` - Allowlisted Mozilla Gecko add-on IDs.
/// * `now` - Monotonic timestamp for session timeout enforcement.
///
/// # Returns
/// * `Ok(DaemonResponse::BrowserNativeHostInstalled)` when unlocked, or `Err(VaultError)`.
fn install_browser_native_host(
    inner: &Arc<ServerInner>,
    chrome_extension_ids: &[String],
    firefox_extension_ids: &[String],
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    if inner.is_watcher_paused() || inner.shutdown.load(Ordering::SeqCst) {
        return Err(VaultError::AuthenticationFailed);
    }
    {
        let mut session = lock_session(inner)?;
        if session
            .unlocked_profile_with_epoch_background(now)
            .is_none()
        {
            return Err(VaultError::AuthenticationFailed);
        }
    }
    let (host_binary_path, written_manifests) =
        crate::browser_bridge::install_native_messaging_manifests(
            chrome_extension_ids,
            firefox_extension_ids,
            None,
            None,
        )?;
    Ok(DaemonResponse::BrowserNativeHostInstalled {
        host_binary_path,
        written_manifests,
    })
}

/// Lightweight zero-subprocess pre-auth probe reporting whether `profile_id` has an enrolled
/// hardware-free biometric split-secret slot ready for cold unlock (`0` OS keychain subprocesses
/// and `0` `<data_dir>` filesystem probes).
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `profile_id` - Registered vault profile UUID bound to the browser pairing.
///
/// # Returns
/// * `true` when `profile_id` does not require a Master Password, biometrics are available, and at
///   least one enrolled biometric slot requires neither YubiKey nor FIDO2; `false` otherwise.
fn is_biometric_unlock_ready_for_profile(inner: &Arc<ServerInner>, profile_id: Uuid) -> bool {
    let Ok(registry) = VaultProfileRegistry::load(&inner.state_dir) else {
        return false;
    };
    let Some(profile) = registry.get(&profile_id) else {
        return false;
    };
    let now_unix = current_unix_seconds().ok();
    let master_password_required = lock_session(inner)
        .ok()
        .is_some_and(|session| session.is_profile_master_password_required(profile, now_unix));
    if master_password_required {
        return false;
    }
    let enrolled = enrolled_biometric_slot_ids(&inner.state_dir);
    if enrolled.is_empty() || !inner.biometric.is_available() {
        return false;
    }
    let resolved_vault_path = if profile
        .cache_vault_path
        .parent()
        .is_some_and(|parent| parent.exists())
    {
        resolve_with_existing_ancestor(&profile.cache_vault_path)
            .unwrap_or_else(|_| profile.cache_vault_path.clone())
    } else {
        profile.cache_vault_path.clone()
    };
    if !resolved_vault_path.is_file() {
        return false;
    }
    let Ok(slots) = Vault::inspect_preauth_slots(&resolved_vault_path) else {
        return false;
    };
    slots
        .iter()
        .any(|slot| enrolled.contains(&slot.slot_id) && !slot.requires_yubikey && !slot.is_fido2)
}

/// Projects the browser-extension bridge posture (`BrowserBridgeState`), disclosing pairing label,
/// biometric unlock availability, active profile name, and SimpleLogin readiness strictly when the
/// daemon's active or selected profile matches `verified_pairing.profile_id`, and reporting
/// `pairing_revoked: true` strictly when `pairing_id` was genuinely revoked or wiped by Distress.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `extension_origin` - Browser-enforced caller origin (`chrome-extension://...`, `moz-extension://...`, or `moz-addon://...`).
/// * `auth` - Optional signed [`crate::protocol::BrowserRequestAuth`] header.
/// * `now` - Monotonic timestamp for session and replay evaluation.
///
/// # Returns
/// * `Ok(DaemonResponse::BrowserBridgeState)` or `Err(VaultError)` if `extension_origin` is invalid.
fn browser_bridge_status(
    inner: &Arc<ServerInner>,
    extension_origin: &str,
    auth: Option<&crate::protocol::BrowserRequestAuth>,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    let _ = crate::browser_bridge::validate_extension_origin(extension_origin)?;
    let Some(signed) = auth else {
        return Ok(DaemonResponse::BrowserBridgeState {
            state: SessionState::ColdLocked,
            paired: false,
            pairing_revoked: false,
            pairing_label: None,
            biometric_unlock_available: false,
            active_profile_name: None,
            simplelogin_configured: false,
        });
    };
    if inner.browser_bridge.is_distress_wiped() {
        return Ok(DaemonResponse::BrowserBridgeState {
            state: SessionState::ColdLocked,
            paired: false,
            pairing_revoked: true,
            pairing_label: None,
            biometric_unlock_available: false,
            active_profile_name: None,
            simplelogin_configured: false,
        });
    }
    if inner.is_watcher_paused() || inner.shutdown.load(Ordering::SeqCst) {
        let has_stored = inner.browser_bridge.has_stored_pairing(
            &inner.state_dir,
            inner.keychain.as_ref(),
            signed.pairing_id,
            extension_origin,
        );
        if inner.browser_bridge.is_distress_wiped() {
            return Ok(DaemonResponse::BrowserBridgeState {
                state: SessionState::ColdLocked,
                paired: false,
                pairing_revoked: true,
                pairing_label: None,
                biometric_unlock_available: false,
                active_profile_name: None,
                simplelogin_configured: false,
            });
        }
        return Ok(DaemonResponse::BrowserBridgeState {
            state: SessionState::ColdLocked,
            paired: has_stored.unwrap_or(true),
            pairing_revoked: false,
            pairing_label: None,
            biometric_unlock_available: false,
            active_profile_name: None,
            simplelogin_configured: false,
        });
    }

    let now_ms = server_unix_millis(inner)?;
    let status_fields = crate::browser_bridge::BrowserHmacFields {
        operation: "status",
        ..crate::browser_bridge::BrowserHmacFields::default()
    };
    let pairing = match inner.browser_bridge.verify_authenticated_request(
        &inner.state_dir,
        inner.keychain.as_ref(),
        extension_origin,
        signed,
        &status_fields,
        now_ms,
    ) {
        Ok(verified) => match VaultProfileRegistry::load(&inner.state_dir) {
            Ok(reg) if reg.get(&verified.profile_id).is_some() => verified,
            Ok(_) => {
                return Ok(DaemonResponse::BrowserBridgeState {
                    state: SessionState::ColdLocked,
                    paired: false,
                    pairing_revoked: true,
                    pairing_label: None,
                    biometric_unlock_available: false,
                    active_profile_name: None,
                    simplelogin_configured: false,
                });
            }
            Err(_) => {
                return Ok(DaemonResponse::BrowserBridgeState {
                    state: SessionState::ColdLocked,
                    paired: true,
                    pairing_revoked: false,
                    pairing_label: None,
                    biometric_unlock_available: false,
                    active_profile_name: None,
                    simplelogin_configured: false,
                });
            }
        },
        Err(_) => {
            if inner.browser_bridge.is_distress_wiped() {
                return Ok(DaemonResponse::BrowserBridgeState {
                    state: SessionState::ColdLocked,
                    paired: false,
                    pairing_revoked: true,
                    pairing_label: None,
                    biometric_unlock_available: false,
                    active_profile_name: None,
                    simplelogin_configured: false,
                });
            }
            let (paired, pairing_revoked) = match inner.browser_bridge.has_stored_pairing(
                &inner.state_dir,
                inner.keychain.as_ref(),
                signed.pairing_id,
                extension_origin,
            ) {
                Ok(true) => (true, false),
                Ok(false) => (false, true),
                Err(_) => (false, inner.browser_bridge.is_distress_wiped()),
            };
            return Ok(DaemonResponse::BrowserBridgeState {
                state: SessionState::ColdLocked,
                paired,
                pairing_revoked,
                pairing_label: None,
                biometric_unlock_available: false,
                active_profile_name: None,
                simplelogin_configured: false,
            });
        }
    };

    let (current_state, resident_pid, unlocked_profile_name, unlocked_sl) = {
        let mut session = lock_session(inner)?;
        session.enforce_timeouts(now);
        let st = session.state();
        let res_pid = session.peek_resident_profile_and_keyfiles().0;
        if st == SessionState::Unlocked && res_pid == Some(pairing.profile_id) {
            let profile_name = session
                .active_profile(now)
                .ok()
                .filter(|p| p.profile_id == pairing.profile_id)
                .map(|p| p.display_name.clone());
            let has_sl = session
                .with_vault_background(now, |vault| {
                    let settings = vault.integration_settings()?;
                    Ok(
                        settings.simplelogin_mode == crate::protocol::ProviderMode::Byok
                            && settings
                                .simplelogin_api_key
                                .as_deref()
                                .is_some_and(|k| !k.trim().is_empty()),
                    )
                })
                .unwrap_or(false);
            (st, res_pid, profile_name, has_sl)
        } else {
            (st, res_pid, None, false)
        }
    };

    let selected_pid = match resident_pid {
        Some(pid) => Some(pid),
        None => resolve_requested_profile(&inner.state_dir, None)?.map(|p| p.profile_id),
    };
    if selected_pid != Some(pairing.profile_id) {
        // Another vault profile is currently selected or unlocked; report locked posture without
        // leaking the other profile's display name, lock state, or SimpleLogin configuration.
        return Ok(DaemonResponse::BrowserBridgeState {
            state: SessionState::ColdLocked,
            paired: true,
            pairing_revoked: false,
            pairing_label: Some(pairing.label.clone()),
            biometric_unlock_available: false,
            active_profile_name: None,
            simplelogin_configured: false,
        });
    }

    let biometric_unlock_available = if current_state != SessionState::Unlocked {
        is_biometric_unlock_ready_for_profile(inner, pairing.profile_id)
    } else {
        false
    };

    Ok(DaemonResponse::BrowserBridgeState {
        state: current_state,
        paired: true,
        pairing_revoked: false,
        pairing_label: Some(pairing.label.clone()),
        biometric_unlock_available,
        active_profile_name: unlocked_profile_name,
        simplelogin_configured: unlocked_sl,
    })
}

/// Redeems an unlocked 4-word browser pairing ticket from `extension_origin` and returns the
/// bound `profile_id` alongside the one-time 256-bit HMAC secret.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `extension_origin` - Browser-enforced caller origin.
/// * `pairing_code` - Submitted 4-word EFF pairing code.
/// * `browser_label` - Optional fallback browser label.
/// * `now` - Monotonic timestamp.
///
/// # Returns
/// * `Ok(DaemonResponse::BrowserPairingCompleted)` or `Err(VaultError::AuthenticationFailed)`.
fn complete_browser_pairing(
    inner: &Arc<ServerInner>,
    extension_origin: &str,
    pairing_code: &str,
    browser_label: Option<&str>,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    if inner.is_watcher_paused() || inner.shutdown.load(Ordering::SeqCst) {
        return Err(VaultError::AuthenticationFailed);
    }
    let current_epoch = {
        let mut session = lock_session(inner)?;
        session
            .unlocked_profile_with_epoch_background(now)
            .map(|(entry, epoch)| (entry.profile_id, epoch))
    };
    let now_unix = server_unix_seconds(inner)?;
    let (pairing, pairing_secret_base64) = inner.browser_bridge.complete_pairing(
        &inner.state_dir,
        inner.keychain.as_ref(),
        extension_origin,
        pairing_code,
        browser_label,
        current_epoch,
        now,
        now_unix,
    )?;
    inner.browser_bridge.clear_pending_ticket();
    Ok(DaemonResponse::BrowserPairingCompleted {
        profile_id: pairing.profile_id,
        pairing,
        pairing_secret_base64,
    })
}

/// Triggers an OS biometric unlock (Touch ID / Windows Hello / Linux Secret Service) strictly for
/// `pairing.profile_id` when it is the daemon's active/selected locked profile, short-circuiting
/// without touching `HarvestMonitor` or `active_keyfile_paths` if already `Unlocked`.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `extension_origin` - Browser-enforced caller origin.
/// * `auth` - Signed [`crate::protocol::BrowserRequestAuth`] envelope (`operation = "unlock_biometric"`).
/// * `now` - Monotonic timestamp.
///
/// # Returns
/// * `Ok(DaemonResponse::BrowserBridgeState)` reflecting the post-unlock session state, or `Err(VaultError)`.
fn browser_unlock_with_biometric(
    inner: &Arc<ServerInner>,
    extension_origin: &str,
    auth: &crate::protocol::BrowserRequestAuth,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    let start_distress_epoch = inner.distress_wipe_epoch.load(Ordering::SeqCst);
    if inner.is_watcher_paused() || inner.shutdown.load(Ordering::SeqCst) {
        return Err(VaultError::AuthenticationFailed);
    }
    let now_ms = server_unix_millis(inner)?;
    let fields = crate::browser_bridge::BrowserHmacFields {
        operation: "unlock_biometric",
        ..crate::browser_bridge::BrowserHmacFields::default()
    };
    let pairing = inner.browser_bridge.verify_authenticated_request(
        &inner.state_dir,
        inner.keychain.as_ref(),
        extension_origin,
        auth,
        &fields,
        now_ms,
    )?;

    let pre_unlocked_epoch = {
        let mut session = lock_session(inner)?;
        session.enforce_timeouts(now);
        let resident_pid = session.peek_resident_profile_and_keyfiles().0;
        if let Some(pid) = resident_pid {
            if pid != pairing.profile_id {
                return Err(VaultError::AuthenticationFailed);
            }
            session
                .unlocked_profile_with_epoch_background(now)
                .map(|(_, epoch)| epoch)
        } else {
            drop(session);
            let selected_pid =
                resolve_requested_profile(&inner.state_dir, None)?.map(|p| p.profile_id);
            if selected_pid != Some(pairing.profile_id) {
                return Err(VaultError::AuthenticationFailed);
            }
            None
        }
    };

    if pre_unlocked_epoch.is_none() {
        let _ = unlock_with_biometric(inner, Some(pairing.profile_id), None, None, &None, now)?;
    }

    let post_now = Instant::now().max(now);
    let (state, active_profile_name, simplelogin_configured) = {
        let mut session = lock_session(inner)?;
        session.enforce_timeouts(post_now);
        if bootstrap_interrupted_by_distress(inner, start_distress_epoch)
            || inner.shutdown.load(Ordering::SeqCst)
        {
            return Err(VaultError::AuthenticationFailed);
        }
        let Some((active_entry, post_epoch)) =
            session.unlocked_profile_with_epoch_background(post_now)
        else {
            return Err(VaultError::AuthenticationFailed);
        };
        let expected_epoch = pre_unlocked_epoch.unwrap_or(post_epoch);
        if active_entry.profile_id != pairing.profile_id
            || !session.matches_unlocked_epoch(post_now, pairing.profile_id, expected_epoch)
        {
            return Err(VaultError::AuthenticationFailed);
        }
        let has_sl = session
            .with_vault_bound(
                post_now,
                pairing.profile_id,
                expected_epoch,
                false,
                |vault| {
                    let settings = vault.integration_settings()?;
                    Ok(
                        settings.simplelogin_mode == crate::protocol::ProviderMode::Byok
                            && settings
                                .simplelogin_api_key
                                .as_deref()
                                .is_some_and(|k| !k.trim().is_empty()),
                    )
                },
            )
            .unwrap_or(false);
        (
            SessionState::Unlocked,
            Some(active_entry.display_name),
            has_sl,
        )
    };
    Ok(DaemonResponse::BrowserBridgeState {
        state,
        paired: true,
        pairing_revoked: false,
        pairing_label: Some(pairing.label.clone()),
        biometric_unlock_available: false,
        active_profile_name,
        simplelogin_configured,
    })
}

/// Lists origin-matched active login autofill candidates for `tab_origin` in `0` SQLite decryptions
/// after verifying the paired browser extension's HMAC signature and bound `profile_id`.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `extension_origin` - Browser-enforced caller origin.
/// * `auth` - Signed [`crate::protocol::BrowserRequestAuth`] envelope (`operation = "list_candidates"`).
/// * `tab_origin` - Active browser tab URL or origin (must be HTTPS or loopback HTTP).
/// * `search_query` - Optional filter query typed inside the extension popup/popover.
/// * `now` - Monotonic timestamp.
///
/// # Returns
/// * `Ok(DaemonResponse::BrowserAutofillCandidates)` or `Err(VaultError)` when locked, profile-mismatched, or HTTP non-loopback.
fn browser_list_autofill_candidates(
    inner: &Arc<ServerInner>,
    extension_origin: &str,
    auth: &crate::protocol::BrowserRequestAuth,
    tab_origin: &str,
    search_query: Option<&str>,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    if inner.is_watcher_paused() || inner.shutdown.load(Ordering::SeqCst) {
        return Err(VaultError::AuthenticationFailed);
    }
    if search_query.is_some_and(|q| q.len() > crate::summary_index::MAX_SEARCH_QUERY_BYTES) {
        return Err(VaultError::Crypto(
            "autofill search query exceeds maximum allowed length",
        ));
    }
    let now_ms = server_unix_millis(inner)?;
    let fields = crate::browser_bridge::BrowserHmacFields {
        operation: "list_candidates",
        tab_origin,
        search_query: search_query.unwrap_or(""),
        ..crate::browser_bridge::BrowserHmacFields::default()
    };
    let pairing = inner.browser_bridge.verify_authenticated_request(
        &inner.state_dir,
        inner.keychain.as_ref(),
        extension_origin,
        auth,
        &fields,
        now_ms,
    )?;
    let parsed_origin = coyote_vault_core::autofill::ParsedAutofillOrigin::parse(tab_origin)?;
    let canonical_origin = parsed_origin.canonical_origin();
    let now_unix = now_ms / 1000;
    let mut session = lock_session(inner)?;
    let Some((active_entry, _)) = session.unlocked_profile_with_epoch_background(now) else {
        return Err(VaultError::AuthenticationFailed);
    };
    if active_entry.profile_id != pairing.profile_id {
        return Err(VaultError::AuthenticationFailed);
    }
    let candidates = session.with_summary_index(now, |_vault, index| {
        Ok(index.autofill_candidates(
            &parsed_origin,
            search_query,
            now_unix,
            crate::summary_index::MAX_AUTOFILL_CANDIDATES,
        ))
    })?;
    Ok(DaemonResponse::BrowserAutofillCandidates {
        origin: canonical_origin,
        candidates,
    })
}

/// Decrypts and returns a single login credential (`username`, `password`, and optional current
/// 6-digit TOTP code) strictly after verifying the paired browser extension's HMAC signature,
/// bound `profile_id`, pre-decrypt `10-in-10s` Velocity Guard bound, and pre-monitor origin match
/// on the decrypted `VaultRecord`.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `extension_origin` - Browser-enforced caller origin.
/// * `auth` - Signed [`crate::protocol::BrowserRequestAuth`] envelope (`operation = "fill_credential"`).
/// * `tab_origin` - Active browser tab URL or origin (must be HTTPS or loopback HTTP).
/// * `item_id` - Requested login item UUID.
/// * `now` - Monotonic timestamp.
///
/// # Returns
/// * `Ok(DaemonResponse::BrowserAutofillPayload)` or `Err(RequestError)` on Velocity Guard lock,
///   profile/origin mismatch, trashed/non-login item, or authentication failure.
fn browser_fill_autofill_credential(
    inner: &Arc<ServerInner>,
    extension_origin: &str,
    auth: &crate::protocol::BrowserRequestAuth,
    tab_origin: &str,
    item_id: Uuid,
    now: Instant,
) -> Result<DaemonResponse, RequestError> {
    if inner.is_watcher_paused() || inner.shutdown.load(Ordering::SeqCst) {
        return Err(RequestError::from(VaultError::AuthenticationFailed));
    }
    let now_ms = server_unix_millis(inner)?;
    let target_str = item_id.to_string();
    let fields = crate::browser_bridge::BrowserHmacFields {
        operation: "fill_credential",
        tab_origin,
        target_id: &target_str,
        ..crate::browser_bridge::BrowserHmacFields::default()
    };
    let pairing = inner.browser_bridge.verify_authenticated_request(
        &inner.state_dir,
        inner.keychain.as_ref(),
        extension_origin,
        auth,
        &fields,
        now_ms,
    )?;
    let parsed_origin = coyote_vault_core::autofill::ParsedAutofillOrigin::parse(tab_origin)?;
    let now_unix = now_ms / 1000;

    let (title, username, password, totp_code) = lock_session(inner)?
        .with_vault_monitored_item_if(
            now,
            now_unix,
            item_id,
            pairing.profile_id,
            SecretAccessKind::AutofillFill,
            |record| {
                if record.item_type != ItemType::Login
                    || record.trashed_at_unix.is_some()
                    || coyote_vault_core::autofill::record_matches_autofill_origin(
                        record,
                        &parsed_origin,
                    )
                    .is_none()
                {
                    return Err(VaultError::AuthenticationFailed);
                }
                Ok(())
            },
            |_vault, record| {
                let totp_code = match record.totp.as_deref() {
                    Some(raw_totp) if !raw_totp.trim().is_empty() => {
                        coyote_vault_core::totp::TotpConfig::parse(raw_totp)
                            .ok()
                            .and_then(|cfg| {
                                cfg.generate_at(u64::try_from(now_unix).unwrap_or(0)).ok()
                            })
                            .map(|snap| SensitiveString::new(snap.code.as_str()))
                    }
                    _ => None,
                };
                Ok((
                    record.title.clone(),
                    record.username.clone(),
                    SensitiveString::new(record.password.as_str()),
                    totp_code,
                ))
            },
        )?;

    Ok(DaemonResponse::BrowserAutofillPayload {
        item_id,
        title,
        username,
        password,
        totp_code,
    })
}

/// Maximum secret byte size (`64 KiB`) accepted by [`DaemonClipboardCoordinator`].
const MAX_DAEMON_CLIPBOARD_SECRET_BYTES: usize = 64 * 1024;
/// Default auto-clear timeout (`30,000 ms`) for secrets copied to the concealed OS clipboard by `coyoted`.
const DEFAULT_DAEMON_CLIPBOARD_CLEAR_MS: u64 = 30_000;
/// Subprocess execution deadline (`5s`) for native pasteboard helpers (`osascript`, `powershell.exe`, `wl-copy`, `xclip`, `xsel`).
#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
const DAEMON_CLIPBOARD_HELPER_TIMEOUT: Duration = Duration::from_secs(5);

/// One-shot macOS JXA (`osascript -l JavaScript`) script writing an atomic `NSPasteboardItem`
/// tagged with `org.nspasteboard.ConcealedType`, `org.nspasteboard.LocalOnlyType`,
/// `org.nspasteboard.TransientType`, and `org.nspasteboard.AutoGeneratedType` from UTF-8 `stdin`.
#[cfg(target_os = "macos")]
const DAEMON_MACOS_CONCEALED_PASTEBOARD_SCRIPT: &str = r#"
ObjC.import('Foundation');
ObjC.import('AppKit');
const env = $.NSProcessInfo.processInfo.environment;
const pbName = env.objectForKey('COYOTE_PASTEBOARD_NAME');
const modeObj = env.objectForKey('COYOTE_PASTEBOARD_MODE');
const concealed = modeObj.isNil() || ObjC.unwrap(modeObj) !== 'public';
const pb = pbName.isNil() || ObjC.unwrap(pbName).length === 0
    ? $.NSPasteboard.generalPasteboard
    : $.NSPasteboard.pasteboardWithName(ObjC.unwrap(pbName));
const data = $.NSFileHandle.fileHandleWithStandardInput.readDataToEndOfFileAndReturnError($());
if (typeof pb.clearContents === 'function') {
    pb.clearContents();
}
if (!data.isNil() && Number(data.length) > 0) {
    const mutData = $.NSMutableData.dataWithData(data);
    const text = $.NSString.alloc.initWithDataEncoding(mutData, $.NSUTF8StringEncoding);
    if (text.isNil()) {
        mutData.resetBytesInRange($.NSMakeRange(0, Number(mutData.length)));
        throw new Error('pasteboard UTF-8 decode failed');
    }
    const item = $.NSPasteboardItem.alloc.init;
    const empty = $.NSData.dataWithBytesLength($(), 0);
    let markersOk = true;
    if (concealed) {
        markersOk = markersOk && Boolean(item.setDataForType(empty, 'org.nspasteboard.ConcealedType'));
        markersOk = markersOk && Boolean(item.setDataForType(empty, 'org.nspasteboard.LocalOnlyType'));
    }
    markersOk = markersOk && Boolean(item.setDataForType(empty, 'org.nspasteboard.TransientType'));
    markersOk = markersOk && Boolean(item.setDataForType(empty, 'org.nspasteboard.AutoGeneratedType'));
    markersOk = markersOk && Boolean(item.setStringForType(text, 'public.utf8-plain-text'));
    mutData.resetBytesInRange($.NSMakeRange(0, Number(mutData.length)));
    if (!markersOk || !pb.writeObjects($.NSArray.arrayWithObject(item))) {
        if (typeof pb.clearContents === 'function') {
            pb.clearContents();
        }
        throw new Error('pasteboard atomic item write failed');
    }
}
"#;

/// Writes or clears UTF-8 text on macOS `NSPasteboard` with `ConcealedType` and `LocalOnlyType`
/// markers via zeroizing `stdin` (`0` secret bytes on `argv` or environment).
///
/// # Arguments
/// * `secret` - Optional [`SensitiveString`] to copy; `None` or empty clears the pasteboard.
/// * `concealed` - `true` for concealed secrets; `false` for public text.
///
/// # Returns
/// * `Ok(())` once committed or cleared, or `Err(VaultError)` if `osascript` fails or times out.
#[cfg(target_os = "macos")]
fn daemon_native_clipboard_write(
    secret: Option<SensitiveString>,
    concealed: bool,
) -> Result<(), VaultError> {
    let input = secret.unwrap_or_default();
    let mut command = std::process::Command::new("/usr/bin/osascript");
    command
        .args([
            "-l",
            "JavaScript",
            "-e",
            DAEMON_MACOS_CONCEALED_PASTEBOARD_SCRIPT,
        ])
        .env(
            "COYOTE_PASTEBOARD_MODE",
            if concealed { "concealed" } else { "public" },
        );
    let status = crate::subprocess::run_command_stdin_null_io_with_timeout(
        &mut command,
        Some(input.as_str().as_bytes()),
        DAEMON_CLIPBOARD_HELPER_TIMEOUT,
    )
    .map_err(VaultError::Io)?;
    if status.success() {
        Ok(())
    } else {
        Err(VaultError::Crypto("native macOS pasteboard write failed"))
    }
}

/// Writes or clears UTF-8 text on the Windows system clipboard via windowless STA PowerShell
/// attaching `ExcludeClipboardContentFromMonitorProcessing`, `Clipboard Viewer Ignore`,
/// `CanIncludeInClipboardHistory = 0`, and `CanUploadToCloudClipboard = 0`.
///
/// # Arguments
/// * `secret` - Optional [`SensitiveString`] piped over UTF-8 `stdin`; `None` or empty clears the clipboard.
/// * `concealed` - `true` to attach monitor-exclusion markers for secrets.
///
/// # Returns
/// * `Ok(())` when PowerShell commits or clears the clipboard, or `Err(VaultError)`.
#[cfg(target_os = "windows")]
fn daemon_native_clipboard_write(
    secret: Option<SensitiveString>,
    concealed: bool,
) -> Result<(), VaultError> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let sys_root = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    let powershell = sys_root
        .join("System32")
        .join("WindowsPowerShell")
        .join("v1.0")
        .join("powershell.exe");
    if !powershell.is_file() {
        return Err(VaultError::Crypto(
            "Windows System32 powershell.exe not found",
        ));
    }
    let input = secret.unwrap_or_default();
    let script = if input.as_str().is_empty() {
        "Add-Type -AssemblyName System.Windows.Forms; [System.Windows.Forms.Clipboard]::Clear();"
    } else if concealed {
        r#"
[Console]::InputEncoding = [Text.UTF8Encoding]::new($false);
$text = [Console]::In.ReadToEnd();
try {
    Add-Type -AssemblyName System.Windows.Forms;
    $do = New-Object System.Windows.Forms.DataObject;
    $do.SetText($text);
    $zeroDword = New-Object System.IO.MemoryStream (,[byte[]]@(0,0,0,0));
    $zeroDwordCloud = New-Object System.IO.MemoryStream (,[byte[]]@(0,0,0,0));
    $ignoreMonitor = New-Object System.IO.MemoryStream (,[byte[]]@(0));
    $ignoreViewer = New-Object System.IO.MemoryStream (,[byte[]]@(0));
    $do.SetData('ExcludeClipboardContentFromMonitorProcessing', $false, $ignoreMonitor);
    $do.SetData('Clipboard Viewer Ignore', $false, $ignoreViewer);
    $do.SetData('CanIncludeInClipboardHistory', $false, $zeroDword);
    $do.SetData('CanUploadToCloudClipboard', $false, $zeroDwordCloud);
    [System.Windows.Forms.Clipboard]::SetDataObject($do, $true);
} catch {
    exit 1;
}
"#
    } else {
        r#"
[Console]::InputEncoding = [Text.UTF8Encoding]::new($false);
$text = [Console]::In.ReadToEnd();
try {
    Add-Type -AssemblyName System.Windows.Forms;
    $do = New-Object System.Windows.Forms.DataObject;
    $do.SetText($text);
    $zeroDword = New-Object System.IO.MemoryStream (,[byte[]]@(0,0,0,0));
    $zeroDwordCloud = New-Object System.IO.MemoryStream (,[byte[]]@(0,0,0,0));
    $do.SetData('CanIncludeInClipboardHistory', $false, $zeroDword);
    $do.SetData('CanUploadToCloudClipboard', $false, $zeroDwordCloud);
    [System.Windows.Forms.Clipboard]::SetDataObject($do, $true);
} catch {
    exit 1;
}
"#
    };
    let mut command = std::process::Command::new(powershell);
    command.creation_flags(CREATE_NO_WINDOW).args([
        "-NoProfile",
        "-NonInteractive",
        "-STA",
        "-Command",
        script,
    ]);
    let status = crate::subprocess::run_command_stdin_null_io_with_timeout(
        &mut command,
        Some(input.as_str().as_bytes()),
        DAEMON_CLIPBOARD_HELPER_TIMEOUT,
    )
    .map_err(VaultError::Io)?;
    if status.success() {
        Ok(())
    } else {
        Err(VaultError::Crypto("native Windows clipboard write failed"))
    }
}

/// Verifies a trusted Linux clipboard executable under `/usr/bin`, `/bin`, `/usr/local/bin`, or
/// NixOS `/run/current-system/sw/bin -> /nix/store/...` with `mode & 0o022 == 0`.
///
/// # Arguments
/// * `candidate` - Candidate executable path.
///
/// # Returns
/// * `true` when `candidate` is a verified root/system non-group/world-writable binary; `false` otherwise.
#[cfg(target_os = "linux")]
fn validate_trusted_linux_clipboard_helper(candidate: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    if fs::symlink_metadata(candidate).is_ok_and(|meta| {
        meta.is_file() && !meta.file_type().is_symlink() && meta.permissions().mode() & 0o022 == 0
    }) {
        return true;
    }
    candidate.starts_with("/run/current-system/sw/bin")
        && fs::symlink_metadata(candidate).is_ok_and(|meta| meta.file_type().is_symlink())
        && fs::canonicalize(candidate).is_ok_and(|resolved| {
            resolved.starts_with("/nix/store/")
                && fs::symlink_metadata(&resolved).is_ok_and(|meta| {
                    meta.is_file()
                        && !meta.file_type().is_symlink()
                        && meta.permissions().mode() & 0o022 == 0
                })
        })
}

/// Writes or clears UTF-8 clipboard bytes on Linux by piping `stdin` to the first trusted Wayland
/// (`wl-copy`) or X11 (`xclip`, `xsel`) helper binary.
///
/// # Arguments
/// * `secret` - Optional [`SensitiveString`] piped over `stdin`; `None` or empty clears the selection.
/// * `_concealed` - Unused on Wayland/X11 clipboard protocols.
///
/// # Returns
/// * `Ok(())` once a trusted clipboard helper succeeds, or `Err(VaultError)`.
#[cfg(target_os = "linux")]
fn daemon_native_clipboard_write(
    secret: Option<SensitiveString>,
    _concealed: bool,
) -> Result<(), VaultError> {
    const TRUSTED_DIRS: &[&str] = &[
        "/usr/bin",
        "/bin",
        "/usr/local/bin",
        "/run/current-system/sw/bin",
    ];
    let input = secret.unwrap_or_default();
    let clearing = input.as_str().is_empty();
    let mut candidates: Vec<(&str, &[&str])> = Vec::with_capacity(3);
    if std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty()) {
        let args: &[&str] = if clearing { &["--clear"] } else { &[] };
        candidates.push(("wl-copy", args));
    }
    candidates.push(("xclip", &["-selection", "clipboard"]));
    candidates.push(("xsel", &["--clipboard", "--input"]));

    for (program, arguments) in candidates {
        let Some(binary_path) = TRUSTED_DIRS
            .iter()
            .map(|dir| Path::new(*dir).join(program))
            .find(|candidate| validate_trusted_linux_clipboard_helper(candidate))
        else {
            continue;
        };
        let mut command = std::process::Command::new(binary_path);
        command.args(arguments);
        let stdin_payload = if program == "wl-copy" && clearing {
            None
        } else {
            Some(input.as_str().as_bytes())
        };
        if let Ok(status) = crate::subprocess::run_command_stdin_null_io_with_timeout(
            &mut command,
            stdin_payload,
            DAEMON_CLIPBOARD_HELPER_TIMEOUT,
        ) && status.success()
        {
            return Ok(());
        }
    }
    Err(VaultError::Crypto(
        "no native Linux clipboard provider is available",
    ))
}

/// Fallback clipboard stub on unsupported operating systems.
///
/// # Arguments
/// * `_secret` - Ignored clipboard payload.
/// * `_concealed` - Ignored concealment flag.
///
/// # Returns
/// * `Err(VaultError::Crypto)` indicating native clipboard access is unsupported.
#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
fn daemon_native_clipboard_write(
    _secret: Option<SensitiveString>,
    _concealed: bool,
) -> Result<(), VaultError> {
    Err(VaultError::Crypto(
        "native clipboard is unsupported on this platform",
    ))
}

/// Daemon-managed `0%`-idle-CPU concealed clipboard coordinator enforcing 30-second auto-clear
/// generations and immediate lock/Distress/profile-switch/shutdown pasteboard scrubbing.
struct DaemonClipboardCoordinator {
    io_lock: Mutex<()>,
    lock_epoch: AtomicU64,
    generation: AtomicU64,
    active: AtomicBool,
    scrub_requested: AtomicBool,
    stopped: AtomicBool,
    clear_delay_ms: AtomicU64,
    clear_at: Mutex<Option<Instant>>,
    signal: (Mutex<bool>, Condvar),
    worker_started: AtomicBool,
    test_sink: Mutex<Option<Arc<Mutex<Option<SensitiveString>>>>>,
}

impl DaemonClipboardCoordinator {
    /// Constructs a new idle [`DaemonClipboardCoordinator`].
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * `Arc<DaemonClipboardCoordinator>` with a `30s` default clear countdown.
    fn new() -> Arc<Self> {
        Arc::new(Self {
            io_lock: Mutex::new(()),
            lock_epoch: AtomicU64::new(1),
            generation: AtomicU64::new(0),
            active: AtomicBool::new(false),
            scrub_requested: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
            clear_delay_ms: AtomicU64::new(DEFAULT_DAEMON_CLIPBOARD_CLEAR_MS),
            clear_at: Mutex::new(None),
            signal: (Mutex::new(false), Condvar::new()),
            worker_started: AtomicBool::new(false),
            test_sink: Mutex::new(None),
        })
    }

    /// Snapshots the current `lock_epoch` while the vault session is confirmed `Unlocked`.
    ///
    /// # Arguments
    /// * `&self` - Clipboard coordinator.
    ///
    /// # Returns
    /// * Monotonic `u64` lock epoch counter.
    fn current_lock_epoch(&self) -> u64 {
        self.lock_epoch.load(Ordering::SeqCst)
    }

    /// Wakes `coyoted-clipboard` while synchronizing through `signal.0` so condition-variable
    /// notifications cannot race sleep transitions.
    ///
    /// # Arguments
    /// * `&self` - Clipboard coordinator.
    ///
    /// # Returns
    /// * `()` after broadcasting on `self.signal.1`.
    fn notify_worker(&self) {
        let _guard = self
            .signal
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.signal.1.notify_all();
    }

    /// Installs an isolated in-memory clipboard sink for deterministic integration testing.
    ///
    /// # Arguments
    /// * `&self` - Clipboard coordinator.
    ///
    /// # Returns
    /// * Shared `Arc<Mutex<Option<SensitiveString>>>` capturing active clipboard values.
    fn install_test_sink(&self) -> Arc<Mutex<Option<SensitiveString>>> {
        let sink = Arc::new(Mutex::new(None));
        *self
            .test_sink
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Arc::clone(&sink));
        sink
    }

    /// Overrides the auto-clear delay in milliseconds for fast integration tests.
    ///
    /// # Arguments
    /// * `&self` - Clipboard coordinator.
    /// * `delay_ms` - Clear countdown in milliseconds (`>= 10`).
    ///
    /// # Returns
    /// * `()` after updating `clear_delay_ms`, refreshing any active `clear_at` deadline, and waking `Condvar`.
    fn set_clear_delay_ms_for_testing(&self, delay_ms: u64) {
        let clamped = delay_ms.max(10);
        self.clear_delay_ms.store(clamped, Ordering::SeqCst);
        let mut deadline = self
            .clear_at
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if self.active.load(Ordering::SeqCst) {
            *deadline = Some(Instant::now() + Duration::from_millis(clamped));
        }
        drop(deadline);
        self.notify_worker();
    }

    /// Dispatches a concealed write or clear either to the installed test sink or to the platform
    /// native pasteboard helper.
    ///
    /// # Arguments
    /// * `&self` - Clipboard coordinator (caller must hold `io_lock`).
    /// * `secret` - `Some(SensitiveString)` to write concealed, or `None` to clear.
    ///
    /// # Returns
    /// * `Ok(())` on write/clear success, or `Err(VaultError)`.
    fn dispatch_write_locked(&self, secret: Option<SensitiveString>) -> Result<(), VaultError> {
        let maybe_sink = self
            .test_sink
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        if let Some(sink) = maybe_sink {
            *sink.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) =
                secret.filter(|s| !s.as_str().is_empty());
            return Ok(());
        }
        daemon_native_clipboard_write(secret, true)
    }

    /// Copies `secret` onto the concealed OS clipboard strictly if `lock_epoch` has not advanced
    /// since `expected_lock_epoch`, publishing `active = true` and `scrub_requested = false`
    /// under `SeqCst` strictly before re-checking `lock_epoch` so a racing lock, profile switch,
    /// or Distress event cannot miss `active` or lose `scrub_requested`.
    ///
    /// # Arguments
    /// * `self` - Shared `Arc<DaemonClipboardCoordinator>`.
    /// * `expected_lock_epoch` - `lock_epoch` snapshotted under the unlocked `Session` guard.
    /// * `secret` - Zeroizing [`SensitiveString`] to copy (`1..=64 KiB`).
    ///
    /// # Returns
    /// * `Ok(())` once copied and armed, or `Err(VaultError)` if locked mid-copy, oversized, or rejected.
    fn copy_concealed_bound(
        self: &Arc<Self>,
        expected_lock_epoch: u64,
        secret: SensitiveString,
    ) -> Result<(), VaultError> {
        if secret.as_str().is_empty() || secret.as_str().len() > MAX_DAEMON_CLIPBOARD_SECRET_BYTES {
            return Err(VaultError::Crypto(
                "clipboard secret must be non-empty and within 64 KiB",
            ));
        }
        let _io_guard = self
            .io_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if self.stopped.load(Ordering::SeqCst)
            || self.lock_epoch.load(Ordering::SeqCst) != expected_lock_epoch
        {
            return Err(VaultError::AuthenticationFailed);
        }
        self.dispatch_write_locked(Some(secret))?;
        let deadline =
            Instant::now() + Duration::from_millis(self.clear_delay_ms.load(Ordering::SeqCst));
        *self
            .clear_at
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(deadline);
        self.generation.fetch_add(1, Ordering::SeqCst);
        self.active.store(true, Ordering::SeqCst);
        self.scrub_requested.store(false, Ordering::SeqCst);
        if self.stopped.load(Ordering::SeqCst)
            || self.lock_epoch.load(Ordering::SeqCst) != expected_lock_epoch
        {
            if self.dispatch_write_locked(None).is_ok() {
                self.active.store(false, Ordering::SeqCst);
                self.scrub_requested.store(false, Ordering::SeqCst);
                *self
                    .clear_at
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
            } else {
                *self
                    .clear_at
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
                if !self.stopped.load(Ordering::SeqCst) {
                    self.scrub_requested.store(true, Ordering::SeqCst);
                    self.ensure_worker_started();
                    self.notify_worker();
                }
            }
            return Err(VaultError::AuthenticationFailed);
        }
        self.ensure_worker_started();
        self.notify_worker();
        Ok(())
    }

    /// Atomically advances `lock_epoch` and schedules an asynchronous clipboard scrub on
    /// `coyoted-clipboard` (clearing an uncontended in-memory `test_sink` immediately via
    /// `try_lock`) with zero blocking `io_lock` waits and zero OS subprocess spawns.
    ///
    /// Safe to invoke while holding `Session`'s mutex (`on_lock_hook`, profile switches) and on
    /// time-critical Emergency Distress destruction paths.
    ///
    /// # Arguments
    /// * `self` - Shared `Arc<DaemonClipboardCoordinator>`.
    ///
    /// # Returns
    /// * `()` after advancing `lock_epoch` and arming/waking the background scrub worker if active.
    pub(crate) fn request_scrub_nonblocking(self: &Arc<Self>) {
        self.lock_epoch.fetch_add(1, Ordering::SeqCst);
        let is_active = self.active.load(Ordering::SeqCst);
        let has_test_sink = self
            .test_sink
            .try_lock()
            .ok()
            .is_some_and(|guard| guard.is_some());
        if !is_active && !has_test_sink {
            return;
        }
        if has_test_sink {
            let cleared = if let Ok(_io_guard) = self.io_lock.try_lock()
                && let Ok(sink_guard) = self.test_sink.try_lock()
                && let Some(ref sink) = *sink_guard
                && let Ok(mut slot) = sink.try_lock()
            {
                if self.active.load(Ordering::SeqCst) || slot.is_some() {
                    *slot = None;
                    self.active.store(false, Ordering::SeqCst);
                    self.scrub_requested.store(false, Ordering::SeqCst);
                    if let Ok(mut deadline) = self.clear_at.try_lock() {
                        *deadline = None;
                    }
                    self.generation.fetch_add(1, Ordering::SeqCst);
                }
                true
            } else {
                false
            };
            if cleared {
                self.notify_worker();
                return;
            }
        }
        self.scrub_requested.store(true, Ordering::SeqCst);
        self.ensure_worker_started();
        self.notify_worker();
    }

    /// Immediately advances `lock_epoch` (aborting any racing copy) and synchronously clears any
    /// active or pending-scrub Coyote secret from the OS clipboard outside `Session`'s mutex
    /// without clobbering unrelated user clipboard contents when idle.
    ///
    /// # Arguments
    /// * `&self` - Clipboard coordinator.
    ///
    /// # Returns
    /// * `()` after best-effort synchronous clipboard scrub.
    fn scrub_active(&self) {
        self.lock_epoch.fetch_add(1, Ordering::SeqCst);
        let _io_guard = self
            .io_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !self.active.load(Ordering::SeqCst) && !self.scrub_requested.load(Ordering::SeqCst) {
            return;
        }
        if self.dispatch_write_locked(None).is_ok() {
            self.active.store(false, Ordering::SeqCst);
            self.scrub_requested.store(false, Ordering::SeqCst);
            *self
                .clear_at
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
            self.generation.fetch_add(1, Ordering::SeqCst);
            self.notify_worker();
        }
    }

    /// Scrubs any active clipboard secret and terminates the background `coyoted-clipboard` worker.
    ///
    /// # Arguments
    /// * `&self` - Clipboard coordinator.
    ///
    /// # Returns
    /// * `()`.
    fn shutdown(&self) {
        self.stopped.store(true, Ordering::SeqCst);
        {
            let mut stopped = self
                .signal
                .0
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *stopped = true;
        }
        self.scrub_active();
        self.notify_worker();
    }

    /// Lazily spawns the single `coyoted-clipboard` auto-clear and non-blocking scrub thread.
    ///
    /// # Arguments
    /// * `self` - Shared `Arc<DaemonClipboardCoordinator>`.
    ///
    /// # Returns
    /// * `()`.
    fn ensure_worker_started(self: &Arc<Self>) {
        if self.stopped.load(Ordering::SeqCst) || self.worker_started.swap(true, Ordering::SeqCst) {
            return;
        }
        let coord = Arc::clone(self);
        if thread::Builder::new()
            .name("coyoted-clipboard".into())
            .spawn(move || coord.worker_loop())
            .is_err()
        {
            self.worker_started.store(false, Ordering::SeqCst);
        }
    }

    /// Runs the `0%`-idle-CPU condition-variable loop servicing immediate non-blocking scrub
    /// requests and clearing active Coyote clipboard secrets when their 30-second `clear_at`
    /// deadline expires.
    ///
    /// # Arguments
    /// * `&self` - Clipboard coordinator.
    ///
    /// # Returns
    /// * `()` when `shutdown()` is signaled.
    fn worker_loop(&self) {
        let mut consecutive_failures = 0u32;
        let mut failure_generation: Option<u64> = None;
        loop {
            let guard = self
                .signal
                .0
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if *guard || self.stopped.load(Ordering::SeqCst) {
                self.worker_started.store(false, Ordering::SeqCst);
                return;
            }
            if self.scrub_requested.load(Ordering::SeqCst) {
                drop(guard);
                let scrub_failed_gen = {
                    let _io_guard = self
                        .io_lock
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    if self.scrub_requested.swap(false, Ordering::SeqCst) {
                        match self.dispatch_write_locked(None) {
                            Ok(()) => {
                                self.active.store(false, Ordering::SeqCst);
                                *self
                                    .clear_at
                                    .lock()
                                    .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
                                self.generation.fetch_add(1, Ordering::SeqCst);
                                None
                            }
                            Err(_) => {
                                self.scrub_requested.store(true, Ordering::SeqCst);
                                Some(self.generation.load(Ordering::SeqCst))
                            }
                        }
                    } else {
                        None
                    }
                };
                let Some(failed_gen) = scrub_failed_gen else {
                    consecutive_failures = 0;
                    failure_generation = None;
                    continue;
                };
                if failure_generation != Some(failed_gen) {
                    consecutive_failures = 0;
                }
                consecutive_failures = consecutive_failures.saturating_add(1);
                failure_generation = Some(failed_gen);
                let backoff = if consecutive_failures < 10 {
                    Duration::from_secs(2)
                } else {
                    Duration::from_secs(10)
                };
                let retry_guard = self
                    .signal
                    .0
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if *retry_guard || self.stopped.load(Ordering::SeqCst) {
                    self.worker_started.store(false, Ordering::SeqCst);
                    return;
                }
                if !self.scrub_requested.load(Ordering::SeqCst)
                    || self.generation.load(Ordering::SeqCst) != failed_gen
                {
                    drop(retry_guard);
                    continue;
                }
                let (after_guard, _) = self
                    .signal
                    .1
                    .wait_timeout(retry_guard, backoff)
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if *after_guard || self.stopped.load(Ordering::SeqCst) {
                    self.worker_started.store(false, Ordering::SeqCst);
                    return;
                }
                continue;
            }
            if !self.active.load(Ordering::SeqCst) {
                consecutive_failures = 0;
                failure_generation = None;
                let next_guard = self
                    .signal
                    .1
                    .wait(guard)
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if *next_guard || self.stopped.load(Ordering::SeqCst) {
                    self.worker_started.store(false, Ordering::SeqCst);
                    return;
                }
                continue;
            }
            let generation = self.generation.load(Ordering::SeqCst);
            if failure_generation != Some(generation) {
                consecutive_failures = 0;
                failure_generation = None;
            }
            let now = Instant::now();
            let remaining = if consecutive_failures > 0 {
                if consecutive_failures < 10 {
                    Duration::from_secs(2)
                } else {
                    Duration::from_secs(10)
                }
            } else {
                let deadline = *self
                    .clear_at
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                match deadline {
                    Some(at) => at.saturating_duration_since(now),
                    None => Duration::from_millis(self.clear_delay_ms.load(Ordering::SeqCst)),
                }
            };
            if !remaining.is_zero() {
                let (next_guard, _) = self
                    .signal
                    .1
                    .wait_timeout(guard, remaining)
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let is_stopped = *next_guard || self.stopped.load(Ordering::SeqCst);
                drop(next_guard);
                if is_stopped {
                    self.worker_started.store(false, Ordering::SeqCst);
                    return;
                }
                if self.scrub_requested.load(Ordering::SeqCst) {
                    continue;
                }
                if self.generation.load(Ordering::SeqCst) != generation {
                    consecutive_failures = 0;
                    failure_generation = None;
                    continue;
                }
                let expired = self
                    .clear_at
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .is_some_and(|at| Instant::now() >= at);
                if !expired && consecutive_failures == 0 {
                    continue;
                }
            } else {
                drop(guard);
            }
            let _io_guard = self
                .io_lock
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let should_clear_active = (failure_generation == Some(generation)
                && consecutive_failures > 0)
                || self
                    .clear_at
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .is_some_and(|at| Instant::now() >= at);
            if self.generation.load(Ordering::SeqCst) == generation
                && self.active.load(Ordering::SeqCst)
                && should_clear_active
            {
                match self.dispatch_write_locked(None) {
                    Ok(()) => {
                        self.active.store(false, Ordering::SeqCst);
                        self.scrub_requested.store(false, Ordering::SeqCst);
                        *self
                            .clear_at
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
                        self.generation.fetch_add(1, Ordering::SeqCst);
                        consecutive_failures = 0;
                        failure_generation = None;
                    }
                    Err(_) => {
                        consecutive_failures = consecutive_failures.saturating_add(1);
                        failure_generation = Some(generation);
                    }
                }
            }
        }
    }
}

/// Verifies an HMAC-signed browser extension `copy_password` / `copy_totp` request, enforces
/// profile isolation, `record_matches_autofill_origin`, and `HarvestMonitor` (`10-in-10s` + 2s
/// secret-access amber cue), and writes the secret directly into `coyoted`'s 30-second concealed
/// OS clipboard without ever returning the secret over IPC or `stdio`.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `extension_origin` - Browser-enforced caller origin.
/// * `auth` - Signed [`crate::protocol::BrowserRequestAuth`] header (`operation = "copy_password" | "copy_totp"`).
/// * `tab_origin` - Active browser tab URL or origin (must be HTTPS or loopback HTTP).
/// * `item_id` - Target login item UUID.
/// * `copy_field` - [`crate::protocol::BrowserCopyField`] selecting `Password` or `Totp`.
/// * `now` - Monotonic timestamp.
///
/// # Returns
/// * `Ok(DaemonResponse::SecretCopied)` once copied to the concealed OS clipboard, or `Err(RequestError)`.
fn browser_copy_autofill_secret(
    inner: &Arc<ServerInner>,
    extension_origin: &str,
    auth: &crate::protocol::BrowserRequestAuth,
    tab_origin: &str,
    item_id: Uuid,
    copy_field: crate::protocol::BrowserCopyField,
    now: Instant,
) -> Result<DaemonResponse, RequestError> {
    if inner.is_watcher_paused() || inner.shutdown.load(Ordering::SeqCst) {
        return Err(RequestError::from(VaultError::AuthenticationFailed));
    }
    let now_ms = server_unix_millis(inner)?;
    let target_str = item_id.to_string();
    let (operation, access_kind) = match copy_field {
        crate::protocol::BrowserCopyField::Password => {
            ("copy_password", SecretAccessKind::SecretCopy)
        }
        crate::protocol::BrowserCopyField::Totp => ("copy_totp", SecretAccessKind::TotpCode),
    };
    let fields = crate::browser_bridge::BrowserHmacFields {
        operation,
        tab_origin,
        target_id: &target_str,
        ..crate::browser_bridge::BrowserHmacFields::default()
    };
    let pairing = inner.browser_bridge.verify_authenticated_request(
        &inner.state_dir,
        inner.keychain.as_ref(),
        extension_origin,
        auth,
        &fields,
        now_ms,
    )?;
    let parsed_origin = coyote_vault_core::autofill::ParsedAutofillOrigin::parse(tab_origin)?;
    let now_unix = now_ms / 1000;

    let (clip_epoch, secret_to_copy) = lock_session(inner)?.with_vault_monitored_item_if(
        now,
        now_unix,
        item_id,
        pairing.profile_id,
        access_kind,
        |record| {
            if record.item_type != ItemType::Login
                || record.trashed_at_unix.is_some()
                || coyote_vault_core::autofill::record_matches_autofill_origin(
                    record,
                    &parsed_origin,
                )
                .is_none()
            {
                return Err(VaultError::AuthenticationFailed);
            }
            match copy_field {
                crate::protocol::BrowserCopyField::Password => {
                    if record.password.is_empty() {
                        return Err(VaultError::Crypto("requested secret is empty"));
                    }
                }
                crate::protocol::BrowserCopyField::Totp => {
                    let raw_totp = record
                        .totp
                        .as_deref()
                        .filter(|s| !s.trim().is_empty())
                        .ok_or(VaultError::Crypto(
                            "item has no TOTP authenticator configured",
                        ))?;
                    let _ = coyote_vault_core::totp::TotpConfig::parse(raw_totp)?;
                }
            }
            Ok(())
        },
        |_vault, record| {
            let value = match copy_field {
                crate::protocol::BrowserCopyField::Password => {
                    SensitiveString::new(record.password.as_str())
                }
                crate::protocol::BrowserCopyField::Totp => {
                    let raw_totp = record
                        .totp
                        .as_deref()
                        .filter(|s| !s.trim().is_empty())
                        .ok_or(VaultError::Crypto(
                            "item has no TOTP authenticator configured",
                        ))?;
                    let cfg = coyote_vault_core::totp::TotpConfig::parse(raw_totp)?;
                    let snap = cfg.generate_at(u64::try_from(now_unix).unwrap_or(0))?;
                    SensitiveString::new(snap.code.as_str())
                }
            };
            Ok((inner.clipboard.current_lock_epoch(), value))
        },
    )?;

    inner
        .clipboard
        .copy_concealed_bound(clip_epoch, secret_to_copy)?;
    Ok(DaemonResponse::SecretCopied)
}

/// Locks the paired vault profile on behalf of an HMAC-authenticated browser extension (`SoftLocked`
/// when soft-lock policy is active and eligible, otherwise `ColdLocked`) and scrubs any active
/// Coyote secret from the OS clipboard without affecting any other resident profile.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `extension_origin` - Browser-enforced caller origin.
/// * `auth` - Signed [`crate::protocol::BrowserRequestAuth`] header (`operation = "lock"`).
/// * `now` - Monotonic timestamp.
///
/// # Returns
/// * `Ok(DaemonResponse::Locked { state })` or `Err(VaultError)`.
fn browser_lock_vault(
    inner: &Arc<ServerInner>,
    extension_origin: &str,
    auth: &crate::protocol::BrowserRequestAuth,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    if inner.is_watcher_paused() || inner.shutdown.load(Ordering::SeqCst) {
        return Err(VaultError::AuthenticationFailed);
    }
    let now_ms = server_unix_millis(inner)?;
    let fields = crate::browser_bridge::BrowserHmacFields {
        operation: "lock",
        ..crate::browser_bridge::BrowserHmacFields::default()
    };
    let pairing = inner.browser_bridge.verify_authenticated_request(
        &inner.state_dir,
        inner.keychain.as_ref(),
        extension_origin,
        auth,
        &fields,
        now_ms,
    )?;
    if VaultProfileRegistry::load(&inner.state_dir)?
        .get(&pairing.profile_id)
        .is_none()
    {
        return Err(VaultError::AuthenticationFailed);
    }

    let (did_lock_paired, state, pending_forced) = {
        let mut session = lock_session(inner)?;
        session.enforce_timeouts(now);
        let resident_pid = session.peek_resident_profile_and_keyfiles().0;
        if resident_pid == Some(pairing.profile_id) {
            inner.breach_coordinator.request_cancel();
            let st = session.lock(false, now);
            let pending = session.take_pending_forced_password_profiles();
            (true, st, pending)
        } else if resident_pid.is_none() {
            let pending = session.take_pending_forced_password_profiles();
            (false, SessionState::ColdLocked, pending)
        } else {
            return Err(VaultError::AuthenticationFailed);
        }
    };
    if !pending_forced.is_empty() {
        persist_forced_password_profiles(inner, &pending_forced);
    }
    inner.clipboard.scrub_active();
    if did_lock_paired {
        inner.bump_vault_generation();
        if state == SessionState::ColdLocked {
            inner.wait_for_inflight_sync_bounded(&[pairing.profile_id], Duration::from_millis(500));
        }
    }
    Ok(DaemonResponse::Locked { state })
}

/// Verifies an HMAC-signed `revoke_self` request from a paired browser extension and removes
/// `auth.pairing_id` from `<state_dir>/browser-pairings/registry.bin` (succeeding whether the
/// vault is currently unlocked or locked).
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `extension_origin` - Browser-enforced caller origin.
/// * `auth` - Signed [`crate::protocol::BrowserRequestAuth`] header (`operation = "revoke_self"`).
///
/// # Returns
/// * `Ok(DaemonResponse::BrowserPairingRevoked)` or `Err(VaultError)`.
fn browser_revoke_self(
    inner: &Arc<ServerInner>,
    extension_origin: &str,
    auth: &crate::protocol::BrowserRequestAuth,
) -> Result<DaemonResponse, VaultError> {
    if inner.is_watcher_paused() || inner.shutdown.load(Ordering::SeqCst) {
        return Err(VaultError::AuthenticationFailed);
    }
    let now_ms = server_unix_millis(inner)?;
    let fields = crate::browser_bridge::BrowserHmacFields {
        operation: "revoke_self",
        ..crate::browser_bridge::BrowserHmacFields::default()
    };
    let pairing = inner.browser_bridge.verify_authenticated_request(
        &inner.state_dir,
        inner.keychain.as_ref(),
        extension_origin,
        auth,
        &fields,
        now_ms,
    )?;
    inner.browser_bridge.revoke_pairing(
        &inner.state_dir,
        inner.keychain.as_ref(),
        pairing.profile_id,
        pairing.pairing_id,
    )?;
    Ok(DaemonResponse::BrowserPairingRevoked)
}

/// Generates an unbiased CSPRNG random password or EFF passphrase in Rust for an HMAC-authenticated
/// paired browser extension bound to the daemon's active/selected profile.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `extension_origin` - Browser-enforced caller origin.
/// * `auth` - Signed [`crate::protocol::BrowserRequestAuth`] envelope (`operation = "generate_secret"`).
/// * `kind` - Requested [`crate::protocol::BrowserSecretGeneratorKind`] parameters.
/// * `now` - Monotonic timestamp.
///
/// # Returns
/// * `Ok(DaemonResponse::SecretValue)` or `Err(VaultError)`.
fn browser_generate_secret(
    inner: &Arc<ServerInner>,
    extension_origin: &str,
    auth: &crate::protocol::BrowserRequestAuth,
    kind: crate::protocol::BrowserSecretGeneratorKind,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    if inner.is_watcher_paused() || inner.shutdown.load(Ordering::SeqCst) {
        return Err(VaultError::AuthenticationFailed);
    }
    let now_ms = server_unix_millis(inner)?;
    let spec_str = crate::browser_bridge::canonical_generator_spec(kind);
    let fields = crate::browser_bridge::BrowserHmacFields {
        operation: "generate_secret",
        generator_spec: &spec_str,
        ..crate::browser_bridge::BrowserHmacFields::default()
    };
    let pairing = inner.browser_bridge.verify_authenticated_request(
        &inner.state_dir,
        inner.keychain.as_ref(),
        extension_origin,
        auth,
        &fields,
        now_ms,
    )?;
    if active_or_selected_browser_profile_id(inner, now)? != Some(pairing.profile_id) {
        return Err(VaultError::AuthenticationFailed);
    }
    let generated = match kind {
        crate::protocol::BrowserSecretGeneratorKind::Password {
            length,
            uppercase,
            lowercase,
            digits,
            symbols,
        } => coyote_vault_core::autofill::generate_random_password(
            &coyote_vault_core::autofill::PasswordGeneratorSpec {
                length: usize::from(length),
                lowercase,
                uppercase,
                digits,
                symbols,
            },
        )?,
        crate::protocol::BrowserSecretGeneratorKind::Passphrase {
            word_count,
            capitalize,
            include_digit,
        } => coyote_vault_core::autofill::generate_eff_passphrase(
            &coyote_vault_core::autofill::PassphraseGeneratorSpec {
                words: usize::from(word_count),
                separator: '-',
                capitalize,
                include_number: include_digit,
            },
        )?,
    };
    Ok(DaemonResponse::SecretValue {
        value: SensitiveString::new(generated.as_str()),
    })
}

/// Mints a SimpleLogin random email alias for `tab_origin` on behalf of an HMAC-authenticated
/// paired browser extension while `pairing.profile_id` remains `Unlocked` at the same epoch,
/// sharing only `registrable_domain(host)` when `settings.simplelogin_share_hostname` is opted in.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `extension_origin` - Browser-enforced caller origin.
/// * `auth` - Signed [`crate::protocol::BrowserRequestAuth`] envelope (`operation = "create_alias"`).
/// * `tab_origin` - Active browser tab URL or origin.
/// * `kind` - Requested [`crate::protocol::RandomAliasKind`] (`Word` or `Uuid`).
/// * `now` - Monotonic timestamp.
///
/// # Returns
/// * `Ok(DaemonResponse::AliasCreated)` or `Err(VaultError)`.
fn browser_create_email_alias(
    inner: &Arc<ServerInner>,
    extension_origin: &str,
    auth: &crate::protocol::BrowserRequestAuth,
    tab_origin: &str,
    kind: crate::protocol::RandomAliasKind,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    let start_distress_epoch = inner.distress_wipe_epoch.load(Ordering::SeqCst);
    if inner.is_watcher_paused() || inner.shutdown.load(Ordering::SeqCst) {
        return Err(VaultError::AuthenticationFailed);
    }
    let now_ms = server_unix_millis(inner)?;
    let alias_kind_str = match kind {
        crate::protocol::RandomAliasKind::Word => "word",
        crate::protocol::RandomAliasKind::Uuid => "uuid",
    };
    let fields = crate::browser_bridge::BrowserHmacFields {
        operation: "create_alias",
        tab_origin,
        alias_kind: alias_kind_str,
        ..crate::browser_bridge::BrowserHmacFields::default()
    };
    let pairing = inner.browser_bridge.verify_authenticated_request(
        &inner.state_dir,
        inner.keychain.as_ref(),
        extension_origin,
        auth,
        &fields,
        now_ms,
    )?;
    let parsed_origin = coyote_vault_core::autofill::ParsedAutofillOrigin::parse(tab_origin)?;
    let (bound_unlock_epoch, settings) = {
        let mut session = lock_session(inner)?;
        let (active_entry, epoch) = session
            .unlocked_profile_with_epoch_background(now)
            .ok_or(VaultError::AuthenticationFailed)?;
        if active_entry.profile_id != pairing.profile_id {
            return Err(VaultError::AuthenticationFailed);
        }
        let cfg = session.with_vault_bound(
            now,
            pairing.profile_id,
            epoch,
            false,
            Vault::integration_settings,
        )?;
        (epoch, cfg)
    };
    let note = if settings.simplelogin_share_hostname {
        parsed_origin
            .web_host()
            .and_then(coyote_vault_core::autofill::registrable_domain)
            .map(|reg_domain| format!("Coyote Browser Extension ({reg_domain})"))
    } else {
        None
    };
    let created =
        execute_create_random_alias(&inner.provider_registry, &settings, kind, note.as_deref())?;
    drop(settings);

    let post_now = Instant::now().max(now);
    {
        let mut session = lock_session(inner)?;
        if bootstrap_interrupted_by_distress(inner, start_distress_epoch)
            || inner.shutdown.load(Ordering::SeqCst)
            || !session.matches_unlocked_epoch(post_now, pairing.profile_id, bound_unlock_epoch)
        {
            return Err(VaultError::AuthenticationFailed);
        }
    }
    Ok(DaemonResponse::AliasCreated { created })
}

/// Saves a newly submitted login credential from `tab_origin` into the unlocked vault strictly when
/// `pairing.profile_id` matches the resident unlocked profile, updating `VaultSummaryIndex` in `O(1)`.
///
/// # Arguments
/// * `inner` - Shared `ServerInner` state.
/// * `extension_origin` - Browser-enforced caller origin.
/// * `auth` - Signed [`crate::protocol::BrowserRequestAuth`] envelope (`operation = "save_login"`).
/// * `tab_origin` - Validated HTTPS or loopback HTTP origin where the login occurred.
/// * `title` - Optional/derived login title (`<= 256` chars; defaults to origin hostname when blank).
/// * `username` - Submitted username or email (`<= 512` chars).
/// * `password` - Submitted password (`1..=4096` bytes).
/// * `now` - Monotonic timestamp.
///
/// # Returns
/// * `Ok(DaemonResponse::ItemAdded { id })` or `Err(VaultError)`.
#[allow(clippy::too_many_arguments)]
fn browser_save_login(
    inner: &Arc<ServerInner>,
    extension_origin: &str,
    auth: &crate::protocol::BrowserRequestAuth,
    tab_origin: &str,
    title: &str,
    username: &str,
    password: &SensitiveString,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    if inner.is_watcher_paused() || inner.shutdown.load(Ordering::SeqCst) {
        return Err(VaultError::AuthenticationFailed);
    }
    if username.len() > 512 || password.as_str().is_empty() || password.as_str().len() > 4096 {
        return Err(VaultError::Crypto(
            "saved browser login credentials must be non-empty and within field length limits",
        ));
    }
    let now_ms = server_unix_millis(inner)?;
    let fields = crate::browser_bridge::BrowserHmacFields {
        operation: "save_login",
        tab_origin,
        title,
        username,
        password: password.as_str(),
        ..crate::browser_bridge::BrowserHmacFields::default()
    };
    let pairing = inner.browser_bridge.verify_authenticated_request(
        &inner.state_dir,
        inner.keychain.as_ref(),
        extension_origin,
        auth,
        &fields,
        now_ms,
    )?;
    let parsed_origin = coyote_vault_core::autofill::ParsedAutofillOrigin::parse(tab_origin)?;
    let canonical_url = parsed_origin.canonical_origin();
    let trimmed_title = title.trim();
    let effective_title = if trimmed_title.is_empty() {
        parsed_origin.web_host().unwrap_or("Saved Login").to_owned()
    } else if trimmed_title.chars().count() > 256 {
        trimmed_title.chars().take(256).collect()
    } else {
        trimmed_title.to_owned()
    };

    let trimmed_username = username.trim();
    let trimmed_username_lower = Zeroizing::new(trimmed_username.to_lowercase());
    let now_unix = now_ms / 1000;
    let mut session = lock_session(inner)?;
    let (active_entry, bound_epoch) = session
        .unlocked_profile_with_epoch_background(now)
        .ok_or(VaultError::AuthenticationFailed)?;
    if active_entry.profile_id != pairing.profile_id {
        return Err(VaultError::AuthenticationFailed);
    }

    let existing_match = session.with_summary_index(now, |_vault, index| {
        let filter = (!trimmed_username.is_empty()).then_some(trimmed_username);
        let candidates = index.autofill_candidates(
            &parsed_origin,
            filter,
            now_unix,
            crate::summary_index::MAX_AUTOFILL_CANDIDATES,
        );
        let matched_id = candidates
            .into_iter()
            .find(|cand| {
                cand.match_rank == "exact_origin"
                    && Zeroizing::new(cand.username.trim().to_lowercase()).as_str()
                        == trimmed_username_lower.as_str()
            })
            .map(|cand| cand.item_id);
        Ok(matched_id.map(|item_id| {
            let effective_pf_id = index
                .get_summaries(&[item_id])
                .into_iter()
                .next()
                .and_then(|summary| summary.personal_folder_id);
            (item_id, effective_pf_id)
        }))
    })?;

    if let Some((target_id, effective_pf_id)) = existing_match {
        let maybe_updated = session.with_vault_mut_bound(
            now,
            pairing.profile_id,
            bound_epoch,
            false,
            |vault| -> Result<Option<coyote_vault_core::storage::ItemSummary>, VaultError> {
                let Ok(mut existing) = vault.get_item(&target_id) else {
                    return Ok(None);
                };
                if existing.kind != coyote_vault_core::envelope::RecordKind::Real
                    || existing.item_type != ItemType::Login
                    || existing.trashed_at_unix.is_some()
                    || Zeroizing::new(existing.username.trim().to_lowercase()).as_str()
                        != trimmed_username_lower.as_str()
                    || coyote_vault_core::autofill::record_matches_autofill_origin(
                        &existing,
                        &parsed_origin,
                    ) != Some(coyote_vault_core::autofill::AutofillMatchRank::ExactOrigin)
                {
                    return Ok(None);
                }
                if existing.title.trim().is_empty() {
                    existing.title = effective_title.clone();
                }
                existing.personal_folder_id = effective_pf_id;
                existing.password = password.as_str().to_owned();
                existing.updated_at_unix = now_unix.max(existing.updated_at_unix);
                let _ = vault.update_item(&target_id, &existing)?;
                let summary = vault.get_item_summary(&target_id)?;
                Ok(Some(summary))
            },
        )?;
        if let Some(summary) = maybe_updated {
            session.sync_summary_index_upserted_summary(summary);
            return Ok(DaemonResponse::ItemAdded { id: target_id });
        }
    }

    let mut record = new_record(
        effective_title,
        trimmed_username.to_owned(),
        SensitiveString::new(password.as_str()),
        Some(canonical_url),
        None,
        None,
    )?;
    record.item_type = ItemType::Login;
    let (id, summary) =
        session.with_vault_mut_bound(now, pairing.profile_id, bound_epoch, false, |vault| {
            let created_id = vault.add_item(&record)?;
            let summary = vault.get_item_summary(&created_id)?;
            Ok((created_id, summary))
        })?;
    session.sync_summary_index_upserted_summary(summary);
    Ok(DaemonResponse::ItemAdded { id })
}

use serde::Serialize;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        biometrics::SimulatedBiometricProvider,
        browser_bridge::{BrowserHmacFields, compute_browser_request_hmac},
        protocol::{
            BrowserCopyField, BrowserRequestAuth, ItemQueryParams, ItemQueryScope, StepUpAuth,
        },
        summary_index::MAX_QUERY_ITEMS_LIMIT,
    };
    use coyote_vault_core::failpoints::install_db_decrypt_counter;
    use tempfile::TempDir;

    struct InProcessTestHarness {
        inner: Arc<ServerInner>,
    }

    impl InProcessTestHarness {
        fn new(root: &Path) -> Self {
            let mut cfg = ServerConfig::new(root.join("runtime"), root.join("state")).unwrap();
            cfg.set_kdf_costs(19_456, 3, 4).unwrap();
            cfg.idle_timeout = Duration::from_secs(300);
            cfg.max_lifetime = Duration::from_secs(600);
            cfg.allow_soft_biometric = false;
            cfg.lock_on_screen_lock = false;
            create_private_directory(&cfg.runtime_dir).unwrap();
            create_private_directory(&cfg.state_dir).unwrap();
            let idle: Arc<dyn crate::session::SystemIdleProvider> =
                Arc::new(crate::session::SimulatedIdleProvider::new());
            let (inner, _) = build_server_inner(
                cfg,
                "in-process-test".into(),
                Arc::new(SimulatedBiometricProvider::new()),
                Arc::new(SimulatedKeychainProvider::new()),
                Arc::new(SystemHardwareProviderFactory),
                &idle,
            )
            .unwrap();
            Self { inner }
        }

        fn state_dir(&self) -> PathBuf {
            self.inner.state_dir.clone()
        }

        fn install_clipboard(&self) -> Arc<Mutex<Option<SensitiveString>>> {
            self.inner.clipboard.install_test_sink()
        }

        fn request(&self, req: DaemonRequest) -> Result<DaemonResponse, RequestError> {
            process_request(&self.inner, req)
        }
    }

    impl Drop for InProcessTestHarness {
        fn drop(&mut self) {
            self.inner.clipboard.shutdown();
            self.inner.signal_shutdown();
        }
    }

    fn sign_browser_auth(
        secret: &[u8; 32],
        pairing_id: Uuid,
        profile_id: Uuid,
        origin: &str,
        seq: u64,
        fields: &BrowserHmacFields<'_>,
    ) -> BrowserRequestAuth {
        let ts_ms = i64::try_from(current_millis()).unwrap();
        let nonce_hex = "0102030405060708090a0b0c0d0e0f10";
        let tag = compute_browser_request_hmac(
            secret, pairing_id, profile_id, origin, seq, ts_ms, nonce_hex, fields,
        )
        .unwrap();
        BrowserRequestAuth {
            pairing_id,
            extension_origin: origin.to_owned(),
            seq,
            timestamp_ms: ts_ms,
            nonce_hex: nonce_hex.to_owned(),
            signature_base64: SensitiveString::new(STANDARD_NO_PAD.encode(tag)),
        }
    }

    #[test]
    fn direct_profile_switch_scrubs_clipboard_and_clears_pending_pairing_ticket() {
        let tmp = TempDir::new().unwrap();
        let harness = InProcessTestHarness::new(tmp.path());
        let sim_clipboard = harness.install_clipboard();

        let pw_a = "ProfileA-MasterPassword!2026";
        let pw_b = "ProfileB-MasterPassword!2026";
        let data_a = tmp.path().join("data-a");
        let data_b = tmp.path().join("data-b");
        fs::create_dir_all(&data_a).unwrap();
        fs::create_dir_all(&data_b).unwrap();

        let profile_a_id = match harness
            .request(DaemonRequest::CreateVault {
                display_name: "Profile A".into(),
                data_dir: data_a,
                master_password: SensitiveString::new(pw_a),
                label: "primary-a".into(),
                keyfile_path: None,
                remember_in_keychain: true,
                enroll_biometric: false,
            })
            .unwrap()
        {
            DaemonResponse::VaultCreated { ref profile, .. } => profile.profile_id,
            _ => panic!("expected VaultCreated for Profile A"),
        };

        let login_a_id = match harness
            .request(DaemonRequest::AddItem {
                title: "GitHub A".into(),
                username: "alice@example.com".into(),
                password: SensitiveString::new("ProfileA-TopSecret-Clipboard!"),
                item_type: ItemType::Login,
                totp: None,
                details: None,
                custom_fields: Vec::new(),
                url: Some("https://github.com/login".into()),
                notes: None,
                folder_id: None,
                favorite: false,
                personal_folder_id: None,
                tags: Vec::new(),
            })
            .unwrap()
        {
            DaemonResponse::ItemAdded { id } => id,
            _ => panic!("expected ItemAdded"),
        };

        let ext_origin = "chrome-extension://abcdefghijklmnopabcdefghijklmnop";
        let pairing_code_1 = match harness
            .request(DaemonRequest::BeginBrowserPairing {
                label: "Chrome A".into(),
            })
            .unwrap()
        {
            DaemonResponse::BrowserPairingTicketIssued {
                ref pairing_code, ..
            } => pairing_code.clone(),
            _ => panic!("expected BrowserPairingTicketIssued"),
        };
        let (pairing_id, secret_bytes) = match harness
            .request(DaemonRequest::CompleteBrowserPairing {
                extension_origin: ext_origin.into(),
                pairing_code: pairing_code_1,
                browser_label: None,
            })
            .unwrap()
        {
            DaemonResponse::BrowserPairingCompleted {
                ref pairing,
                ref pairing_secret_base64,
                ..
            } => {
                let raw = STANDARD_NO_PAD
                    .decode(pairing_secret_base64.as_str().as_bytes())
                    .unwrap();
                let arr: [u8; 32] = raw.try_into().unwrap();
                (pairing.pairing_id, arr)
            }
            _ => panic!("expected BrowserPairingCompleted"),
        };

        // Create Profile B, then switch back to Profile A via `UnlockWithFactors` so we test
        // direct `Unlocked(Profile A) -> Unlocked(Profile B)` switching without an explicit `Lock`.
        let profile_b_id = match harness
            .request(DaemonRequest::CreateVault {
                display_name: "Profile B".into(),
                data_dir: data_b,
                master_password: SensitiveString::new(pw_b),
                label: "primary-b".into(),
                keyfile_path: None,
                remember_in_keychain: true,
                enroll_biometric: false,
            })
            .unwrap()
        {
            DaemonResponse::VaultCreated { ref profile, .. } => profile.profile_id,
            _ => panic!("expected VaultCreated for Profile B"),
        };

        harness
            .request(DaemonRequest::UnlockWithFactors {
                profile_id: Some(profile_a_id),
                target_slot_id: None,
                credentials: FactorCredentials {
                    master_password: SensitiveString::new(pw_a),
                    keyfile_paths: Vec::new(),
                    default_keyfile_path: None,
                    use_yubikey: false,
                    yubikey_serial: None,
                    fido2_pin: None,
                },
            })
            .unwrap();

        // Copy Profile A's password into the concealed clipboard and mint a second pending pairing ticket.
        let target_str = login_a_id.to_string();
        let copy_fields = BrowserHmacFields {
            operation: "copy_password",
            tab_origin: "https://github.com",
            target_id: &target_str,
            ..BrowserHmacFields::default()
        };
        let copy_auth = sign_browser_auth(
            &secret_bytes,
            pairing_id,
            profile_a_id,
            ext_origin,
            1,
            &copy_fields,
        );
        assert!(matches!(
            harness
                .request(DaemonRequest::BrowserCopyAutofillSecret {
                    extension_origin: ext_origin.into(),
                    auth: copy_auth,
                    tab_origin: "https://github.com".into(),
                    item_id: login_a_id,
                    copy_field: BrowserCopyField::Password,
                })
                .unwrap(),
            DaemonResponse::SecretCopied
        ));
        assert_eq!(
            sim_clipboard
                .lock()
                .unwrap()
                .as_ref()
                .map(SensitiveString::as_str),
            Some("ProfileA-TopSecret-Clipboard!")
        );

        let dangling_ticket = match harness
            .request(DaemonRequest::BeginBrowserPairing {
                label: "Firefox Pending A".into(),
            })
            .unwrap()
        {
            DaemonResponse::BrowserPairingTicketIssued {
                ref pairing_code, ..
            } => pairing_code.clone(),
            _ => panic!("expected pending BrowserPairingTicketIssued"),
        };

        // Switch directly `Unlocked(Profile A) -> Unlocked(Profile B)` without calling `Lock`.
        harness
            .request(DaemonRequest::UnlockWithFactors {
                profile_id: Some(profile_b_id),
                target_slot_id: None,
                credentials: FactorCredentials {
                    master_password: SensitiveString::new(pw_b),
                    keyfile_paths: Vec::new(),
                    default_keyfile_path: None,
                    use_yubikey: false,
                    yubikey_serial: None,
                    fido2_pin: None,
                },
            })
            .unwrap();

        assert!(
            sim_clipboard.lock().unwrap().is_none(),
            "direct switch from Profile A to Profile B must scrub Profile A's concealed clipboard secret"
        );

        let moz_origin = "moz-extension://12345678-1234-4234-8234-1234567890ab";
        assert!(
            harness
                .request(DaemonRequest::CompleteBrowserPairing {
                    extension_origin: moz_origin.into(),
                    pairing_code: dangling_ticket.clone(),
                    browser_label: None,
                })
                .is_err(),
            "pending browser pairing ticket from Profile A must not redeem while Profile B is active"
        );

        // Switching back to Profile A must ALSO reject the pre-switch ticket because it was cleared on switch!
        harness
            .request(DaemonRequest::UnlockWithFactors {
                profile_id: Some(profile_a_id),
                target_slot_id: None,
                credentials: FactorCredentials {
                    master_password: SensitiveString::new(pw_a),
                    keyfile_paths: Vec::new(),
                    default_keyfile_path: None,
                    use_yubikey: false,
                    yubikey_serial: None,
                    fido2_pin: None,
                },
            })
            .unwrap();
        assert!(
            harness
                .request(DaemonRequest::CompleteBrowserPairing {
                    extension_origin: moz_origin.into(),
                    pairing_code: dangling_ticket,
                    browser_label: None,
                })
                .is_err(),
            "pending browser pairing ticket must remain cleared even after returning to Profile A"
        );
    }

    #[test]
    fn unshare_folder_item_with_attachment_keeps_summary_index_warm() {
        let tmp = TempDir::new().unwrap();
        let root_a = tmp.path().join("peer-a");
        let root_b = tmp.path().join("peer-b");
        fs::create_dir_all(&root_a).unwrap();
        fs::create_dir_all(&root_b).unwrap();

        let harness_a = InProcessTestHarness::new(&root_a);
        let harness_b = InProcessTestHarness::new(&root_b);
        let state_b = harness_b.state_dir();

        let pw_a = "PeerA-SharedOwner!2026";
        let pw_b = "PeerB-SharedMember!2026";
        let data_a = root_a.join("data");
        let data_b = root_b.join("data");
        fs::create_dir_all(&data_a).unwrap();
        fs::create_dir_all(&data_b).unwrap();

        harness_a
            .request(DaemonRequest::CreateVault {
                display_name: "Peer A".into(),
                data_dir: data_a,
                master_password: SensitiveString::new(pw_a),
                label: "peer-a".into(),
                keyfile_path: None,
                remember_in_keychain: true,
                enroll_biometric: false,
            })
            .unwrap();
        let (profile_b_id, recipient_b) = match harness_b
            .request(DaemonRequest::CreateVault {
                display_name: "Peer B".into(),
                data_dir: data_b,
                master_password: SensitiveString::new(pw_b),
                label: "peer-b".into(),
                keyfile_path: None,
                remember_in_keychain: true,
                enroll_biometric: false,
            })
            .unwrap()
        {
            DaemonResponse::VaultCreated {
                ref profile,
                ref public_key,
                ..
            } => (profile.profile_id, public_key.clone()),
            _ => panic!("expected VaultCreated for Peer B"),
        };

        let shared_fid = match harness_a
            .request(DaemonRequest::CreateSharedFolder {
                name: "Infra Team".into(),
            })
            .unwrap()
        {
            DaemonResponse::FolderCreated { folder_id } => folder_id,
            _ => panic!("expected shared FolderCreated"),
        };

        let step_up_a = Some(StepUpAuth::HumanCredentials {
            credentials: FactorCredentials {
                master_password: SensitiveString::new(pw_a),
                keyfile_paths: Vec::new(),
                default_keyfile_path: None,
                use_yubikey: false,
                yubikey_serial: None,
                fido2_pin: None,
            },
        });
        let invite_path = tmp.path().join("infra-invite.json");
        harness_a
            .request(DaemonRequest::InviteFolderMemberToPath {
                folder_id: shared_fid,
                member_label: "Peer B".into(),
                recipient: recipient_b,
                out_path: invite_path.clone(),
                step_up_auth: step_up_a,
            })
            .unwrap();
        harness_b
            .request(DaemonRequest::AcceptFolderInviteFromPath {
                input_path: invite_path,
            })
            .unwrap();

        let shared_item_id = match harness_a
            .request(DaemonRequest::AddItem {
                title: "Shared Bastion Key".into(),
                username: "ops@corp.example".into(),
                password: SensitiveString::new("SharedSecret#4455"),
                item_type: ItemType::Login,
                totp: None,
                details: None,
                custom_fields: Vec::new(),
                url: Some("https://bastion.corp.example".into()),
                notes: None,
                folder_id: Some(shared_fid),
                favorite: false,
                personal_folder_id: None,
                tags: vec!["infra".into()],
            })
            .unwrap()
        {
            DaemonResponse::ItemAdded { id } => id,
            _ => panic!("expected shared ItemAdded"),
        };
        let att_src = tmp.path().join("bastion-cert.pem");
        fs::write(&att_src, b"-----BEGIN CERTIFICATE-----\ncoyote-test\n").unwrap();
        harness_a
            .request(DaemonRequest::AddFileFromPath {
                input_path: att_src,
                filename: "bastion-cert.pem".into(),
                mime_type: "application/x-pem-file".into(),
                notes: Some(" TLS cert ".into()),
                folder_id: Some(shared_fid),
                parent_id: Some(shared_item_id),
            })
            .unwrap();
        let shared_pool_dir = tmp.path().join("shared-cloud-pool");
        fs::create_dir_all(&shared_pool_dir).unwrap();
        harness_a
            .request(DaemonRequest::SyncDataDirectory {
                folder_id: Some(shared_fid),
                shared_dir: Some(shared_pool_dir.clone()),
            })
            .unwrap();

        // Seed 8 unrelated personal items on Peer B so a dropped summary index would force >= 9 decrypts.
        for idx in 0..8usize {
            harness_b
                .request(DaemonRequest::AddItem {
                    title: format!("Peer B Personal #{idx}"),
                    username: format!("b{idx}@example.com"),
                    password: SensitiveString::new("PersonalPass!123"),
                    item_type: ItemType::Login,
                    totp: None,
                    details: None,
                    custom_fields: Vec::new(),
                    url: Some("https://personal.example.com".into()),
                    notes: None,
                    folder_id: None,
                    favorite: false,
                    personal_folder_id: None,
                    tags: Vec::new(),
                })
                .unwrap();
        }
        harness_b
            .request(DaemonRequest::SyncDataDirectory {
                folder_id: Some(shared_fid),
                shared_dir: Some(shared_pool_dir),
            })
            .unwrap();

        // Warm Peer B's `VaultSummaryIndex` via `QueryItems`.
        let mut query = ItemQueryParams::default();
        query.scope = ItemQueryScope::All;
        query.limit = MAX_QUERY_ITEMS_LIMIT;
        match harness_b
            .request(DaemonRequest::QueryItems {
                query: Box::new(query.clone()),
            })
            .unwrap()
        {
            DaemonResponse::QueriedItems { ref page } => {
                assert_eq!(page.total_matched, 9);
            }
            _ => panic!("expected QueriedItems"),
        }

        let cache_b = VaultProfileRegistry::load(&state_b)
            .unwrap()
            .get(&profile_b_id)
            .unwrap()
            .cache_vault_path
            .clone();
        let db_decrypts = install_db_decrypt_counter(cache_b);

        // `UnshareFolderItem` on Peer B must clone the attachment and keep `VaultSummaryIndex`
        // warm across `add_item` + `add_file` + `delete_item`!
        let unshared_id = match harness_b
            .request(DaemonRequest::UnshareFolderItem { id: shared_item_id })
            .unwrap()
        {
            DaemonResponse::ItemAdded { id } => id,
            _ => panic!("expected ItemAdded from UnshareFolderItem"),
        };

        db_decrypts.reset();
        match harness_b
            .request(DaemonRequest::QueryItems {
                query: Box::new(query),
            })
            .unwrap()
        {
            DaemonResponse::QueriedItems { ref page } => {
                assert_eq!(page.total_matched, 9);
                let cloned_summary = page
                    .items
                    .iter()
                    .find(|item| item.id == unshared_id)
                    .expect("expected unshared personal clone in warm summary index");
                assert_eq!(cloned_summary.folder_id, None);
                assert_eq!(cloned_summary.personal_folder_id, None);
                assert_eq!(cloned_summary.attachment_count, 1);
            }
            _ => panic!("expected warm QueriedItems"),
        }
        assert_eq!(
            db_decrypts.evaluations(),
            0,
            "subsequent QueryItems after UnshareFolderItem with attachments must perform 0 SQLite decrypts"
        );
    }

    #[test]
    fn browser_save_login_updates_unicode_username_when_personal_folder_unresolved_or_deleted() {
        let tmp = TempDir::new().unwrap();
        let shared_data_dir = tmp.path().join("synced-data");
        fs::create_dir_all(&shared_data_dir).unwrap();

        let root_1 = tmp.path().join("dev-1");
        let root_2 = tmp.path().join("dev-2");
        fs::create_dir_all(&root_1).unwrap();
        fs::create_dir_all(&root_2).unwrap();

        let harness_1 = InProcessTestHarness::new(&root_1);
        let harness_2 = InProcessTestHarness::new(&root_2);

        let master_pw = "SyncDevices-MasterPassword!2026";
        let (recovery_qr, channel_hex) = match harness_1
            .request(DaemonRequest::CreateVault {
                display_name: "Device 1".into(),
                data_dir: shared_data_dir.clone(),
                master_password: SensitiveString::new(master_pw),
                label: "dev1".into(),
                keyfile_path: None,
                remember_in_keychain: true,
                enroll_biometric: false,
            })
            .unwrap()
        {
            DaemonResponse::VaultCreated {
                ref recovery_qr,
                ref profile,
                ..
            } => (recovery_qr.clone(), profile.blind_channel_id.clone()),
            _ => panic!("expected VaultCreated on Device 1"),
        };
        harness_1
            .request(DaemonRequest::SyncDataDirectory {
                folder_id: None,
                shared_dir: None,
            })
            .unwrap();

        let profile_2_id = match harness_2
            .request(DaemonRequest::ConnectVaultDataFolder {
                display_name: Some("Device 2".into()),
                data_dir: shared_data_dir.clone(),
                recovery_qr_code: SensitiveString::new(recovery_qr.compact_code.as_str()),
                master_password: SensitiveString::new(master_pw),
                remember_in_keychain: true,
                keyfile_path: None,
                enroll_biometric: false,
            })
            .unwrap()
        {
            DaemonResponse::VaultConnected { ref profile, .. } => profile.profile_id,
            _ => panic!("expected VaultConnected on Device 2"),
        };

        // Simulate out-of-order cloud delivery where `CreatePersonalFolder(pf_id)` delta `.bin`
        // has not arrived on Device 2 yet, while `AddItem(login_id)` referencing `Some(pf_id)`
        // arrives first, leaving `VaultRecord.personal_folder_id == Some(pf_id)` in
        // `unresolved_personal_folder_members` (`GetItemSummary` projects `None`).
        let channel_dir = shared_data_dir.join(&channel_hex);
        let baseline_bins: BTreeSet<_> = fs::read_dir(&channel_dir)
            .unwrap()
            .filter_map(Result::ok)
            .map(|entry| entry.file_name())
            .collect();

        let pf_id = match harness_1
            .request(DaemonRequest::CreatePersonalFolder {
                name: "Delayed Folder".into(),
            })
            .unwrap()
        {
            DaemonResponse::PersonalFolderCreated { folder_id } => folder_id,
            _ => panic!("expected PersonalFolderCreated"),
        };
        harness_1
            .request(DaemonRequest::SyncDataDirectory {
                folder_id: None,
                shared_dir: None,
            })
            .unwrap();

        // Hold back the `PersonalFolder` delta `.bin` objects so Device 2 sees `login_id` out-of-order.
        for entry in fs::read_dir(&channel_dir).unwrap() {
            let entry = entry.unwrap();
            let fname = entry.file_name();
            if fname.to_string_lossy().ends_with(".bin") && !baseline_bins.contains(&fname) {
                fs::remove_file(entry.path()).unwrap();
            }
        }

        let login_id = match harness_1
            .request(DaemonRequest::AddItem {
                title: "Portal Login".into(),
                username: "MÜLLER@portal.example".into(),
                password: SensitiveString::new("InitialPortalPassword!1"),
                item_type: ItemType::Login,
                totp: None,
                details: None,
                custom_fields: Vec::new(),
                url: Some("https://portal.example/login".into()),
                notes: None,
                folder_id: None,
                favorite: false,
                personal_folder_id: Some(pf_id),
                tags: Vec::new(),
            })
            .unwrap()
        {
            DaemonResponse::ItemAdded { id } => id,
            _ => panic!("expected ItemAdded on Device 1"),
        };
        harness_1
            .request(DaemonRequest::SyncDataDirectory {
                folder_id: None,
                shared_dir: None,
            })
            .unwrap();

        harness_2
            .request(DaemonRequest::SyncDataDirectory {
                folder_id: None,
                shared_dir: None,
            })
            .unwrap();

        // Confirm unresolved `Some(pf_id)` in `unresolved_personal_folder_members` projects cleanly as `None`
        // across both `GetItem` and `GetItemSummary` without leaking a broken `FolderNotFound` handle.
        match harness_2
            .request(DaemonRequest::GetItem {
                id: login_id,
                reveal: false,
            })
            .unwrap()
        {
            DaemonResponse::Item { ref item } => {
                assert_eq!(item.personal_folder_id, None);
            }
            _ => panic!("expected Item"),
        }
        match harness_2
            .request(DaemonRequest::GetItemSummary { id: login_id })
            .unwrap()
        {
            DaemonResponse::ItemSummary { ref item } => {
                assert_eq!(item.personal_folder_id, None);
            }
            _ => panic!("expected ItemSummary"),
        }

        // Pair a browser extension on Device 2 and submit `BrowserSaveLogin` with lowercase `"müller@portal.example"`.
        let ext_origin = "chrome-extension://abcdefghijklmnopabcdefghijklmnop";
        let pairing_code = match harness_2
            .request(DaemonRequest::BeginBrowserPairing {
                label: "Chrome Dev2".into(),
            })
            .unwrap()
        {
            DaemonResponse::BrowserPairingTicketIssued {
                ref pairing_code, ..
            } => pairing_code.clone(),
            _ => panic!("expected BrowserPairingTicketIssued"),
        };
        let (pairing_id, secret_bytes) = match harness_2
            .request(DaemonRequest::CompleteBrowserPairing {
                extension_origin: ext_origin.into(),
                pairing_code,
                browser_label: None,
            })
            .unwrap()
        {
            DaemonResponse::BrowserPairingCompleted {
                ref pairing,
                ref pairing_secret_base64,
                ..
            } => {
                let raw = STANDARD_NO_PAD
                    .decode(pairing_secret_base64.as_str().as_bytes())
                    .unwrap();
                let arr: [u8; 32] = raw.try_into().unwrap();
                (pairing.pairing_id, arr)
            }
            _ => panic!("expected BrowserPairingCompleted"),
        };

        let save_fields = BrowserHmacFields {
            operation: "save_login",
            tab_origin: "https://portal.example/account",
            title: "Portal Login",
            username: "  müller@portal.example  ",
            password: "RotatedPortalPassword!2",
            ..BrowserHmacFields::default()
        };
        let save_auth = sign_browser_auth(
            &secret_bytes,
            pairing_id,
            profile_2_id,
            ext_origin,
            1,
            &save_fields,
        );
        let saved_id = match harness_2
            .request(DaemonRequest::BrowserSaveLogin {
                extension_origin: ext_origin.into(),
                auth: save_auth,
                tab_origin: "https://portal.example/account".into(),
                title: "Portal Login".into(),
                username: "  müller@portal.example  ".into(),
                password: SensitiveString::new("RotatedPortalPassword!2"),
            })
            .unwrap()
        {
            DaemonResponse::ItemAdded { id } => id,
            _ => panic!("expected ItemAdded from BrowserSaveLogin"),
        };
        assert_eq!(
            saved_id, login_id,
            "BrowserSaveLogin must match Unicode username case-insensitively and update in-place without FolderNotFound"
        );

        match harness_2
            .request(DaemonRequest::GetPasswordHistory { id: login_id })
            .unwrap()
        {
            DaemonResponse::PasswordHistory { ref entries } => {
                assert_eq!(entries.len(), 1);
                assert_eq!(entries[0].password.as_str(), "InitialPortalPassword!1");
            }
            _ => panic!("expected PasswordHistory with rotated initial password"),
        }
    }

    #[test]
    fn clipboard_copy_concealed_bound_dekker_fence_aborts_and_scrubs_on_concurrent_lock() {
        let coord = DaemonClipboardCoordinator::new();
        let sink = coord.install_test_sink();
        assert!(!coord.active.load(Ordering::SeqCst));

        // 1. Deterministic mid-write lock race while `active` started as `false` and `io_lock` is held:
        // hold `sink`'s mutex so `copy_concealed_bound` passes the pre-write `lock_epoch` check,
        // enters `dispatch_write_locked(Some(secret))` holding `io_lock`, and blocks before `active` is set.
        let epoch_before = coord.current_lock_epoch();
        let sink_blocker = sink.lock().unwrap();
        let writer_coord = Arc::clone(&coord);
        let writer = thread::spawn(move || {
            writer_coord.copy_concealed_bound(
                epoch_before,
                SensitiveString::new("MidCopyLockRaceSecret!2026"),
            )
        });

        let wait_deadline = Instant::now() + Duration::from_secs(2);
        while coord.io_lock.try_lock().is_ok() {
            assert!(
                Instant::now() < wait_deadline,
                "writer thread did not acquire io_lock within deadline"
            );
            thread::yield_now();
        }
        assert!(
            !coord.active.load(Ordering::SeqCst),
            "active must still be false while copy_concealed_bound is blocked mid-write"
        );

        // Fire lock-free `request_scrub_nonblocking()` while `io_lock` is held and `active == false`.
        coord.request_scrub_nonblocking();
        drop(sink_blocker);

        let outcome = writer.join().unwrap();
        assert!(
            matches!(outcome, Err(VaultError::AuthenticationFailed)),
            "copy_concealed_bound must fail closed with AuthenticationFailed when lock_epoch advances mid-write"
        );

        // Allow any queued background scrub to settle if scheduled, then verify clipboard is scrubbed.
        let scrub_deadline = Instant::now() + Duration::from_secs(2);
        while coord.scrub_requested.load(Ordering::SeqCst) {
            assert!(Instant::now() < scrub_deadline);
            thread::sleep(Duration::from_millis(2));
        }
        assert!(
            sink.lock().unwrap().is_none(),
            "clipboard sink must be scrubbed (None) after concurrent mid-copy lock"
        );
        assert!(!coord.active.load(Ordering::SeqCst));

        // 2. Concurrent Barrier race across 64 iterations (starting from `active == false` each round):
        // whether `copy_concealed_bound` aborts mid-copy or finishes microseconds before `request_scrub_nonblocking()`,
        // no secret may ever survive on the clipboard after `request_scrub_nonblocking()` completes.
        for iter in 0..64usize {
            let start_epoch = coord.current_lock_epoch();
            let barrier = Arc::new(std::sync::Barrier::new(2));
            let c_copy = Arc::clone(&coord);
            let b_copy = Arc::clone(&barrier);
            let copy_handle = thread::spawn(move || {
                b_copy.wait();
                c_copy.copy_concealed_bound(
                    start_epoch,
                    SensitiveString::new(format!("BarrierRaceSecret#{iter}")),
                )
            });
            let c_scrub = Arc::clone(&coord);
            let b_scrub = Arc::clone(&barrier);
            let scrub_handle = thread::spawn(move || {
                b_scrub.wait();
                c_scrub.request_scrub_nonblocking();
            });
            let copy_res = copy_handle.join().unwrap();
            scrub_handle.join().unwrap();

            let settle_deadline = Instant::now() + Duration::from_secs(2);
            while sink.lock().unwrap().is_some() || coord.active.load(Ordering::SeqCst) {
                assert!(
                    Instant::now() < settle_deadline,
                    "clipboard secret survived concurrent request_scrub_nonblocking on iteration {iter} (copy_res={copy_res:?})"
                );
                thread::sleep(Duration::from_millis(2));
            }
            if copy_res.is_err() {
                assert!(matches!(copy_res, Err(VaultError::AuthenticationFailed)));
            }
        }

        coord.shutdown();
    }
}
