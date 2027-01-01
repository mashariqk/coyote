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
    /// Built-in zero-knowledge `ssh-agent` configuration and listener coordinator.
    ssh_agent: Arc<crate::ssh_agent::SshAgentCoordinator>,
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
        let ssh_inner = Arc::clone(&inner);
        let ssh_handler: crate::ssh_agent::SshAgentHandler =
            Arc::new(move |payload| handle_ssh_agent_payload_for_server(&ssh_inner, payload));
        let _ = inner.ssh_agent.reconcile_listener(ssh_handler);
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
        self.inner.ssh_agent.stop();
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
        state_dir: config.state_dir.clone(),
        runtime_dir: config.runtime_dir.clone(),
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
        ssh_agent: crate::ssh_agent::SshAgentCoordinator::new(config.state_dir, config.runtime_dir),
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

mod bootstrap;
mod browser_handlers;
mod dispatch;
mod distress_handlers;
mod drop_handlers;
mod emergency_handlers;
mod lookout_breach;
mod slots_handlers;
mod sync_worker;
mod transport;

use self::bootstrap::*;
use self::browser_handlers::*;
use self::dispatch::*;
use self::distress_handlers::*;
use self::drop_handlers::*;
use self::emergency_handlers::*;
use self::lookout_breach::*;
use self::slots_handlers::*;
pub(crate) use self::sync_worker::validate_parent_directory;
pub(crate) use self::sync_worker::write_new_private_file;
pub(crate) use self::sync_worker::write_new_restricted_user_file;
use self::sync_worker::*;
use self::transport::*;
use serde::Serialize;

pub use self::transport::DaemonClient;
pub use self::transport::DaemonClientError;
pub use self::transport::IpcChannel;
pub use self::transport::PersistentDaemonSession;
pub use self::transport::auth_file_path;
pub use self::transport::default_runtime_dir;
pub use self::transport::default_state_dir;
pub use self::transport::endpoint_string;
pub use self::transport::socket_path;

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
                require_step_up: false,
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
                require_step_up: false,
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
                    require_step_up: false,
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
            .request(DaemonRequest::UnshareFolderItem {
                id: shared_item_id,
                step_up_auth: None,
            })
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
                require_step_up: false,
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
                step_up_auth: None,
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
            .request(DaemonRequest::GetPasswordHistory {
                id: login_id,
                step_up_auth: None,
            })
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
